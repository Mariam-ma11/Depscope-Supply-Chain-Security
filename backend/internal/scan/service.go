// Package scan coordinates one scan: it prepares the project, runs the
// scanners side by side, and turns their output into one ranked result.
package scan

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"depscope/internal/config"
	"depscope/internal/graph"
	"depscope/internal/intel"
	"depscope/internal/packages"
	"depscope/internal/rank"
	"depscope/internal/source"
	"depscope/internal/store"
	"depscope/internal/tools"

	"gorm.io/gorm"
)

var Scanners = []string{"osv-scanner", "syft", "gitleaks", "trivy"}

// secretRules adds two kinds of password that the standard rules leave out.
//
//go:embed secrets.toml
var secretRules []byte

var ErrBusy = errors.New("too many scans are waiting; try again in a few minutes")

type Job struct {
	ScanID string
	// ZipFile is an uploaded archive. The service owns it and deletes it after the scan.
	ZipFile string
}

type Service struct {
	DB       *gorm.DB
	Cfg      config.Config
	Tools    *tools.Set
	Intel    *intel.Client
	Log      *slog.Logger
	OnFinish func(store.Project, store.Scan, *store.RiskSummary, []rank.Item)

	queue chan Job
	trivy sync.Mutex // two scans must not download the vulnerability database at once
	wg    sync.WaitGroup
}

// Start cleans up after an interrupted run and starts the workers.
func (s *Service) Start(ctx context.Context) {
	now := time.Now()
	// Work interrupted by a restart is reported as failed, never left running.
	s.DB.Model(&store.ScanTask{}).Where("status IN ?", []string{store.Pending, store.Running}).
		Updates(map[string]any{"status": store.Failed, "error_message": "The server restarted before this check finished", "finished_at": now})
	s.DB.Model(&store.Scan{}).Where("status IN ?", []string{store.Pending, store.Running}).
		Updates(map[string]any{"status": store.Failed, "error_message": "The server restarted before the scan finished", "finished_at": now})
	work := filepath.Join(s.Cfg.DataDir, "work")
	if old, err := os.ReadDir(work); err == nil {
		for _, e := range old {
			_ = source.Remove(filepath.Join(work, e.Name()))
		}
	}
	s.StartWorkers(ctx)
}

// StartWorkers starts the scan workers without touching other scans.
func (s *Service) StartWorkers(ctx context.Context) {
	s.queue = make(chan Job, 100)
	for range s.Cfg.Workers {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-s.queue:
					s.run(ctx, j)
				}
			}
		}()
	}
}

func (s *Service) Wait() { s.wg.Wait() }

// Create stores a scan with its four tasks and places it in the queue.
func (s *Service) Create(scan store.Scan, zipFile string) (store.Scan, error) {
	return s.CreateWith(scan, zipFile, nil)
}

// CreateWith also runs extra writes in the same transaction.
func (s *Service) CreateWith(scan store.Scan, zipFile string, extra func(*gorm.DB, store.Scan) error) (store.Scan, error) {
	if len(s.queue) >= cap(s.queue)-1 {
		return scan, ErrBusy
	}
	scan.ID, scan.Status, scan.CreatedAt = store.NewID(), store.Pending, time.Now()
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&scan).Error; err != nil {
			return err
		}
		for _, n := range Scanners {
			t := store.ScanTask{ID: store.NewID(), ScanID: scan.ID, Scanner: n, ScannerVersion: s.Tools.Scanners[n].Version, Status: store.Pending}
			if err := tx.Create(&t).Error; err != nil {
				return err
			}
		}
		if extra != nil {
			return extra(tx, scan)
		}
		return nil
	})
	if err != nil {
		return scan, err
	}
	s.queue <- Job{ScanID: scan.ID, ZipFile: zipFile}
	return scan, nil
}

type outcome struct {
	findings   []store.Finding
	components []store.Component
	sbom       []byte
}

func (s *Service) run(ctx context.Context, j Job) {
	var scan store.Scan
	var project store.Project
	work := filepath.Join(s.Cfg.DataDir, "work", j.ScanID)
	defer func() {
		if r := recover(); r != nil {
			s.Log.Error("scan stopped unexpectedly", "scan", j.ScanID, "error", r)
			s.fail(j.ScanID, "The scan stopped because of an internal error")
		}
		if j.ZipFile != "" {
			_ = os.Remove(j.ZipFile)
		}
		if err := source.Remove(work); err != nil {
			s.Log.Error("workspace was not deleted", "scan", j.ScanID, "error", err)
		}
	}()
	if s.DB.First(&scan, "id = ?", j.ScanID).Error != nil || s.DB.First(&project, "id = ?", scan.ProjectID).Error != nil {
		return
	}
	now := time.Now()
	scan.Status, scan.StartedAt = store.Running, &now
	s.DB.Save(&scan)
	s.Log.Info("scan started", "scan", scan.ID, "project", project.Name)

	src, tmp := filepath.Join(work, "src"), filepath.Join(work, "tmp")
	err := errors.Join(os.MkdirAll(src, 0o700), os.MkdirAll(tmp, 0o700))
	lim := source.Limits{MaxExtracted: s.Cfg.MaxExtracted, MaxFiles: s.Cfg.MaxFiles}
	if err == nil {
		if j.ZipFile != "" {
			err = source.Extract(j.ZipFile, src, lim)
		} else {
			scan.CommitSHA, err = source.Clone(ctx, project.RepositoryURL, scan.Ref, scan.CommitSHA, s.Cfg.GitHubToken, src, lim)
		}
	}
	if err != nil {
		s.fail(scan.ID, sentence(err))
		s.finish(project, scan.ID, nil, nil)
		return
	}
	s.DB.Model(&scan).Update("commit_sha", scan.CommitSHA)
	if real, e := filepath.EvalSymlinks(src); e == nil {
		src = real
	}

	var tasks []store.ScanTask
	s.DB.Where("scan_id = ?", scan.ID).Find(&tasks)
	results := make([]outcome, len(tasks))
	var wg sync.WaitGroup
	for i := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.task(ctx, &tasks[i], src, tmp, project.ImageReference)
		}()
	}
	wg.Wait()

	all := outcome{}
	failed, done := 0, 0
	for i, r := range results {
		all.findings = append(all.findings, r.findings...)
		all.components = append(all.components, r.components...)
		if r.sbom != nil {
			all.sbom = r.sbom
		}
		switch tasks[i].Status {
		case store.Failed:
			failed++
		case store.Completed:
			done++
		}
	}
	summary, items, err := s.save(ctx, scan, tasks, src, all)
	if err != nil {
		s.Log.Error("results were not saved", "scan", scan.ID, "error", err)
		s.fail(scan.ID, "The results could not be saved")
		s.finish(project, scan.ID, nil, nil)
		return
	}
	status, msg := store.Completed, ""
	if failed > 0 {
		status, msg = store.Partial, fmt.Sprintf("%d of %d checks did not finish. The project was not fully checked.", failed, failed+done)
		if done == 0 {
			status, msg = store.Failed, "No check finished, so nothing is known about this project."
		}
	}
	s.DB.Model(&store.Scan{}).Where("id = ?", scan.ID).Updates(map[string]any{"status": status, "error_message": msg, "finished_at": time.Now()})
	s.finish(project, scan.ID, summary, items)
}

func (s *Service) finish(p store.Project, id string, r *store.RiskSummary, items []rank.Item) {
	var scan store.Scan
	if s.DB.First(&scan, "id = ?", id).Error != nil {
		return
	}
	s.Log.Info("scan finished", "scan", id, "status", scan.Status)
	if s.OnFinish != nil {
		s.OnFinish(p, scan, r, items)
	}
}

func (s *Service) fail(id, msg string) {
	now := time.Now()
	s.DB.Model(&store.ScanTask{}).Where("scan_id = ? AND status IN ?", id, []string{store.Pending, store.Running}).
		Updates(map[string]any{"status": store.Failed, "error_message": "Not run, because the project could not be prepared", "finished_at": now})
	s.DB.Model(&store.Scan{}).Where("id = ?", id).Updates(map[string]any{"status": store.Failed, "error_message": msg, "finished_at": now})
}

func sentence(err error) string {
	m := err.Error()
	if m == "" {
		return "Unknown error"
	}
	return strings.ToUpper(m[:1]) + m[1:]
}

func (s *Service) task(ctx context.Context, t *store.ScanTask, src, tmp, image string) (out outcome) {
	now := time.Now()
	t.Status, t.StartedAt = store.Running, &now
	s.DB.Save(t)
	var err error
	defer func() {
		if r := recover(); r != nil {
			s.Log.Error("check stopped unexpectedly", "scanner", t.Scanner, "error", r)
			err, out = errors.New("the check stopped because of an internal error"), outcome{}
		}
		end := time.Now()
		t.FinishedAt = &end
		if t.Status == store.Running {
			t.Status = store.Completed
		}
		if err != nil {
			t.Status, t.ErrorMessage = store.Failed, sentence(err)
			t.IntegrityVerified = t.IntegrityVerified && !errors.Is(err, tools.ErrIntegrity)
			s.Log.Warn("check failed", "scanner", t.Scanner, "error", err)
		}
		s.DB.Save(t)
	}()
	if t.Scanner == "trivy" && image == "" {
		t.Status, t.Note = store.Skipped, "No container image was chosen"
		return
	}
	if err = s.Tools.Verify(t.Scanner); err != nil {
		return
	}
	t.IntegrityVerified = true
	dir := filepath.Join(tmp, t.Scanner)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	run := func(args ...string) (tools.Result, error) {
		return s.Tools.Run(ctx, s.Cfg.ToolTimeout, dir, t.Scanner, args...)
	}
	// Settings files inside the scanned project are ignored, so a project
	// cannot switch off its own checks.
	config := filepath.Join(dir, "settings.toml")
	if t.Scanner == "syft" {
		config = filepath.Join(dir, "settings.yaml")
	}
	switch t.Scanner {
	case "osv-scanner":
		if err = os.WriteFile(config, nil, 0o600); err != nil {
			return
		}
		args := append([]string{"scan", "source", "--recursive", "--no-ignore", "--allow-no-lockfiles", "--format", "json", "--verbosity", "error", "--config", config}, s.Cfg.OSVArgs...)
		// A package.json without a lockfile is compared by its oldest accepted versions.
		stand := graph.Lockless(src, dir)
		for f := range stand {
			args = append(args, "--lockfile", "package-lock.json:"+f)
		}
		for _, f := range graph.Pinned(src) {
			args = append(args, "--lockfile", "requirements.txt:"+f)
		}
		var r tools.Result
		r, err = run(append(args, src)...)
		var exit *tools.ExitError
		if errors.As(err, &exit) && exit.Code == 1 && len(r.Stdout) > 0 {
			err = nil
		}
		bad := broken(r.Stderr, src)
		if err == nil || len(bad) > 0 {
			err = nil
			if len(strings.TrimSpace(string(r.Stdout))) > 0 {
				out.findings, t.RawCount, err = parseOSV(r.Stdout, src, stand)
			}
		}
		if err == nil && len(bad) > 0 {
			// What was found in the other files stays, but the check is not complete.
			err = fmt.Errorf("the file %s is damaged and could not be read, so its parts were not checked", strings.Join(bad, ", "))
		}
	case "syft":
		if err = os.WriteFile(config, []byte("javascript:\n  include-dev-dependencies: true\n"), 0o600); err != nil {
			return
		}
		var r tools.Result
		if r, err = run("scan", "dir:"+src, "--config", config, "--output", "cyclonedx-json", "--source-name", "project", "--quiet"); err == nil {
			out.sbom = r.Stdout
			out.components, err = parseSBOM(r.Stdout)
			t.RawCount = len(out.components)
			if err == nil && len(out.components) == 0 {
				t.Note = "No dependency files were found, so the project's parts are unknown"
			}
		}
	case "gitleaks":
		if err = os.WriteFile(config, secretRules, 0o600); err != nil {
			return
		}
		var r tools.Result
		if r, err = run("dir", src, "--config", config, "--gitleaks-ignore-path", filepath.Join(dir, "none"), "--ignore-gitleaks-allow",
			"--redact=100", "--report-format", "json", "--report-path", "-", "--exit-code", "0", "--no-banner", "--log-level", "error", "--max-target-megabytes", "10"); err == nil {
			out.findings, t.RawCount, err = parseGitleaks(r.Stdout, src)
		}
	case "trivy":
		args := append([]string{"image", "--format", "json", "--scanners", "vuln", "--image-config-scanners", "misconfig", "--image-src", "remote",
			"--cache-backend", "memory", "--cache-dir", filepath.Join(s.Cfg.DataDir, "trivy"), "--timeout", s.Cfg.ToolTimeout.String(), "--quiet", "--disable-telemetry", "--no-progress"}, s.Cfg.TrivyArgs...)
		var r tools.Result
		s.trivy.Lock()
		defer s.trivy.Unlock()
		if r, err = run(append(args, image)...); err == nil {
			out.findings, t.RawCount, err = parseTrivy(r.Stdout, image)
		} else {
			err = trivyProblem(err, image)
		}
	}
	return
}

func trivyProblem(err error, image string) error {
	m := err.Error()
	switch {
	case strings.Contains(m, "MANIFEST_UNKNOWN"), strings.Contains(m, "NAME_UNKNOWN"), strings.Contains(m, "UNAUTHORIZED"), strings.Contains(m, "unable to find the specified image"):
		return fmt.Errorf("the image %q was not found, or it is private", image)
	case strings.Contains(m, "TOOMANYREQUESTS"):
		return errors.New("the image registry is limiting downloads right now; try again later")
	}
	return err
}

// sameSpelling uses the version as the project writes it. With a connection,
// OSV-Scanner writes Python versions out in full, so "3.4" comes back as
// "3.4.0" and would be listed as a second version of the same package.
func sameSpelling(fs []store.Finding, parts []store.Component) {
	written := map[string][]string{}
	for _, c := range parts {
		if c.Ecosystem == "PyPI" && c.Version != "" {
			k := graph.Key(c.Ecosystem, c.Name, "")
			written[k] = append(written[k], c.Version)
		}
	}
	for i := range fs {
		f := &fs[i]
		if f.Ecosystem != "PyPI" {
			continue
		}
		have := written[graph.Key(f.Ecosystem, f.PackageName, "")]
		if slices.Contains(have, f.InstalledVersion) {
			continue
		}
		for _, v := range have {
			if long, ok := strings.CutPrefix(f.InstalledVersion, v); ok && long[0] == '.' && strings.Trim(long, ".0") == "" {
				f.GroupKey = strings.Replace(f.GroupKey, "|"+f.InstalledVersion, "|"+v, 1)
				f.InstalledVersion = v
				f.Fingerprint = fingerprint(f.Ecosystem, f.PackageName, v, f.AdvisoryID)
				break
			}
		}
	}
}

func (s *Service) save(ctx context.Context, scan store.Scan, tasks []store.ScanTask, src string, o outcome) (*store.RiskSummary, []rank.Item, error) {
	taskID := map[string]string{}
	for _, t := range tasks {
		taskID[t.Scanner] = t.ID
	}
	g, open := graph.Read(src)
	byKey := map[string]*store.Component{}
	paths := map[string][]string{}
	var parts []*store.Component
	add := func(c store.Component) *store.Component {
		k := graph.Key(c.Ecosystem, c.Name, c.Version)
		if old, ok := byKey[k]; ok {
			return old
		}
		c.ID, c.ScanID, c.DependencyPath = store.NewID(), scan.ID, []string{}
		if i, ok := g.Find(c.Ecosystem, c.Name, c.Version); ok {
			c.IsDirect = &i.Direct
			if i.Path != nil {
				c.DependencyPath = slices.Clone(i.Path)
				if n := len(i.Path) - 1; n >= 0 && c.Version != "" && !strings.Contains(i.Path[n], " ") {
					c.DependencyPath[n] += " " + c.Version
				}
			}
		}
		paths[c.ID] = c.DependencyPath
		byKey[k] = &c
		parts = append(parts, &c)
		return &c
	}
	for _, c := range o.components {
		add(c)
	}
	sameSpelling(o.findings, o.components)
	for i := range o.findings {
		f := &o.findings[i]
		if f.Category == "vulnerability" || f.Category == "malicious" {
			f.ComponentID = &add(store.Component{Name: f.PackageName, Version: f.InstalledVersion, Ecosystem: f.Ecosystem}).ID
		}
	}
	// A package without an exact version cannot be compared with the public
	// lists. It is stored without a version, so the result can say so.
	have := map[string]bool{}
	for _, c := range parts {
		have[graph.Key(c.Ecosystem, c.Name, "")] = true
	}
	for _, x := range open {
		k := graph.Key(x.Ecosystem, x.Name, "")
		if have[k] && x.Oldest == "" {
			continue
		}
		have[k] = true
		c := add(store.Component{Name: x.Name, Version: x.Oldest, Ecosystem: x.Ecosystem})
		direct := true
		c.IsDirect, c.DependencyPath = &direct, []string{strings.TrimSpace(x.Name + " " + x.Spec)}
		paths[c.ID] = c.DependencyPath
	}
	byID := map[string]*store.Component{}
	for _, c := range parts {
		byID[c.ID] = c
	}
	for i := range o.findings {
		f := &o.findings[i]
		if f.Category != "vulnerability" || f.ComponentID == nil {
			continue
		}
		if p := byID[*f.ComponentID].DependencyPath; len(p) == 1 {
			_, spec, _ := strings.Cut(p[0], " ")
			f.MayBeFixed = graph.Allows(f.Ecosystem, spec, f.FixedVersion)
		}
	}
	// Syft lists only parts with an exact version. When the project names parts
	// without one, "no dependency files" would be wrong.
	for i := range tasks {
		if t := &tasks[i]; t.Scanner == "syft" && t.Note != "" && len(parts) > 0 {
			t.Note = "The project does not state the exact version of every part"
			s.DB.Model(t).Update("note", t.Note)
		}
	}
	malicious := map[string]string{}
	for _, f := range o.findings {
		if f.Category == "malicious" {
			malicious[*f.ComponentID] = f.AdvisoryID
		}
	}
	var flags []store.PackageFlag
	flagged := map[string]bool{}
	for _, c := range parts {
		if id, ok := malicious[c.ID]; ok {
			flags = append(flags, store.PackageFlag{ID: store.NewID(), ComponentID: c.ID, Kind: "malicious", AdvisoryID: id, Evidence: "Published malicious-package advisory"})
			continue
		}
		// A misleading name works through a typing mistake, so only names that the
		// team wrote itself are compared, and packages with a long history are not reported.
		if c.IsDirect != nil && !*c.IsDirect {
			continue
		}
		target, why, ok := packages.Lookalike(c.Ecosystem, c.Name)
		if !ok || flagged[c.Ecosystem+c.Name] {
			continue
		}
		flagged[c.Ecosystem+c.Name] = true
		if packages.Established(ctx, c.Ecosystem, c.Name) {
			continue
		}
		ev := fmt.Sprintf("the name is very close to “%s” (%s)", target, why)
		flags = append(flags, store.PackageFlag{ID: store.NewID(), ComponentID: c.ID, Kind: "needs_review", Evidence: ev})
		id := c.ID
		fp := fingerprint("lookalike", c.Ecosystem, c.Name)
		o.findings = append(o.findings, store.Finding{
			Category: "lookalike", Severity: "UNKNOWN", Title: "Review the package “" + c.Name + "”", PackageName: c.Name, InstalledVersion: c.Version,
			Ecosystem: c.Ecosystem, EvidenceRedacted: ev, ComponentID: &id, GroupKey: "lookalike|" + c.Ecosystem + "|" + c.Name, Fingerprint: fp,
			Description: "A similar name is a warning sign, not proof. Check the spelling and the package page, then decide.",
		})
	}

	var cves []string
	for _, f := range o.findings {
		for _, a := range append([]string{f.AdvisoryID}, f.Aliases...) {
			if cve.MatchString(a) {
				cves = append(cves, a)
			}
		}
	}
	slices.Sort(cves)
	cves = slices.Compact(cves)
	data := s.Intel.Lookup(ctx, cves)
	for i := range o.findings {
		f := &o.findings[i]
		f.ID, f.ScanID = store.NewID(), scan.ID
		switch f.Category {
		case "secret":
			f.TaskID = taskID["gitleaks"]
		case "container", "misconfiguration":
			f.TaskID = taskID["trivy"]
		case "lookalike":
			f.TaskID = taskID["syft"]
		default:
			f.TaskID = taskID["osv-scanner"]
		}
		if f.Aliases == nil {
			f.Aliases = []string{}
		}
		for _, a := range append([]string{f.AdvisoryID}, f.Aliases...) {
			f.KnownExploited = f.KnownExploited || data.KEV[a]
			if v, ok := data.EPSS[a]; ok && (f.EPSSScore == nil || v > *f.EPSSScore) {
				f.EPSSScore = &v
			}
		}
	}
	items := rank.Order(o.findings, data.Mode(), paths)

	sum := &store.RiskSummary{ScanID: scan.ID, Level: rank.Level(o.findings), TotalsBySeverity: map[string]int{}, TotalsByCategory: map[string]int{},
		RankingMode: data.Mode(), RankingNote: data.Note(), RankingDataDate: data.Dates(), Passed: true, CreatedAt: time.Now()}
	for _, f := range o.findings {
		sum.TotalsBySeverity[f.Severity]++
		sum.TotalsByCategory[f.Category]++
		sum.Passed = sum.Passed && !rank.Blocks(f)
	}
	for _, t := range tasks {
		if t.Status == store.Failed {
			sum.Passed = false
		}
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if len(parts) > 0 {
			if err := tx.CreateInBatches(parts, 500).Error; err != nil {
				return err
			}
		}
		if len(o.findings) > 0 {
			if err := tx.CreateInBatches(&o.findings, 200).Error; err != nil {
				return err
			}
		}
		if len(flags) > 0 {
			if err := tx.CreateInBatches(&flags, 500).Error; err != nil {
				return err
			}
		}
		if o.sbom != nil {
			h := sha256.Sum256(o.sbom)
			if err := tx.Create(&store.SBOMDocument{ID: store.NewID(), ScanID: scan.ID, Format: "cyclonedx-json", SHA256: hex.EncodeToString(h[:]), Content: o.sbom, CreatedAt: time.Now()}).Error; err != nil {
				return err
			}
		}
		return tx.Create(sum).Error
	})
	return sum, items, err
}
