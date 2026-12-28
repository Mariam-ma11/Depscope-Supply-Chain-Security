// Package evaluate measures the scanner against the prepared test projects.
package evaluate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"depscope/dataset"
	"depscope/internal/scan"
	"depscope/internal/store"

	"gorm.io/gorm"
)

type Check struct {
	dataset.Expected
	Found bool   `json:"found"`
	Note  string `json:"note"`
}

type ProjectResult struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	ScanID      string   `json:"scan_id"`
	Status      string   `json:"status"`
	Message     string   `json:"message"`
	Seconds     float64  `json:"seconds"`
	Checks      []Check  `json:"checks"`
	FalseAlarms []string `json:"false_alarms"`
	Clean       bool     `json:"clean"`
	Additional  int      `json:"additional"`
}

type Result struct {
	State       string          `json:"state"`
	StartedAt   time.Time       `json:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at"`
	Expected    int             `json:"expected"`
	Found       int             `json:"found"`
	Missed      int             `json:"missed"`
	FalseAlarms int             `json:"false_alarms"`
	Fixed       int             `json:"fixed"`
	Seconds     float64         `json:"seconds"`
	Error       string          `json:"error"`
	Projects    []ProjectResult `json:"projects"`
}

type Runner struct {
	DB      *gorm.DB
	Scans   *scan.Service
	DataDir string
	mu      sync.Mutex
	current *Result
}

var ErrRunning = errors.New("an evaluation is already running")

func (r *Runner) file() string { return filepath.Join(r.DataDir, "evaluation.json") }

// Latest returns the running evaluation, or the last saved one.
func (r *Runner) Latest() *Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		return r.current
	}
	var x Result
	if b, err := os.ReadFile(r.file()); err == nil && json.Unmarshal(b, &x) == nil {
		return &x
	}
	return nil
}

// StartSample queues a scan of one bundled test project.
func StartSample(db *gorm.DB, s *scan.Service, name string) (store.Scan, error) {
	all, err := dataset.Projects()
	if err != nil {
		return store.Scan{}, err
	}
	i := slices.IndexFunc(all, func(p dataset.Project) bool { return p.Name == name })
	if i < 0 {
		return store.Scan{}, gorm.ErrRecordNotFound
	}
	var p store.Project
	err = db.First(&p, "sample = ?", name).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		p = store.Project{ID: store.NewID(), Name: name, Source: "zip", Sample: name, ImageReference: all[i].ImageReference, CreatedAt: time.Now()}
		err = db.Create(&p).Error
	}
	if err != nil {
		return store.Scan{}, err
	}
	f, err := os.CreateTemp(s.Cfg.DataDir, "upload-*.zip")
	if err != nil {
		return store.Scan{}, err
	}
	err = errors.Join(dataset.WriteZip(f, name), f.Close())
	var out store.Scan
	if err == nil {
		out, err = s.Create(store.Scan{ProjectID: p.ID, Trigger: "manual"}, f.Name())
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return out, err
}

// Start runs the evaluation in the background.
func (r *Runner) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		return ErrRunning
	}
	r.current = &Result{State: "running", StartedAt: time.Now(), Projects: []ProjectResult{}}
	go func() {
		res := r.Run(ctx)
		if b, err := json.MarshalIndent(res, "", "  "); err == nil && ctx.Err() == nil {
			_ = os.WriteFile(r.file(), b, 0o600)
		}
		r.mu.Lock()
		r.current = nil
		r.mu.Unlock()
	}()
	return nil
}

// Run scans every test project and compares the result with the expected answers.
func (r *Runner) Run(ctx context.Context) Result {
	res := Result{State: "finished", StartedAt: time.Now(), Projects: []ProjectResult{}}
	end := func(err error) Result {
		now := time.Now()
		res.FinishedAt = &now
		res.Seconds = now.Sub(res.StartedAt).Seconds()
		if err != nil {
			res.State, res.Error = "failed", err.Error()
		}
		return res
	}
	all, err := dataset.Projects()
	if err != nil {
		return end(err)
	}
	for _, p := range all {
		sc, err := StartSample(r.DB, r.Scans, p.Name)
		if err != nil {
			return end(err)
		}
		for {
			select {
			case <-ctx.Done():
				return end(ctx.Err())
			case <-time.After(500 * time.Millisecond):
			}
			if err := r.DB.First(&sc, "id = ?", sc.ID).Error; err != nil {
				return end(err)
			}
			if sc.FinishedAt != nil {
				break
			}
		}
		var fs []store.Finding
		if err := r.DB.Where("scan_id = ?", sc.ID).Order("fix_first_rank").Find(&fs).Error; err != nil {
			return end(err)
		}
		pr := Compare(p, fs)
		pr.ScanID, pr.Status, pr.Message = sc.ID, sc.Status, sc.ErrorMessage
		pr.Seconds = sc.FinishedAt.Sub(*sc.StartedAt).Seconds()
		for _, c := range pr.Checks {
			if c.Absent {
				res.Fixed++
				continue
			}
			res.Expected++
			if c.Found {
				res.Found++
			} else {
				res.Missed++
			}
		}
		res.FalseAlarms += len(pr.FalseAlarms)
		res.Projects = append(res.Projects, pr)
	}
	return end(nil)
}

// Compare matches findings with the answers. A finding outside the answers of
// the clean project is a false alarm when it is a secret or a suspicious
// package. New public advisories in the vulnerable project are only counted.
func Compare(p dataset.Project, fs []store.Finding) ProjectResult {
	pr := ProjectResult{Name: p.Name, Description: p.Description, Checks: []Check{}, FalseAlarms: []string{}, Clean: len(p.Expected) == 0}
	used := map[int]bool{}
	for _, e := range p.Expected {
		c := Check{Expected: e}
		for i, f := range fs {
			if matches(e, f) {
				c.Found, used[i] = true, true
				c.Note = fmt.Sprintf("Position %d in Fix First", f.FixFirstRank)
				break
			}
		}
		switch {
		case e.Absent && c.Found:
			pr.FalseAlarms = append(pr.FalseAlarms, e.About+", which is already fixed")
			c.Note = "Reported by mistake"
		case e.Absent:
			c.Note = "Correctly not reported"
		case !c.Found:
			c.Note = "Not found"
		}
		pr.Checks = append(pr.Checks, c)
	}
	for i, f := range fs {
		if used[i] {
			continue
		}
		// Values in tests are only listed for a person to look at, not reported as real.
		suspicious := f.Category == "secret" && f.Severity != "LOW" || f.Category == "lookalike" || f.Category == "malicious"
		if suspicious {
			name := f.Title
			if f.FilePath != "" {
				name += " in " + f.FilePath
			}
			pr.FalseAlarms = append(pr.FalseAlarms, name)
		} else {
			pr.Additional++
		}
	}
	return pr
}

// Listed describes what the scan says about a package, to explain a missed answer.
func (r *Runner) Listed(scanID, name string) string {
	var cs []store.Component
	var fs []store.Finding
	r.DB.Where("scan_id = ? AND lower(name) = lower(?)", scanID, name).Find(&cs)
	r.DB.Where("scan_id = ? AND lower(package_name) = lower(?)", scanID, name).Find(&fs)
	out := []string{}
	for _, c := range cs {
		out = append(out, "part "+c.Version)
	}
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s %v in %s", f.Category, f.InstalledVersion, f.Aliases, f.FilePath))
	}
	return strings.Join(out, "; ")
}

func matches(e dataset.Expected, f store.Finding) bool {
	// A package listed as malicious has one entry, which settles its other advisories.
	if e.Kind == "vulnerability" && f.Category == "malicious" {
		return strings.EqualFold(e.Package, f.PackageName) && e.Version == f.InstalledVersion && (e.File == "" || e.File == f.FilePath)
	}
	kind := f.Category == e.Kind || e.Kind == "lookalike" && f.Category == "malicious"
	if !kind || e.Package != "" && !strings.EqualFold(e.Package, f.PackageName) || e.Version != "" && e.Version != strings.TrimPrefix(f.InstalledVersion, "v") || e.File != "" && e.File != f.FilePath {
		return false
	}
	if e.Line != 0 && (f.LineNumber == nil || *f.LineNumber != e.Line) {
		return false
	}
	return e.Advisory == "" || e.Advisory == f.AdvisoryID || slices.Contains(f.Aliases, e.Advisory)
}
