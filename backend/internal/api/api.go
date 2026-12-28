// Package api serves the REST API and the web interface.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"depscope/internal/advice"
	"depscope/internal/config"
	"depscope/internal/evaluate"
	"depscope/internal/github"
	"depscope/internal/lang"
	"depscope/internal/rank"
	"depscope/internal/report"
	"depscope/internal/scan"
	"depscope/internal/source"
	"depscope/internal/store"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Server struct {
	DB    *gorm.DB
	Cfg   config.Config
	Scans *scan.Service
	Eval  *evaluate.Runner
	Web   fs.FS
	Ctx   context.Context
}

func problem(c *gin.Context, code int, msg string) {
	c.AbortWithStatusJSON(code, gin.H{"error": language(c).T(msg)})
}

// language is the one the reader chose in the interface.
func language(c *gin.Context) lang.Lang { return lang.Parse(c.GetHeader("X-Language")) }

func (s *Server) dbError(c *gin.Context, err error, what string) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		problem(c, http.StatusNotFound, "This "+what+" does not exist")
		return
	}
	s.Scans.Log.Error("request failed", "path", c.FullPath(), "error", err)
	problem(c, http.StatusInternalServerError, "Something went wrong on the server. Try again.")
}

func (s *Server) Router() http.Handler {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.MaxMultipartMemory = 1 << 20
	r.Use(gin.CustomRecovery(func(c *gin.Context, e any) {
		s.Scans.Log.Error("request stopped", "path", c.Request.URL.Path, "error", e)
		problem(c, http.StatusInternalServerError, "Something went wrong on the server. Try again.")
	}), headers)

	r.GET("/api/health", func(c *gin.Context) {
		db, err := s.DB.DB()
		if err == nil {
			err = db.PingContext(c)
		}
		if err != nil {
			problem(c, http.StatusServiceUnavailable, "The database is not reachable")
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	r.POST("/api/webhooks/github", s.webhook)

	a := r.Group("/api", s.auth)
	a.GET("/status", s.status)
	a.GET("/projects", s.listProjects)
	a.POST("/projects", s.createProject)
	a.POST("/projects/zip", s.createZip)
	a.GET("/projects/:id", s.withProject(func(c *gin.Context, p store.Project) { c.JSON(http.StatusOK, p) }))
	a.PATCH("/projects/:id", s.withProject(s.updateProject))
	a.DELETE("/projects/:id", s.withProject(s.deleteProject))
	a.GET("/projects/:id/scans", s.withProject(s.listScans))
	a.POST("/projects/:id/scans", s.withProject(s.startScan))
	a.POST("/samples/:name/scans", s.startSample)
	a.GET("/scans/:id", s.withScan(s.getScan))
	a.GET("/scans/:id/fix-first", s.withScan(s.fixFirst))
	a.GET("/scans/:id/findings", s.withScan(s.findings))
	a.GET("/scans/:id/components", s.withScan(s.components))
	a.GET("/scans/:id/sbom", s.withScan(s.sbom))
	a.GET("/scans/:id/report.pdf", s.withScan(s.pdf))
	a.GET("/evaluation", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"evaluation": translateResult(language(c), s.Eval.Latest())})
	})
	a.POST("/evaluation", func(c *gin.Context) {
		if err := s.Eval.Start(s.Ctx); err != nil {
			problem(c, http.StatusConflict, "An evaluation is already running")
			return
		}
		c.JSON(http.StatusAccepted, gin.H{"evaluation": s.Eval.Latest()})
	})
	r.NoRoute(s.web)
	return r
}

func headers(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if strings.HasPrefix(c.Request.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
	}
}

func (s *Server) auth(c *gin.Context) {
	given, _ := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	a, b := sha256.Sum256([]byte(given)), sha256.Sum256([]byte(s.Cfg.Token))
	if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		problem(c, http.StatusUnauthorized, "The access token is missing or wrong")
	}
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (s *Server) withProject(f func(*gin.Context, store.Project)) gin.HandlerFunc {
	return func(c *gin.Context) {
		var p store.Project
		err := gorm.ErrRecordNotFound
		if uuid.MatchString(c.Param("id")) {
			err = s.DB.First(&p, "id = ?", c.Param("id")).Error
		}
		if err != nil {
			s.dbError(c, err, "project")
			return
		}
		f(c, p)
	}
}

func (s *Server) withScan(f func(*gin.Context, store.Scan)) gin.HandlerFunc {
	return func(c *gin.Context) {
		var x store.Scan
		err := gorm.ErrRecordNotFound
		if uuid.MatchString(c.Param("id")) {
			err = s.DB.First(&x, "id = ?", c.Param("id")).Error
		}
		if err != nil {
			s.dbError(c, err, "scan")
			return
		}
		f(c, x)
	}
}

func (s *Server) status(c *gin.Context) {
	type scanner struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Verified bool   `json:"verified"`
	}
	var list []scanner
	for _, n := range s.Scans.Tools.Order {
		list = append(list, scanner{n, s.Scans.Tools.Scanners[n].Version, s.Scans.Tools.Verify(n) == nil})
	}
	c.JSON(http.StatusOK, gin.H{
		"scanners": list,
		"github":   gin.H{"webhook": s.Cfg.WebhookSecret != "", "reports_status": s.Cfg.GitHubToken != "", "webhook_url": s.Cfg.PublicURL + "/api/webhooks/github"},
		"limits":   gin.H{"upload_mb": s.Cfg.MaxUpload >> 20, "extracted_mb": s.Cfg.MaxExtracted >> 20, "files": s.Cfg.MaxFiles},
	})
}

func (s *Server) listProjects(c *gin.Context) {
	var ps []store.Project
	if err := s.DB.Order("created_at DESC").Limit(500).Find(&ps).Error; err != nil {
		s.dbError(c, err, "list")
		return
	}
	ids := make([]string, len(ps))
	for i, p := range ps {
		ids[i] = p.ID
	}
	var scans []store.Scan
	var sums []store.RiskSummary
	if len(ids) > 0 {
		s.DB.Raw("SELECT DISTINCT ON (project_id) * FROM scans WHERE project_id IN ? ORDER BY project_id, created_at DESC", ids).Scan(&scans)
	}
	var counts []struct {
		ScanID string
		N      int
	}
	last := map[string]store.Scan{}
	var sids []string
	for _, x := range scans {
		last[x.ProjectID] = x
		sids = append(sids, x.ID)
	}
	if len(sids) > 0 {
		s.DB.Where("scan_id IN ?", sids).Find(&sums)
		s.DB.Raw("SELECT scan_id, count(*) AS n FROM components WHERE scan_id IN ? AND version <> '' GROUP BY scan_id", sids).Scan(&counts)
	}
	risk := map[string]store.RiskSummary{}
	for _, x := range sums {
		risk[x.ScanID] = x
	}
	checked := map[string]int{}
	for _, x := range counts {
		checked[x.ScanID] = x.N
	}
	type row struct {
		store.Project
		Checked  int                `json:"checked_count"`
		LastScan *store.Scan        `json:"last_scan"`
		Summary  *store.RiskSummary `json:"summary"`
	}
	out := make([]row, len(ps))
	for i, p := range ps {
		out[i].Project = p
		if l, ok := last[p.ID]; ok {
			out[i].LastScan, out[i].Checked = &l, checked[l.ID]
			if r, ok := risk[l.ID]; ok {
				out[i].Summary = &r
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"projects": out})
}

const needPermission = "Confirm that you own this project or have permission to scan it"

func (s *Server) allowed(owner, name string) bool {
	if len(s.Cfg.AllowedRepos) == 0 {
		return true
	}
	full := strings.ToLower(owner + "/" + name)
	for _, p := range s.Cfg.AllowedRepos {
		if ok, _ := path.Match(strings.ToLower(p), full); ok {
			return true
		}
	}
	return false
}

func (s *Server) createProject(c *gin.Context) {
	var in struct {
		Name       string `json:"name"`
		Repository string `json:"repository_url"`
		Branch     string `json:"default_branch"`
		Image      string `json:"image_reference"`
		Authorized bool   `json:"authorized"`
		Scan       bool   `json:"scan"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if c.ShouldBindJSON(&in) != nil {
		problem(c, http.StatusBadRequest, "The request is not valid")
		return
	}
	url, owner, name, err := source.ParseRepository(in.Repository)
	in.Branch, in.Image = strings.TrimSpace(in.Branch), strings.TrimSpace(in.Image)
	switch {
	case err != nil:
		problem(c, http.StatusUnprocessableEntity, "Use a GitHub address like github.com/owner/project")
		return
	case !source.ValidBranch(in.Branch):
		problem(c, http.StatusUnprocessableEntity, "The branch name is not valid")
		return
	case !source.ValidImage(in.Image):
		problem(c, http.StatusUnprocessableEntity, "The container image is not valid. Use a form like nginx:1.27")
		return
	case !in.Authorized:
		problem(c, http.StatusForbidden, needPermission)
		return
	case !s.allowed(owner, name):
		problem(c, http.StatusForbidden, "This server is not allowed to scan that repository")
		return
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" {
		in.Name = name
	}
	p := store.Project{ID: store.NewID(), Name: clip(in.Name), Source: "github", RepositoryURL: url, DefaultBranch: in.Branch, ImageReference: in.Image, CreatedAt: time.Now()}
	code := http.StatusCreated
	if err := s.DB.Create(&p).Error; errors.Is(err, gorm.ErrDuplicatedKey) {
		var old store.Project
		if err := s.DB.First(&old, "lower(repository_url) = lower(?)", url).Error; err != nil {
			s.dbError(c, err, "project")
			return
		}
		up := map[string]any{}
		if in.Branch != "" {
			up["default_branch"] = in.Branch
		}
		if in.Image != "" {
			up["image_reference"] = in.Image
		}
		if len(up) > 0 {
			s.DB.Model(&old).Updates(up)
		}
		p, code = old, http.StatusOK
	} else if err != nil {
		s.dbError(c, err, "project")
		return
	}
	if !in.Scan {
		c.JSON(code, gin.H{"project": p})
		return
	}
	s.queue(c, p, "", code)
}

func clip(s string) string {
	if r := []rune(s); len(r) > 120 {
		return string(r[:120])
	}
	return s
}

func (s *Server) queue(c *gin.Context, p store.Project, zip string, code int) {
	x, err := s.Scans.Create(store.Scan{ProjectID: p.ID, Trigger: "manual", Ref: p.DefaultBranch}, zip)
	if err != nil {
		if zip != "" {
			_ = os.Remove(zip)
		}
		if errors.Is(err, scan.ErrBusy) {
			problem(c, http.StatusTooManyRequests, "Too many scans are waiting. Try again in a few minutes.")
			return
		}
		s.dbError(c, err, "project")
		return
	}
	c.JSON(code, gin.H{"project": p, "scan": x})
}

// upload saves the ZIP to a private temporary file within the size limit.
func (s *Server) upload(c *gin.Context) (string, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.Cfg.MaxUpload+1<<20)
	tooBig := fmt.Sprintf("The ZIP is larger than %d MB", s.Cfg.MaxUpload>>20)
	h, err := c.FormFile("file")
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			problem(c, http.StatusRequestEntityTooLarge, tooBig)
		} else {
			problem(c, http.StatusUnprocessableEntity, "Choose a ZIP file")
		}
		return "", false
	}
	if h.Size > s.Cfg.MaxUpload {
		problem(c, http.StatusRequestEntityTooLarge, tooBig)
		return "", false
	}
	in, err := h.Open()
	if err != nil {
		s.dbError(c, err, "file")
		return "", false
	}
	defer in.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(in, head); err != nil || !bytes.Equal(head[:2], []byte("PK")) {
		problem(c, http.StatusUnprocessableEntity, "This is not a ZIP file")
		return "", false
	}
	out, err := os.CreateTemp(s.Cfg.DataDir, "upload-*.zip")
	if err != nil {
		s.dbError(c, err, "file")
		return "", false
	}
	_, err = io.Copy(out, io.MultiReader(bytes.NewReader(head), in))
	if err = errors.Join(err, out.Close()); err != nil {
		_ = os.Remove(out.Name())
		s.dbError(c, err, "file")
		return "", false
	}
	return out.Name(), true
}

func (s *Server) createZip(c *gin.Context) {
	file, ok := s.upload(c)
	if !ok {
		return
	}
	fail := func(code int, msg string) { _ = os.Remove(file); problem(c, code, msg) }
	image := strings.TrimSpace(c.PostForm("image_reference"))
	if c.PostForm("authorized") != "true" {
		fail(http.StatusForbidden, needPermission)
		return
	}
	if !source.ValidImage(image) {
		fail(http.StatusUnprocessableEntity, "The container image is not valid. Use a form like nginx:1.27")
		return
	}
	name := strings.TrimSpace(c.PostForm("name"))
	if name == "" {
		h, _ := c.FormFile("file")
		name = strings.TrimSuffix(path.Base(strings.ReplaceAll(h.Filename, "\\", "/")), ".zip")
	}
	p := store.Project{ID: store.NewID(), Name: clip(name), Source: "zip", ImageReference: image, CreatedAt: time.Now()}
	if err := s.DB.Create(&p).Error; err != nil {
		_ = os.Remove(file)
		s.dbError(c, err, "project")
		return
	}
	s.queue(c, p, file, http.StatusCreated)
}

func (s *Server) updateProject(c *gin.Context, p store.Project) {
	var in struct {
		Name   *string `json:"name"`
		Branch *string `json:"default_branch"`
		Image  *string `json:"image_reference"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if c.ShouldBindJSON(&in) != nil {
		problem(c, http.StatusBadRequest, "The request is not valid")
		return
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		p.Name = clip(strings.TrimSpace(*in.Name))
	}
	if in.Branch != nil {
		p.DefaultBranch = strings.TrimSpace(*in.Branch)
	}
	if in.Image != nil {
		p.ImageReference = strings.TrimSpace(*in.Image)
	}
	if !source.ValidBranch(p.DefaultBranch) || !source.ValidImage(p.ImageReference) {
		problem(c, http.StatusUnprocessableEntity, "The branch or the container image is not valid")
		return
	}
	if err := s.DB.Save(&p).Error; err != nil {
		s.dbError(c, err, "project")
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) deleteProject(c *gin.Context, p store.Project) {
	var n int64
	s.DB.Model(&store.Scan{}).Where("project_id = ? AND status IN ?", p.ID, []string{store.Pending, store.Running}).Count(&n)
	if n > 0 {
		problem(c, http.StatusConflict, "Wait for the running scan to finish, then delete the project")
		return
	}
	if err := s.DB.Delete(&p).Error; err != nil {
		s.dbError(c, err, "project")
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) listScans(c *gin.Context, p store.Project) {
	var xs []store.Scan
	if err := s.DB.Where("project_id = ?", p.ID).Order("created_at DESC").Limit(50).Find(&xs).Error; err != nil {
		s.dbError(c, err, "list")
		return
	}
	c.JSON(http.StatusOK, gin.H{"scans": xs})
}

func (s *Server) startScan(c *gin.Context, p store.Project) {
	switch {
	case p.Sample != "":
		s.sample(c, p.Sample)
	case p.Source == "zip":
		if file, ok := s.upload(c); ok {
			s.queue(c, p, file, http.StatusAccepted)
		}
	default:
		_, owner, name, err := source.ParseRepository(p.RepositoryURL)
		if err != nil || !s.allowed(owner, name) {
			problem(c, http.StatusForbidden, "This server is not allowed to scan that repository")
			return
		}
		s.queue(c, p, "", http.StatusAccepted)
	}
}

func (s *Server) startSample(c *gin.Context) { s.sample(c, c.Param("name")) }

func (s *Server) sample(c *gin.Context, name string) {
	x, err := evaluate.StartSample(s.DB, s.Scans, name)
	if err != nil {
		s.dbError(c, err, "sample")
		return
	}
	var p store.Project
	s.DB.First(&p, "id = ?", x.ProjectID)
	c.JSON(http.StatusAccepted, gin.H{"project": p, "scan": x})
}

func (s *Server) load(x store.Scan) (tasks []store.ScanTask, sum *store.RiskSummary, err error) {
	if err = s.DB.Where("scan_id = ?", x.ID).Order("CASE scanner WHEN 'osv-scanner' THEN 1 WHEN 'syft' THEN 2 WHEN 'gitleaks' THEN 3 ELSE 4 END").Find(&tasks).Error; err != nil {
		return
	}
	var r store.RiskSummary
	switch e := s.DB.First(&r, "scan_id = ?", x.ID).Error; {
	case e == nil:
		sum = &r
	case !errors.Is(e, gorm.ErrRecordNotFound):
		err = e
	}
	return
}

func (s *Server) getScan(c *gin.Context, x store.Scan) {
	tasks, sum, err := s.load(x)
	var p store.Project
	if err == nil {
		err = s.DB.First(&p, "id = ?", x.ProjectID).Error
	}
	var parts advice.Parts
	if err == nil {
		parts, err = s.parts(x)
	}
	if err != nil {
		s.dbError(c, err, "scan")
		return
	}
	l := language(c)
	x.ErrorMessage = l.T(x.ErrorMessage)
	for i := range tasks {
		tasks[i].ErrorMessage, tasks[i].Note = l.T(tasks[i].ErrorMessage), l.T(tasks[i].Note)
	}
	if sum != nil {
		sum.RankingNote = l.T(sum.RankingNote)
	}
	c.JSON(http.StatusOK, gin.H{"scan": x, "project": p, "tasks": tasks, "summary": sum, "component_count": parts.Checked + len(parts.Open), "checked_count": parts.Checked})
}

func (s *Server) ranked(x store.Scan) ([]advice.Item, []store.Finding, *store.RiskSummary, error) {
	_, sum, err := s.load(x)
	if err != nil || sum == nil {
		return []advice.Item{}, nil, sum, err
	}
	var fs []store.Finding
	if err := s.DB.Where("scan_id = ?", x.ID).Find(&fs).Error; err != nil {
		return nil, nil, nil, err
	}
	var parts []store.Component
	if err := s.DB.Select("id", "dependency_path").Where("scan_id = ?", x.ID).Find(&parts).Error; err != nil {
		return nil, nil, nil, err
	}
	paths := map[string][]string{}
	for _, p := range parts {
		paths[p.ID] = p.DependencyPath
	}
	return advice.Apply(rank.Order(fs, sum.RankingMode, paths)), fs, sum, nil
}

// parts counts what was compared with the public lists.
func (s *Server) parts(x store.Scan) (advice.Parts, error) {
	var all []store.Component
	err := s.DB.Select("name", "version", "purl", "dependency_path").Where("scan_id = ?", x.ID).Find(&all).Error
	return advice.Count(all), err
}

func (s *Server) fixFirst(c *gin.Context, x store.Scan) {
	items, _, sum, err := s.ranked(x)
	if err != nil {
		s.dbError(c, err, "scan")
		return
	}
	note := ""
	if sum != nil {
		note = sum.RankingNote
	}
	parts, err := s.parts(x)
	if err != nil {
		s.dbError(c, err, "scan")
		return
	}
	l := language(c)
	o := advice.Sum(items, x.Status == store.Completed, parts)
	o.Headline, o.Text, o.Unchecked = l.T(o.Headline), l.T(o.Text), l.T(o.Unchecked)
	for i := range o.Risks {
		o.Risks[i] = l.T(o.Risks[i])
	}
	for i := range items {
		k := &items[i]
		k.Title, k.Meaning, k.Why, k.Evidence = l.T(k.Title), l.T(k.Meaning), l.T(k.Why), l.T(k.Evidence)
		k.Fix.Title, k.Fix.Code, k.Fix.Note = l.T(k.Fix.Title), l.T(k.Fix.Code), l.T(k.Fix.Note)
		if k.Category == "secret" || k.Category == "lookalike" {
			k.Description = l.T(k.Description)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "note": l.T(note), "overview": o})
}

func (s *Server) findings(c *gin.Context, x store.Scan) {
	q := s.DB.Where("scan_id = ?", x.ID)
	if v := c.Query("category"); v != "" {
		q = q.Where("category IN ?", strings.Split(v, ","))
	}
	if v := c.Query("severity"); v != "" {
		q = q.Where("severity IN ?", strings.Split(strings.ToUpper(v), ","))
	}
	fs := []store.Finding{}
	if err := q.Order("fix_first_rank, advisory_id, id").Limit(5000).Find(&fs).Error; err != nil {
		s.dbError(c, err, "scan")
		return
	}
	l := language(c)
	for i := range fs {
		if fs[i].Category == "secret" || fs[i].Category == "lookalike" {
			fs[i].Title, fs[i].Description, fs[i].EvidenceRedacted = l.T(fs[i].Title), l.T(fs[i].Description), l.T(fs[i].EvidenceRedacted)
		}
	}
	c.JSON(http.StatusOK, gin.H{"findings": fs})
}

func (s *Server) components(c *gin.Context, x store.Scan) {
	type row struct {
		store.Component
		Findings int    `json:"findings"`
		Flag     string `json:"flag"`
	}
	rows := []row{}
	var parts []store.Component
	err := s.DB.Where("scan_id = ?", x.ID).Order("lower(name), version").Limit(20000).Find(&parts).Error
	var counts []struct {
		ComponentID string
		N           int
	}
	if err == nil {
		err = s.DB.Model(&store.Finding{}).Select("component_id, count(*) AS n").Where("scan_id = ? AND component_id IS NOT NULL", x.ID).Group("component_id").Scan(&counts).Error
	}
	var flags []store.PackageFlag
	if err == nil {
		err = s.DB.Joins("JOIN components ON components.id = package_flags.component_id").Where("components.scan_id = ?", x.ID).Find(&flags).Error
	}
	if err != nil {
		s.dbError(c, err, "scan")
		return
	}
	n, k := map[string]int{}, map[string]string{}
	for _, v := range counts {
		n[v.ComponentID] = v.N
	}
	for _, v := range flags {
		k[v.ComponentID] = v.Kind
	}
	for _, p := range parts {
		rows = append(rows, row{p, n[p.ID], k[p.ID]})
	}
	c.JSON(http.StatusOK, gin.H{"components": rows})
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) attach(c *gin.Context, x store.Scan, suffix, kind string, b []byte) {
	var p store.Project
	s.DB.First(&p, "id = ?", x.ProjectID)
	name := strings.Trim(unsafeName.ReplaceAllString(p.Name, "-"), "-.")
	if name == "" {
		name = "project"
	}
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "DEPSCOPE-" + name + suffix}))
	c.Data(http.StatusOK, kind, b)
}

func (s *Server) sbom(c *gin.Context, x store.Scan) {
	var d store.SBOMDocument
	if err := s.DB.First(&d, "scan_id = ?", x.ID).Error; err != nil {
		s.dbError(c, err, "inventory")
		return
	}
	s.attach(c, x, "-sbom.cdx.json", "application/vnd.cyclonedx+json", d.Content)
}

func (s *Server) pdf(c *gin.Context, x store.Scan) {
	items, fs, sum, err := s.ranked(x)
	var tasks []store.ScanTask
	if err == nil {
		tasks, _, err = s.load(x)
	}
	if err != nil {
		s.dbError(c, err, "scan")
		return
	}
	in := report.Input{Scan: x, Tasks: tasks, Items: items, Findings: fs, Lang: language(c)}
	if sum != nil {
		in.Summary = *sum
	}
	s.DB.First(&in.Project, "id = ?", x.ProjectID)
	if in.Parts, err = s.parts(x); err != nil {
		s.dbError(c, err, "scan")
		return
	}
	b, err := report.Build(in)
	if errors.Is(err, report.ErrNotComplete) {
		problem(c, http.StatusConflict, "A report is available only when every check has finished")
		return
	}
	if err != nil {
		s.dbError(c, err, "report")
		return
	}
	suffix := "-report.pdf"
	if in.Lang == lang.Arabic {
		suffix = "-report-ar.pdf"
	}
	s.attach(c, x, suffix, "application/pdf", b)
}

var delivery = regexp.MustCompile(`^[A-Za-z0-9-]{8,100}$`)

func (s *Server) webhook(c *gin.Context) {
	if s.Cfg.WebhookSecret == "" {
		problem(c, http.StatusNotFound, "GitHub events are not set up on this server")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 25<<20))
	if err != nil {
		problem(c, http.StatusRequestEntityTooLarge, "The event is too large")
		return
	}
	if !github.ValidSignature(s.Cfg.WebhookSecret, body, c.GetHeader("X-Hub-Signature-256")) {
		problem(c, http.StatusUnauthorized, "The signature is missing or wrong")
		return
	}
	id, kind := c.GetHeader("X-GitHub-Delivery"), c.GetHeader("X-GitHub-Event")
	if !delivery.MatchString(id) {
		problem(c, http.StatusBadRequest, "The delivery identifier is missing")
		return
	}
	if kind == "ping" {
		c.JSON(http.StatusOK, gin.H{"result": "connected"})
		return
	}
	e, err := github.ParseEvent(kind, body)
	if errors.Is(err, github.ErrIgnored) {
		c.JSON(http.StatusOK, gin.H{"result": "ignored"})
		return
	}
	if err != nil {
		problem(c, http.StatusBadRequest, "The event could not be read")
		return
	}
	url, owner, name, err := source.ParseRepository(e.Repository)
	var p store.Project
	if err != nil || !s.allowed(owner, name) || s.DB.First(&p, "lower(repository_url) = lower(?)", url).Error != nil {
		problem(c, http.StatusForbidden, "This repository is not an authorized project")
		return
	}
	x := store.Scan{ProjectID: p.ID, Trigger: e.Trigger, Ref: e.Ref, CommitSHA: e.SHA, PullRequestNumber: e.Number}
	x, err = s.Scans.CreateWith(x, "", func(tx *gorm.DB, created store.Scan) error {
		return tx.Create(&store.WebhookEvent{DeliveryID: id, ProjectID: p.ID, ScanID: &created.ID, EventType: kind, ReceivedAt: time.Now()}).Error
	})
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		c.JSON(http.StatusOK, gin.H{"result": "duplicate"})
		return
	}
	if err != nil {
		problem(c, http.StatusServiceUnavailable, "The scan could not be started")
		return
	}
	go s.Report(p, x, nil, nil)
	c.JSON(http.StatusAccepted, gin.H{"result": "started", "scan_id": x.ID})
}

// Report sends the result to GitHub for scans started by an event.
func (s *Server) Report(p store.Project, x store.Scan, sum *store.RiskSummary, items []rank.Item) {
	if x.Trigger == "manual" || p.RepositoryURL == "" || x.CommitSHA == "" || s.Cfg.GitHubToken == "" {
		return
	}
	state, text := "pending", "The scan is running"
	switch {
	case x.FinishedAt == nil:
	case x.Status != store.Completed:
		state, text = "error", "The scan did not finish, so this change was not fully checked"
	case sum != nil && sum.Passed:
		state, text = "success", "No finding blocks this change"
	default:
		state, text = "failure", "Fix before merging"
		if len(items) > 0 {
			text = "Fix first: " + items[0].Title
		}
	}
	r := github.Reporter{API: s.Cfg.GitHubAPI, Token: s.Cfg.GitHubToken, HTTP: http.DefaultClient}
	if err := r.Status(s.Ctx, p.RepositoryURL, x.CommitSHA, state, text, s.Cfg.PublicURL+"/scans/"+x.ID); err != nil {
		s.Scans.Log.Warn("GitHub status was not sent", "scan", x.ID, "error", err)
	}
}

// web serves the built interface. Unknown paths open the app, which has its own routes.
func (s *Server) web(c *gin.Context) {
	p := strings.TrimPrefix(path.Clean(c.Request.URL.Path), "/")
	if strings.HasPrefix(p, "api/") || c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
		problem(c, http.StatusNotFound, "This address does not exist")
		return
	}
	if i, err := fs.Stat(s.Web, p); p == "" || err != nil || i.IsDir() {
		p = "index.html"
	}
	b, err := fs.ReadFile(s.Web, p)
	if err != nil {
		c.String(http.StatusNotFound, "The web interface is not built. Run npm run build in the frontend folder.")
		return
	}
	kind := mime.TypeByExtension(path.Ext(p))
	switch path.Ext(p) {
	case ".js":
		kind = "text/javascript; charset=utf-8"
	case ".css":
		kind = "text/css; charset=utf-8"
	case ".html":
		kind = "text/html; charset=utf-8"
	case ".woff2":
		kind = "font/woff2"
	}
	if strings.HasPrefix(p, "assets/") {
		c.Header("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		c.Header("Cache-Control", "no-cache")
	}
	c.Data(http.StatusOK, kind, b)
}

// translateResult copies the last accuracy test into the reader's language.
func translateResult(l lang.Lang, r *evaluate.Result) *evaluate.Result {
	if r == nil || l == lang.English {
		return r
	}
	out := *r
	out.Error = l.T(out.Error)
	out.Projects = slices.Clone(r.Projects)
	for i := range out.Projects {
		p := &out.Projects[i]
		p.Description, p.Message = l.T(p.Description), l.T(p.Message)
		p.Checks, p.FalseAlarms = slices.Clone(p.Checks), slices.Clone(p.FalseAlarms)
		for k := range p.Checks {
			p.Checks[k].About, p.Checks[k].Note = l.T(p.Checks[k].About), l.T(p.Checks[k].Note)
		}
		for k := range p.FalseAlarms {
			p.FalseAlarms[k] = l.T(p.FalseAlarms[k])
		}
	}
	return &out
}
