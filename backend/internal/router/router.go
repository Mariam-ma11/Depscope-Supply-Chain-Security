package router

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
	"scanova/backend/internal/config"
	"scanova/backend/internal/handlers"
	"scanova/backend/internal/middleware"
	"scanova/backend/internal/orchestrator"
 "scanova/backend/internal/phase5"
	"scanova/backend/internal/store"
	"scanova/backend/internal/validation"
)

// New preserves the M1.1 API for existing callers/tests.
func New(cfg config.Config, logger *slog.Logger) *gin.Engine {
	return NewWithReadiness(cfg, logger, nil)
}

// NewWithReadiness preserves M1.2 health/readiness behavior.
func NewWithReadiness(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error) *gin.Engine {
	return NewWithRepository(cfg, logger, dbCheck, nil)
}

// NewWithRepository enables local authenticated CRUD or a production reader.
func NewWithRepository(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository) *gin.Engine {
	return NewWithOrchestrator(cfg, logger, dbCheck, repo, nil)
}

// NewWithOrchestrator only exposes mock execution in local dev/test.
func NewWithOrchestrator(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository, engine *orchestrator.Engine) *gin.Engine {
	return NewWithScanners(cfg, logger, dbCheck, repo, engine, nil)
}

// NewWithScanners preserves mock operation while optionally registering
// the separate, loopback-only real execution endpoint.
func NewWithScanners(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository, mock, real *orchestrator.Engine) *gin.Engine {
	return NewWithPhase5(cfg,logger,dbCheck,repo,mock,real,nil)
}
func NewWithPhase5(cfg config.Config,logger *slog.Logger,dbCheck func(context.Context)error,repo store.Repository,mock,real *orchestrator.Engine,p5 *phase5.Store)*gin.Engine{
 gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(middleware.RequestID(), middleware.Logging(logger), middleware.Recovery(logger), middleware.CORS(cfg.AllowedOrigins), middleware.SecurityHeaders())
	r.NoRoute(api.NotFound)
	r.NoMethod(api.MethodNotAllowed)
	r.HandleMethodNotAllowed = true
	r.GET("/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "depscope-backend"}) })
	r.GET("/ready", func(c *gin.Context) {
		if dbCheck == nil || dbCheck(c.Request.Context()) != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "database": "unavailable"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready", "database": "ok"})
	})
	v1 := r.Group("/api/v1")
	v1.GET("/ping", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"message": "pong"}) })
	if cfg.Phase5Enabled {
        // Explicitly fail closed if the new service was not wired.
        if p5!=nil&&repo!=nil{phase5.Register(v1,p5,repo,cfg.RateLimitPerMinute)}
        return r
    }
    if repo == nil {return r}
	protected := v1.Group("")
	protected.Use(middleware.RateLimit(cfg.RateLimitPerMinute))
	var h *handlers.Handler
	switch {
	case cfg.Environment == "production" && cfg.Reader != nil && validation.UUID(cfg.Reader.OwnerID) &&
		cfg.DevUserID == "" && cfg.DemoAPIToken == "" && !cfg.RealScanEnabled:
		protected.Use(middleware.ReaderBearer(cfg.Reader.Digest, cfg.Reader.Expires))
		h = handlers.New(repo, cfg.Reader.OwnerID)
	case (cfg.Environment == "development" || cfg.Environment == "test") && validation.UUID(cfg.DevUserID):
		protected.Use(middleware.DemoBearer(cfg.DemoAPIToken))
		h = handlers.NewWithScanners(repo, cfg.DevUserID, mock, real)
		protected.POST("/projects", h.CreateProject)
		// T01 preview is explicit opt-in; production and real scanning unchanged.
		if os.Getenv("DEPSCOPE_SOURCE_PREVIEW_ENABLED") == "true" {
			protected.POST("/source-preview/github", h.PreviewGitHub)
			protected.POST("/source-preview/zip", h.PreviewZIP)
		}
		protected.PATCH("/projects/:project_id", h.UpdateProject)
		protected.POST("/projects/:project_id/scans", h.CreateScan)
		if mock != nil {
			protected.POST("/scans/:scan_id/execute-mock", h.ExecuteMockScan)
		}
		if real != nil {
			protected.POST("/scans/:scan_id/execute-real", h.ExecuteRealScan)
		}
	default:
		return r
	}
	protected.GET("/projects", h.ListProjects)
	protected.GET("/projects/:project_id", h.GetProject)
	protected.GET("/projects/:project_id/scans", h.ListScans)
	protected.GET("/scans/:scan_id", h.GetScan)
	protected.GET("/scans/:scan_id/tasks", h.ListScanTasks)
	protected.GET("/scans/:scan_id/findings", h.ListFindings)
	protected.GET("/scans/:scan_id/package-risks", h.ListPackageRisks)
	protected.GET("/scans/:scan_id/unified-risk", h.UnifiedRisk)
	protected.GET("/scans/:scan_id/dependency-analysis", h.GetDependencyAnalysis)
	protected.GET("/scans/:scan_id/sbom", h.ListSBOM)
	protected.GET("/scans/:scan_id/risk-summary", h.GetRisk)
	return r
}
