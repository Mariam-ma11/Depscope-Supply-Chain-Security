// Hosted Phase 4 classroom preview: a dedicated synthetic report database only.
// No scanner execution, mutating API, developer identity or arbitrary repo input.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/router"
	"scanova/backend/internal/server"
	"scanova/backend/internal/store"
	"strings"
	"syscall"
	"time"
)

const owner = "81ed28a4-bec6-4065-9d56-b890f5d2ce30"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("preview_stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	token := os.Getenv("HOSTED_PREVIEW_TOKEN")
	if len(token) < 32 || len(token) > 4096 {
		return errors.New("missing strong preview access token")
	}
	for _, r := range token {
		if r < 33 || r > 126 || r == ',' {
			return errors.New("invalid preview access token format")
		}
	}
	if os.Getenv("APP_ENV") != "production" || os.Getenv("DEPSCOPE_DEV_USER_ID") != "" || os.Getenv("DEPSCOPE_DEMO_API_TOKEN") != "" || os.Getenv("DEPSCOPE_REAL_SCAN_ENABLED") != "false" {
		return errors.New("preview requires production reader with all real scans disabled")
	}
	digest := sha256.Sum256([]byte(token))
	os.Setenv("DEPSCOPE_READER_OWNER_ID", owner)
	os.Setenv("DEPSCOPE_READER_SHA256", hex.EncodeToString(digest[:]))
	os.Setenv("DEPSCOPE_READER_EXPIRES", time.Now().Add(24*time.Hour-time.Minute).UTC().Format(time.RFC3339))
	os.Unsetenv("HOSTED_PREVIEW_TOKEN")
	os.Setenv("HTTP_PORT", os.Getenv("PORT"))
	os.Setenv("ALLOWED_ORIGINS", os.Getenv("RENDER_EXTERNAL_URL"))
	cfg, err := config.Load()
	if err != nil {
		return errors.New("invalid hosted reader configuration")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Read connections cannot mutate any tables; the dedicated database is seeded by the entrypoint.
	dsn, err := url.Parse(cfg.DatabaseURL)
	if err != nil || (dsn.Scheme != "postgres" && dsn.Scheme != "postgresql") {
		return errors.New("invalid preview database URL")
	}
	query := dsn.Query()
	query.Set("default_transaction_read_only", "on")
	dsn.RawQuery = query.Encode()
	cfg.DatabaseURL = dsn.String()
	conn, err := database.Open(ctx, cfg)
	if err != nil {
		return errors.New("preview database unavailable")
	}
	defer conn.Close()
	var readOnly string
	if err := conn.SQL.QueryRowContext(ctx, "SHOW transaction_read_only").Scan(&readOnly); err != nil || readOnly != "on" {
		return errors.New("preview read-only enforcement failed")
	}
	api := router.NewWithRepository(cfg, logger, conn.Check, store.NewPostgres(conn.DB))
	files := http.FileServer(http.Dir("/app/dashboard"))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/health" || r.URL.Path == "/ready" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			api.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.URL.Path == "/" {
			http.ServeFile(w, r, "/app/dashboard/index.html")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") && filepath.Clean(r.URL.Path) == r.URL.Path && !strings.HasSuffix(r.URL.Path, "/") {
			files.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
	srv := server.New(cfg, handler)
	// Only this separately built, read-only preview is exposed via Render's HTTPS ingress.
	srv.Addr = ":" + cfg.Port
	logger.Info("hosted_classroom_preview_ready", "mode", "synthetic_read_only")
	return server.Run(ctx, srv, cfg.ShutdownTimeout, logger)
}
