// Command depscope runs the platform.
//
//	depscope serve      start the server (default)
//	depscope tools      download and verify the four scanners
//	depscope evaluate   scan the test projects and compare with the answers
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"depscope/internal/api"
	"depscope/internal/config"
	"depscope/internal/evaluate"
	"depscope/internal/intel"
	"depscope/internal/scan"
	"depscope/internal/store"
	"depscope/internal/tools"
	"depscope/web"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd {
	case "serve":
		err = serve(ctx)
	case "tools":
		err = install(ctx)
	case "evaluate":
		err = runEvaluation(ctx)
	default:
		err = fmt.Errorf("unknown command %q. Use serve, tools or evaluate", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "DEPSCOPE:", err)
		os.Exit(1)
	}
}

func install(ctx context.Context) error {
	dir := os.Getenv("DEPSCOPE_TOOLS_DIR")
	if dir == "" {
		dir = "tools"
	}
	set, err := tools.Load(dir)
	if err != nil {
		return err
	}
	return set.Install(ctx, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
}

func service(ctx context.Context, log *slog.Logger) (*scan.Service, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	set, err := tools.Load(cfg.ToolsDir)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	return &scan.Service{DB: db, Cfg: cfg, Tools: set, Log: log,
		Intel: &intel.Client{Dir: cfg.DataDir, KEVURLs: cfg.KEVURLs, EPSSURL: cfg.EPSSURL, HTTP: &http.Client{Timeout: 40 * time.Second}}}, nil
}

func serve(ctx context.Context) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	s, err := service(ctx, log)
	if err != nil {
		return err
	}
	for _, n := range s.Tools.Order {
		if err := s.Tools.Verify(n); err != nil {
			log.Warn("scanner is not ready", "scanner", n, "error", err)
		}
	}
	ev := &evaluate.Runner{DB: s.DB, Scans: s, DataDir: s.Cfg.DataDir}
	srv := &api.Server{DB: s.DB, Cfg: s.Cfg, Scans: s, Eval: ev, Web: web.FS(), Ctx: ctx}
	s.OnFinish = srv.Report
	s.Start(ctx)
	h := &http.Server{Addr: s.Cfg.Addr, Handler: srv.Router(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	fail := make(chan error, 1)
	go func() { fail <- h.ListenAndServe() }()
	log.Info("DEPSCOPE is ready", "address", s.Cfg.PublicURL)
	select {
	case err := <-fail:
		return err
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = h.Shutdown(end)
	s.Wait()
	return nil
}

func runEvaluation(ctx context.Context) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	s, err := service(ctx, log)
	if err != nil {
		return err
	}
	s.StartWorkers(ctx)
	fmt.Println("Scanning the test projects...")
	runner := &evaluate.Runner{DB: s.DB, Scans: s, DataDir: s.Cfg.DataDir}
	r := runner.Run(ctx)
	for _, p := range r.Projects {
		fmt.Printf("\n%s (%s), %.0f seconds\n", p.Name, p.Status, p.Seconds)
		if p.Message != "" {
			fmt.Println("  " + p.Message)
		}
		for _, c := range p.Checks {
			mark := "FOUND "
			switch {
			case c.Absent && !c.Found:
				mark = "FIXED "
			case !c.Found:
				mark = "MISSED"
			}
			fmt.Printf("  %s  %-3s %-14s %s\n", mark, c.ID, c.Kind, c.About)
			if mark == "MISSED" {
				fmt.Println("          The scan says: " + runner.Listed(p.ScanID, c.Package))
			}
		}
		for _, f := range p.FalseAlarms {
			fmt.Println("  FALSE ALARM  " + f)
		}
		if p.Clean && len(p.FalseAlarms) == 0 {
			fmt.Println("  No false alarms")
		}
	}
	fmt.Printf("\nKnown problems: %d. Found: %d. Missed: %d. False alarms: %d.\n", r.Expected, r.Found, r.Missed, r.FalseAlarms)
	if b, err := json.MarshalIndent(r, "", "  "); err == nil {
		out := filepath.Join(s.Cfg.DataDir, "evaluation.json")
		if os.WriteFile(out, b, 0o600) == nil {
			fmt.Println("Saved to " + out)
		}
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if r.Missed > 0 || r.FalseAlarms > 0 {
		return errors.New("the targets were not met")
	}
	return nil
}
