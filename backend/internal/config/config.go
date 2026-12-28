// Package config reads settings from environment variables.
package config

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr          string
	DatabaseURL   string
	Token         string
	WebhookSecret string
	GitHubToken   string
	GitHubAPI     string
	PublicURL     string
	AllowedRepos  []string
	ToolsDir      string
	DataDir       string
	Workers       int
	ToolTimeout   time.Duration
	MaxUpload     int64
	MaxExtracted  int64
	MaxFiles      int
	OSVArgs       []string
	TrivyArgs     []string
	KEVURLs       []string
	EPSSURL       string
}

func Load() (Config, error) {
	data := env("DEPSCOPE_DATA_DIR", "data")
	c := Config{
		Addr:          env("DEPSCOPE_ADDR", "127.0.0.1:8080"),
		DatabaseURL:   env("DATABASE_URL", "postgres://depscope:depscope@127.0.0.1:5432/depscope?sslmode=disable"),
		Token:         os.Getenv("DEPSCOPE_TOKEN"),
		WebhookSecret: os.Getenv("GITHUB_WEBHOOK_SECRET"),
		GitHubToken:   os.Getenv("GITHUB_TOKEN"),
		GitHubAPI:     strings.TrimRight(env("GITHUB_API_URL", "https://api.github.com"), "/"),
		PublicURL:     strings.TrimRight(env("DEPSCOPE_PUBLIC_URL", "http://localhost:8080"), "/"),
		AllowedRepos:  list("DEPSCOPE_ALLOWED_REPOS", ","),
		ToolsDir:      env("DEPSCOPE_TOOLS_DIR", "tools"),
		DataDir:       data,
		Workers:       number("DEPSCOPE_WORKERS", 2),
		ToolTimeout:   time.Duration(number("DEPSCOPE_TOOL_TIMEOUT_SECONDS", 600)) * time.Second,
		MaxUpload:     int64(number("DEPSCOPE_MAX_UPLOAD_MB", 50)) << 20,
		MaxExtracted:  int64(number("DEPSCOPE_MAX_EXTRACTED_MB", 600)) << 20,
		MaxFiles:      number("DEPSCOPE_MAX_FILES", 20000),
		OSVArgs:       list("DEPSCOPE_OSV_ARGS", " "),
		TrivyArgs:     list("DEPSCOPE_TRIVY_ARGS", " "),
		KEVURLs:       list("DEPSCOPE_KEV_URLS", ","),
		EPSSURL:       env("DEPSCOPE_EPSS_URL", "https://api.first.org/data/v1/epss"),
	}
	if len(c.KEVURLs) == 0 {
		c.KEVURLs = []string{
			"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			"https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
		}
	}
	if len(c.Token) < 16 {
		return c, errors.New("DEPSCOPE_TOKEN must be set to at least 16 characters")
	}
	var err error
	if c.ToolsDir, err = filepath.Abs(c.ToolsDir); err != nil {
		return c, err
	}
	if c.DataDir, err = filepath.Abs(c.DataDir); err != nil {
		return c, err
	}
	return c, os.MkdirAll(filepath.Join(c.DataDir, "work"), 0o700)
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func number(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
		return n
	}
	return def
}

func list(k, sep string) (out []string) {
	for _, p := range strings.Split(os.Getenv(k), sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
