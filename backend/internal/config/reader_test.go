package config

import (
	"strings"
	"testing"
	"time"
)

func TestM1P4T04ReaderConfig(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("ALLOWED_ORIGINS", "https://example.test")
	t.Setenv("DATABASE_URL", "postgres://example.test/test")
	t.Setenv("DEPSCOPE_REAL_SCAN_ENABLED", "false")
	t.Setenv("DEPSCOPE_M2_INTEGRATION_ENABLED", "false")
	t.Setenv("DEPSCOPE_DEV_USER_ID", "")
	t.Setenv("DEPSCOPE_DEMO_API_TOKEN", "")
	t.Setenv("DEPSCOPE_READER_OWNER_ID", "1ec020cf-e7b4-4c36-b378-d099248af21b")
	t.Setenv("DEPSCOPE_READER_SHA256", strings.Repeat("ab", 32))
	t.Setenv("DEPSCOPE_READER_EXPIRES", time.Now().Add(time.Hour).Format(time.RFC3339))
	if cfg, err := Load(); err != nil || cfg.Reader == nil {
		t.Fatalf("reader configuration failed: %v", err)
	}
	for k, v := range map[string]string{
		"APP_ENV":                  "development",
		"ALLOWED_ORIGINS":          "http://example.test",
		"DEPSCOPE_READER_SHA256":   "bad",
		"DEPSCOPE_READER_OWNER_ID": "",
		"DEPSCOPE_READER_EXPIRES":  time.Now().Add(30 * time.Hour).Format(time.RFC3339),
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := Load(); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
