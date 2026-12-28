package packages

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Addresses of the public package pages. Only names that already look
// suspicious are sent there.
var registries = map[string]string{"npm": "https://registry.npmjs.org/", "PyPI": "https://pypi.org/pypi/"}

var client = &http.Client{Timeout: 8 * time.Second}

const age = 2 * 365 * 24 * time.Hour

// Established reports whether a package has its own history: several releases,
// the first one years ago, and no removal by the registry. A copy made to
// mislead people is found and removed long before that. Without an answer from
// the registry the result is false, so the name stays marked for review.
func Established(ctx context.Context, ecosystem, name string) bool {
	base := registries[ecosystem]
	if base == "" {
		return false
	}
	address := base + url.PathEscape(name)
	if ecosystem == "PyPI" {
		address += "/json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false
	}
	r, err := client.Do(req)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 30<<20))
	return err == nil && hasHistory(b, time.Now())
}

func hasHistory(b []byte, now time.Time) bool {
	var p struct {
		Time     map[string]any    `json:"time"`
		Tags     map[string]string `json:"dist-tags"`
		Releases map[string][]struct {
			Uploaded time.Time `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	if json.Unmarshal(b, &p) != nil || strings.Contains(p.Tags["latest"], "security") {
		return false
	}
	var first time.Time
	n := 0
	see := func(t time.Time) {
		n++
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	for v, x := range p.Time {
		if s, ok := x.(string); ok && v != "created" && v != "modified" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				see(t)
			}
		}
	}
	for _, files := range p.Releases {
		if len(files) > 0 {
			see(files[0].Uploaded)
		}
	}
	return n >= 3 && now.Sub(first) > age
}
