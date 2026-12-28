package packages

import (
	"strings"
	"testing"
	"time"
)

func TestLookalike(t *testing.T) {
	for _, c := range []struct{ eco, name, want string }{
		{"PyPI", "reqeusts", "requests"}, {"npm", "expresss", "express"}, {"npm", "lodahs", "lodash"},
		{"PyPI", "Requests", ""}, {"npm", "preact", ""}, {"npm", "express", ""}, {"npm", "@types/node", ""}, {"Go", "expresss", ""},
	} {
		if got, _, _ := Lookalike(c.eco, c.name); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.eco, c.name, got, c.want)
		}
	}
}

func TestPopularPackagesAreNeverFlagged(t *testing.T) {
	for eco, list := range map[string]string{"npm": npmList, "PyPI": pypiList} {
		for _, n := range strings.Fields(list) {
			if w, _, bad := Lookalike(eco, n); bad {
				t.Fatalf("%s %s was flagged as %s", eco, n, w)
			}
		}
	}
}

func TestHistory(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for text, want := range map[string]bool{
		`{"dist-tags":{"latest":"1.1.0"},"time":{"created":"2012-01-01T00:00:00Z","1.0.0":"2012-01-01T00:00:00Z","1.0.1":"2013-01-01T00:00:00Z","1.1.0":"2014-01-01T00:00:00Z"}}`:                 true,
		`{"dist-tags":{"latest":"0.0.0"},"time":{"0.0.0":"2016-08-15T18:34:04Z"}}`:                                                                                                                false,
		`{"dist-tags":{"latest":"0.0.2-security"},"time":{"1.0.0":"2017-01-01T00:00:00Z","1.0.1":"2017-01-01T00:00:00Z","0.0.2-security":"2017-08-01T00:00:00Z"}}`:                                false,
		`{"dist-tags":{"latest":"1.0.2"},"time":{"1.0.0":"2026-10-01T00:00:00Z","1.0.1":"2026-10-02T00:00:00Z","1.0.2":"2026-10-03T00:00:00Z"}}`:                                                  false,
		`{"releases":{"1":[{"upload_time_iso_8601":"2015-01-01T00:00:00Z"}],"2":[{"upload_time_iso_8601":"2016-01-01T00:00:00Z"}],"3":[{"upload_time_iso_8601":"2017-01-01T00:00:00.123456Z"}]}}`: true,
	} {
		if got := hasHistory([]byte(text), now); got != want {
			t.Errorf("hasHistory(%s) = %v", text, got)
		}
	}
}
