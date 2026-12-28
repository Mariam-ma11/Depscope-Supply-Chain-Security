// Package intel reads public exploitation data: CISA KEV and FIRST EPSS.
package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Client struct {
	Dir     string
	KEVURLs []string
	EPSSURL string
	HTTP    *http.Client
	mu      sync.Mutex
}

type Data struct {
	KEV     map[string]bool
	EPSS    map[string]float64
	KEVOK   bool
	EPSSOK  bool
	KEVDate string
	EPSSDay string
}

// Mode names the data the ranking could use.
func (d Data) Mode() string {
	switch {
	case d.KEVOK && d.EPSSOK:
		return "full"
	case d.KEVOK || d.EPSSOK:
		return "partial"
	}
	return "severity_only"
}

func (d Data) Note() string {
	switch {
	case d.KEVOK && d.EPSSOK:
		return ""
	case d.KEVOK:
		return "Exploitation likelihood (EPSS) was not available. The order uses known attacks, severity and available fixes."
	case d.EPSSOK:
		return "The known-attack list (CISA KEV) was not available. The order uses exploitation likelihood, severity and available fixes."
	}
	return "Attack data was not available, so the order uses severity only."
}

func (d Data) Dates() string {
	var p []string
	if d.KEVOK {
		p = append(p, "KEV "+d.KEVDate)
	}
	if d.EPSSOK && d.EPSSDay != "" {
		p = append(p, "EPSS "+d.EPSSDay)
	}
	return strings.Join(p, ", ")
}

func (c *Client) Lookup(ctx context.Context, cves []string) Data {
	d := Data{EPSS: map[string]float64{}}
	d.KEV, d.KEVDate, d.KEVOK = c.kev(ctx)
	c.epss(ctx, cves, &d)
	return d
}

func (c *Client) get(ctx context.Context, u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DEPSCOPE/1.0")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 64<<20))
}

func parseKEV(b []byte) (map[string]bool, string, bool) {
	var f struct {
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(b, &f) != nil || len(f.Vulnerabilities) == 0 {
		return nil, "", false
	}
	m := make(map[string]bool, len(f.Vulnerabilities))
	for _, v := range f.Vulnerabilities {
		m[v.ID] = true
	}
	day, _, _ := strings.Cut(f.DateReleased, "T")
	return m, day, true
}

// kev uses a copy newer than 12 hours, then the live list, then the last saved copy.
func (c *Client) kev(ctx context.Context) (map[string]bool, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	file := filepath.Join(c.Dir, "kev.json")
	if i, err := os.Stat(file); err == nil && time.Since(i.ModTime()) < 12*time.Hour {
		if b, err := os.ReadFile(file); err == nil {
			if m, day, ok := parseKEV(b); ok {
				return m, day, true
			}
		}
	}
	for _, u := range c.KEVURLs {
		if b, err := c.get(ctx, u); err == nil {
			if m, day, ok := parseKEV(b); ok {
				_ = os.WriteFile(file, b, 0o600)
				return m, day, true
			}
		}
	}
	if b, err := os.ReadFile(file); err == nil {
		return parseKEV(b)
	}
	return nil, "", false
}

func (c *Client) epss(ctx context.Context, cves []string, d *Data) {
	d.EPSSOK = true
	for len(cves) > 0 {
		n := min(80, len(cves))
		b, err := c.get(ctx, c.EPSSURL+"?limit=100&cve="+url.QueryEscape(strings.Join(cves[:n], ",")))
		var r struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
				Date string `json:"date"`
			} `json:"data"`
		}
		if err != nil || json.Unmarshal(b, &r) != nil {
			d.EPSSOK, d.EPSS = false, map[string]float64{}
			return
		}
		for _, x := range r.Data {
			if v, err := strconv.ParseFloat(x.EPSS, 64); err == nil {
				d.EPSS[x.CVE] = v
				d.EPSSDay = x.Date
			}
		}
		cves = cves[n:]
	}
}
