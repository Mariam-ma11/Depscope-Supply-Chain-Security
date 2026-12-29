package router

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"scanova/backend/internal/config"
	"scanova/backend/internal/models"
)

func (r *p4Repo) ListScans(_ context.Context, owner, project string, limit, offset int) ([]models.Scan, int64, error) {
	r.limit, r.off = limit, offset
	return []models.Scan{{ID: p4Scan, ProjectID: project}}, 1, r.record(owner, project)
}

func TestM1P4T04ReadOnly(t *testing.T) {
	hash := sha256.Sum256([]byte(p4Token))
	reader := &config.Reader{OwnerID: p4Owner, Digest: hash[:], Expires: time.Now().Add(time.Hour)}
	cfg := config.Config{Environment: "production", Reader: reader}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &p4Repo{}
	r := NewWithRepository(cfg, logger, nil, repo)
	path := p4API + "/projects/" + p4Project + "/scans?limit=7&offset=2"
	for _, token := range []string{"", "short", p4Token + "x", p4Token + ",other"} {
		p4Error(t, p4Request(r, "GET", path, "", token, ""), 401, "UNAUTHORIZED")
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Add("Authorization", "Bearer "+p4Token)
	req.Header.Add("Authorization", "Bearer "+p4Token)
	r.ServeHTTP(w, req)
	p4Error(t, w, 401, "UNAUTHORIZED")
	p4Error(t, p4Request(r, "POST", path, "", p4Token, ""), 405, "METHOD_NOT_ALLOWED")
	p4Error(t, p4Request(r, "POST", p4API+"/scans/"+p4Scan+"/execute-real", "", p4Token, ""), 404, "NOT_FOUND")
	if repo.calls != 0 {
		t.Fatal("denied request reached repository")
	}
	p4JSON(t, p4Request(r, "GET", path, "", p4Token, ""), 200)
	if repo.calls != 1 || repo.owner != p4Owner || repo.id != p4Project || repo.limit != 7 || repo.off != 2 {
		t.Fatal("history lost authorization or pagination")
	}
	reader.Expires = time.Now().Add(-time.Second)
	expired := NewWithRepository(cfg, logger, nil, repo)
	p4Error(t, p4Request(expired, "GET", path, "", p4Token, ""), 401, "UNAUTHORIZED")
	local := NewWithRepository(config.Config{Environment: "test", DevUserID: p4Owner}, logger, nil, repo)
	p4Error(t, p4Request(local, "GET", path, "", "", ""), 401, "UNAUTHORIZED")
}

func BenchmarkM1P4T05Projects(b *testing.B) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Environment: "test", DevUserID: p4Owner, DemoAPIToken: p4Token, RateLimitPerMinute: 1 << 30}
	r := NewWithRepository(cfg, logger, nil, &neverRepo{})
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if w := p4Request(r, "GET", p4API+"/projects", "", p4Token, ""); w.Code != 200 {
				b.Errorf("unexpected status %d", w.Code)
				return
			}
		}
	})
}
