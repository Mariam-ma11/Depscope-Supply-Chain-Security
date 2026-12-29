package githubintegration

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestM7Phase4AmbiguousHeaders(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error {
		calls++
		return nil
	}))
	for _, name := range []string{"Content-Type", "X-Hub-Signature-256", "X-GitHub-Delivery", "X-GitHub-Event"} {
		t.Run(name, func(t *testing.T) {
			r := m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push())
			r.Header.Add(name, r.Header.Get(name))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("ambiguous header accepted: %d", w.Code)
			}
		})
	}
	if calls != 0 {
		t.Fatal("ambiguous event dispatched")
	}
}

func TestM7Phase4CanonicalReplayAndConflict(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error {
		calls++
		return nil
	}))
	id := "aaaaaaaa-bbbb-4444-8888-999999999999"
	for _, tc := range []struct {
		id, raw string
		status  int
	}{
		{id, m7Push(), http.StatusAccepted},
		{strings.ToUpper(id), m7Push(), http.StatusOK},
		{id, m7Push() + " ", http.StatusConflict},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", tc.id, tc.raw))
		if w.Code != tc.status {
			t.Fatalf("status %d, expected %d", w.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatalf("expected one dispatch, got %d", calls)
	}
}

func BenchmarkM7Phase4SignedReplay(b *testing.B) {
	h, err := NewWebhookHandler(m7SyntheticWebhookSecret, m7TargetRepository, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { return nil }))
	if err != nil {
		b.Fatal(err)
	}
	// Measure signed replay handling including HTTP request construction.
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodPost, "/github/webhooks", strings.NewReader(m7Push()))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-GitHub-Delivery", m7Delivery)
		r.Header.Set("X-GitHub-Event", "push")
		mac := hmac.New(sha256.New, []byte(m7SyntheticWebhookSecret))
		mac.Write([]byte(m7Push()))
		r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusAccepted && w.Code != http.StatusOK {
			b.Fatal(w.Code)
		}
	}
}
