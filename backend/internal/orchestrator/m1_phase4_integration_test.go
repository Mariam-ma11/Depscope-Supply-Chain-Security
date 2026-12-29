//go:build integration

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
)

// The release runner starts a fresh PostgreSQL and applies the versioned
// migrations first. Only fixtures owned by this test are removed.
func p4Fixture(t testing.TB) (*gorm.DB, models.Project) {
	t.Helper()
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("run bash verify.sh for the disposable database")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" ||
		u.Path != "/scanova_test" || u.RawQuery != "sslmode=disable" {
		t.Fatal("expected isolated local scanova_test")
	}
	conn, err := database.Open(context.Background(), config.Config{
		DatabaseURL: dsn, DBMaxOpenConns: 12, DBMaxIdleConns: 4,
		DBConnectTimeout: 5 * time.Second, DBConnMaxLifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	db := conn.DB
	user := models.User{Email: fmt.Sprintf("phase4-%d@example.test", time.Now().UnixNano())}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&models.User{}, "id = ?", user.ID).Error; err != nil {
			t.Error(err)
		}
	})
	project := models.Project{OwnerID: user.ID, Name: "Fixture", RepositoryURL: "https://example.test/sample", DefaultBranch: "main"}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&models.Project{}, "id = ?", project.ID).Error; err != nil {
			t.Error(err)
		}
	})
	return db, project
}

func p4Create(t testing.TB, db *gorm.DB, project models.Project) string {
	t.Helper()
	scan, err := store.NewPostgres(db).CreateScan(context.Background(), project.OwnerID, project.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return scan.ID
}

func TestM1P4T02Database(t *testing.T) {
	db, p := p4Fixture(t)
	ctx := context.Background()
	repo := store.NewPostgres(db)
	first := p4Create(t, db, p)
	second := p4Create(t, db, p)
	other := "00000000-0000-4000-8000-000000000111"
	if _, _, err := repo.ListScans(ctx, other, p.ID, 1, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("history not isolated: %v", err)
	}
	if _, err := repo.GetScan(ctx, other, first); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("scan not isolated: %v", err)
	}
	if err := db.Model(&models.Scan{}).Where("id = ?", first).Update("created_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	for offset, want := range []string{second, first} {
		rows, total, err := repo.ListScans(ctx, p.OwnerID, p.ID, 1, offset)
		if err != nil || total != 2 || len(rows) != 1 || rows[0].ID != want {
			t.Fatalf("page %d, total %d, error %v", offset, total, err)
		}
	}
	for _, tc := range []struct{ code, query string }{
		{"23514", "UPDATE scans SET status='impossible' WHERE id=?"},
		{"23514", "UPDATE scans SET execution_mode='invalid' WHERE id=?"},
		{"23503", "UPDATE scans SET project_id='00000000-0000-4000-8000-000000000111' WHERE id=?"},
	} {
		err := db.Exec(tc.query, first).Error
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != tc.code {
			t.Fatalf("expected SQLSTATE %s, got %v", tc.code, err)
		}
	}
	rollback := errors.New("intentional rollback")
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&models.Project{}, "id = ?", p.ID).Error; err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&models.Scan{}).Where("project_id = ?", p.ID).Count(&count).Error; err != nil || count != 0 {
			return fmt.Errorf("cascade failed: %d %v", count, err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if _, err := repo.GetScan(ctx, p.OwnerID, first); err != nil {
		t.Fatalf("rollback did not restore scan: %v", err)
	}
}

func TestM1P4T03ConcurrentScans(t *testing.T) {
	db, p := p4Fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pg := NewPostgresStore(db)
	engine, err := New(pg, Config{Workers: 4, TaskTimeout: 3 * time.Second}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(ctx); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 5)
	for i := range ids {
		ids[i] = p4Create(t, db, p)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	accepted := make(chan string, 40)
	for _, id := range ids {
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				<-start
				n, err := engine.Schedule(ctx, p.OwnerID, id)
				if err == nil && n == 4 {
					accepted <- id
				} else if !errors.Is(err, ErrAlreadyScheduled) {
					t.Errorf("unexpected schedule outcome: %d %v", n, err)
				}
			}(id)
		}
	}
	close(start)
	wg.Wait()
	close(accepted)
	count := map[string]int{}
	for id := range accepted {
		count[id]++
	}
	repo := store.NewPostgres(db)
	for _, id := range ids {
		if count[id] != 1 {
			t.Fatalf("accepted %d schedules for scan %s", count[id], id)
		}
		for {
			scan, err := repo.GetScan(ctx, p.OwnerID, id)
			if err != nil {
				t.Fatal(err)
			}
			if scan.Status == "completed" && scan.CompletedAt != nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("scan %s stuck in %s", id, scan.Status)
			case <-time.After(25 * time.Millisecond):
			}
		}
		tasks, err := repo.ListScanTasks(ctx, p.OwnerID, id)
		if err != nil || len(tasks) != 4 {
			t.Fatalf("task count %d: %v", len(tasks), err)
		}
		for _, task := range tasks {
			if task.Status != "completed" || task.Attempt != 1 || task.ScanID != id {
				t.Fatalf("invalid execution: %+v", task)
			}
		}
	}
}

func TestM1P4T03AtomicClaims(t *testing.T) {
	db, p := p4Fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pg := NewPostgresStore(db)
	scan := p4Create(t, db, p)
	ids, err := pg.Prepare(ctx, p.OwnerID, scan)
	if err != nil || len(ids) != 4 {
		t.Fatalf("prepare: %v", err)
	}
	if _, _, err := NewRealPostgresStore(db, t.TempDir()).Claim(ctx, ids[0]); !errors.Is(err, ErrNotPending) {
		t.Fatalf("cross-mode claim: %v", err)
	}
	results := make(chan error, 12)
	for i := 0; i < cap(results); i++ {
		go func() {
			_, _, err := pg.Claim(ctx, ids[0])
			results <- err
		}()
	}
	wins := 0
	for i := 0; i < cap(results); i++ {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, ErrNotPending) {
			t.Error(err)
		}
	}
	if wins != 1 {
		t.Fatalf("claim winners: %d", wins)
	}
	if err := pg.Finish(ctx, ids[0], "failed", "TIMEOUT"); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[1:] {
		if _, _, err := pg.Claim(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := pg.Finish(ctx, id, "completed", ""); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.NewPostgres(db).GetScan(ctx, p.OwnerID, scan)
	if err != nil || got.Status != "partial" {
		t.Fatalf("partial coverage: %s %v", got.Status, err)
	}
}

func BenchmarkM1P4T05History(b *testing.B) {
	db, p := p4Fixture(b)
	if err := db.Exec("INSERT INTO scans (project_id) SELECT CAST(? AS uuid) FROM generate_series(1, 1000)", p.ID).Error; err != nil {
		b.Fatal(err)
	}
	repo := store.NewPostgres(db)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, total, err := repo.ListScans(context.Background(), p.OwnerID, p.ID, 20, 0)
		if err != nil || total != 1000 || len(rows) != 20 {
			b.Fatalf("history benchmark: %d %d %v", len(rows), total, err)
		}
	}
}
