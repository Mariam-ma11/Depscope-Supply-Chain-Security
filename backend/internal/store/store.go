// Package store defines the database records and opens the connection.
package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"depscope/migrations"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	Pending   = "pending"
	Running   = "running"
	Completed = "completed"
	Partial   = "partial"
	Failed    = "failed"
	Skipped   = "skipped"
)

type Project struct {
	ID             string    `json:"id" gorm:"primaryKey"`
	Name           string    `json:"name"`
	Source         string    `json:"source"`
	RepositoryURL  string    `json:"repository_url"`
	DefaultBranch  string    `json:"default_branch"`
	ImageReference string    `json:"image_reference"`
	Sample         string    `json:"sample"`
	CreatedAt      time.Time `json:"created_at"`
}

type Scan struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	ProjectID         string     `json:"project_id"`
	Trigger           string     `json:"trigger"`
	Ref               string     `json:"ref"`
	CommitSHA         string     `json:"commit_sha" gorm:"column:commit_sha"`
	PullRequestNumber *int       `json:"pull_request_number"`
	Status            string     `json:"status"`
	ErrorMessage      string     `json:"error_message"`
	CreatedAt         time.Time  `json:"created_at"`
	StartedAt         *time.Time `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
}

type ScanTask struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	ScanID            string     `json:"scan_id"`
	Scanner           string     `json:"scanner"`
	ScannerVersion    string     `json:"scanner_version"`
	IntegrityVerified bool       `json:"integrity_verified"`
	Status            string     `json:"status"`
	ErrorMessage      string     `json:"error_message"`
	Note              string     `json:"note"`
	RawCount          int        `json:"raw_count"`
	StartedAt         *time.Time `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
}

type Component struct {
	ID             string   `json:"id" gorm:"primaryKey"`
	ScanID         string   `json:"-"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Ecosystem      string   `json:"ecosystem"`
	Purl           string   `json:"purl"`
	IsDirect       *bool    `json:"is_direct"`
	DependencyPath []string `json:"dependency_path" gorm:"serializer:json"`
}

type Finding struct {
	ID               string   `json:"id" gorm:"primaryKey"`
	ScanID           string   `json:"-"`
	TaskID           string   `json:"-"`
	ComponentID      *string  `json:"component_id"`
	Fingerprint      string   `json:"-"`
	Category         string   `json:"category"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	AdvisoryID       string   `json:"advisory_id"`
	Aliases          []string `json:"aliases" gorm:"serializer:json"`
	PackageName      string   `json:"package_name"`
	InstalledVersion string   `json:"installed_version"`
	Ecosystem        string   `json:"ecosystem"`
	FixedVersion     string   `json:"fixed_version"`
	KnownExploited   bool     `json:"known_exploited"`
	EPSSScore        *float64 `json:"epss_score" gorm:"column:epss_score"`
	CVSSScore        *float64 `json:"cvss_score" gorm:"column:cvss_score"`
	FilePath         string   `json:"file_path"`
	LineNumber       *int     `json:"line_number"`
	EvidenceRedacted string   `json:"evidence_redacted"`
	ReferenceURL     string   `json:"reference_url"`
	GroupKey         string   `json:"group_key"`
	FixFirstRank     int      `json:"fix_first_rank"`
	RankReason       string   `json:"rank_reason"`
	// DevOnly marks packages that build or test the project but are not part of it.
	DevOnly bool `json:"dev_only"`
	// MayBeFixed marks a package whose accepted range already includes the fix,
	// so a fresh installation can be safe.
	MayBeFixed bool `json:"may_be_fixed"`
	// Effect is what the published weakness type allows, in the words of package advice.
	Effect string `json:"-"`
}

type PackageFlag struct {
	ID          string `json:"id" gorm:"primaryKey"`
	ComponentID string `json:"component_id"`
	Kind        string `json:"kind"`
	AdvisoryID  string `json:"advisory_id"`
	Evidence    string `json:"evidence"`
}

type SBOMDocument struct {
	ID        string `gorm:"primaryKey"`
	ScanID    string
	Format    string
	SHA256    string `gorm:"column:sha256"`
	Content   []byte
	CreatedAt time.Time
}

func (SBOMDocument) TableName() string { return "sbom_documents" }

type RiskSummary struct {
	ScanID           string         `json:"scan_id" gorm:"primaryKey"`
	Level            string         `json:"level"`
	TotalsBySeverity map[string]int `json:"totals_by_severity" gorm:"serializer:json"`
	TotalsByCategory map[string]int `json:"totals_by_category" gorm:"serializer:json"`
	RankingMode      string         `json:"ranking_mode"`
	RankingNote      string         `json:"ranking_note"`
	RankingDataDate  string         `json:"ranking_data_date"`
	Passed           bool           `json:"passed"`
	CreatedAt        time.Time      `json:"created_at"`
}

type WebhookEvent struct {
	DeliveryID string `gorm:"primaryKey"`
	ProjectID  string
	ScanID     *string
	EventType  string
	ReceivedAt time.Time
}

// NewID returns a random version 4 UUID.
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Open connects, waits briefly for the server, and applies pending migrations.
func Open(url string) (*gorm.DB, error) {
	var db *gorm.DB
	var err error
	for i := 0; i < 30; i++ {
		db, err = gorm.Open(postgres.Open(url), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), TranslateError: true})
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return nil, err
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, strings.Replace(url, "postgresql://", "postgres://", 1))
	if err != nil {
		return nil, fmt.Errorf("prepare migrations: %w", err)
	}
	defer m.Close()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	return db, nil
}
