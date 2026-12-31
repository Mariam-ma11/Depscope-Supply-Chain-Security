package phase5

import (
	"time"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/validation"
)

// A pinned SHA need not belong to the default branch. Never count a pin,
// ZIP, or retry of a pinned commit as a fresh observation of a branch.
type branchObservation struct {
	Branch         string    `json:"branch"`
	ScanID         string    `json:"scan_id"`
	Status         string    `json:"status"`
	ResolvedCommit *string   `json:"resolved_commit,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

func (s *Store) branchCoverage(c *gin.Context) {
	owner, project := identity(c).UserID, c.Param("project_id")
	if !validation.UUID(owner) || !validation.UUID(project) {
		respond(c, ErrInvalid)
		return
	}
	db := s.DB.WithContext(c.Request.Context())
	var owned bool
	if err := db.Raw("SELECT EXISTS(SELECT 1 FROM projects WHERE id=? AND owner_id=?)", project, owner).Scan(&owned).Error; err != nil {
		respond(c, err)
		return
	}
	if !owned {
		respond(c, ErrNotFound)
		return
	}
	rows := make([]branchObservation, 0)
	err := db.Raw(`
		SELECT * FROM (
			SELECT DISTINCT ON (j.branch) j.branch,j.scan_id,j.status,j.resolved_commit,j.created_at
			FROM phase5_jobs j JOIN scans s ON s.id=j.scan_id JOIN projects p ON p.id=s.project_id
			WHERE p.id=? AND p.owner_id=? AND j.owner_id=? AND j.repository_url=p.repository_url
			  AND j.source_kind='github' AND j.requested_commit IS NULL
			ORDER BY j.branch,j.created_at DESC,j.scan_id DESC
		) latest ORDER BY created_at DESC,branch LIMIT 201`, project, owner, owner).Scan(&rows).Error
	if err != nil {
		respond(c, err)
		return
	}
	more := len(rows) > 200
	if more {
		rows = rows[:200]
	}
	c.JSON(200, gin.H{"project_id": project, "branches": rows, "truncated": more})
}
