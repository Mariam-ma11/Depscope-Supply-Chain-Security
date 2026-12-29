package handlers

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
	"scanova/backend/internal/models"
)

type scanHistory interface {
	ListScans(context.Context, string, string, int, int) ([]models.Scan, int64, error)
}

func (h *Handler) ListScans(c *gin.Context) {
	id, ok := projectID(c)
	if !ok {
		return
	}
	limit, offset, ok := page(c)
	if !ok {
		return
	}
	repo, ok := h.Repo.(scanHistory)
	if !ok {
		api.Failure(c, http.StatusServiceUnavailable, "HISTORY_UNAVAILABLE", "Scan history unavailable")
		return
	}
	rows, total, err := repo.ListScans(c.Request.Context(), h.OwnerID, id, limit, offset)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project_id": id, "scans": rows, "total": total, "limit": limit, "offset": offset})
}
