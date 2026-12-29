package middleware

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
)

// DemoBearer accepts only a single bearer value on the local demo API.
func DemoBearer(token string) gin.HandlerFunc {
	digest := sha256.Sum256([]byte(token))
	if !validToken(token) {
		return bearer(nil, time.Time{})
	}
	return bearer(digest[:], time.Time{})
}

func validToken(token string) bool {
	if len(token) < 32 || len(token) > 4096 {
		return false
	}
	for _, r := range token {
		if r < 33 || r > 126 || r == ',' {
			return false
		}
	}
	return true
}

// ReaderBearer is for the owner-scoped read-only API. Expiration is checked
// on every request, including existing keep-alive connections.
func ReaderBearer(digest []byte, expires time.Time) gin.HandlerFunc {
	if expires.IsZero() {
		return bearer(nil, expires)
	}
	return bearer(append([]byte(nil), digest...), expires)
}

func bearer(expected []byte, expires time.Time) gin.HandlerFunc {
	return func(c *gin.Context) {
		values := c.Request.Header.Values("Authorization")
		value, hasPrefix := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(value))
		if len(values) != 1 || !hasPrefix || !validToken(value) ||
			subtle.ConstantTimeCompare(got[:], expected) != 1 ||
			(!expires.IsZero() && !time.Now().Before(expires)) {
			c.Header("WWW-Authenticate", `Bearer realm="depscope"`)
			api.Failure(c, http.StatusUnauthorized, "UNAUTHORIZED", "A valid bearer token is required")
			return
		}
		c.Next()
	}
}
