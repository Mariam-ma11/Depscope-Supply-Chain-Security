package config

import (
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"scanova/backend/internal/validation"
)

// Reader grants access to one owner's stored reports only. Keep the original
// random credential outside server configuration, which holds its digest.
type Reader struct {
	OwnerID string
	Digest  []byte
	Expires time.Time
}

func (c *Config) loadReader() error {
	id := os.Getenv("DEPSCOPE_READER_OWNER_ID")
	hash := os.Getenv("DEPSCOPE_READER_SHA256")
	until := os.Getenv("DEPSCOPE_READER_EXPIRES")
	if id == "" && hash == "" && until == "" {
		return nil
	}
	digest, err := hex.DecodeString(hash)
	exp, parseErr := time.Parse(time.RFC3339, until)
	if c.Environment != "production" || !validation.UUID(id) || err != nil || len(digest) != 32 ||
		parseErr != nil || !time.Now().Before(exp) || exp.After(time.Now().Add(24*time.Hour)) {
		return errors.New("invalid production reader configuration or expiry outside next 24h")
	}
	for _, origin := range c.AllowedOrigins {
		if !strings.HasPrefix(origin, "https://") {
			return errors.New("reader requires HTTPS origins")
		}
	}
	c.Reader = &Reader{OwnerID: id, Digest: digest, Expires: exp}
	return nil
}
