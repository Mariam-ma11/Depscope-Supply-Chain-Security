package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	real    = iota // treat it as a working value
	doubt          // probably made up, a person should look
	nothing        // not a secret at all
)

var (
	translation = regexp.MustCompile(`(?i)(^|/)(locales?|translations?|i18n|lang)/|\.(po|pot)$`)
	notValue    = regexp.MustCompile(`(?i)\b(shift|ctrl|alt|cmd|meta)\+|fingerprint|["'](ssh-)?[a-z0-9]*-?(ed25519|ecdsa|rsa|sha\d+)(-sk)?["']`)
	madeUp      = regexp.MustCompile(`(?i)example|dummy|placeholder|\bfake|not a (real )?secret|abc123|abcdef12|123456|xxxx|your[_-]`)
	webKey      = regexp.MustCompile(`firebaseapp\.com`)
	hash        = regexp.MustCompile(`["'](?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}|\$2[aby]\$[^"']+|\$argon2[^"']+)["']`)
	address     = regexp.MustCompile(`://([^\s:/@"']+):([^\s@/"']+)@`)
	keyBody     = regexp.MustCompile(`[A-Za-z0-9+/]{40}`)
)

// weigh reads the line around a match and decides how much it can be trusted.
// The scanners look at the shape of a value only, so a keyboard shortcut or a
// translated sentence can look like a key. The value itself is never stored.
func weigh(rule, file string, lines []string, n int) int {
	if n < 1 || n > len(lines) {
		return real
	}
	l := lines[n-1]
	generic := rule == "generic-api-key"
	switch {
	case (generic || strings.HasPrefix(rule, "password-") || rule == "database-address-password") && translation.MatchString(file):
		return nothing
	case generic && notValue.MatchString(l):
		return nothing
	case rule == "private-key":
		// Code that only builds or removes the header holds no key.
		for _, x := range lines[n-1 : min(n+3, len(lines))] {
			if keyBody.MatchString(x) {
				return real
			}
		}
		return nothing
	case (generic || rule == "stripe-access-token") && madeUp.MatchString(l):
		return doubt
	case rule == "gcp-api-key" && webKey.MatchString(l):
		// Google publishes this key with every web page that uses Firebase.
		return doubt
	case rule == "password-in-code" && hash.MatchString(l):
		return doubt
	case rule == "database-address-password":
		if m := address.FindStringSubmatch(l); m != nil && m[1] == m[2] {
			return doubt
		}
	}
	return real
}

type sourceLines struct {
	root string
	kept map[string][]string
}

func (s *sourceLines) of(file string) []string {
	if l, ok := s.kept[file]; ok {
		return l
	}
	var l []string
	p := filepath.Join(s.root, filepath.FromSlash(file))
	if i, err := os.Lstat(p); err == nil && i.Mode().IsRegular() && i.Size() <= 10<<20 {
		if b, err := os.ReadFile(p); err == nil {
			l = strings.Split(string(b), "\n")
		}
	}
	s.kept[file] = l
	return l
}

// serviceKey reports whether a rule matches the format of one service only.
// Keys for Stripe are left out, because its public test keys match as well.
func serviceKey(rule string) bool {
	return !slices.Contains([]string{"generic-api-key", "jwt", "private-key", "stripe-access-token", "curl-auth-user", "curl-auth-header",
		"database-address-password", "password-in-settings", "password-in-code"}, rule)
}
