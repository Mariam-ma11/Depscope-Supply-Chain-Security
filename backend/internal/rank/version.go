package rank

import (
	"regexp"
	"strings"
)

var part = regexp.MustCompile(`\d+|[A-Za-z]+`)

// CompareVersions orders versions from common ecosystems. A trailing word such
// as "beta" or "rc" sorts before the plain release.
func CompareVersions(a, b string) int {
	norm := func(s string) []string {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		s, _, _ = strings.Cut(s, "+")
		return part.FindAllString(s, -1)
	}
	x, y := norm(a), norm(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		c := comparePart(at(x, i), at(y, i))
		if c != 0 {
			return c
		}
	}
	return 0
}

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

func isNum(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func weight(s string) int {
	switch l := strings.ToLower(s); {
	case isNum(s):
		return 4
	case s == "", l == "final", l == "release", l == "ga":
		return 2
	case l == "r", l == "p", l == "post", l == "sp", l == "patch":
		return 3
	}
	return 1
}

func comparePart(a, b string) int {
	if isNum(a) && isNum(b) || isNum(a) && b == "" || a == "" && isNum(b) {
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if len(a) != len(b) {
			return sign(len(a) - len(b))
		}
		return strings.Compare(a, b)
	}
	if w, v := weight(a), weight(b); w != v {
		return sign(w - v)
	} else if w == 2 {
		return 0
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func sign(n int) int {
	if n < 0 {
		return -1
	}
	if n > 0 {
		return 1
	}
	return 0
}
