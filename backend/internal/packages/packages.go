// Package packages looks for names that closely resemble a well-known package.
//
// A similar name is only a reason to look, never proof, so every result is
// labelled "needs review". Published malicious packages come from OSV instead.
package packages

import (
	_ "embed"
	"regexp"
	"strings"
)

//go:embed popular_npm.txt
var npmList string

//go:embed popular_pypi.txt
var pypiList string

// Only names from the top of each list are treated as likely imitation
// targets. The full lists are used to avoid flagging established packages.
const targets = 4000

type catalogue struct {
	known map[string]bool
	// joined maps a name without separators to the real name, so "crossenv" leads to "cross-env".
	joined map[string]string
	top    []string
}

var catalogues = map[string]catalogue{"npm": load(npmList), "PyPI": load(pypiList)}

var separators = regexp.MustCompile(`[-_.]+`)

func normal(s string) string { return separators.ReplaceAllString(strings.ToLower(s), "-") }

func load(list string) catalogue {
	c := catalogue{known: map[string]bool{}, joined: map[string]string{}}
	for i, n := range strings.Fields(list) {
		n = normal(n)
		c.known[n] = true
		if j := strings.ReplaceAll(n, "-", ""); j != n && n[0] != '@' && len(j) >= 7 && c.joined[j] == "" {
			c.joined[j] = n
		}
		if i < targets && len(n) >= 5 && n[0] != '@' {
			c.top = append(c.top, n)
		}
	}
	return c
}

// Supported reports whether look-alike checks exist for an ecosystem.
func Supported(ecosystem string) bool { _, ok := catalogues[ecosystem]; return ok }

// Known reports whether a package is on the list of well-known packages.
func Known(ecosystem, name string) bool { return catalogues[ecosystem].known[normal(name)] }

// Lookalike returns the popular package that a name imitates, and why.
func Lookalike(ecosystem, name string) (target, why string, found bool) {
	c, ok := catalogues[ecosystem]
	n := normal(name)
	if !ok || len(n) < 5 || n[0] == '@' || c.known[n] {
		return "", "", false
	}
	if t := c.joined[n]; t != "" {
		return t, "a dash is missing", true
	}
	for _, t := range c.top {
		// A copy keeps the first letter, because nobody misreads that one.
		if d := len(n) - len(t); d > 1 || d < -1 || n[0] != t[0] {
			continue
		}
		if why := oneEdit(n, t); why != "" {
			return t, why, true
		}
	}
	return "", "", false
}

// oneEdit describes the single change between two names, or returns "".
func oneEdit(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	j := 0
	for j < len(a)-i && j < len(b)-i && a[len(a)-1-j] == b[len(b)-1-j] {
		j++
	}
	x, y := a[i:len(a)-j], b[i:len(b)-j]
	// "lodash.set" and "lodash.get" are two members of one family, not a copy.
	if k := strings.LastIndexByte(a, '-'); k >= 3 && len(a)-k <= 4 && k == strings.LastIndexByte(b, '-') && a[:k] == b[:k] && len(a) == len(b) {
		return ""
	}
	digit := func(s string) bool { return strings.ContainsAny(s, "0123456789") }
	switch {
	case x == y, digit(x), digit(y):
		return ""
	case len(x) == 2 && len(y) == 2 && x[0] == y[1] && x[1] == y[0]:
		return "two letters are swapped"
	case len(x) == 1 && len(y) == 1:
		return "one letter is different"
	case len(x) == 1 && y == "":
		return "one extra letter"
	case x == "" && len(y) == 1:
		return "one letter is missing"
	}
	return ""
}
