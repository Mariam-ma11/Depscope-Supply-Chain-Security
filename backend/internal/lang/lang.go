// Package lang gives the texts of DEPSCOPE in another language.
//
// The program writes every text in English. This package looks the text up in
// a catalogue just before it leaves the program, so the scan itself, the
// database and the order of the steps are the same in every language.
//
// {0} and {1} in the catalogue stand for names, numbers and commands. Arabic
// has several plural forms, written as {0:one|two|few|many}.
package lang

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type Lang string

const (
	English Lang = "en"
	Arabic  Lang = "ar"
)

// Parse accepts only languages that exist. Anything else is English.
func Parse(s string) Lang {
	if s == string(Arabic) {
		return Arabic
	}
	return English
}

// These characters keep an English name in one piece inside an Arabic sentence.
const (
	Open  = "\u2068"
	Close = "\u2069"
)

type phrase struct {
	re *regexp.Regexp // nil when the text has no placeholder
	en string
	ar string
}

var hole = regexp.MustCompile(`\{(\d)(?::([^}]*))?\}`)

var phrases = func() []phrase {
	out := make([]phrase, 0, len(arabic))
	for _, p := range arabic {
		x := phrase{en: p[0], ar: p[1]}
		if hole.MatchString(p[0]) {
			parts := hole.Split(p[0], -1)
			for i := range parts {
				parts[i] = regexp.QuoteMeta(parts[i])
			}
			// A full sentence can have more sentences after it.
			rest := `()$`
			if strings.ContainsAny(p[0][len(p[0])-1:], ".:!?") {
				rest = `(?:\s+(\S.*))?$`
			}
			x.re = regexp.MustCompile(`(?s)^` + strings.Join(parts, `(.+?)`) + rest)
		}
		out = append(out, x)
	}
	// The phrase with the most fixed text is the best match, so it is tried first.
	size := func(p phrase) int { return len(hole.ReplaceAllString(p.en, "")) }
	slices.SortStableFunc(out, func(a, b phrase) int { return size(b) - size(a) })
	return out
}()

var exact = func() map[string]string {
	m := map[string]string{}
	for _, p := range arabic {
		m[p[0]] = p[1]
	}
	return m
}()

// T returns the text in the language. A text that is not in the catalogue,
// like the title of a public advisory, stays as it is.
func (l Lang) T(s string) string {
	if l != Arabic || s == "" {
		return s
	}
	out, _ := translate(s)
	return out
}

// Has reports whether every sentence of a text is in the catalogue.
func Has(s string) bool {
	_, ok := translate(s)
	return ok
}

func translate(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", true
	}
	if t, ok := exact[s]; ok {
		return t, true
	}
	for _, p := range phrases {
		if p.re == nil {
			// Several sentences in a row are translated one after the other.
			if rest, ok := strings.CutPrefix(s, p.en+" "); ok && strings.ContainsAny(p.en[len(p.en)-1:], ".:!?") {
				t, all := translate(rest)
				return p.ar + " " + t, all
			}
			continue
		}
		m := p.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		rest, more := m[len(m)-1], ""
		all := true
		if rest != "" {
			more, all = translate(rest)
			more = " " + more
		}
		return hole.ReplaceAllStringFunc(p.ar, func(h string) string {
			g := hole.FindStringSubmatch(h)
			n, _ := strconv.Atoi(g[1])
			return fill(m[n+1], g[2])
		}) + more, all
	}
	return s, false
}

func fill(v, forms string) string {
	if forms != "" {
		return plural(v, strings.Split(forms, "|"))
	}
	if t, ok := translate(v); ok {
		return t
	}
	if strings.IndexFunc(v, unicode.IsLetter) < 0 && !strings.ContainsAny(v, " .-/") {
		return v
	}
	return Open + v + Close
}

// plural follows the Arabic rules: one, two, three to ten, and more.
func plural(v string, f []string) string {
	n, err := strconv.Atoi(strings.ReplaceAll(v, ",", ""))
	switch {
	case err != nil || len(f) != 4:
		return v
	case n == 1:
		return f[0]
	case n == 2:
		return f[1]
	case n%100 >= 3 && n%100 <= 10:
		return v + " " + f[2]
	}
	return v + " " + f[3]
}
