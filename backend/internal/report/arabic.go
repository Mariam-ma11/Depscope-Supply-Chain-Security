package report

import (
	"strings"
	"unicode"

	"depscope/internal/lang"
)

// PDF files hold letters in the order they are drawn, already joined. This
// file joins Arabic letters and puts every line in that order.

// forms holds the four shapes of a letter: alone, last, first, middle.
// A letter with two shapes never joins the next one.
var forms = map[rune][4]rune{
	'ء': {0xFE80, 0xFE80, 0, 0}, 'آ': {0xFE81, 0xFE82, 0, 0}, 'أ': {0xFE83, 0xFE84, 0, 0}, 'ؤ': {0xFE85, 0xFE86, 0, 0},
	'إ': {0xFE87, 0xFE88, 0, 0}, 'ئ': {0xFE89, 0xFE8A, 0xFE8B, 0xFE8C}, 'ا': {0xFE8D, 0xFE8E, 0, 0}, 'ب': {0xFE8F, 0xFE90, 0xFE91, 0xFE92},
	'ة': {0xFE93, 0xFE94, 0, 0}, 'ت': {0xFE95, 0xFE96, 0xFE97, 0xFE98}, 'ث': {0xFE99, 0xFE9A, 0xFE9B, 0xFE9C}, 'ج': {0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0},
	'ح': {0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4}, 'خ': {0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8}, 'د': {0xFEA9, 0xFEAA, 0, 0}, 'ذ': {0xFEAB, 0xFEAC, 0, 0},
	'ر': {0xFEAD, 0xFEAE, 0, 0}, 'ز': {0xFEAF, 0xFEB0, 0, 0}, 'س': {0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4}, 'ش': {0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8},
	'ص': {0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC}, 'ض': {0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0}, 'ط': {0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4}, 'ظ': {0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8},
	'ع': {0xFEC9, 0xFECA, 0xFECB, 0xFECC}, 'غ': {0xFECD, 0xFECE, 0xFECF, 0xFED0}, 'ف': {0xFED1, 0xFED2, 0xFED3, 0xFED4}, 'ق': {0xFED5, 0xFED6, 0xFED7, 0xFED8},
	'ك': {0xFED9, 0xFEDA, 0xFEDB, 0xFEDC}, 'ل': {0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0}, 'م': {0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4}, 'ن': {0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8},
	'ه': {0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC}, 'و': {0xFEED, 0xFEEE, 0, 0}, 'ى': {0xFEEF, 0xFEF0, 0, 0}, 'ي': {0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4},
}

// Lam followed by alef is one sign: alone and last.
var lamAlef = map[rune][2]rune{'آ': {0xFEF5, 0xFEF6}, 'أ': {0xFEF7, 0xFEF8}, 'إ': {0xFEF9, 0xFEFA}, 'ا': {0xFEFB, 0xFEFC}}

func isMark(r rune) bool { return r >= 0x064B && r <= 0x0652 }

func join(s string) []rune {
	var in, out []rune
	for _, r := range s {
		if !isMark(r) {
			in = append(in, r)
		}
	}
	joined := false // the letter before reaches out to this one
	for i := 0; i < len(in); i++ {
		f, ok := forms[in[i]]
		if !ok {
			out, joined = append(out, in[i]), false
			continue
		}
		if in[i] == 'ل' && i+1 < len(in) {
			if l, ok := lamAlef[in[i+1]]; ok {
				out = append(out, l[b2i(joined)])
				joined = false
				i++
				continue
			}
		}
		next := false
		if i+1 < len(in) && f[2] != 0 {
			n, ok := forms[in[i+1]]
			next = ok && n[0] != n[1]
		}
		if f[0] == f[1] {
			joined = false
		}
		out = append(out, f[b2i(next)*2+b2i(joined)])
		joined = next
	}
	return out
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

var mirror = map[rune]rune{'(': ')', ')': '(', '[': ']', ']': '[', '«': '»', '»': '«', '<': '>', '>': '<'}

// drawable replaces the characters that the Arabic fonts do not have.
func drawable(r rune) rune {
	switch {
	case r >= ' ' && r < 0x7F, r >= 0xFE80 && r <= 0xFEFC, strings.ContainsRune("،؛؟«»–‘’“”•…", r):
		return r
	case unicode.IsSpace(r):
		return ' '
	}
	return '?'
}

type run struct {
	ltr  bool
	text []rune
}

// runs cuts a line into parts that read from the right and parts that read from the left.
func runs(s string) []run {
	var out []run
	add := func(ltr bool, r ...rune) {
		if len(r) == 0 {
			return
		}
		if n := len(out); n > 0 && out[n-1].ltr == ltr {
			out[n-1].text = append(out[n-1].text, r...)
			return
		}
		out = append(out, run{ltr, r})
	}
	var wait []rune // signs whose side depends on what follows
	inside, left := false, false
	for _, r := range s {
		switch {
		case string(r) == lang.Open:
			add(false, wait...)
			wait, inside, left = nil, true, false
		case string(r) == lang.Close:
			add(true, wait...)
			wait, inside, left = nil, false, false
		case inside:
			add(true, r)
		case unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r) || isMark(r):
			add(false, append(wait, r)...)
			wait, left = nil, false
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			add(left, wait...)
			wait = nil
			add(true, r)
			left = true
		case left && r == '%':
			add(true, r)
		default:
			wait = append(wait, r)
		}
	}
	add(false, wait...)
	return out
}

// visual returns a line in the order it is drawn.
func visual(s string) string {
	var out []rune
	rs := runs(s)
	for i := len(rs) - 1; i >= 0; i-- {
		t := rs[i].text
		if !rs[i].ltr {
			t = join(string(t))
			for a, b := 0, len(t)-1; a < b; a, b = a+1, b-1 {
				t[a], t[b] = t[b], t[a]
			}
			for k, r := range t {
				if m, ok := mirror[r]; ok {
					t[k] = m
				}
			}
		}
		out = append(out, t...)
	}
	return strings.Map(drawable, string(out))
}

// wrap breaks a text into lines before it is put in drawing order. A name that
// reads from the left stays marked when it continues on the next line.
func wrap(s string, w float64, measure func(string) float64) []string {
	var out []string
	for _, part := range strings.Split(s, "\n") {
		line, open := "", false
		flush := func() {
			if open {
				line += lang.Close
			}
			out = append(out, line)
			line = ""
			if open {
				line = lang.Open
			}
		}
		for _, word := range strings.Fields(part) {
			next := word
			if line != "" && line != lang.Open {
				next = line + " " + word
			} else {
				next = line + word
			}
			if measure(visual(next)) > w && line != "" && line != lang.Open {
				flush()
				next = line + word
			}
			// A single word that is too long is cut.
			for measure(visual(next)) > w {
				r := []rune(next)
				n := len(r) - 1
				for n > 1 && measure(visual(string(r[:n]))) > w {
					n--
				}
				line = string(r[:n])
				open = strings.LastIndex(line, lang.Open) > strings.LastIndex(line, lang.Close)
				flush()
				next = line + string(r[n:])
			}
			line = next
			open = strings.LastIndex(line, lang.Open) > strings.LastIndex(line, lang.Close)
		}
		if line != "" && line != lang.Open {
			open = false
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}
