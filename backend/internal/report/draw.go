package report

import (
	"fmt"
	"strings"
	"time"

	"depscope/internal/lang"

	"github.com/go-pdf/fpdf"
)

const (
	paper = 210.0
	top   = 27.0
	// Width of the two parts of the logo for a height of 1.
	mark = 0.933333
	word = 8.25
)

// page draws from the left edge. In Arabic everything is mirrored here, so the
// rest of the package describes one layout only.
type page struct {
	*fpdf.Fpdf
	l lang.Lang
}

func (p page) rtl() bool { return p.l == lang.Arabic }

// t translates a text of the report.
func (p page) t(format string, args ...any) string {
	if len(args) > 0 {
		format = fmt.Sprintf(format, args...)
	}
	return p.l.T(format)
}

// many chooses the English plural. The Arabic catalogue has its own rules.
func (p page) many(n int, one, more string) string {
	if n == 1 && !p.rtl() {
		return one
	}
	return more
}

// keep holds a name or an address in one piece inside Arabic text.
func (p page) keep(s string) string {
	if p.rtl() {
		return lang.Open + s + lang.Close
	}
	return s
}

func (p page) set(name string, size float64) {
	if p.rtl() && name != "mono" {
		name = "ar-" + name
	}
	p.SetFont(name, "", size)
}

func (p page) font(name string, size float64, c rgb) {
	p.set(name, size)
	p.SetTextColor(c[0], c[1], c[2])
}

// at writes one line in a cell. The side is "L", "R" or "C", as in English.
func (p page) at(x, y, w, h float64, s, side string) {
	if p.rtl() {
		x = paper - x - w
		side = map[string]string{"L": "R", "R": "L", "C": "C"}[side]
		s = visual(s)
	} else {
		s = clean(s)
	}
	p.SetXY(x, y)
	p.CellFormat(w, h, s, "", 0, side, false, 0, "")
	p.SetXY(left, y)
}

func (p page) box(x, y, w, h, radius float64, c rgb) {
	if p.rtl() {
		x = paper - x - w
	}
	p.SetFillColor(c[0], c[1], c[2])
	p.RoundedRect(x, y, w, h, radius, "1234", "F")
}

func (p page) wrap(s string, w float64) []string {
	if p.rtl() {
		return wrap(s, w, p.GetStringWidth)
	}
	return p.SplitText(clean(s), w)
}

func (p page) lines(s string, w float64) int { return len(p.wrap(s, w)) }

// put writes wrapped text at x and leaves the position under it.
func (p page) put(x, w, h float64, s string) {
	for _, l := range p.wrap(s, w) {
		y := p.GetY()
		p.at(x, y, w, h, l, "L")
		p.SetY(y + h)
	}
}

// code writes a command. Commands read from the left in every language.
func (p page) code(x, w, h float64, s string) {
	if p.rtl() {
		x = paper - x - w
	}
	for _, l := range p.SplitText(clean(s), w) {
		p.SetX(x)
		p.CellFormat(w, h, l, "", 2, "L", false, 0, "")
	}
}

func (p page) room(h float64) {
	if p.GetY()+h > bottom {
		p.AddPage()
		p.SetY(top)
	}
}

func (p page) heading(s string, keep float64) {
	p.room(14 + keep)
	p.Ln(6)
	p.font("title", 13.5, ink)
	p.put(left, width, 7, p.t(s))
	p.Ln(1.5)
}

// row writes a name with its text next to it.
func (p page) row(name, text string, size float64, a, b rgb, bold bool) {
	h := size*0.45 + 0.8
	p.set("text", size)
	p.room(h * float64(p.lines(text, width-44)))
	y := p.GetY()
	style := "text"
	if bold {
		style = "strong"
	}
	p.font(style, size, a)
	p.at(left, y, 44, h, p.t(name), "L")
	p.font("text", size, b)
	p.put(left+44, width-44, h, text)
	p.Ln(0.6)
}

// title opens a part of the report.
func (p page) title(s, under string) {
	p.font("title", 16, ink)
	p.put(left, width, 8, p.t(s))
	if under != "" {
		p.font("text", 10.5, soft)
		p.put(left, width, 5.4, p.t(under))
	}
	p.Ln(3)
}

// logo draws the light logo, made for a dark background.
func (p page) logo(x, y, h float64) {
	m, w := h*mark, h*0.44
	if p.rtl() {
		// The name stays to the right of the sign, as in the logo.
		x = paper - x - m - h*0.24 - w*word
	}
	p.ImageOptions("mark", x, y, 0, h, false, fpdf.ImageOptions{}, 0, "")
	p.ImageOptions("word", x+m+h*0.24, y+(h-w)/2, 0, w, false, fpdf.ImageOptions{}, 0, "")
}

// mark draws a tick, or a line for a check that did not run in full.
func (p page) mark(x, y float64, ok bool) {
	c := rgb{16, 160, 120}
	if !ok {
		c = rgb{140, 156, 190}
	}
	p.box(x, y, 5.6, 5.6, 2.8, c)
	if p.rtl() {
		x = paper - x - 5.6
	}
	p.SetDrawColor(255, 255, 255)
	p.SetLineWidth(0.7)
	p.SetLineCapStyle("round")
	if ok {
		p.Line(x+1.6, y+2.9, x+2.5, y+3.8)
		p.Line(x+2.5, y+3.8, x+4.1, y+1.9)
	} else {
		p.Line(x+1.8, y+2.8, x+3.8, y+2.8)
	}
	p.SetLineWidth(0.2)
}

func (p page) when(t time.Time) string {
	if p.rtl() {
		return t.Local().Format("2006-01-02 15:04")
	}
	return t.Local().Format("2 January 2006, 15:04 (UTC-07:00)")
}

// clean keeps the characters that the English fonts can draw.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r >= ' ' && r < 0x180, strings.ContainsRune("–‘’“”•…", r):
			return r
		case r == '\t':
			return ' '
		}
		return '?'
	}, s)
}
