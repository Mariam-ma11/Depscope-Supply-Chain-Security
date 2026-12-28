// Package report builds the downloadable PDF for a completed scan.
//
// The first page answers how bad it is and what to do now, for a reader
// without a technical background. It has the look of the site. The other pages
// are light, so they can be printed: the steps, and then the technical record.
package report

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"strings"

	"depscope/internal/advice"
	"depscope/internal/lang"
	"depscope/internal/store"

	"github.com/go-pdf/fpdf"
)

//go:embed mark.png word.png fonts/*.ttf
var files embed.FS

var ErrNotComplete = errors.New("a report is available only when every check has finished")

const (
	left   = 18.0
	width  = 174.0
	bottom = 274.0
	// The most pressing steps are explained in full, the others are listed.
	maxFull = 24
	maxList = 120
)

type rgb [3]int

var (
	ink    = rgb{8, 24, 64}
	soft   = rgb{70, 88, 128}
	faint  = rgb{238, 244, 253}
	line   = rgb{208, 221, 243}
	white  = rgb{255, 255, 255}
	night  = rgb{4, 13, 46}
	deep   = rgb{9, 40, 118}
	panel  = rgb{15, 44, 118}
	pale   = rgb{190, 210, 245}
	aqua   = rgb{5, 220, 230}
	strong = rgb{10, 47, 156}

	// The colours of the labels are the ones on the site.
	urgency = [4]struct{ back, text rgb }{
		{rgb{224, 32, 74}, white},
		{rgb{255, 165, 31}, rgb{37, 20, 0}},
		{rgb{255, 226, 92}, rgb{43, 35, 0}},
		{rgb{216, 230, 255}, rgb{11, 34, 96}},
	}
	dots = [4]rgb{{255, 47, 85}, {255, 154, 26}, {255, 226, 92}, {230, 240, 255}}
	// Plain names come first. The scanner names are in the technical record.
	checks = map[string][2]string{
		"osv-scanner": {"Ready-made parts", "Compared with public lists of known weaknesses and malicious packages"},
		"syft":        {"List of parts", "Every part and version was written down, and look-alike names were searched"},
		"gitleaks":    {"Passwords and keys", "Every file was searched for secrets left by mistake"},
		"trivy":       {"Container image", "The system that the software runs in was checked"},
	}
	scanners = map[string]string{"osv-scanner": "OSV-Scanner", "syft": "Syft", "gitleaks": "Gitleaks", "trivy": "Trivy"}
)

type Input struct {
	Project  store.Project
	Scan     store.Scan
	Tasks    []store.ScanTask
	Summary  store.RiskSummary
	Items    []advice.Item
	Findings []store.Finding
	Parts    advice.Parts
	Lang     lang.Lang
}

// Build returns the PDF. Partial and failed scans are refused, because they
// would look like a full check.
func Build(in Input) ([]byte, error) {
	// The first pass counts the pages for the footer.
	_, pages, err := draw(in, 0)
	if err != nil {
		return nil, err
	}
	b, _, err := draw(in, pages)
	return b, err
}

func draw(in Input, pages int) ([]byte, int, error) {
	if in.Scan.Status != store.Completed || in.Scan.FinishedAt == nil {
		return nil, 0, ErrNotComplete
	}
	p := page{fpdf.New("P", "mm", "A4", ""), in.Lang}
	fonts := []string{"text", "strong", "title", "mono"}
	if p.rtl() {
		fonts = []string{"ar-text", "ar-strong", "ar-title", "mono"}
	}
	for _, n := range fonts {
		b, err := files.ReadFile("fonts/" + n + ".ttf")
		if err != nil {
			return nil, 0, err
		}
		p.AddUTF8FontFromBytes(n, "", b)
	}
	for _, n := range []string{"mark", "word"} {
		b, err := files.ReadFile(n + ".png")
		if err != nil {
			return nil, 0, err
		}
		p.RegisterImageOptionsReader(n, fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(b))
	}
	p.SetTitle(clean(in.Project.Name+" security report"), true)
	p.SetAuthor("DEPSCOPE", true)
	p.SetMargins(left, 18, 18)
	p.SetCellMargin(0)
	p.SetAutoPageBreak(false, 0)
	p.SetHeaderFunc(func() {
		if p.PageNo() == 1 {
			p.LinearGradient(0, 0, paper, 297, night[0], night[1], night[2], deep[0], deep[1], deep[2], 0, 1, 0, 0)
			return
		}
		p.SetFillColor(night[0], night[1], night[2])
		p.Rect(0, 0, paper, 17, "F")
		p.logo(left, 4.2, 8.6)
		p.font("text", 9.5, pale)
		p.at(left+70, 6, width-70, 5, short(in.Project.Name, 60), "R")
		p.SetXY(left, top)
	})
	p.SetFooterFunc(func() {
		c := soft
		if p.PageNo() == 1 {
			c = pale
		}
		p.font("text", 8.5, c)
		p.at(left, 284, 130, 5, p.t("DEPSCOPE security report. Secret values are never included."), "L")
		p.at(left+130, 284, 44, 5, p.t("Page %d of %d", p.PageNo(), pages), "R")
	})
	p.AddPage()
	cover(p, in)
	p.AddPage()
	checked(p, in)
	if len(in.Items) > 0 {
		list(p, in.Items)
	}
	record(p, in)
	var b bytes.Buffer
	err := p.Output(&b)
	return b.Bytes(), p.PageCount(), err
}

func short(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func cover(p page, in Input) {
	o := advice.Sum(in.Items, true, in.Parts)
	p.logo(left, 16, 12)
	p.font("text", 9.5, pale)
	p.at(left+80, 19.5, width-80, 5, p.t("Checked on %s", p.when(*in.Scan.FinishedAt)), "R")
	p.cube(155, 84, 6.7, o.Counts)

	const w = 90.0
	p.SetY(43)
	p.font("text", 11, aqua)
	p.put(left, w, 6, p.t("Security report"))
	size, high := 21.0, 9.6
	if len([]rune(in.Project.Name)) > 26 {
		size, high = 15, 7.2
	}
	p.font("title", size, white)
	p.put(left, w, high, short(in.Project.Name, 70))
	p.Ln(5)

	// The answer.
	total, parts, steps := len(in.Findings), in.Parts.Checked, len(in.Items)
	word := p.many(parts, "part", "parts")
	facts := p.t("We checked %d %s and found nothing on the public lists.", parts, word)
	if parts == 0 && total == 0 {
		facts = p.t("We searched the files for passwords and keys and found none.")
	}
	if total > 0 {
		facts = p.t("We checked %d %s and found %d %s.", parts, word, total, p.many(total, "problem", "problems")) + " " +
			p.t("You do not have to handle them one by one: %d %s them all.", steps, p.many(steps, "step covers", "steps cover"))
	}
	y := p.GetY()
	c := map[string]rgb{"today": dots[0], "week": dots[1], "month": dots[2], "later": dots[3], "clear": {24, 214, 160}}[o.Level]
	p.box(left, y+1.5, 4, 4, 1, c)
	p.font("title", 15, white)
	p.put(left+7.5, w-7.5, 7.6, p.t(o.Headline))
	p.Ln(1.5)
	for _, t := range []string{facts, p.t(o.Text)} {
		p.font("text", 11, pale)
		p.put(left, w, 5.6, t)
		p.Ln(1.4)
	}
	y = max(p.GetY()+4, 134)

	if steps > 0 {
		for k, u := range advice.Urgencies {
			x := left + float64(k)*44.0
			p.box(x, y, 42, 20, 3, panel)
			p.box(x+5, y+6.2, 4, 4, 1, dots[k])
			p.font("title", 17, white)
			p.at(x+12, y+4, 26, 8, fmt.Sprint(o.Counts[k]), "L")
			p.font("text", 10, pale)
			p.at(x+5, y+12.6, 35, 5, p.t(u), "L")
		}
		y += 27
	}

	// Only the most pressing group is listed here, so the reader has one short list.
	now := advice.Week
	if o.Counts[advice.Today] > 0 {
		now = advice.Today
	}
	var first []advice.Item
	for _, i := range in.Items {
		if i.Due() == now && len(first) < 5 {
			first = append(first, i)
		}
	}
	section := func(name string) {
		p.SetY(y)
		p.font("title", 13, white)
		p.put(left, width, 7, p.t(name))
		p.Ln(1.5)
	}
	if len(o.Risks) > 0 {
		section("What could happen if nothing is done")
		for _, r := range o.Risks {
			q := p.GetY()
			p.box(left, q+1.8, 2.2, 2.2, 0.6, aqua)
			p.font("text", 10.8, white)
			p.put(left+6, width-6, 5.5, p.t(r))
			p.Ln(1)
		}
		y = p.GetY() + 5
	}
	if len(first) > 0 {
		section("What to do first")
		for _, i := range first {
			if p.GetY() > 262 {
				break
			}
			q := p.GetY()
			p.box(left, q, width, 8.4, 2, panel)
			p.font("title", 10.5, aqua)
			p.at(left+4, q+1.7, 8, 5, fmt.Sprint(i.Rank), "L")
			p.font("strong", 10.8, white)
			p.at(left+13, q+1.7, width-45, 5, p.wrap(p.t(i.Title), width-46)[0], "L")
			p.tag(left+width-3, q+1.4, i.Due())
			p.SetY(q + 9.8)
		}
		p.Ln(1)
		if p.GetY() < 272 {
			p.font("text", 10, pale)
			p.put(left, width, 5, p.t("Not a developer? Send this report to the person who builds the software. The next pages tell them exactly what to change."))
		}
	}
}

// checked shows what was looked at, and what was not.
func checked(p page, in Input) {
	o := advice.Sum(in.Items, true, in.Parts)
	p.title("What was checked", "")
	y := p.GetY()
	const w, gap = 85.5, 3.0
	h := 0.0
	type card struct {
		name, text string
		ok         bool
	}
	var cards []card
	for _, t := range in.Tasks {
		c := card{checks[t.Scanner][0], checks[t.Scanner][1], true}
		if t.Status == store.Skipped {
			c.text, c.ok = "Not checked, because no container image was given", false
		} else if t.Note != "" {
			c.text, c.ok = t.Note, false
		}
		cards = append(cards, c)
		p.set("text", 10)
		h = max(h, 14.5+4.9*float64(p.lines(p.t(c.text), w-19)))
	}
	for k, c := range cards {
		x, q := left+float64(k%2)*(w+gap), y+float64(k/2)*(h+gap)
		p.box(x, q, w, h, 3, faint)
		p.mark(x+5, q+5, c.ok)
		p.font("strong", 11, ink)
		p.at(x+14, q+4.6, w-17, 5.4, p.t(c.name), "L")
		p.SetY(q + 11)
		p.font("text", 10, soft)
		p.put(x+14, w-19, 4.9, p.t(c.text))
	}
	p.SetY(y + float64((len(cards)+1)/2)*(h+gap) + 1.5)
	for _, t := range []string{o.Unchecked, "DEPSCOPE does not look for viruses inside files, and it does not test the software while it runs"} {
		if t != "" {
			p.font("text", 10, soft)
			p.put(left, width, 4.9, sentence(p.t(t)))
			p.Ln(1)
		}
	}
	p.Ln(4)
}

// tag draws the urgency with its outer edge at x.
func (p page) tag(x, y float64, due int) {
	c, s := urgency[due], p.t(advice.Urgencies[due])
	drawn := s
	if p.rtl() {
		drawn = visual(s)
	}
	p.font("strong", 9, c.text)
	w := p.GetStringWidth(drawn) + 6
	p.box(x-w, y, w, 5.6, 1.6, c.back)
	p.at(x-w, y, w, 5.6, s, "C")
}

func list(p page, items []advice.Item) {
	p.room(60)
	p.title("The steps, in order", "Start with number 1. The label says how soon a step should be done.")
	full := min(len(items), maxFull)
	// A short rest is explained as well, instead of a list with two lines.
	if len(items)-full < 6 {
		full = len(items)
	}
	for _, i := range items[:full] {
		step(p, i)
	}
	rest := items[full:]
	if len(rest) == 0 {
		return
	}
	p.room(50)
	p.Ln(3)
	p.title("The other steps", "These are less pressing. The page of this scan on DEPSCOPE explains how to do each one.")
	for k, i := range rest {
		if k == maxList {
			p.room(8)
			p.font("text", 10.5, soft)
			p.put(left, width, 5.4, p.t("%d more steps are on the DEPSCOPE page of this scan.", len(rest)-maxList))
			break
		}
		const h = 7.0
		if p.GetY()+h > bottom {
			p.AddPage()
		}
		y := p.GetY()
		if k%2 == 0 {
			p.box(left, y, width, h, 1.5, faint)
		}
		p.font("strong", 10, strong)
		p.at(left+3, y+1, 10, 5, fmt.Sprint(i.Rank), "L")
		p.font("text", 10.3, ink)
		p.at(left+14, y+1, width-50, 5, p.wrap(p.t(i.Title), width-50)[0], "L")
		p.tag(left+width-1.5, y+0.7, i.Due())
		p.SetY(y + h)
	}
	p.Ln(4)
}

func step(p page, i advice.Item) {
	const x, w, label, high, pad = left + 16, width - 21, 34.0, 4.8, 4.5
	rows := [][2]string{{"What could happen", p.t(i.Meaning)}, {"Why this label", p.t(i.Why)}, {"How to fix it", p.t(i.Fix.Title)}}
	title, note, code, details := p.t(i.Title), p.t(i.Fix.Note), p.t(i.Fix.Code), technical(p, i)
	// Most fixes are commands. Some are sentences, which need the letters of the language.
	command := !p.rtl() || code == i.Fix.Code

	// The whole step is measured first, so it is never cut by the end of a page.
	p.set("text", 10.3)
	h := 2 * pad
	for _, r := range rows {
		h += 5.2*float64(p.lines(r[1], w-label)) + 0.8
	}
	if note != "" {
		h += 5.2*float64(p.lines(note, w-label)) + 0.8
	}
	n := 0
	if command {
		p.set("mono", 9)
		n = len(p.SplitText(clean(code), w-label-7))
	} else {
		p.set("text", 10)
		n = p.lines(code, w-label-7)
	}
	h += high*float64(n) + 6.2
	p.set("text", 9)
	h += 4.5*float64(p.lines(details, w-label)) + 1
	p.set("strong", 12)
	h += 6*float64(p.lines(title, w-26)) + 1.6
	p.room(h)

	y := p.GetY()
	p.box(left, y, width, h, 3.5, faint)
	p.box(left+4.5, y+pad-0.4, 8, 8, 2.2, strong)
	size := 11.0
	if i.Rank > 99 {
		size = 8.5
	}
	p.font("title", size, white)
	p.at(left+4.5, y+pad+1, 8, 5.2, fmt.Sprint(i.Rank), "C")
	p.tag(left+width-4.5, y+pad+0.4, i.Due())
	p.SetY(y + pad + 0.5)
	p.font("strong", 12, ink)
	p.put(x, w-26, 6, title)
	p.Ln(1.1)
	for k, r := range rows {
		y := p.GetY()
		p.font("text", 10.3, soft)
		p.at(x, y, label, 5.2, p.t(r[0]), "L")
		p.font([]string{"text", "text", "strong"}[k], 10.3, ink)
		p.put(x+label, w-label, 5.2, r[1])
		p.Ln(0.8)
	}
	q := p.GetY()
	p.box(x+label, q, w-label, high*float64(n)+3.6, 2, night)
	p.SetY(q + 1.8)
	if command {
		p.font("mono", 9, white)
		p.code(x+label+3.5, w-label-7, high, code)
	} else {
		p.font("text", 10, white)
		p.put(x+label+3.5, w-label-7, high, code)
	}
	p.Ln(3.4)
	if note != "" {
		p.font("text", 10.3, ink)
		p.put(x+label, w-label, 5.2, note)
		p.Ln(0.8)
	}
	q = p.GetY()
	p.font("text", 9, soft)
	p.at(x, q, label, 4.5, p.t("For the developer"), "L")
	p.put(x+label, w-label, 4.5, details)
	p.SetY(y + h + 3)
}

func sentence(s string) string {
	if s = strings.TrimSpace(s); s != "" && !strings.ContainsAny(s[len(s)-1:], ".!?") {
		s += "."
	}
	return s
}

func technical(p page, i advice.Item) string {
	var d []string
	add := func(format string, args ...any) { d = append(d, sentence(p.t(format, args...))) }
	// The public record is written in English, so it stays in one piece.
	if i.Category == "misconfiguration" && i.Description != "" {
		d = append(d, p.keep(sentence(i.Description)))
	} else if i.Summary != "" {
		d = append(d, p.keep(sentence(i.Summary)))
	}
	switch {
	case i.Category == "secret":
		at := i.Evidence + " in " + i.FilePath
		if i.LineNumber != nil {
			at += fmt.Sprintf(", line %d", *i.LineNumber)
			if i.Count > 1 {
				at += fmt.Sprintf(" and %d more", i.Count-1)
			}
		}
		if !p.rtl() {
			at = strings.ToUpper(at[:1]) + at[1:]
		}
		add("%s", at)
	case i.Category == "container" || i.Category == "misconfiguration":
		add("In the image %s", i.FilePath)
	case len(i.Path) > 1:
		add("Reached through %s", strings.Join(i.Path, " > "))
	case i.FilePath != "":
		add("Installed: %s %s, in %s", i.PackageName, i.InstalledVersion, i.FilePath)
	default:
		add("Installed: %s %s", i.PackageName, i.InstalledVersion)
	}
	if i.Severity != "UNKNOWN" {
		if i.CVSSScore != nil {
			add("Severity %s, %g out of 10", strings.ToLower(i.Severity), *i.CVSSScore)
		} else {
			add("Severity %s", strings.ToLower(i.Severity))
		}
		if i.EPSSScore != nil {
			add("Chance of attack in 30 days: %s", percent(*i.EPSSScore))
		}
	}
	if ids := i.Advisories; len(ids) > 5 {
		add("Reference: %s and %d more", strings.Join(ids[:5], ", "), len(ids)-5)
	} else if len(ids) > 0 {
		add("Reference: %s", strings.Join(ids, ", "))
	}
	if p.rtl() && len(d) > 1 && strings.HasPrefix(d[0], lang.Open) {
		return d[0] + "\n" + strings.Join(d[1:], " ")
	}
	return strings.Join(d, " ")
}

func percent(v float64) string {
	if v < 0.01 {
		return "less than 1%"
	}
	return fmt.Sprintf("%.0f%%", v*100)
}

func record(p page, in Input) {
	if len(in.Items) > 0 {
		p.heading("What the words mean", 50)
		for _, w := range advice.Words {
			p.row(w[0], p.t(w[1]), 10, ink, soft, true)
		}
	}
	p.heading("Technical record", 62)
	comma := ", "
	if p.rtl() {
		comma = "، "
	}
	var sev, used []string
	for _, s := range []string{"Critical", "High", "Medium", "Low", "Unknown"} {
		sev = append(sev, fmt.Sprintf("%s %d", p.t(s), in.Summary.TotalsBySeverity[strings.ToUpper(s)]))
	}
	for _, t := range in.Tasks {
		if t.IntegrityVerified {
			used = append(used, scanners[t.Scanner]+" "+t.ScannerVersion)
		}
	}
	from := p.t("Uploaded ZIP file")
	if in.Project.RepositoryURL != "" {
		from = p.keep(in.Project.RepositoryURL)
	}
	if in.Scan.CommitSHA != "" {
		from += comma + p.t("commit") + " " + p.keep(in.Scan.CommitSHA)
	}
	merge := "No finding blocks a merge."
	if !in.Summary.Passed {
		merge = "At least one finding should be fixed before merging."
	}
	rows := [][2]string{
		{"Scan", p.keep(in.Scan.ID)},
		{"Source", from},
		{"Findings by severity", strings.Join(sev, comma) + ". " + p.t(merge)},
		{"Scanners", p.keep(strings.Join(used, ", ")+".") + " " + p.t("Each file matched its approved checksum before it was used.")},
		{"Order", p.t("How soon each step is due, then real attacks (CISA KEV) and malicious packages, likely attacks (EPSS of 0.088 or more) and exposed secrets, severity, and an available fix. Parts that ship with the software come before tools that only build or test it.") + " " + p.t(in.Summary.RankingNote)},
	}
	if in.Project.ImageReference != "" {
		rows = append(rows, [2]string{"Container image", p.keep(in.Project.ImageReference)})
	}
	if in.Summary.RankingDataDate != "" {
		rows = append(rows, [2]string{"Attack data", p.keep(in.Summary.RankingDataDate)})
	}
	for _, r := range rows {
		p.row(r[0], strings.TrimSpace(r[1]), 9.5, soft, ink, false)
	}
	p.room(16)
	p.Ln(3)
	p.font("text", 9.5, soft)
	p.put(left, width, 4.9, p.t("This report shows what public lists and scanner rules could detect on this date. It cannot prove that software is safe. The labels for how soon to act are a suggestion from DEPSCOPE, based on the order above."))
}
