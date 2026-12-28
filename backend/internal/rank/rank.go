// Package rank builds the Fix First order.
//
// It is a small decision tree, so every position can be explained:
//
//  1. Known to be used in attacks (CISA KEV) or published as malicious.
//  2. Likely to be used: EPSS at or above 0.088, or an exposed secret.
//  3. Everything else, by severity.
//  4. Names that only look suspicious, which a person has to review.
//
// Inside a step the order is severity, then an available fix, then the scores.
// The last keys are plain text, so the same input always gives the same order.
package rank

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"depscope/internal/store"
)

// EPSSThreshold follows Shimizu and Hashimoto, arXiv:2506.01220.
const EPSSThreshold = 0.088

const (
	stepKnown = iota + 1
	stepLikely
	stepRest
	stepReview
)

type Item struct {
	Rank             int      `json:"rank"`
	Key              string   `json:"key"`
	Title            string   `json:"title"`
	Reason           string   `json:"reason"`
	Severity         string   `json:"severity"`
	Category         string   `json:"category"`
	PackageName      string   `json:"package_name"`
	InstalledVersion string   `json:"installed_version"`
	FixedVersion     string   `json:"fixed_version"`
	Ecosystem        string   `json:"ecosystem"`
	KnownExploited   bool     `json:"known_exploited"`
	EPSSScore        *float64 `json:"epss_score"`
	CVSSScore        *float64 `json:"cvss_score"`
	FilePath         string   `json:"file_path"`
	LineNumber       *int     `json:"line_number"`
	Evidence         string   `json:"evidence"`
	Summary          string   `json:"summary"`
	Description      string   `json:"description"`
	Path             []string `json:"path"`
	Advisories       []string `json:"advisories"`
	FindingIDs       []string `json:"finding_ids"`
	Count            int      `json:"count"`
	DevOnly          bool     `json:"dev_only"`
	MayBeFixed       bool     `json:"may_be_fixed"`
	Effects          []string `json:"-"`
	Step             int      `json:"-"`
}

func severityOrder(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}

// Level returns the highest severity in a list of findings.
func Level(f []store.Finding) string {
	best := "NONE"
	n := 9
	for _, x := range f {
		if o := severityOrder(x.Severity); o < n {
			best, n = x.Severity, o
		}
	}
	return best
}

func step(f store.Finding) int {
	switch {
	case f.Category == "malicious" || f.KnownExploited:
		return stepKnown
	case f.Category == "lookalike":
		return stepReview
	case f.Category == "secret" || f.EPSSScore != nil && *f.EPSSScore >= EPSSThreshold:
		return stepLikely
	}
	return stepRest
}

// stepIn drops the attack step when no attack data exists, so the order is
// really by severity, as the note next to it says.
func stepIn(f store.Finding, mode string) int {
	if s := step(f); mode != "severity_only" || s != stepLikely {
		return s
	}
	return stepRest
}

func num(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

// How soon an action should be done.
const (
	Today = iota
	Week
	Month
	Later
)

// Due says how soon an item should be done. The list is ordered by it first,
// so number 1 is always the most pressing step.
func (i Item) Due() int {
	return due(i.Category, i.Severity, i.FilePath, i.KnownExploited, i.DevOnly, i.MayBeFixed, i.EPSSScore)
}

func due(category, severity, file string, known, tool, loose bool, epss *float64) int {
	critical := severity == "CRITICAL"
	likely := epss != nil && *epss >= EPSSThreshold
	switch category {
	case "malicious":
		return Today
	case "lookalike":
		return Week
	case "secret":
		if severity == "LOW" {
			return Later
		}
		if InSamples(file) {
			return Week
		}
		return Today
	case "misconfiguration":
		if critical || severity == "HIGH" {
			return Month
		}
		return Later
	}
	// The accepted range already includes the fix, so a fresh installation has it.
	if loose {
		if known || critical || likely {
			return Month
		}
		return Later
	}
	switch {
	case known && !tool, likely && !tool && (critical || severity == "HIGH"):
		return Today
	case known, (critical || likely) && !tool:
		return Week
	case critical, likely, severity == "HIGH" && !tool:
		return Month
	}
	return Later
}

func compare(a, b store.Finding, mode string) int {
	soon := func(f store.Finding) int {
		if mode == "severity_only" {
			return 0
		}
		return due(f.Category, f.Severity, f.FilePath, f.KnownExploited, f.DevOnly, f.MayBeFixed, f.EPSSScore)
	}
	fix := func(f store.Finding) int {
		if f.FixedVersion != "" || f.Category == "secret" || f.Category == "malicious" {
			return 0
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(soon(a), soon(b)),
		cmp.Compare(stepIn(a, mode), stepIn(b, mode)),
		cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity)),
		cmp.Compare(fix(a), fix(b)),
		cmp.Compare(dev(a), dev(b)),
		cmp.Compare(num(b.EPSSScore), num(a.EPSSScore)),
		cmp.Compare(num(b.CVSSScore), num(a.CVSSScore)),
		cmp.Compare(inTests(a), inTests(b)),
		cmp.Compare(a.GroupKey, b.GroupKey),
		cmp.Compare(a.AdvisoryID, b.AdvisoryID),
		cmp.Compare(a.FilePath, b.FilePath),
		cmp.Compare(line(a), line(b)),
		cmp.Compare(a.Fingerprint, b.Fingerprint),
	)
}

var tests = regexp.MustCompile(`(?i)/(tests?|testing|testdata|specs?|fixtures?|examples?|mocks?|e2e|it|__tests__|cypress|stories)[/_.-]|/(test|spec|fixture|example|mock)|[_.-](tests?|specs?|stories|examples?|fixtures?)\.|tests?\.(java|kt|cs|php|swift)$|[_.-]e2e[/_.-]`)

var guides = regexp.MustCompile(`(?i)/(docs?|documentation|samples?|demos?|tutorials?)/|\.(md|mdx|adoc|rst|patch)$|/\.?ci/|\.(sample|template|tmpl|dist)$`)

// InTests reports whether a file belongs to tests or examples.
func InTests(file string) bool { return tests.MatchString("/" + file) }

// InSamples also covers guides, templates and settings for test machines.
func InSamples(file string) bool { return InTests(file) || guides.MatchString("/"+file) }

// inTests places values in test files after the same kind of value in real code.
func inTests(f store.Finding) int {
	if f.Category == "secret" && InSamples(f.FilePath) {
		return 1
	}
	return 0
}

// dev places build and test tools after parts that ship, when the rest is equal.
func dev(f store.Finding) int {
	if f.DevOnly {
		return 1
	}
	return 0
}

func line(f store.Finding) int {
	if f.LineNumber == nil {
		return 0
	}
	return *f.LineNumber
}

// Order sorts the findings, groups the ones with the same fix, and writes the
// rank and the reason on every finding.
func Order(fs []store.Finding, mode string, paths map[string][]string) []Item {
	slices.SortStableFunc(fs, func(a, b store.Finding) int { return compare(a, b, mode) })
	var items []Item
	index := map[string]int{}
	for i := range fs {
		f := &fs[i]
		k, ok := index[f.GroupKey]
		if !ok {
			k = len(items)
			index[f.GroupKey] = k
			items = append(items, Item{
				Rank: k + 1, Key: f.GroupKey, Severity: f.Severity, Category: f.Category, PackageName: f.PackageName,
				InstalledVersion: f.InstalledVersion, Ecosystem: f.Ecosystem, FilePath: f.FilePath, LineNumber: f.LineNumber,
				Evidence: f.EvidenceRedacted, Description: f.Description, EPSSScore: f.EPSSScore, CVSSScore: f.CVSSScore,
				KnownExploited: f.KnownExploited, Step: step(*f), Title: f.Title, DevOnly: f.DevOnly, MayBeFixed: f.MayBeFixed, Path: []string{}, Advisories: []string{},
			})
			if f.Category == "vulnerability" || f.Category == "container" || f.Category == "misconfiguration" {
				items[k].Summary = f.Title
			}
			if f.ComponentID != nil && len(paths[*f.ComponentID]) > 0 {
				items[k].Path = slices.Clone(paths[*f.ComponentID])
			}
		}
		it := &items[k]
		it.Count++
		if f.Effect != "" && !slices.Contains(it.Effects, f.Effect) {
			it.Effects = append(it.Effects, f.Effect)
		}
		it.FindingIDs = append(it.FindingIDs, f.ID)
		if f.AdvisoryID != "" && !slices.Contains(it.Advisories, f.AdvisoryID) {
			it.Advisories = append(it.Advisories, f.AdvisoryID)
		}
		if f.FixedVersion != "" && (it.FixedVersion == "" || CompareVersions(f.FixedVersion, it.FixedVersion) > 0) {
			it.FixedVersion = f.FixedVersion
		}
		it.MayBeFixed = it.MayBeFixed && f.MayBeFixed
	}
	for i := range items {
		items[i].Title = title(items[i])
		items[i].Reason = reason(items[i], mode)
	}
	for i := range fs {
		k := index[fs[i].GroupKey]
		fs[i].FixFirstRank, fs[i].RankReason = items[k].Rank, items[k].Reason
	}
	return items
}

// short drops the group from a Maven name, because the full name is shown next to it.
func short(name string) string {
	if k := strings.LastIndexByte(name, ':'); k >= 0 {
		return name[k+1:]
	}
	return name
}

func title(i Item) string {
	name := short(i.PackageName)
	switch i.Category {
	case "vulnerability":
		if i.FixedVersion != "" {
			return "Update " + name + " to " + i.FixedVersion
		}
		return "Replace " + name + ", no fixed version yet"
	case "malicious":
		if i.FixedVersion != "" {
			return "Replace the malicious version of " + name
		}
		return "Remove the malicious package " + name
	case "lookalike":
		return "Review the package “" + name + "”"
	case "container":
		if strings.HasPrefix(i.Key, "image-os|") {
			return "Update the base image " + i.FilePath
		}
		if i.FixedVersion != "" {
			return "Update " + name + " to " + i.FixedVersion + " in the image"
		}
		return "Replace " + name + " in the image"
	case "secret":
		kind, _ := strings.CutSuffix(i.Evidence, " (value hidden)")
		if i.Key == "secret-samples" {
			if i.Count == 1 {
				return "Check the " + kind + " in " + path.Base(i.FilePath)
			}
			return fmt.Sprintf("Check %d values that are probably only examples", i.Count)
		}
		if i.Count > 1 {
			return fmt.Sprintf("Replace %d exposed %ss in %s", i.Count, kind, path.Base(i.FilePath))
		}
		return "Replace the exposed " + kind + " in " + path.Base(i.FilePath)
	case "misconfiguration":
		return "Image setting: " + i.Title
	}
	return i.Title
}

func reason(i Item, mode string) string {
	word := strings.ToUpper(i.Severity[:1]) + strings.ToLower(i.Severity[1:])
	if i.Severity == "UNKNOWN" {
		word = "Severity not published"
	}
	var p []string
	switch {
	case i.Category == "malicious":
		if i.FixedVersion != "" {
			return "This version is published as malicious, replace it now"
		}
		return "Published as malicious, remove it now"
	case i.Category == "lookalike":
		return "Needs review: " + i.Evidence
	case i.Category == "secret":
		return word + ", anyone who can read the code can use it"
	case i.Category == "misconfiguration":
		return word + ", unsafe image setting"
	}
	p = append(p, word)
	switch {
	case i.KnownExploited:
		p = append(p, "used in real attacks")
	case mode == "severity_only":
		p = append(p, "attack data not available")
	case i.EPSSScore != nil && *i.EPSSScore >= EPSSThreshold:
		p = append(p, "likely to be attacked")
	case i.EPSSScore != nil:
		p = append(p, "low chance of attack")
	case mode == "full":
		p = append(p, "no attack score published")
	default:
		p = append(p, "attack likelihood unknown")
	}
	if i.FixedVersion != "" {
		p = append(p, "fix available")
	} else {
		p = append(p, "no fix yet")
	}
	if i.DevOnly {
		p = append(p, "development tool")
	}
	if i.Count > 1 {
		p = append(p, fmt.Sprintf("solves %d findings", i.Count))
	}
	return strings.Join(p, ", ")
}

// Blocks reports whether a finding should fail a pull request.
func Blocks(f store.Finding) bool {
	if f.GroupKey == "secret-samples" || f.MayBeFixed {
		return false
	}
	return step(f) <= stepLikely || f.Severity == "CRITICAL"
}
