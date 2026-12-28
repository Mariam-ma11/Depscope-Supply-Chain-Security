package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"depscope/internal/advice"
	"depscope/internal/packages"
	"depscope/internal/rank"
	"depscope/internal/store"
)

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(strings.TrimSpace(s), "\x00", ""), "")
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}

func fromScore(v float64) string {
	switch {
	case v >= 9:
		return "CRITICAL"
	case v >= 7:
		return "HIGH"
	case v >= 4:
		return "MEDIUM"
	case v > 0:
		return "LOW"
	}
	return "UNKNOWN"
}

func severityWord(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW", "NEGLIGIBLE":
		return "LOW"
	}
	return "UNKNOWN"
}

// relative turns a scanner path into a project path, so server paths are never shown.
func relative(root, p string) string {
	p = strings.TrimPrefix(p, "file://")
	if r, err := filepath.Rel(root, filepath.FromSlash(p)); err == nil && filepath.IsLocal(r) {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(filepath.Base(p))
}

type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
		Database struct {
			Last string `json:"last_known_affected_version_range"`
		} `json:"database_specific"`
	} `json:"affected"`
	Database struct {
		Severity string   `json:"severity"`
		CWEs     []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

type osvReport struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []struct {
			DependencyGroups []string `json:"dependency_groups"`
			Package          struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []osvVuln `json:"vulnerabilities"`
			Groups          []struct {
				IDs         []string `json:"ids"`
				Aliases     []string `json:"aliases"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

var cve = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// firstCVE picks the CVE name, which people recognise and which KEV and EPSS use.
func firstCVE(ids []string) string {
	var c []string
	for _, i := range ids {
		if cve.MatchString(i) {
			c = append(c, i)
		}
	}
	sort.Strings(c)
	if len(c) > 0 {
		return c[0]
	}
	return ""
}

// fixedIn returns the fix for the range that contains the installed version.
func fixedIn(v osvVuln, eco, name, installed string) string {
	best := ""
	for _, a := range v.Affected {
		if a.Package.Ecosystem != eco || !strings.EqualFold(a.Package.Name, name) {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			start := ""
			for _, e := range r.Events {
				if s, ok := e["introduced"]; ok {
					start = s
				}
				f, ok := e["fixed"]
				if !ok || rank.CompareVersions(installed, f) >= 0 || start != "0" && rank.CompareVersions(installed, start) < 0 {
					continue
				}
				if best == "" || rank.CompareVersions(f, best) < 0 {
					best = f
				}
			}
		}
	}
	return best
}

// outside reports whether an advisory without a fix names a last affected
// version that the installed one has passed. The maker of "xlsx", for example,
// publishes its fixes outside npm, so the advisory has no fixed version.
func outside(v osvVuln, eco, name, installed string) bool {
	found := false
	for _, a := range v.Affected {
		if a.Package.Ecosystem != eco || !strings.EqualFold(a.Package.Name, name) {
			continue
		}
		last, ok := strings.CutPrefix(strings.TrimSpace(a.Database.Last), "<")
		if !ok || strings.Contains(last, ",") {
			return false
		}
		last, with := strings.CutPrefix(last, "=")
		c := rank.CompareVersions(installed, strings.TrimSpace(last))
		if c < 0 || with && c == 0 {
			return false
		}
		found = true
	}
	return found
}

// harmful reports whether an advisory is about code that was made to do harm.
// The weakness type CWE-506 means that the package itself holds malicious code.
func harmful(id string, v osvVuln) bool {
	return strings.HasPrefix(id, "MAL-") || slices.Contains(v.Database.CWEs, "CWE-506")
}

// cleanVersion returns a version of a malicious package that the advisory does
// not name: a fixed one, "<x" for the ones before x, or "latest". It is empty
// when the whole package is harmful.
func cleanVersion(v osvVuln, eco, name, installed string) string {
	if f := fixedIn(v, eco, name, installed); f != "" {
		return f
	}
	first, all := "", false
	for _, a := range v.Affected {
		if a.Package.Ecosystem != eco || !strings.EqualFold(a.Package.Name, name) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				s, ok := e["introduced"]
				if !ok || r.Type == "GIT" {
					continue
				}
				if rank.CompareVersions(s, "0.0.1") <= 0 {
					all = true
				} else if first == "" || rank.CompareVersions(s, first) < 0 {
					first = s
				}
			}
		}
	}
	switch {
	case all || !packages.Known(eco, name):
		return ""
	case first != "":
		return "<" + first
	}
	return "latest"
}

var unreadable = regexp.MustCompile(`(?m)extractor: (.+?): could not extract`)

// broken lists the dependency files that OSV-Scanner could not read.
func broken(stderr, root string) []string {
	var out []string
	for _, m := range unreadable.FindAllStringSubmatch(stderr, -1) {
		f := relative(root, "/"+strings.TrimPrefix(m[1], "/"))
		if filepath.VolumeName(root) != "" {
			f = relative(root, m[1])
		}
		if !rank.InTests(f) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

var (
	testFolder = regexp.MustCompile(`(?i)(^|/)(tests?|testing|e2e|qa|spec|automation|[a-z]+-tests?)/`)
	testTools  = regexp.MustCompile(`(?i)selenium|testng|junit|playwright|cypress|pytest|appium|webdriver`)
)

// testProject reports whether a dependency file belongs to a separate project
// that only tests the software. Both the folder and its content must say so.
func testProject(full, file string) bool {
	if !testFolder.MatchString(file) {
		return false
	}
	b, err := os.ReadFile(full)
	return err == nil && testTools.Match(b)
}

// flavour keeps the build of the installed version. Guava publishes every
// release twice, and advisories name only the Android one.
func flavour(fixed, installed string) string {
	if v, ok := strings.CutSuffix(fixed, "-android"); ok && strings.HasSuffix(installed, "-jre") {
		return v + "-jre"
	}
	return fixed
}

// devOnly reports whether every dependency group is about building or testing.
func devOnly(groups []string) bool {
	for _, g := range groups {
		if !slices.Contains([]string{"dev", "development", "test", "provided"}, strings.ToLower(g)) {
			return false
		}
	}
	return len(groups) > 0
}

// stand maps a stand-in lockfile to the file of the project that it was made from.
func parseOSV(b []byte, root string, stand map[string]string) ([]store.Finding, int, error) {
	var r osvReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, 0, errors.New("the OSV-Scanner result could not be read")
	}
	raw := 0
	seen := map[string]bool{}
	var out []store.Finding
	for _, src := range r.Results {
		if real, ok := stand[filepath.Clean(strings.TrimPrefix(src.Source.Path, "file://"))]; ok {
			src.Source.Path = real
		}
		file := relative(root, src.Source.Path)
		tests := testProject(src.Source.Path, file)
		for _, p := range src.Packages {
			byID := map[string]osvVuln{}
			for _, v := range p.Vulnerabilities {
				byID[v.ID] = v
			}
			raw += len(p.Vulnerabilities)
			for _, g := range p.Groups {
				ids := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(g.IDs), g.Aliases...))))
				eco := p.Package.Ecosystem
				f := store.Finding{
					Category: "vulnerability", Severity: "UNKNOWN", PackageName: p.Package.Name, InstalledVersion: p.Package.Version,
					Ecosystem: eco, FilePath: file, Aliases: ids, AdvisoryID: firstCVE(ids), DevOnly: tests || devOnly(p.DependencyGroups),
				}
				if n, err := strconv.ParseFloat(g.MaxSeverity, 64); err == nil && n > 0 {
					f.CVSSScore, f.Severity = &n, fromScore(n)
				}
				if !slices.ContainsFunc(g.IDs, func(id string) bool {
					return !outside(byID[id], eco, p.Package.Name, p.Package.Version)
				}) {
					continue
				}
				clean := ""
				for _, id := range g.IDs {
					v := byID[id]
					if f.AdvisoryID == "" {
						f.AdvisoryID = id
					}
					if harmful(id, v) {
						if f.Category != "malicious" || strings.HasPrefix(id, "MAL-") {
							f.AdvisoryID = id
						}
						f.Category, f.Severity = "malicious", "CRITICAL"
						if c := cleanVersion(v, eco, p.Package.Name, p.Package.Version); clean == "" || c != "" && strings.ContainsAny(c[:1], "0123456789") {
							clean = c
						}
					}
					e := advice.Effect(v.Database.CWEs)
					if e == "" {
						e = advice.EffectOf(v.Summary, v.Details)
					}
					f.Effect = advice.Worse(e, f.Effect)
					if f.Title == "" {
						f.Title = clip(v.Summary, 220)
					}
					if f.Description == "" {
						f.Description = clip(v.Details, 1200)
					}
					if f.Severity == "UNKNOWN" {
						f.Severity = severityWord(v.Database.Severity)
					}
					if x := fixedIn(v, eco, p.Package.Name, p.Package.Version); x != "" && (f.FixedVersion == "" || rank.CompareVersions(x, f.FixedVersion) > 0) {
						f.FixedVersion = flavour(x, p.Package.Version)
					}
				}
				if f.Title == "" {
					f.Title = f.AdvisoryID + " in " + f.PackageName
				}
				if f.Category == "malicious" {
					f.FixedVersion = clean
					f.EvidenceRedacted = "Listed in the published malicious-package advisory " + f.AdvisoryID
				}
				f.ReferenceURL = "https://osv.dev/vulnerability/" + url.PathEscape(f.AdvisoryID)
				f.GroupKey = strings.Join([]string{"package", eco, f.PackageName, f.InstalledVersion}, "|")
				f.Fingerprint = fingerprint(eco, f.PackageName, f.InstalledVersion, f.AdvisoryID)
				if !seen[f.Fingerprint] {
					seen[f.Fingerprint] = true
					out = append(out, f)
				} else if !f.DevOnly {
					// The same version is also used by a part that ships.
					for i := range out {
						if out[i].Fingerprint == f.Fingerprint {
							out[i].DevOnly = false
						}
					}
				}
			}
		}
	}
	// A malicious package keeps one entry: replacing it settles its other advisories.
	first := map[string]int{}
	for i, f := range out {
		if f.Category != "malicious" {
			continue
		}
		k, ok := first[f.GroupKey]
		if !ok {
			first[f.GroupKey] = i
			continue
		}
		o := &out[k]
		if strings.HasPrefix(f.AdvisoryID, "MAL-") && !strings.HasPrefix(o.AdvisoryID, "MAL-") {
			f.FixedVersion, f.DevOnly = better(o.FixedVersion, f.FixedVersion), f.DevOnly && o.DevOnly
			f.Aliases = slices.Compact(slices.Sorted(slices.Values(append(f.Aliases, o.Aliases...))))
			*o = f
			continue
		}
		o.FixedVersion, o.DevOnly = better(o.FixedVersion, f.FixedVersion), f.DevOnly && o.DevOnly
		o.Aliases = slices.Compact(slices.Sorted(slices.Values(append(o.Aliases, f.Aliases...))))
	}
	var keep []store.Finding
	for i, f := range out {
		if k, bad := first[f.GroupKey]; !bad || k == i {
			keep = append(keep, f)
		}
	}
	return keep, raw, nil
}

// better chooses the more exact of two answers of cleanVersion.
func better(a, b string) string {
	if a == "" || a == "latest" && b != "" || strings.HasPrefix(a, "<") && b != "" && b[0] != '<' && b != "latest" {
		return b
	}
	return a
}

func parseGitleaks(b []byte, root string) ([]store.Finding, int, error) {
	var r []struct {
		RuleID      string
		Description string
		StartLine   int
		File        string
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, 0, nil
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, 0, errors.New("the Gitleaks result could not be read")
	}
	seen := map[string]bool{}
	text := &sourceLines{root, map[string][]string{}}
	var out []store.Finding
	for _, x := range r {
		file, line := relative(root, x.File), x.StartLine
		kind := secretName(x.RuleID)
		fp := fingerprint("secret", x.RuleID, file, strconv.Itoa(line))
		if seen[fp] {
			continue
		}
		seen[fp] = true
		// Tests and guides are full of made-up values. They share one step, unless
		// the value has the exact shape of a real key of a known service.
		severity, group := "HIGH", "secret|"+file+"|"+x.RuleID
		trust := weigh(x.RuleID, file, text.of(file), line)
		if trust == nothing {
			continue
		}
		if trust == doubt || rank.InSamples(file) && !serviceKey(x.RuleID) {
			severity, group = "LOW", "secret-samples"
		}
		out = append(out, store.Finding{
			Category: "secret", Severity: severity, Title: "Replace the exposed " + kind, AdvisoryID: x.RuleID,
			Description: "DEPSCOPE found this value saved in a file. It hides the value everywhere, including the report.",
			FilePath:    file, LineNumber: &line, EvidenceRedacted: kind + " (value hidden)",
			GroupKey: group, Fingerprint: fp,
		})
	}
	return out, len(r), nil
}

func secretName(rule string) string {
	names := map[string]string{
		"aws-access-token": "AWS access key", "github-pat": "GitHub token", "github-fine-grained-pat": "GitHub token",
		"private-key": "private key", "stripe-access-token": "Stripe key", "slack-bot-token": "Slack token",
		"slack-webhook-url": "Slack webhook address", "gcp-api-key": "Google API key", "generic-api-key": "API key",
		"jwt": "sign-in token", "npm-access-token": "npm token", "openai-api-key": "OpenAI key", "telegram-bot-api-token": "Telegram bot token",
		"database-address-password": "database password", "password-in-settings": "password", "password-in-code": "password",
	}
	if n, ok := names[rule]; ok {
		return n
	}
	return strings.ReplaceAll(rule, "-", " ")
}

type trivyReport struct {
	Results []struct {
		Target          string
		Class           string
		Type            string
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			InstalledVersion string
			FixedVersion     string
			Title            string
			Description      string
			Severity         string
			PrimaryURL       string
			CweIDs           []string
			CVSS             map[string]struct{ V3Score, V40Score float64 }
		}
		Misconfigurations []struct {
			ID, AVDID, Title, Description, Message, Resolution, Severity, PrimaryURL, Status string
		}
	}
}

func parseTrivy(b []byte, image string) ([]store.Finding, int, error) {
	var r trivyReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, 0, errors.New("the Trivy result could not be read")
	}
	raw := 0
	seen := map[string]bool{}
	var out []store.Finding
	for _, t := range r.Results {
		for _, v := range t.Vulnerabilities {
			raw++
			f := store.Finding{
				Category: "container", Severity: severityWord(v.Severity), Title: clip(v.Title, 220), Description: clip(v.Description, 1200),
				AdvisoryID: v.VulnerabilityID, Aliases: []string{v.VulnerabilityID}, PackageName: v.PkgName, InstalledVersion: v.InstalledVersion,
				Effect: advice.Effect(v.CweIDs), Ecosystem: t.Type, FilePath: image, ReferenceURL: v.PrimaryURL,
				FixedVersion: firstFix(v.FixedVersion, v.InstalledVersion),
				Fingerprint:  fingerprint("container", image, t.Type, v.PkgName, v.InstalledVersion, v.VulnerabilityID),
			}
			if f.Effect == "" {
				f.Effect = advice.EffectOf(v.Title, v.Description)
			}
			if f.Title == "" {
				f.Title = v.VulnerabilityID + " in " + v.PkgName
			}
			best := 0.0
			for _, src := range []string{"nvd", "redhat", "ghsa"} {
				if c, ok := v.CVSS[src]; ok && best == 0 {
					best = max(c.V3Score, c.V40Score)
				}
			}
			if best > 0 {
				f.CVSSScore = &best
			}
			if t.Class == "os-pkgs" {
				f.GroupKey = "image-os|" + image
			} else {
				f.GroupKey = strings.Join([]string{"image", image, t.Type, v.PkgName, v.InstalledVersion}, "|")
			}
			if !seen[f.Fingerprint] {
				seen[f.Fingerprint] = true
				out = append(out, f)
			}
		}
		for _, m := range t.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			raw++
			id := m.ID
			if id == "" {
				id = m.AVDID
			}
			fp := fingerprint("misconfiguration", image, id)
			if seen[fp] {
				continue
			}
			seen[fp] = true
			out = append(out, store.Finding{
				Category: "misconfiguration", Severity: severityWord(m.Severity), Title: clip(m.Title, 220),
				Description: clip(strings.TrimSpace(m.Description+" "+m.Resolution), 1200), AdvisoryID: id, FilePath: image,
				EvidenceRedacted: clip(m.Message, 300), ReferenceURL: m.PrimaryURL, GroupKey: "misconfiguration|" + fp, Fingerprint: fp,
			})
		}
	}
	return out, raw, nil
}

// firstFix chooses the smallest listed fix above the installed version.
func firstFix(list, installed string) string {
	best := ""
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f != "" && rank.CompareVersions(f, installed) > 0 && (best == "" || rank.CompareVersions(f, best) < 0) {
			best = f
		}
	}
	if best == "" {
		best, _, _ = strings.Cut(list, ",")
	}
	return strings.TrimSpace(best)
}

type sbom struct {
	BOMFormat  string `json:"bomFormat"`
	Spec       string `json:"specVersion"`
	Components []struct {
		Type    string `json:"type"`
		Group   string `json:"group"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"components"`
}

var purlTypes = map[string]string{"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
	"nuget": "NuGet", "composer": "Packagist", "github": "GitHub Actions", "pub": "Pub", "hex": "Hex", "cocoapods": "CocoaPods", "swift": "SwiftURL"}

func parseSBOM(b []byte) ([]store.Component, error) {
	var r sbom
	if err := json.Unmarshal(b, &r); err != nil || r.BOMFormat != "CycloneDX" {
		return nil, errors.New("the Syft result is not a valid CycloneDX document")
	}
	seen := map[string]bool{}
	var out []store.Component
	for _, c := range r.Components {
		if c.Type != "library" || c.Purl == "" {
			continue
		}
		kind, rest, _ := strings.Cut(strings.TrimPrefix(c.Purl, "pkg:"), "/")
		eco, ok := purlTypes[kind]
		if !ok {
			eco = kind
		}
		rest, _, _ = strings.Cut(rest, "?")
		if i := strings.LastIndex(rest, "@"); i > 0 {
			rest = rest[:i]
		}
		name, err := url.PathUnescape(rest)
		if err != nil {
			name = c.Name
		}
		if eco == "Maven" {
			name = strings.Replace(name, "/", ":", 1)
		}
		version := c.Version
		if version == "UNKNOWN" {
			version = ""
		}
		k := fmt.Sprint(eco, "|", name, "|", version)
		if seen[k] {
			continue
		}
		seen[k] = true
		purl, _, _ := strings.Cut(c.Purl, "?")
		out = append(out, store.Component{Name: name, Version: strings.TrimPrefix(version, "v"), Ecosystem: eco, Purl: purl})
	}
	return out, nil
}
