package advice

import (
	"strings"
	"testing"

	"depscope/internal/lang"
	"depscope/internal/rank"
	"depscope/internal/store"
)

// Every text that a reader can see must have an Arabic version.
func TestEveryTextHasArabic(t *testing.T) {
	seen := map[string]bool{}
	check := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			if !lang.Has(s) {
				t.Errorf("no Arabic text for: %s\n     got: %s", s, lang.Arabic.T(s))
			}
			if a := lang.Arabic.T(s); strings.Contains(a, "{") && !strings.Contains(s, "{") {
				t.Errorf("a placeholder was not filled: %s", a)
			}
		}
	}
	likely := 0.5
	var fs []store.Finding
	var paths = map[string][]string{"one": {"pkg 1.0.0"}, "two": {"parent 1.0.0", "pkg 1.0.0"}, "open": {"pkg >=1.0"}, "": nil}
	n := 0
	add := func(f store.Finding) {
		n++
		f.GroupKey = store.NewID()
		if f.Severity == "" {
			f.Severity = "HIGH"
		}
		fs = append(fs, f)
	}
	for eco, files := range map[string][]string{"npm": {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}, "PyPI": {"requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock"}, "Maven": {"pom.xml", "gradle.lockfile"}, "Go": {"go.mod"}, "NuGet": {"packages.lock.json"}} {
		for _, file := range files {
			for id := range paths {
				for _, fixed := range []string{"", "1.0.1", "2.0.0", "latest", "<1.0.0"} {
					base := store.Finding{PackageName: "pkg", InstalledVersion: "1.0.0", FixedVersion: fixed, Ecosystem: eco, FilePath: file, ComponentID: &id}
					base.Category = "malicious"
					add(base)
					base.Category = "vulnerability"
					for _, e := range effects {
						base.Effect, base.DevOnly = e.key, !base.DevOnly
						add(base)
					}
				}
			}
		}
	}
	for _, s := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		add(store.Finding{Category: "vulnerability", Severity: s, PackageName: "pkg"})
		add(store.Finding{Category: "vulnerability", Severity: s, PackageName: "pkg", KnownExploited: true})
		add(store.Finding{Category: "vulnerability", Severity: s, PackageName: "pkg", EPSSScore: &likely})
	}
	for _, e := range effects {
		add(store.Finding{Category: "vulnerability", Effect: e.key, PackageName: "pkg"})
		add(store.Finding{Category: "vulnerability", Effect: e.key, PackageName: "pkg", DevOnly: true})
	}
	for id := range settings {
		add(store.Finding{Category: "misconfiguration", AdvisoryID: id, Title: "No HEALTHCHECK defined", FilePath: "nginx:1"})
	}
	add(store.Finding{Category: "misconfiguration", AdvisoryID: "DS-9999", Title: "Port 22 exposed", FilePath: "nginx:1"})
	add(store.Finding{Category: "container", PackageName: "openssl", FilePath: "nginx:1", FixedVersion: "3"})
	add(store.Finding{Category: "container", PackageName: "openssl", FilePath: "nginx:1"})
	add(store.Finding{Category: "secret", EvidenceRedacted: "AWS access key (value hidden)", FilePath: "a.env"})
	add(store.Finding{Category: "secret", EvidenceRedacted: "password (value hidden)", FilePath: "tests/a.env"})
	add(store.Finding{Category: "lookalike", PackageName: "lodahs", EvidenceRedacted: "the name is very close to “lodash” (two letters are swapped)"})
	add(store.Finding{Category: "lookalike", PackageName: "lodahs"})

	items := Apply(rank.Order(fs, "full", paths))
	for _, i := range items {
		for _, s := range []string{i.Title, i.Meaning, i.Why, i.Fix.Title, i.Fix.Note, risk(i), i.Evidence} {
			check(s)
		}
	}
	for _, i := range items {
		for _, complete := range []bool{true, false} {
			for _, open := range [][]string{nil, {"a"}, {"a", "b"}, {"a", "b", "c", "d", "e", "f"}} {
				o := Sum([]Item{i, i}, complete, Parts{Checked: 3, Open: open})
				check(o.Headline)
				check(o.Text)
				check(o.Unchecked)
			}
		}
	}
	for _, complete := range []bool{true, false} {
		for _, p := range []Parts{{}, {Checked: 1}, {Checked: 1, Open: []string{"a"}}, {Open: []string{"a"}}} {
			o := Sum(nil, complete, p)
			check(o.Headline)
			check(o.Text)
			check(o.Unchecked)
		}
	}
	for _, w := range Words {
		check(w[0])
		check(w[1])
	}
	t.Logf("%d items, %d different texts", len(items), len(seen))
}
