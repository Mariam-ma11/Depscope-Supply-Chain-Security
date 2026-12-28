package rank

import (
	"math/rand"
	"reflect"
	"testing"

	"depscope/internal/store"
)

func f(key, cat, sev, fix string, kev bool, epss float64) store.Finding {
	x := store.Finding{ID: key, GroupKey: key, Category: cat, Severity: sev, FixedVersion: fix, KnownExploited: kev, PackageName: key, Fingerprint: key}
	if epss >= 0 {
		x.EPSSScore = &epss
	}
	return x
}

func sample() []store.Finding {
	return []store.Finding{
		f("low-chance-critical", "vulnerability", "CRITICAL", "2", false, .01),
		f("lookalike", "lookalike", "UNKNOWN", "", false, -1),
		f("likely-high", "vulnerability", "HIGH", "2", false, .5),
		f("kev-high", "vulnerability", "HIGH", "2", true, .9),
		f("kev-critical", "vulnerability", "CRITICAL", "2", true, .9),
		f("secret", "secret", "HIGH", "", false, -1),
		f("high-no-fix", "vulnerability", "HIGH", "", false, .01),
		f("high-fix", "vulnerability", "HIGH", "2", false, .01),
		f("malware", "malicious", "CRITICAL", "", false, -1),
		f("below-threshold", "vulnerability", "MEDIUM", "2", false, .0879),
		f("at-threshold", "vulnerability", "MEDIUM", "2", false, .088),
	}
}

func keys(i []Item) (o []string) {
	for _, x := range i {
		o = append(o, x.Key)
	}
	return
}

func TestOrder(t *testing.T) {
	want := []string{"kev-critical", "malware", "kev-high", "likely-high", "secret", "at-threshold", "low-chance-critical", "lookalike", "high-fix", "high-no-fix", "below-threshold"}
	for i := 0; i < 50; i++ {
		s := sample()
		rand.Shuffle(len(s), func(a, b int) { s[a], s[b] = s[b], s[a] })
		if got := keys(Order(s, "full", nil)); !reflect.DeepEqual(got, want) {
			t.Fatalf("order changed on try %d:\n got %v\nwant %v", i, got, want)
		}
	}
}

func TestSeverityOnlySaysSo(t *testing.T) {
	it := Order([]store.Finding{f("a", "vulnerability", "HIGH", "2", false, -1)}, "severity_only", nil)
	if it[0].Reason != "High, attack data not available, fix available" {
		t.Fatal(it[0].Reason)
	}
}

func TestSeverityOnlyPutsCriticalFirst(t *testing.T) {
	it := Order([]store.Finding{f("secret", "secret", "HIGH", "", false, -1), f("critical", "vulnerability", "CRITICAL", "2", false, -1), f("malware", "malicious", "CRITICAL", "", false, -1)}, "severity_only", nil)
	if got := keys(it); !reflect.DeepEqual(got, []string{"malware", "critical", "secret"}) {
		t.Fatal(got)
	}
}

func TestGroupUsesHighestFix(t *testing.T) {
	a, b := f("a", "vulnerability", "HIGH", "4.17.9", false, .01), f("b", "vulnerability", "LOW", "4.17.21", false, .01)
	a.GroupKey, b.GroupKey, a.PackageName = "g", "g", "lodash"
	it := Order([]store.Finding{b, a}, "full", nil)
	if len(it) != 1 || it[0].Title != "Update lodash to 4.17.21" || it[0].Severity != "HIGH" || it[0].Count != 2 {
		t.Fatalf("%+v", it)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		w    int
	}{{"1.2.10", "1.2.9", 1}, {"2.0", "2.0.0", 0}, {"2.0.0-beta9", "2.0.0", -1}, {"5.4b1", "5.4", -1}, {"v1.2.3", "1.2.3", 0}, {"1.1.1c-r0", "1.1.1d-r2", -1}, {"2.10.4-r2", "2.10.7-r0", -1}, {"4.17.21", "4.17.15", 1}, {"1.0.0.Final", "1.0.0", 0}, {"2.15.0", "2.12.2", 1}} {
		if g := CompareVersions(c.a, c.b); g != c.w {
			t.Errorf("%s vs %s = %d, want %d", c.a, c.b, g, c.w)
		}
		if g := CompareVersions(c.b, c.a); g != -c.w {
			t.Errorf("reverse %s vs %s = %d", c.b, c.a, g)
		}
	}
}

func TestDevelopmentToolsAfterShippedParts(t *testing.T) {
	tool, part := f("a-tool", "vulnerability", "HIGH", "2", false, .01), f("b-part", "vulnerability", "HIGH", "2", false, .01)
	tool.DevOnly = true
	it := Order([]store.Finding{tool, part}, "full", nil)
	if it[0].Key != "b-part" || it[1].Reason != "High, low chance of attack, fix available, development tool" {
		t.Fatalf("%+v", it)
	}
}
