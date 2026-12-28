package advice

import (
	"strings"
	"testing"

	"depscope/internal/rank"
)

func one(i rank.Item) Item { return Apply([]rank.Item{i})[0] }

func TestUrgency(t *testing.T) {
	likely := 0.5
	for name, c := range map[string]struct {
		i    rank.Item
		want string
	}{
		"malware":             {rank.Item{Category: "malicious", Severity: "CRITICAL"}, "today"},
		"used in attacks":     {rank.Item{Category: "vulnerability", Severity: "HIGH", KnownExploited: true}, "today"},
		"same, in a tool":     {rank.Item{Category: "vulnerability", Severity: "HIGH", KnownExploited: true, DevOnly: true}, "week"},
		"likely":              {rank.Item{Category: "vulnerability", Severity: "MEDIUM", EPSSScore: &likely}, "week"},
		"likely and serious":  {rank.Item{Category: "vulnerability", Severity: "HIGH", EPSSScore: &likely}, "today"},
		"critical":            {rank.Item{Category: "vulnerability", Severity: "CRITICAL"}, "week"},
		"critical, in a tool": {rank.Item{Category: "vulnerability", Severity: "CRITICAL", DevOnly: true}, "month"},
		"high":                {rank.Item{Category: "vulnerability", Severity: "HIGH"}, "month"},
		"low":                 {rank.Item{Category: "vulnerability", Severity: "LOW"}, "later"},
		"secret":              {rank.Item{Category: "secret", Severity: "HIGH", FilePath: "config/a.yml"}, "today"},
		"secret in a test":    {rank.Item{Category: "secret", Severity: "HIGH", FilePath: "test/a.yml"}, "week"},
	} {
		if got := one(c.i).Urgency; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestEffectComesFromTheAdvisory(t *testing.T) {
	if e := Effect([]string{"CWE-20", "CWE-400", "CWE-502"}); e != "run" {
		t.Fatal(e)
	}
	if e := Effect([]string{"CWE-20"}); e != "" {
		t.Fatal("an unclear weakness type must not become a claim:", e)
	}
	if Worse("stop", "run") != "run" || Worse("", "stop") != "stop" {
		t.Fatal("wrong order")
	}
	i := one(rank.Item{Category: "vulnerability", Severity: "HIGH", Effects: []string{"stop"}, DevOnly: true})
	if !strings.Contains(i.Meaning, "developer’s computer") {
		t.Fatal(i.Meaning)
	}
}

func TestEveryWeaknessTypeHasOneMeaning(t *testing.T) {
	n := 0
	for _, e := range effects {
		n += len(strings.Fields(e.cwe))
	}
	if n != len(byCWE) {
		t.Fatalf("%d types are listed, but only %d are different", n, len(byCWE))
	}
}

func TestSumNeverCallsAnUnfinishedScanClean(t *testing.T) {
	if o := Sum(nil, false, Parts{Checked: 5}); o.Level == "clear" || !strings.Contains(o.Text, "not a clean result") {
		t.Fatalf("%+v", o)
	}
	if o := Sum(nil, true, Parts{Checked: 5}); o.Level != "clear" {
		t.Fatalf("%+v", o)
	}
}

func TestSumNeverCallsAnUnknownProjectClean(t *testing.T) {
	if o := Sum(nil, true, Parts{}); o.Level == "clear" {
		t.Fatalf("%+v", o)
	}
}

func TestFixNamesTheRightCommand(t *testing.T) {
	i := rank.Item{Category: "vulnerability", Severity: "HIGH", Ecosystem: "npm", PackageName: "minimist", InstalledVersion: "1.2.5", FixedVersion: "2.0.0", Path: []string{"mkdirp 0.5.5", "minimist 1.2.5"}}
	if f := one(i).Fix; f.Code != "npm install mkdirp@latest" || !strings.Contains(f.Note, "big version change") {
		t.Fatalf("%+v", f)
	}
	i.FixedVersion = "1.2.6"
	if f := one(i).Fix; f.Code != "npm update minimist" {
		t.Fatalf("%+v", f)
	}
	i.Path = i.Path[1:]
	if f := one(i).Fix; f.Code != "npm install minimist@1.2.6" || f.Note != "" {
		t.Fatalf("%+v", f)
	}
}

func TestBreaking(t *testing.T) {
	for _, c := range []struct {
		a, b string
		w    bool
	}{{"6.26.2", "7.18.3", true}, {"1.2.5", "1.9.0", false}, {"0.21.5", "0.25.0", true}, {"0.21.5", "0.21.9", false}, {"0.9.0", "1.0.0", true}, {"", "2.0", false}} {
		if g := breaking(c.a, c.b); g != c.w {
			t.Errorf("%s to %s = %v", c.a, c.b, g)
		}
	}
}

func TestMavenPartFromAnotherPackage(t *testing.T) {
	i := rank.Item{Category: "vulnerability", Ecosystem: "Maven", PackageName: "com.google.guava:guava", InstalledVersion: "33.3.1-jre", FixedVersion: "33.7.2-jre", FilePath: "automation/pom.xml"}
	if f := fix(i); !strings.Contains(f.Title, "dependencyManagement") || !strings.Contains(f.Code, "<version>33.7.2-jre</version>") {
		t.Errorf("part from another package: %+v", f)
	}
	i.Path = []string{"com.google.guava:guava 33.3.1-jre"}
	if f := fix(i); strings.Contains(f.Title, "dependencyManagement") {
		t.Errorf("part in the project's own file: %+v", f)
	}
}
