package advice

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"depscope/internal/rank"
	"depscope/internal/store"
)

// How soon an action should be done.
const (
	Today = rank.Today
	Week  = rank.Week
	Month = rank.Month
	Later = rank.Later
)

var urgencyKeys = []string{"today", "week", "month", "later"}

// Urgencies are the words shown to the reader, in order.
var Urgencies = []string{"Today", "This week", "This month", "Later"}

type Fix struct {
	Title string `json:"title"`
	Code  string `json:"code"`
	Note  string `json:"note"`
}

// Item is a ranked action with the words that explain it.
type Item struct {
	rank.Item
	Urgency string `json:"urgency"`
	// Meaning says what could happen, in plain words.
	Meaning string `json:"meaning"`
	// Why says why it has this urgency.
	Why string `json:"why"`
	Fix Fix    `json:"fix"`
}

// Overview is the short answer for the whole project.
type Overview struct {
	Level    string   `json:"level"`
	Headline string   `json:"headline"`
	Text     string   `json:"text"`
	Risks    []string `json:"risks"`
	Counts   [4]int   `json:"counts"`
	// Unchecked names the parts that could not be compared with the public lists.
	Unchecked string `json:"unchecked"`
}

func why(i rank.Item) string {
	var s string
	switch {
	case i.Category == "malicious" && i.FixedVersion != "":
		return "This version was published with harmful code inside. Other versions of the package are not named in the warning."
	case i.Category == "malicious":
		return "This package was made to do harm. It is not a mistake in good software."
	case i.Category == "lookalike":
		return "The name is almost the same as a well-known package. It can be a typing mistake or an attempt to mislead. A person should check it."
	case i.Category == "secret" && i.Key == "secret-samples":
		return "These values are in tests, examples or guides, or they look made up. Nobody can be sure from the file alone."
	case i.Category == "secret" && rank.InSamples(i.FilePath):
		return "It is in a test file, so it may be a made-up value. Check that it does not work anywhere real."
	case i.Category == "secret":
		return "No break-in is needed to use it. Reading the file is enough."
	case i.Category == "misconfiguration":
		return "This is not a vulnerability by itself. It increases the damage if another weakness is used."
	case i.KnownExploited:
		s = "Attackers have already used this weakness against real organizations."
	case i.EPSSScore != nil && *i.EPSSScore >= rank.EPSSThreshold:
		s = "It has not been confirmed in real attacks, but an attack is likely soon."
	case i.Severity == "CRITICAL":
		s = "It has the highest severity, but no real attack is known."
	case i.Severity == "HIGH":
		s = "It is serious, but no real attack is known."
	default:
		s = "It is a smaller weakness, and no real attack is known."
	}
	if loose(i) {
		s += " The project accepts more than one version, so the installed one may already be newer. We checked the oldest one that it accepts."
	}
	if i.DevOnly {
		s += " It is only in a tool that developers use, so visitors of the finished app are not affected."
	}
	return s
}

// loose reports whether the project's file accepts a range of versions.
func loose(i rank.Item) bool {
	if len(i.Path) != 1 {
		return false
	}
	_, spec, _ := strings.Cut(i.Path[0], " ")
	return i.Ecosystem == "PyPI" && strings.ContainsAny(spec, "<>~*") || i.Ecosystem == "npm" && strings.ContainsAny(spec, "<>~*^xX") && path.Base(i.FilePath) == "package.json"
}

func meaning(i rank.Item) string {
	switch i.Category {
	case "malicious":
		return "This package can steal passwords or data from every computer that installed it."
	case "lookalike":
		return "If this is a fake copy, it can do anything the real software can do, including stealing data."
	case "secret":
		if i.Key == "secret-samples" {
			return "If one of these values is real, anyone who can open the project’s files can use it."
		}
		return "Anyone who can open the project’s files can use this password or key to get in as if they were you."
	case "misconfiguration":
		for _, id := range i.Advisories {
			if t, ok := settings[id]; ok {
				return t
			}
		}
		return "The image has a setting that security experts advise against."
	}
	where := "the server or computer that runs this software"
	if i.DevOnly {
		where = "a developer’s computer"
	}
	if t := effectText(Worse(i.Effects...), where); t != "" {
		return t
	}
	return unclear
}

const unclear = "A weakness is known in this part, but its public record does not say clearly what an attacker could do with it."

// settings explains the image settings that are reported most often.
var settings = map[string]string{
	"DS-0001": "The image does not name an exact version, so what runs tomorrow can be different from what was tested today.",
	"DS-0002": "The software runs with full rights inside its image. If an attacker gets in, nothing limits what they can do.",
	"DS-0004": "The image allows remote control, which is normally not needed.",
	"DS-0005": "The image copies files with a command that can also download and unpack things. The simpler command is safer.",
	"DS-0026": "Nobody is told when the software inside the image stops working.",
}

// Apply explains every item.
func Apply(items []rank.Item) []Item {
	out := make([]Item, len(items))
	for k, i := range items {
		d := i.Due()
		out[k] = Item{Item: i, Urgency: urgencyKeys[d], Meaning: meaning(i), Why: why(i), Fix: fix(i)}
	}
	return out
}

func steps(n int) string {
	if n == 1 {
		return "1 step"
	}
	return fmt.Sprintf("%d steps", n)
}

// risk is the meaning in words that stand alone, away from the item.
func risk(i Item) string {
	switch i.Category {
	case "malicious":
		return "A malicious package can steal passwords or data from every computer that installed it."
	case "secret":
		return "Anyone who can open the project’s files can take a password or key from them, and get in as if they were you."
	case "lookalike":
		return "A package with a copied name could be fake, and steal data."
	}
	return i.Meaning
}

// Parts is how much of the project could be compared with the public lists.
type Parts struct {
	Checked int
	// Open are the packages without an exact version.
	Open []string
	// Lockless is set when a package.json has no lockfile, so the packages
	// behind the ones it names are unknown.
	Lockless bool
}

// Count splits the components of a scan.
func Count(all []store.Component) Parts {
	p := Parts{Open: []string{}}
	for _, c := range all {
		// Only packages from the project's own file are listed without a version.
		if c.Version == "" && len(c.DependencyPath) == 1 && c.Purl == "" {
			p.Open = append(p.Open, c.Name)
		} else {
			p.Checked++
		}
		if c.Ecosystem == "npm" && c.Purl == "" && c.Version != "" && len(c.DependencyPath) == 1 {
			p.Lockless = true
		}
	}
	slices.Sort(p.Open)
	return p
}

// unchecked names what was left out, or returns "".
func unchecked(open []string) string {
	n := len(open)
	switch {
	case n == 0:
		return ""
	case n == 1:
		return fmt.Sprintf("1 part could not be checked, because the project does not say which version it uses: %s.", open[0])
	case n > 5:
		return fmt.Sprintf("%d parts could not be checked, because the project does not say which versions it uses: %s and %d more.", n, strings.Join(open[:5], ", "), n-5)
	}
	return fmt.Sprintf("%d parts could not be checked, because the project does not say which versions it uses: %s.", n, strings.Join(open, ", "))
}

// Sum gives the answer a reader looks for first: how bad is it, and what now?
func Sum(items []Item, complete bool, parts Parts) Overview {
	o := Overview{Risks: []string{}}
	seen := map[string]bool{}
	for _, i := range items {
		o.Counts[i.Due()]++
		r := risk(i)
		if i.Due() <= Week && r != unclear && !seen[r] && len(o.Risks) < 3 {
			seen[r] = true
			o.Risks = append(o.Risks, r)
		}
	}
	c := o.Counts
	switch {
	case c[Today] > 0:
		o.Level, o.Headline = "today", "This project needs attention today"
		o.Text = fmt.Sprintf("Start with the %s marked “Today”. Until they are done, do not put this version online or give it to users.", steps(c[Today]))
		if c[Today] == 1 {
			o.Text = "Start with the 1 step marked “Today”. Until it is done, do not put this version online or give it to users."
		}
	case c[Week] > 0:
		o.Level, o.Headline = "week", "This project needs work this week"
		o.Text = "Nothing found here is an emergency. The steps marked “This week” should not wait longer than that."
	case c[Month] > 0:
		o.Level, o.Headline = "month", "Nothing urgent, but some work is needed"
		o.Text = "Plan the steps marked “This month” with the developer."
	case len(items) > 0:
		o.Level, o.Headline = "later", "Only small problems were found"
		o.Text = "Fix them with the next normal update of the project."
	case parts.Checked == 0 && len(parts.Open) > 0:
		o.Level, o.Headline = "month", "The parts could not be checked"
		o.Text = "Ask the developer to include the file with the exact versions, such as package-lock.json, or to write them in requirements.txt. Then scan again."
	case len(parts.Open) > 0 || parts.Lockless:
		o.Level, o.Headline = "month", "No known problems in the parts we could check"
		o.Text = "Ask the developer to write the exact versions of the other parts, and scan again."
	case parts.Checked == 0:
		o.Level, o.Headline = "month", "There was too little to check"
		o.Text = "No list of ready-made parts was found in the project, so we cannot say if they are safe. Ask the developer to include the file that lists them, such as package-lock.json, requirements.txt or pom.xml."
	default:
		o.Level, o.Headline = "clear", "No known problems were found"
		o.Text = "New problems are published every day, so scan again from time to time."
	}
	o.Unchecked = unchecked(parts.Open)
	if parts.Lockless {
		o.Unchecked = strings.TrimSpace("The project has no package-lock.json file, so the packages behind its own packages could not be checked. " + o.Unchecked)
	}
	if !complete {
		o.Text = "Not every check finished, so there can be more problems than shown here. " + o.Text
		if len(items) == 0 {
			o.Level, o.Headline = "week", "This project was not fully checked"
			o.Text = "At least one check did not finish, so this is not a clean result. Scan again."
		}
	}
	return o
}

var quoted = regexp.MustCompile(`“(.+?)”`)

func major(v string) int {
	n, err := strconv.Atoi(strings.FieldsFunc(strings.TrimPrefix(v, "v")+".", func(r rune) bool { return r < '0' || r > '9' })[0])
	if err != nil {
		return 0
	}
	return n
}

// breaking reports whether the change can need work in the project's own code.
// Below version 1.0 the second number has that meaning.
func breaking(from, to string) bool {
	if !hasDigit(from) || !hasDigit(to) {
		return false
	}
	if a, b := major(from), major(to); a != b || a > 0 {
		return b > a
	}
	_, x, _ := strings.Cut(from, ".")
	_, y, _ := strings.Cut(to, ".")
	return hasDigit(x) && hasDigit(y) && major(y) > major(x)
}

func hasDigit(v string) bool { return strings.ContainsAny(v, "0123456789") }

// fix gives the exact next step for the package manager the item belongs to.
func fix(i rank.Item) Fix {
	parent := ""
	if len(i.Path) > 1 {
		parent, _, _ = strings.Cut(i.Path[0], " ")
	}
	file := path.Base(i.FilePath)
	if i.FilePath == "" {
		file = "the dependency file"
	}
	switch i.Category {
	case "secret":
		if i.Key == "secret-samples" {
			return Fix{"Look through the list", "Open “All findings” and choose “Secret”. Check that no value in the list works on a real service.", "If one of them is real, turn it off at the service that issued it, then create a new one."}
		}
		return Fix{"Do this in order", "1. Turn off the old value at the service that issued it\n2. Create a new one\n3. Keep it outside the code, in an environment variable", "Deleting the line is not enough. The old value stays in the project history."}
	case "malicious":
		return harmful(i, parent, file)
	case "lookalike":
		if m := quoted.FindStringSubmatch(i.Evidence); m != nil {
			return Fix{"Check the spelling", "Did you mean: " + m[1], "If the name is a mistake, correct it. If it is right, open the package page and check who publishes it."}
		}
		return Fix{"Check the package", "Open the package page and check who publishes it", ""}
	case "misconfiguration":
		if i.Evidence != "" {
			return Fix{"Change the Dockerfile", i.Evidence, ""}
		}
		return Fix{"Change the Dockerfile", "Follow the advice above, then build the image again", ""}
	case "container":
		image, _, _ := strings.Cut(i.FilePath, "@")
		if k := strings.LastIndexByte(image, ':'); k > strings.LastIndexByte(image, '/') {
			image = image[:k]
		}
		return Fix{"Change the first line of the Dockerfile", "FROM " + image + ":<newer version>", "The problem came with the image, not with your code. Choose a supported version, then build again."}
	}
	if i.FixedVersion == "" {
		return Fix{"No fixed version yet", "Replace " + i.PackageName + ", or limit where it is used", "Scan again later. A fix can be published at any time."}
	}
	to, jump := i.FixedVersion, ""
	if breaking(i.InstalledVersion, to) {
		jump = "This is a big version change, so read its upgrade guide and test the project after the change."
	}
	if f, ok := managed(i, file, to, jump); ok {
		return f
	}
	switch i.Ecosystem {
	case "npm":
		if parent != "" {
			if jump != "" {
				// npm update stays inside the range that the parent allows.
				return Fix{"Run this command, then scan again", "npm install " + parent + "@latest", parent + " brings in " + i.PackageName + ", and only a newer " + parent + " can use the fixed version. " + jump}
			}
			return Fix{"Run this command, then scan again", "npm update " + i.PackageName, parent + " brings it in. If the version stays the same, update " + parent + "."}
		}
		return Fix{"Run this command", "npm install " + i.PackageName + "@" + to, jump}
	case "PyPI":
		return Fix{"Change the version in " + file, i.PackageName + "==" + to, jump}
	case "Maven":
		if len(i.Path) == 0 {
			// Not written in the project's own file, so another package brings it in.
			group, name, ok := strings.Cut(i.PackageName, ":")
			if !ok {
				name = group
			}
			return Fix{"Add this to the dependencyManagement part of " + file, "<dependency>\n  <groupId>" + group + "</groupId>\n  <artifactId>" + name + "</artifactId>\n  <version>" + to + "</version>\n</dependency>", strings.TrimSpace("Another package brings " + name + " in. This line makes Maven use the fixed version. " + jump)}
		}
		return Fix{"Change the version in " + file, "<version>" + to + "</version>", strings.TrimSpace("For " + i.PackageName + ". " + jump)}
	case "Go":
		return Fix{"Run this command", "go get " + i.PackageName + "@v" + strings.TrimPrefix(to, "v"), jump}
	}
	return Fix{"Change the version in " + file, i.PackageName + " " + to, jump}
}

// managed gives the step for a file that a tool writes, because a change by
// hand would be lost or would break the file.
func managed(i rank.Item, file, to, jump string) (Fix, bool) {
	name, chosen := i.PackageName, len(i.Path) > 0
	const run, other = "Run this command", "Another package brings it in, and this command moves it to the newest version that is allowed. Scan again after it."
	alternative := func(cmd string) string {
		return strings.TrimSpace("If another package brings it in, run this instead: " + cmd + ". " + jump)
	}
	switch file {
	case "yarn.lock":
		if chosen {
			return Fix{run, "yarn add " + name + "@" + to, jump}, true
		}
		return Fix{run, "yarn upgrade " + name, other}, true
	case "pnpm-lock.yaml":
		if chosen {
			return Fix{run, "pnpm add " + name + "@" + to, jump}, true
		}
		return Fix{run, "pnpm update " + name + " --depth Infinity", other}, true
	case "poetry.lock":
		return Fix{run, "poetry add \"" + name + "@^" + to + "\"", alternative("poetry update " + name)}, true
	case "Pipfile.lock":
		return Fix{run, "pipenv install \"" + name + "==" + to + "\"", alternative("pipenv update " + name)}, true
	case "uv.lock":
		return Fix{run, "uv add \"" + name + ">=" + to + "\"", alternative("uv lock --upgrade-package " + name)}, true
	case "gradle.lockfile":
		return Fix{"Add this to the dependencies part of build.gradle", "constraints {\n  implementation(\"" + name + ":" + to + "\")\n}", strings.TrimSpace("Then write the lock file again: gradle dependencies --write-locks. " + jump)}, true
	}
	return Fix{}, false
}

// harmful removes a package that was made to do harm. When only some versions
// are harmful, it moves the project to one that is not.
func harmful(i rank.Item, parent, file string) Fix {
	const secrets = "Then change every password and key that was on a computer where it was installed."
	name, to := i.PackageName, i.FixedVersion
	note := secrets
	if parent != "" {
		note = parent + " brings it in. " + secrets
	}
	if to == "" {
		if parent != "" {
			name = parent
			note = parent + " brings it in. If an earlier step changed " + parent + ", scan again before you run this. " + secrets
		}
		if i.Ecosystem == "npm" {
			return Fix{"Remove it with this command", "npm uninstall " + name, note}
		}
		return Fix{"Remove it", "Remove " + name + " from " + file, note}
	}
	if i.Ecosystem == "npm" {
		if parent != "" {
			return Fix{"Add this to package.json, then run npm install", "\"overrides\": {\n  \"" + name + "\": \"" + to + "\"\n}", note}
		}
		return Fix{"Run this command", "npm install \"" + name + "@" + to + "\"", note}
	}
	switch {
	case to == "latest":
		to = ">" + i.InstalledVersion
	case to[0] != '<':
		to = "==" + to
	}
	return Fix{"Change the version in " + file, name + to, note}
}

// Words explains the terms that a report cannot avoid.
var Words = [][2]string{
	{"Component", "A ready-made part that other people wrote and this project uses."},
	{"Vulnerability", "A known weakness that someone could misuse."},
	{"Severity", "How much damage a weakness can do, from Low to Critical. It does not say how likely it is."},
	{"Used in real attacks", "The US security agency CISA has confirmed that attackers used this weakness."},
	{"Chance of attack", "An estimate by the organization FIRST of how likely an attack is in the next 30 days."},
	{"Secret", "A password or key saved inside the project files."},
	{"Container image", "The ready-made system that the software runs in."},
	{"Development tool", "Software that helps build or test the project. Visitors never receive it."},
}
