// Package graph reads dependency files to tell which packages the team chose
// itself and which ones came with another package. Files are parsed as data;
// nothing is installed or executed.
package graph

import (
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type Info struct {
	Direct bool
	Path   []string
}

// Open is a package that the project asks for without an exact version, so
// nobody can say from the files alone which version is installed.
type Open struct {
	Ecosystem, Name, Spec string
	// Oldest is the oldest accepted version, when the project names one.
	Oldest string
}

// Graph maps "ecosystem|name|version" to its origin. An empty version matches any version.
type Graph map[string]Info

func Key(eco, name, version string) string {
	if eco == "PyPI" {
		name = strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
	}
	return eco + "|" + name + "|" + version
}

func (g Graph) Find(eco, name, version string) (Info, bool) {
	if i, ok := g[Key(eco, name, version)]; ok {
		return i, true
	}
	i, ok := g[Key(eco, name, "")]
	return i, ok
}

func (g Graph) add(eco, name, version string, i Info) {
	k := Key(eco, name, version)
	if old, ok := g[k]; ok && (old.Direct || !i.Direct && len(old.Path) <= len(i.Path)) {
		return
	}
	g[k] = i
}

const maxFile = 40 << 20

// locks are the files that hold the exact versions behind a package.json.
var locks = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

// lockFor returns the lockfile next to a package.json or in a folder above it.
func lockFor(root, dir string) string {
	for {
		for _, n := range locks {
			if i, err := os.Lstat(filepath.Join(dir, n)); err == nil && i.Mode().IsRegular() {
				return n
			}
		}
		up := filepath.Dir(dir)
		if dir == root || up == dir {
			return ""
		}
		dir = up
	}
}

// Read returns the origin of every package, and the packages without an exact version.
func Read(root string) (Graph, []Open) {
	g := Graph{}
	var open []Open
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		n := strings.ToLower(d.Name())
		var read func([]byte)
		switch {
		case n == "package-lock.json" || n == "npm-shrinkwrap.json":
			read = g.npm
		case strings.HasPrefix(n, "requirements") && strings.HasSuffix(n, ".txt"):
			read = func(b []byte) { open = append(open, g.requirements(b)...) }
		case pinned(p):
			read = func(b []byte) { open = append(open, g.requirements(b)...); open = append(open, exact(b)...) }
		case n == "package.json":
			switch lockFor(root, filepath.Dir(p)) {
			case "":
				read = func(b []byte) { open = append(open, manifest(b)...) }
			case "package-lock.json", "npm-shrinkwrap.json":
				return nil
			default:
				read = g.manifest
			}
		case n == "pom.xml":
			read = g.pom
		case n == "go.mod":
			read = g.gomod
		default:
			return nil
		}
		if i, err := d.Info(); err != nil || i.Size() > maxFile || !i.Mode().IsRegular() {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			read(b)
		}
		return nil
	})
	return g, open
}

type lockPackage struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Link         bool              `json:"link"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          map[string]string `json:"devDependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
	Peer         map[string]string `json:"peerDependencies"`
}

// npm walks a version 2 or 3 lockfile breadth first, so each package gets its shortest path.
func (g Graph) npm(b []byte) {
	var lock struct {
		Packages map[string]lockPackage `json:"packages"`
	}
	if json.Unmarshal(b, &lock) != nil || len(lock.Packages) == 0 {
		return
	}
	type node struct {
		at   string
		path []string
	}
	queue := []node{{}}
	seen := map[string]bool{"": true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		p := lock.Packages[cur.at]
		groups := []map[string]string{p.Dependencies, p.Optional, p.Peer}
		if cur.at == "" {
			groups = append(groups, p.Dev)
		}
		var names []string
		for _, m := range groups {
			for n := range m {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		for _, n := range slices.Compact(names) {
			at := resolve(lock.Packages, cur.at, n)
			if at == "" || seen[at] {
				continue
			}
			seen[at] = true
			q := lock.Packages[at]
			path := append(slices.Clone(cur.path), n+" "+q.Version)
			g.add("npm", n, q.Version, Info{Direct: cur.at == "", Path: path})
			queue = append(queue, node{at, path})
		}
	}
}

func resolve(all map[string]lockPackage, from, name string) string {
	for {
		k := "node_modules/" + name
		if from != "" {
			k = from + "/" + k
		}
		if _, ok := all[k]; ok {
			return k
		}
		if from == "" {
			return ""
		}
		if i := strings.LastIndex(from, "/node_modules/"); i >= 0 {
			from = from[:i]
		} else {
			from = ""
		}
	}
}

type packageJSON struct {
	Dependencies map[string]string `json:"dependencies"`
	Dev          map[string]string `json:"devDependencies"`
}

// manifest marks what the team chose itself, for lockfiles that do not say so.
func (g Graph) manifest(b []byte) {
	var p packageJSON
	if json.Unmarshal(b, &p) != nil {
		return
	}
	for _, m := range []map[string]string{p.Dependencies, p.Dev} {
		for n := range m {
			g.add("npm", n, "", Info{Direct: true, Path: []string{n}})
		}
	}
}

// manifest lists the packages of a project that has no lockfile.
func manifest(b []byte) []Open {
	var p packageJSON
	if json.Unmarshal(b, &p) != nil {
		return nil
	}
	var out []Open
	for _, m := range []map[string]string{p.Dependencies, p.Dev} {
		for n, spec := range m {
			if plain(n, spec) {
				out = append(out, Open{"npm", n, spec, Oldest(spec)})
			}
		}
	}
	slices.SortFunc(out, func(a, b Open) int { return strings.Compare(a.Name, b.Name) })
	return out
}

var requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:===?\s*([^\s;#,]+)|([<>~!][^;#]*?))?\s*(?:$|[;#,\\]|--)`)

func (g Graph) requirements(b []byte) []Open {
	var open []Open
	for _, l := range strings.Split(string(b), "\n") {
		if m := requirement.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			spec := strings.TrimSpace(m[3])
			if m[2] == "" || strings.Contains(m[2], "*") {
				open = append(open, Open{Ecosystem: "PyPI", Name: m[1], Spec: spec + m[2]})
			}
			g.add("PyPI", m[1], strings.TrimSuffix(m[2], ".*"), Info{Direct: true, Path: []string{strings.TrimSpace(m[1] + " " + spec + m[2])}})
		}
	}
	return open
}

// pinned reports whether a file is a Python list in a folder named
// "requirements", like requirements/base.txt. The scanners know only files that
// have the word in their own name.
func pinned(p string) bool {
	n := strings.ToLower(filepath.Base(p))
	return strings.EqualFold(filepath.Base(filepath.Dir(p)), "requirements") && strings.HasSuffix(n, ".txt") && !strings.HasPrefix(n, "requirements")
}

// exact returns the packages of a Python list that have one version.
func exact(b []byte) []Open {
	var out []Open
	for _, l := range strings.Split(string(b), "\n") {
		if m := requirement.FindStringSubmatch(strings.TrimSpace(l)); m != nil && m[2] != "" && !strings.Contains(m[2], "*") {
			out = append(out, Open{"PyPI", m[1], "==" + m[2], m[2]})
		}
	}
	return out
}

func (g Graph) pom(b []byte) {
	var p struct {
		Dependencies []struct {
			Group    string `xml:"groupId"`
			Artifact string `xml:"artifactId"`
		} `xml:"dependencies>dependency"`
	}
	if xml.Unmarshal(b, &p) != nil {
		return
	}
	for _, d := range p.Dependencies {
		n := strings.TrimSpace(d.Group) + ":" + strings.TrimSpace(d.Artifact)
		g.add("Maven", n, "", Info{Direct: true, Path: []string{n}})
	}
}

var goRequire = regexp.MustCompile(`^(?:require\s+)?([a-z0-9][^\s]*\.[^\s]*)\s+(v[0-9][^\s]*)(.*)$`)

func (g Graph) gomod(b []byte) {
	for _, l := range strings.Split(string(b), "\n") {
		if m := goRequire.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			direct := !strings.Contains(m[3], "// indirect")
			i := Info{Direct: direct}
			if direct {
				i.Path = []string{m[1] + " " + m[2]}
			}
			g.add("Go", m[1], strings.TrimPrefix(m[2], "v"), i)
		}
	}
}
