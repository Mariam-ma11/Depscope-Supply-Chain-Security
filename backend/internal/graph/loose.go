package graph

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"depscope/internal/rank"
)

var minimum = regexp.MustCompile(`^\s*(\^|~|>=|=|v)?\s*v?(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?([-+][0-9A-Za-z.+-]+)?`)

// Oldest returns the oldest version that an npm range accepts, or "" when the
// range does not name one, as in "*" and "latest".
func Oldest(spec string) string {
	m := minimum.FindStringSubmatch(spec)
	if m == nil || strings.HasPrefix(strings.TrimSpace(spec), "<") {
		return ""
	}
	n := func(s string) string {
		if s == "" || strings.ContainsAny(s, "xX*") {
			return "0"
		}
		return s
	}
	return m[2] + "." + n(m[3]) + "." + n(m[4]) + m[5]
}

// Allows reports whether a version range also accepts a newer, fixed version.
// It answers false when it is not sure.
func Allows(eco, spec, version string) bool {
	spec = strings.TrimSpace(spec)
	if version == "" || spec == "" || strings.ContainsAny(spec, "<|") || strings.Contains(spec, "!=") {
		return false
	}
	if eco == "PyPI" {
		return strings.HasPrefix(spec, ">")
	}
	if eco != "npm" {
		return false
	}
	low := Oldest(spec)
	if low == "" {
		return false
	}
	if rank.CompareVersions(version, low) < 0 {
		return false
	}
	a, b := strings.SplitN(low, ".", 3), strings.SplitN(version, ".", 3)
	if len(b) < 3 {
		return false
	}
	switch {
	case strings.HasPrefix(spec, ">="):
		return true
	case strings.HasPrefix(spec, "^"):
		return a[0] == b[0] && (a[0] != "0" || a[1] == b[1] && a[1] != "0")
	case strings.HasPrefix(spec, "~"):
		return a[0] == b[0] && a[1] == b[1]
	}
	return false
}

// Lockless finds every package.json without a lockfile and writes a stand-in
// lockfile with the oldest accepted versions, so a scanner can compare them.
// The result maps each written file to the package.json it stands for.
func Lockless(root, out string) map[string]string {
	made := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "vendor" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "package.json" || lockFor(root, filepath.Dir(p)) != "" {
			return nil
		}
		i, err := d.Info()
		if err != nil || !i.Mode().IsRegular() || i.Size() > 1<<20 {
			return nil
		}
		b, err := os.ReadFile(p)
		var m packageJSON
		if err != nil || json.Unmarshal(b, &m) != nil {
			return nil
		}
		type entry struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev,omitempty"`
		}
		all := map[string]any{"": map[string]any{"dependencies": m.Dependencies, "devDependencies": m.Dev}}
		add := func(from map[string]string, dev bool) {
			for n, spec := range from {
				if _, ok := all["node_modules/"+n]; !ok && plain(n, spec) && Oldest(spec) != "" {
					all["node_modules/"+n] = entry{Oldest(spec), dev}
				}
			}
		}
		add(m.Dependencies, false)
		add(m.Dev, true)
		if len(all) == 1 {
			return nil
		}
		dir, err := os.MkdirTemp(out, "npm-")
		if err != nil {
			return nil
		}
		b, err = json.Marshal(map[string]any{"name": "project", "version": "0.0.0", "lockfileVersion": 3, "packages": all})
		f := filepath.Join(dir, "package-lock.json")
		if err == nil && os.WriteFile(f, b, 0o600) == nil {
			made[f] = p
		}
		return nil
	})
	return made
}

// Pinned lists the Python files that a scanner has to be told about.
func Pinned(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && pinned(p) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// plain leaves out addresses, workspaces and aliases, which name no version.
func plain(name, spec string) bool {
	return name != "" && !strings.Contains(spec, ":") && !strings.Contains(spec, "/")
}
