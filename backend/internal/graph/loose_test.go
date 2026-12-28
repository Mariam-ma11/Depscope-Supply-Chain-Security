package graph

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRanges(t *testing.T) {
	for spec, want := range map[string]string{"^4.16.2": "4.16.2", "~1.2": "1.2.0", "3.x": "3.0.0", ">=2.1.0 <3": "2.1.0", "*": "", "latest": "", "<2": "", "1.0.0-rc.1": "1.0.0-rc.1", "v2.0.1": "2.0.1"} {
		if got := Oldest(spec); got != want {
			t.Errorf("Oldest(%q) = %q, want %q", spec, got, want)
		}
	}
	for _, c := range []struct {
		eco, spec, v string
		want         bool
	}{
		{"npm", "^4.16.2", "4.19.2", true}, {"npm", "^4.16.2", "5.0.0", false}, {"npm", "4.16.2", "4.19.2", false},
		{"npm", "^0.4.0", "0.5.0", false}, {"npm", "^0.4.0", "0.4.9", true}, {"npm", "~1.2.3", "1.3.0", false}, {"npm", ">=1.0.0", "9.0.0", true},
		{"npm", ">=1.0.0 <2", "1.5.0", false}, {"PyPI", ">=2.0", "3.0", true}, {"PyPI", "==2.0", "3.0", false}, {"PyPI", ">=2,<3", "2.5", false},
	} {
		if got := Allows(c.eco, c.spec, c.v); got != c.want {
			t.Errorf("Allows(%q, %q, %q) = %v", c.eco, c.spec, c.v, got)
		}
	}
}

func TestLockless(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "locked"), 0o700)
	os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies":{"a":"^1.0.0","b":"*"}}`), 0o600)
	os.WriteFile(filepath.Join(root, "locked", "package.json"), []byte(`{"dependencies":{"a":"^1.0.0"}}`), 0o600)
	os.WriteFile(filepath.Join(root, "locked", "yarn.lock"), nil, 0o600)
	if m := Lockless(root, t.TempDir()); len(m) != 1 {
		t.Fatalf("made %v, want one file", m)
	}
}
