package source

import (
	"archive/zip"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pack(t *testing.T, files map[string]string, link bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	for n, body := range files {
		h := &zip.FileHeader{Name: n, Method: zip.Deflate}
		if link {
			h.SetMode(fs.ModeSymlink | 0o777)
		}
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

func TestExtractRejectsUnsafeArchives(t *testing.T) {
	lim := Limits{MaxExtracted: 1000, MaxFiles: 3}
	for name, c := range map[string]struct {
		files map[string]string
		link  bool
		want  string
	}{
		"parent folder": {map[string]string{"../evil": "x"}, false, "unsafe path"},
		"absolute":      {map[string]string{"/etc/evil": "x"}, false, "unsafe path"},
		"backslash":     {map[string]string{`..\..\evil`: "x"}, false, "unsafe path"},
		"drive":         {map[string]string{"C:/evil": "x"}, false, "unsafe path"},
		"link":          {map[string]string{"link": "/etc/passwd"}, true, "link"},
		"too large":     {map[string]string{"a": strings.Repeat("0", 5000)}, false, "unpacks to more"},
		"too many":      {map[string]string{"a": "", "b": "", "c": "", "d": ""}, false, "more than 3 files"},
	} {
		dir := filepath.Join(t.TempDir(), "out")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		err := Extract(pack(t, c.files, c.link), dir, lim)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil")); err == nil {
			t.Errorf("%s: a file escaped the workspace", name)
		}
	}
}

func TestExtractKeepsNormalFiles(t *testing.T) {
	dir := t.TempDir()
	if err := Extract(pack(t, map[string]string{"app/package.json": "{}", ".git/config": "x"}, false), dir, Limits{1000, 10}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "app", "package.json")); err != nil || string(b) != "{}" {
		t.Fatal(string(b), err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Fatal("git settings from an archive must not be used")
	}
}

func TestParseRepository(t *testing.T) {
	for _, s := range []string{"github.com/a/b", "https://github.com/a/b.git", "http://www.github.com/a/b/"} {
		if u, _, _, err := ParseRepository(s); err != nil || u != "https://github.com/a/b" {
			t.Error(s, u, err)
		}
	}
	for _, s := range []string{"", "https://github.com.evil.com/a/b", "http://127.0.0.1/a/b", "file:///etc/passwd", "https://github.com/a/..", "https://github.com/a/b --upload-pack=x", "https://user@github.com/a/b"} {
		if _, _, _, err := ParseRepository(s); err == nil {
			t.Error("accepted", s)
		}
	}
}
