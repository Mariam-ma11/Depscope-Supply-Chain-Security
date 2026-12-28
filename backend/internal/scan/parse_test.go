package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFlavour(t *testing.T) {
	for _, c := range [][3]string{{"33.7.2-android", "33.3.1-jre", "33.7.2-jre"}, {"33.7.2-android", "33.3.1-android", "33.7.2-android"}, {"2.3.35", "2.3.32", "2.3.35"}} {
		if g := flavour(c[0], c[1]); g != c[2] {
			t.Errorf("%v: %s", c, g)
		}
	}
}

func TestSeparateTestProject(t *testing.T) {
	root := t.TempDir()
	for file, body := range map[string]string{"automation/pom.xml": "<artifactId>selenium-java</artifactId>", "backend/pom.xml": "<artifactId>junit-jupiter</artifactId>", "automation2/pom.xml": "selenium", "tests/requirements.txt": "flask"} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, want := testProject(full, file), file == "automation/pom.xml"; got != want {
			t.Errorf("%s: %v", file, got)
		}
	}
}
