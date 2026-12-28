package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"depscope/internal/store"
)

func TestWeigh(t *testing.T) {
	body := strings.Repeat("Ab3d", 16)
	for _, c := range []struct {
		rule, file, text string
		want             int
	}{
		{"generic-api-key", "src/config.go", `apiKey := "v9dn0balpqas1pcc281tn5ood1"`, real},
		{"generic-api-key", "web/palette.ts", `keys: 'Shift+Alt+Down'`, nothing},
		{"generic-api-key", "web/locales/da.json", `"key": "Tilføjet"`, nothing},
		{"generic-api-key", "a.go", `ExampleJoinToken = "pGVplw8"`, doubt},
		{"private-key", "a/Crypto.java", "s.replace(\"-----BEGIN PRIVATE KEY-----\", \"\");\nreturn s;", nothing},
		{"private-key", "certs/a.key", "-----BEGIN PRIVATE KEY-----\n" + body, real},
		{"database-address-password", "compose.yml", "URL: postgres://shop:shop@db-1/app", doubt},
		{"database-address-password", "compose.yml", "URL: postgres://shop:hT7-kq2Lw@db-1/app", real},
		{"password-in-code", "app.py", `"password": "` + strings.Repeat("a1", 32) + `"`, doubt},
		{"password-in-code", "app.py", `"password": "SuperSecret99!"`, real},
	} {
		if got := weigh(c.rule, c.file, strings.Split(c.text, "\n"), 1); got != c.want {
			t.Errorf("weigh(%s, %s) = %d, want %d", c.rule, c.text, got, c.want)
		}
	}
}

func TestOutside(t *testing.T) {
	var v osvVuln
	if err := json.Unmarshal([]byte(`{"affected":[{"package":{"name":"xlsx","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"database_specific":{"last_known_affected_version_range":"< 0.20.2"}}]}`), &v); err != nil {
		t.Fatal(err)
	}
	for installed, want := range map[string]bool{"0.20.3": true, "0.20.2": true, "0.18.5": false} {
		if got := outside(v, "npm", "xlsx", installed); got != want {
			t.Errorf("outside(%s) = %v", installed, got)
		}
	}
}

func TestSameSpelling(t *testing.T) {
	parts := []store.Component{{Ecosystem: "PyPI", Name: "idna", Version: "3.4"}, {Ecosystem: "PyPI", Name: "idna", Version: "3.1"}}
	fs := []store.Finding{{Ecosystem: "PyPI", PackageName: "idna", InstalledVersion: "3.4.0", GroupKey: "package|PyPI|idna|3.4.0"}, {Ecosystem: "PyPI", PackageName: "idna", InstalledVersion: "3.10"}}
	sameSpelling(fs, parts)
	if fs[0].InstalledVersion != "3.4" || fs[0].GroupKey != "package|PyPI|idna|3.4" || fs[1].InstalledVersion != "3.10" {
		t.Errorf("got %v", fs)
	}
}
