// Package dataset holds the test projects and their expected answers.
package dataset

import (
	"archive/zip"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

//go:embed all:storefront-api all:notes-service all:known-versions all:real-projects expected.json
var files embed.FS

type Expected struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	Advisory string `json:"advisory,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	About    string `json:"about"`
	// Absent marks a fixed version: the problem must not be reported for it.
	Absent bool `json:"absent,omitempty"`
}

type Project struct {
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	ImageReference string     `json:"image_reference"`
	Expected       []Expected `json:"expected"`
}

func Projects() ([]Project, error) {
	b, err := files.ReadFile("expected.json")
	if err != nil {
		return nil, err
	}
	var d struct {
		Projects []Project `json:"projects"`
	}
	return d.Projects, json.Unmarshal(b, &d)
}

func random(alphabet string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// password always has a letter, a digit and a sign, like the ones that password managers make.
func password() string {
	return random(letters+strings.ToLower(letters)+"23456789", 14) + random("23456789", 2) + "-" + random(letters, 3)
}

const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// seeds creates made-up secrets, new for every scan. None of them ever worked anywhere.
func seeds() *strings.Replacer {
	body := make([]byte, 1190)
	_, _ = rand.Read(body)
	enc := base64.StdEncoding.EncodeToString(body)
	var pem strings.Builder
	pem.WriteString("-----BEGIN RSA PRIV" + "ATE KEY-----\n")
	for len(enc) > 0 {
		n := min(64, len(enc))
		pem.WriteString(enc[:n] + "\n")
		enc = enc[n:]
	}
	pem.WriteString("-----END RSA PRIV" + "ATE KEY-----")
	return strings.NewReplacer(
		"@@SEED_AWS_KEY@@", "AK"+"IA"+random(letters+"234567", 16),
		"@@SEED_GITHUB_TOKEN@@", "gh"+"p_"+random(letters+strings.ToLower(letters)+"0123456789", 36),
		"@@SEED_PASSWORD@@", password(),
		"@@SEED_STRIPE_KEY@@", "sk"+"_live_"+random(letters+strings.ToLower(letters)+"0123456789", 24),
		"@@SEED_SLACK@@", "https://hooks.sl"+"ack.com/services/T"+random(letters+"0123456789", 9)+"/B"+random(letters+"0123456789", 9)+"/"+random(letters+strings.ToLower(letters)+"0123456789", 24),
		"@@SEED_PRIVATE_KEY@@", pem.String(),
	)
}

// WriteZip packs one test project, with its placeholders replaced.
func WriteZip(w io.Writer, name string) error {
	if _, err := fs.Stat(files, name); err != nil || name == "" || strings.ContainsAny(name, "/.") {
		return fmt.Errorf("there is no test project called %q", name)
	}
	r := seeds()
	z := zip.NewWriter(w)
	err := fs.WalkDir(files, name, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		// A folder with a go.mod would be left out of the program, so the file has another name here.
		f, err := z.Create(strings.TrimSuffix(strings.TrimPrefix(p, name+"/"), ".data"))
		if err != nil {
			return err
		}
		s := string(b)
		if path.Base(p) != "README.md" {
			s = r.Replace(s)
		}
		_, err = f.Write([]byte(s))
		return err
	})
	if err != nil {
		return err
	}
	return z.Close()
}
