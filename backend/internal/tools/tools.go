// Package tools installs, verifies and runs the external scanners.
//
// Every scanner has a pinned version and an approved SHA-256 checksum. The
// binary is hashed immediately before each run; a mismatch stops the run.
package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

//go:embed manifest.json
var manifestJSON []byte

var ErrIntegrity = errors.New("integrity check failed")

type Platform struct {
	URL            string `json:"url"`
	DownloadSHA256 string `json:"download_sha256"`
	Binary         string `json:"binary"`
	BinarySHA256   string `json:"binary_sha256"`
}

type Scanner struct {
	Name      string              `json:"name"`
	Version   string              `json:"version"`
	Platforms map[string]Platform `json:"platforms"`
}

type Set struct {
	Dir      string
	Scanners map[string]Scanner
	Order    []string
	platform string
}

func Load(dir string) (*Set, error) {
	var m struct {
		Scanners []Scanner `json:"scanners"`
	}
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		return nil, err
	}
	s := &Set{Dir: dir, Scanners: map[string]Scanner{}, platform: runtime.GOOS + "/" + runtime.GOARCH}
	for _, t := range m.Scanners {
		if _, ok := t.Platforms[s.platform]; !ok {
			return nil, fmt.Errorf("%s has no approved build for %s", t.Name, s.platform)
		}
		s.Scanners[t.Name] = t
		s.Order = append(s.Order, t.Name)
	}
	return s, nil
}

func (s *Set) path(name string) string {
	return filepath.Join(s.Dir, s.Scanners[name].Platforms[s.platform].Binary)
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Verify hashes the installed binary and compares it with the approved checksum.
func (s *Set) Verify(name string) error {
	t, ok := s.Scanners[name]
	if !ok {
		return fmt.Errorf("unknown scanner %q", name)
	}
	got, err := hashFile(s.path(name))
	if err != nil {
		return fmt.Errorf("%w: %s is not installed", ErrIntegrity, name)
	}
	if got != t.Platforms[s.platform].BinarySHA256 {
		return fmt.Errorf("%w: %s does not match the approved checksum, so it was not run", ErrIntegrity, name)
	}
	return nil
}

// Install downloads missing scanners and checks both the download and the binary.
func (s *Set) Install(ctx context.Context, log func(string, ...any)) error {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return err
	}
	for _, name := range s.Order {
		t := s.Scanners[name]
		if s.Verify(name) == nil {
			log("%s %s is ready", name, t.Version)
			continue
		}
		p := t.Platforms[s.platform]
		body, err := download(ctx, p.URL, func(mb int64) { log("Downloading %s %s (%d MB) ...", name, t.Version, mb) })
		if err != nil {
			return fmt.Errorf("download %s: %w", name, err)
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != p.DownloadSHA256 {
			return fmt.Errorf("%w: the %s download does not match the approved checksum", ErrIntegrity, name)
		}
		bin, err := extract(p.URL, p.Binary, body)
		if err != nil {
			return fmt.Errorf("unpack %s: %w", name, err)
		}
		tmp := s.path(name) + ".tmp"
		if err := os.WriteFile(tmp, bin, 0o755); err != nil {
			return err
		}
		if err := os.Rename(tmp, s.path(name)); err != nil {
			return err
		}
		if err := s.Verify(name); err != nil {
			return err
		}
		log("%s %s verified", name, t.Version)
	}
	return nil
}

func download(ctx context.Context, url string, started func(int64)) ([]byte, error) {
	var last error
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			if res.StatusCode == http.StatusOK {
				started(max(res.ContentLength, 0) >> 20)
			}
			b, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e == nil && res.StatusCode == 200 {
				return b, nil
			}
			err = e
			if err == nil {
				err = fmt.Errorf("server answered %s", res.Status)
			}
		}
		last = err
		time.Sleep(time.Duration(i+1) * 2 * time.Second)
	}
	return nil, last
}

func extract(url, name string, body []byte) ([]byte, error) {
	switch {
	case strings.HasSuffix(url, ".zip"):
		z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if path.Base(f.Name) == name {
				r, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer r.Close()
				return io.ReadAll(r)
			}
		}
	case strings.HasSuffix(url, ".tar.gz"):
		g, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for t := tar.NewReader(g); ; {
			h, err := t.Next()
			if err != nil {
				break
			}
			if path.Base(h.Name) == name && h.Typeflag == tar.TypeReg {
				return io.ReadAll(t)
			}
		}
	default:
		return body, nil
	}
	return nil, fmt.Errorf("%s was not found in the archive", name)
}

type Result struct {
	Stdout []byte
	Stderr string
	Code   int
}

// Run verifies the scanner and then runs it with a time limit, in an empty
// working directory, without the credentials held by this process.
func (s *Set) Run(ctx context.Context, limit time.Duration, workdir, name string, args ...string) (Result, error) {
	if err := s.Verify(name); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var out, errb limited
	out.max, errb.max = 256<<20, 64<<10
	cmd := exec.CommandContext(ctx, s.path(name), args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Env = workdir, &out, &errb, cleanEnv()
	cmd.WaitDelay = 5 * time.Second
	hideWindow(cmd)
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return Result{}, fmt.Errorf("%s did not finish within %s", name, limit)
	}
	if out.over {
		return Result{}, fmt.Errorf("%s produced more output than the limit", name)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return Result{}, fmt.Errorf("%s could not start: %w", name, err)
	}
	r := Result{Stdout: out.Bytes(), Stderr: errb.String(), Code: cmd.ProcessState.ExitCode()}
	if err != nil {
		return r, &ExitError{Name: name, Code: r.Code, Detail: lastLine(errb.String())}
	}
	return r, nil
}

type ExitError struct {
	Name   string
	Code   int
	Detail string
}

func (e *ExitError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("%s stopped with code %d", e.Name, e.Code)
	}
	return fmt.Sprintf("%s stopped with code %d: %s", e.Name, e.Code, e.Detail)
}

type limited struct {
	bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > l.max {
		l.over = true
		return len(p), nil
	}
	return l.Buffer.Write(p)
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	if len(l) > 300 {
		l = l[:300]
	}
	return l
}

func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if strings.HasPrefix(k, "DEPSCOPE_") || k == "DATABASE_URL" || strings.HasPrefix(k, "GITHUB_") || strings.HasPrefix(k, "PG") ||
			strings.HasPrefix(k, "SYFT_") || strings.HasPrefix(k, "TRIVY_") || strings.HasPrefix(k, "GITLEAKS_") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "SYFT_CHECK_FOR_APP_UPDATE=false", "TRIVY_SKIP_VERSION_CHECK=true", "NO_COLOR=1")
}
