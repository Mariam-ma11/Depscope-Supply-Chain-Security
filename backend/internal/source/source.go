// Package source brings a project into an isolated workspace without running any of its code.
package source

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Limits struct {
	MaxExtracted int64
	MaxFiles     int
}

var (
	repoPattern   = regexp.MustCompile(`^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*(?:@sha256:[a-f0-9]{64})?$`)
	shaPattern    = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

// ParseRepository returns the canonical GitHub address, or an error for anything else.
func ParseRepository(raw string) (url, owner, name string, err error) {
	m := repoPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil || m[2] == "." || m[2] == ".." {
		return "", "", "", errors.New("use a GitHub address like github.com/owner/project")
	}
	return "https://github.com/" + m[1] + "/" + m[2], m[1], m[2], nil
}

func ValidBranch(s string) bool {
	return s == "" || branchPattern.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".lock")
}

func ValidImage(s string) bool {
	return s == "" || len(s) <= 300 && imagePattern.MatchString(strings.ToLower(s)) && !strings.Contains(s, "..")
}

// Clone fetches one commit of a repository. Hooks, submodules, symlinks and
// large-file filters stay off, and the token is never written to disk.
func Clone(ctx context.Context, url, ref, sha, token, dir string, lim Limits) (string, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if sha != "" && !shaPattern.MatchString(sha) {
		return "", errors.New("the commit identifier is not valid")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	base := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never", "-c", "advice.detachedHead=false", "-c", "credential.helper=", "-c", "core.fsmonitor=false"}
	git := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", append(append([]string{}, base...), args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_CONFIG_NOSYSTEM=1", "GCM_INTERACTIVE=never")
		if token != "" {
			auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
			cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0=AUTHORIZATION: basic "+auth)
		}
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := git("init", "-q"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", errors.New("git is not installed on the server")
		}
		return "", fmt.Errorf("prepare the workspace: %s", out)
	}
	want := ref
	if sha != "" {
		want = sha
	}
	fetch := []string{"fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", url, want}
	out, err := git(fetch...)
	if err != nil && token != "" && ctx.Err() == nil {
		// An expired token must not block a public repository.
		token = ""
		out, err = git(fetch...)
	}
	if err != nil {
		switch {
		case strings.Contains(out, "could not read Username"), strings.Contains(out, "not found"), strings.Contains(out, "Authentication failed"):
			return "", errors.New("GitHub could not find this repository, or it is private and no access was given")
		case strings.Contains(out, "couldn't find remote ref"):
			return "", fmt.Errorf("the branch %q does not exist in this repository", ref)
		case ctx.Err() != nil:
			return "", errors.New("the repository took too long to download")
		}
		return "", errors.New("the repository could not be downloaded; check the connection and try again")
	}
	if out, err := git("checkout", "-q", "FETCH_HEAD"); err != nil {
		return "", fmt.Errorf("open the downloaded files: %s", out)
	}
	commit, err := git("rev-parse", "HEAD")
	if err != nil {
		return "", errors.New("the downloaded commit could not be read")
	}
	if err := removeAll(filepath.Join(dir, ".git")); err != nil {
		return "", err
	}
	return commit, checkSize(dir, lim)
}

func checkSize(dir string, lim Limits) error {
	var size int64
	var n int
	return filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if i, e := d.Info(); e == nil {
			size += i.Size()
		}
		if n++; n > lim.MaxFiles {
			return fmt.Errorf("the project has more than %d files", lim.MaxFiles)
		}
		if size > lim.MaxExtracted {
			return fmt.Errorf("the project is larger than %d MB", lim.MaxExtracted>>20)
		}
		return nil
	})
}

// Extract unpacks a ZIP file. Unsafe paths, links and oversized content are rejected.
func Extract(file, dir string, lim Limits) error {
	z, err := zip.OpenReader(file)
	if err != nil {
		return errors.New("this is not a valid ZIP file")
	}
	defer z.Close()
	if len(z.File) > lim.MaxFiles {
		return fmt.Errorf("the ZIP has more than %d files; leave out folders like node_modules", lim.MaxFiles)
	}
	var total int64
	for _, f := range z.File {
		name := f.Name
		if strings.Contains(name, "\\") {
			name = strings.ReplaceAll(name, "\\", "/")
		}
		if name == "" || strings.ContainsAny(name, "\x00:") || path.IsAbs(name) || !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("the ZIP contains an unsafe path: %.80q", f.Name)
		}
		mode := f.Mode()
		if mode&(fs.ModeSymlink|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeIrregular) != 0 {
			return fmt.Errorf("the ZIP contains a link or special file: %.80q", f.Name)
		}
		clean := path.Clean(name)
		if clean == ".git" || strings.HasPrefix(clean, ".git/") || strings.Contains(clean, "/.git/") {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(clean))
		if mode.IsDir() || strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		n, err := writeFile(f, dst, lim.MaxExtracted-total)
		if err != nil {
			return err
		}
		if total += n; total > lim.MaxExtracted {
			return fmt.Errorf("the ZIP unpacks to more than %d MB", lim.MaxExtracted>>20)
		}
	}
	return nil
}

func writeFile(f *zip.File, dst string, left int64) (int64, error) {
	r, err := f.Open()
	if err != nil {
		return 0, errors.New("the ZIP is damaged or password protected")
	}
	defer r.Close()
	w, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return 0, fmt.Errorf("the ZIP contains the same path twice: %.80q", f.Name)
		}
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(r, left+1))
	if e := w.Close(); err == nil {
		err = e
	}
	if err != nil {
		return n, errors.New("the ZIP is damaged")
	}
	return n, nil
}

// Remove deletes a workspace, including read-only files left by git on Windows.
func Remove(dir string) error { return removeAll(dir) }

func removeAll(dir string) error {
	if err := os.RemoveAll(dir); err == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, _ fs.DirEntry, _ error) error { _ = os.Chmod(p, 0o700); return nil })
	return os.RemoveAll(dir)
}
