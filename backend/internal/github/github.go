// Package github checks signed events and reports results on pull requests.
package github

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ValidSignature checks the X-Hub-Signature-256 header in constant time.
func ValidSignature(secret string, body []byte, header string) bool {
	given, ok := strings.CutPrefix(header, "sha256=")
	if !ok || secret == "" {
		return false
	}
	want, err := hex.DecodeString(given)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return hmac.Equal(want, m.Sum(nil))
}

type Event struct {
	Repository string
	Trigger    string
	Ref        string
	SHA        string
	Number     *int
}

var ErrIgnored = errors.New("this event does not start a scan")

// ParseEvent reads push and pull-request events. Other events are ignored.
func ParseEvent(kind string, body []byte) (Event, error) {
	var p struct {
		Action     string `json:"action"`
		Number     int    `json:"number"`
		Ref        string `json:"ref"`
		After      string `json:"after"`
		Deleted    bool   `json:"deleted"`
		Repository struct {
			HTMLURL       string `json:"html_url"`
			DefaultBranch string `json:"default_branch"`
		} `json:"repository"`
		PullRequest struct {
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return Event{}, errors.New("the event is not valid JSON")
	}
	e := Event{Repository: p.Repository.HTMLURL}
	switch kind {
	case "push":
		if p.Deleted || p.Ref != "refs/heads/"+p.Repository.DefaultBranch {
			return e, ErrIgnored
		}
		e.Trigger, e.Ref, e.SHA = "push", p.Ref, p.After
	case "pull_request":
		if p.Action != "opened" && p.Action != "synchronize" && p.Action != "reopened" {
			return e, ErrIgnored
		}
		n := p.Number
		e.Trigger, e.Ref, e.SHA, e.Number = "pull_request", fmt.Sprintf("refs/pull/%d/head", n), p.PullRequest.Head.SHA, &n
	default:
		return e, ErrIgnored
	}
	return e, nil
}

type Reporter struct {
	API   string
	Token string
	HTTP  *http.Client
}

// Status sets the DEPSCOPE check on a commit, which GitHub shows on the pull request.
func (r Reporter) Status(ctx context.Context, repository, sha, state, description, target string) error {
	if r.Token == "" {
		return errors.New("no GitHub token is set")
	}
	if r := []rune(description); len(r) > 140 {
		description = string(r[:137]) + "..."
	}
	body, _ := json.Marshal(map[string]string{"state": state, "description": description, "target_url": target, "context": "DEPSCOPE"})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.API+"/repos/"+strings.TrimPrefix(repository, "https://github.com/")+"/statuses/"+sha, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return fmt.Errorf("GitHub answered %s", res.Status)
	}
	return nil
}
