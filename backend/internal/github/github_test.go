package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestSignature(t *testing.T) {
	body := []byte(`{"a":1}`)
	m := hmac.New(sha256.New, []byte("secret"))
	m.Write(body)
	good := "sha256=" + hex.EncodeToString(m.Sum(nil))
	if !ValidSignature("secret", body, good) {
		t.Fatal("a correct signature was refused")
	}
	for _, c := range [][3]string{{"other", string(body), good}, {"secret", `{"a":2}`, good}, {"secret", string(body), ""}, {"secret", string(body), "sha1=00"}, {"", string(body), good}} {
		if ValidSignature(c[0], []byte(c[1]), c[2]) {
			t.Error("accepted", c)
		}
	}
}

func TestEvents(t *testing.T) {
	e, err := ParseEvent("pull_request", []byte(`{"action":"synchronize","number":7,"repository":{"html_url":"https://github.com/a/b"},"pull_request":{"head":{"sha":"abc"}}}`))
	if err != nil || *e.Number != 7 || e.SHA != "abc" || e.Ref != "refs/pull/7/head" {
		t.Fatal(e, err)
	}
	for kind, body := range map[string]string{
		"pull_request": `{"action":"closed"}`,
		"push":         `{"ref":"refs/heads/feature","repository":{"default_branch":"main"}}`,
		"issues":       `{}`,
	} {
		if _, err := ParseEvent(kind, []byte(body)); !errors.Is(err, ErrIgnored) {
			t.Error(kind, err)
		}
	}
}
