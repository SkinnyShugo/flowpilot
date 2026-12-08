package sentry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sign(body, secret string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(body))
	return hex.EncodeToString(m.Sum(nil))
}

func TestVerifySignature(t *testing.T) {
	body := `{"action":"created"}`
	if err := VerifySignature([]byte(body), sign(body, "s3cret"), "s3cret"); err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature([]byte(body+" "), sign(body, "s3cret"), "s3cret"); err == nil {
		t.Fatal("modified body must fail")
	}
	if err := VerifySignature([]byte(body), "", "s3cret"); err == nil {
		t.Fatal("missing signature must fail")
	}
}

func TestParseIssueWebhook(t *testing.T) {
	is, ok, err := ParseIssueWebhook("issue", []byte(`{"action":"created","data":{"issue":{"id":"42","shortId":"APP-1","title":"TypeError"}}}`))
	if err != nil || !ok || is.ID != "42" {
		t.Fatalf("got %v %v %v", is, ok, err)
	}
	if _, ok, _ := ParseIssueWebhook("issue", []byte(`{"action":"resolved","data":{"issue":{"id":"42"}}}`)); ok {
		t.Fatal("resolved must not trigger")
	}
	if _, ok, _ := ParseIssueWebhook("installation", []byte(`{}`)); ok {
		t.Fatal("non-issue resource must not trigger")
	}
}

// Built at runtime so no token-shaped literal lives in the repo (secret scanners).
var fakeSentryToken = "sntry" + "u_" + strings.Repeat("0123456789abcdef", 4)

func TestRedaction(t *testing.T) {
	in := "user jane.doe@example.com from 10.1.2.3 password=hunter2 Authorization: Bearer abc.def id 8001015009087 card 4111111111111111 url https://bob:pw@db.example.com key sk-abcdefghijklmnop tok " + fakeSentryToken
	out := RedactString(in)
	for _, leak := range []string{"jane.doe", "10.1.2.3", "hunter2", "abc.def", "4111111111111111", "bob:pw", "sk-abcdefghijklmnop", "sntryu_0123"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	v := RedactValue(map[string]any{"email": "a@b.co", "nested": map[string]any{"api_key": "x", "msg": "call +27 82 123 4567"}}).(map[string]any)
	if v["email"] != "[REDACTED]" || v["nested"].(map[string]any)["api_key"] != "[REDACTED]" {
		t.Fatalf("keys not redacted: %v", v)
	}
	if strings.Contains(fmt.Sprint(v), "123 4567") {
		t.Fatalf("phone leaked: %v", v)
	}
}

func TestNextCursor(t *testing.T) {
	h := http.Header{}
	h.Set("Link", `<https://de.sentry.io/api/0/x/?cursor=0:0:1>; rel="previous"; results="false"; cursor="0:0:1", <https://de.sentry.io/api/0/x/?cursor=0:100:0>; rel="next"; results="true"; cursor="0:100:0"`)
	c, ok := NextCursor(h)
	if !ok || c != "0:100:0" {
		t.Fatalf("cursor = %q %v", c, ok)
	}
}

func TestClientPaginationAndRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			w.Header().Set("Link", `<x>; rel="next"; results="true"; cursor="c2"`)
			fmt.Fprint(w, `[{"id":"1","shortId":"P-1"}]`)
			return
		}
		w.Header().Set("Link", `<x>; rel="next"; results="false"; cursor="c3"`)
		fmt.Fprint(w, `[{"id":"2","shortId":"P-2"}]`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "tok")
	c.sleep = func(time.Duration) {}
	issues, err := c.ListProjectIssues(context.Background(), "acme", "web", ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 2 || issues[1].ID != "2" {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestMapFramesAndImpact(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "app", "Http"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "app", "Http", "Kernel.php"), []byte("<?php"), 0o644)
	frames := []Frame{
		{AbsPath: "/var/www/html/app/Http/Kernel.php", InApp: true, LineNo: 10},
		{AbsPath: "/var/www/html/vendor/laravel/framework/src/x.php", InApp: true},
		{AbsPath: "/var/www/html/app/Missing.php", InApp: true},
		{AbsPath: "../../etc/passwd", InApp: true},
	}
	m := MapFrames(frames, dir, []string{"/var/www/html/"})
	if m[0].RepoPath != "app/Http/Kernel.php" || m[0].Skipped {
		t.Fatalf("frame0 = %+v", m[0])
	}
	if !m[1].Skipped || m[1].Reason != "third-party frame" {
		t.Fatalf("frame1 = %+v", m[1])
	}
	if !m[2].Skipped || !m[3].Skipped {
		t.Fatal("missing / traversal frames must be skipped")
	}
	lo := ImpactScore(ImpactInput{Users: 1, Events: 2, Level: "warning", Environment: "dev"})
	hi := ImpactScore(ImpactInput{Users: 5000, Events: 100000, Level: "fatal", Regression: true, Environment: "production"})
	if !(lo < 30 && hi > 90 && hi <= 100) {
		t.Fatalf("impact lo=%v hi=%v", lo, hi)
	}
}

func TestRedactGitHubTokenFamilies(t *testing.T) {
	for _, p := range []string{"ghp", "gho", "ghs", "ghu", "ghr"} {
		tok := p + "_" + strings.Repeat("A1b2", 9)
		if out := RedactString("token leaked " + tok + " here"); strings.Contains(out, tok) {
			t.Errorf("%s token not redacted: %s", p, out)
		}
	}
}
