package sentry

// Security regression tests ported from the Sentry Autofix module
// (providers/sentry/security_test.go, hardened 2026-12-08), adapted to
// FlowPilot's client API.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// SEC-S1: the base URL cannot point the bearer token at plain http or internal hosts.
func TestSecBaseURLValidation(t *testing.T) {
	bad := []string{
		"http://sentry.example.com", "ftp://x", "file:///etc/passwd", "https://user:pw@sentry.example.com",
		"https://sentry.example.com?x=1", "https://sentry.example.com#f", "https://", "://bad",
		"https://127.0.0.1", "https://localhost", "https://169.254.169.254", "https://[::1]", "https://10.0.0.5",
		"https://192.168.1.1:9000", "https://100.64.0.1", "https://[fd00::1]", "https://0.0.0.0", "https://[::ffff:127.0.0.1]",
		"https://metadata.internal", "https://foo.localhost",
	}
	for _, u := range bad {
		if _, err := NewSafeClient(u, "sntrys_x", false); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
	for _, u := range []string{"https://sentry.io", "https://de.sentry.io/", "https://us.sentry.io", "https://sentry.example.com:8443/prefix"} {
		if _, err := NewSafeClient(u, "sntrys_x", false); err != nil {
			t.Errorf("%s: rejected: %v", u, err)
		}
	}
	if _, err := NewSafeClient("http://10.0.0.5:9000", "t", true); err != nil {
		t.Fatalf("explicit internal opt-in rejected: %v", err)
	}
}

// SEC-S2: connect-time guard (DNS rebinding / names resolving internally).
func TestSecDialerRefusesInternalAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached an internal server")
	}))
	defer srv.Close()
	if resp, err := newHTTPClient(false).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("dialer connected to loopback")
	}
	if err := guardedControl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata address allowed")
	}
	if err := guardedControl("tcp", net.JoinHostPort("8.8.8.8", "443"), nil); err != nil {
		t.Fatalf("public address refused: %v", err)
	}
}

func TestSecRedirectsAreNotFollowedAndTokenNotForwarded(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		fmt.Fprint(w, `{"id":"1"}`)
	}))
	defer evil.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer api.Close()
	c := NewClient(api.URL, "sntrys_secret")
	c.HTTP = &http.Client{} // a caller-supplied client that would normally follow redirects
	c.sleep = func(time.Duration) {}
	_, err := c.GetIssue(t.Context(), "acme", "1")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusFound {
		t.Fatalf("expected the 302 to surface as an error, got %v", err)
	}
	if leaked.Load() {
		t.Fatal("redirect was followed with the token")
	}
}

// SEC-S4: identifiers cannot traverse API paths (url.PathEscape keeps "..").
func TestSecPathSegmentsCannotTraverse(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, `[]`) }))
	defer srv.Close()
	c := NewClient(srv.URL, "t")
	ctx := t.Context()
	if _, err := c.GetIssue(ctx, "..", "1"); !errors.Is(err, ErrBadIdentifier) {
		t.Error("org .. accepted")
	}
	if _, err := c.GetIssue(ctx, "acme", "1/../../projects"); !errors.Is(err, ErrBadIdentifier) {
		t.Error("issue traversal accepted")
	}
	if _, err := c.LatestEvent(ctx, "acme", "abc"); !errors.Is(err, ErrBadIdentifier) {
		t.Error("non-numeric issue accepted")
	}
	if _, err := c.ListProjectIssues(ctx, "acme", "../x", ListOptions{}); !errors.Is(err, ErrBadIdentifier) {
		t.Error("project traversal accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("request sent for invalid identifiers")
	}
}
