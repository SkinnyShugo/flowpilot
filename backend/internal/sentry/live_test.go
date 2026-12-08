package sentry

// Live Sentry suite. Skipped unless FLOWPILOT_LIVE_SENTRY_ORG is set.
//
//   FLOWPILOT_LIVE_SENTRY_BASE_URL=https://de.sentry.io   (EU region; https://sentry.io for US)
//   FLOWPILOT_LIVE_SENTRY_ORG=<org-slug>
//   FLOWPILOT_LIVE_SENTRY_PROJECT=<project-slug>
//   FLOWPILOT_LIVE_SENTRY_TOKEN_FILE=<file with an internal-integration token; scopes event:read, project:read (org:read optional)>
//   FLOWPILOT_LIVE_SENTRY_CLIENT_SECRET_FILE=<file with that integration's client secret> (webhook check; optional)
//   FLOWPILOT_LIVE_SENTRY_ISSUE_ID=<numeric issue id>  (optional; else the newest unresolved issue)
//
// Read-only: lists issues, fetches one issue and its latest event, checks that
// redaction removes secrets/PII patterns from the real event, and (with the
// client secret) verifies the webhook signature path on a payload built from
// the real issue. Sentry cannot deliver to a local box, so the delivery itself
// is not exercised here — use the integration's "Send test webhook" against a
// reachable deployment for that.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func readSecretFile(t *testing.T, env string) string {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s", env) // never print the content
	}
	return strings.TrimSpace(string(b))
}

func TestLiveSentryIssueFetchRedactAndWebhook(t *testing.T) {
	org := os.Getenv("FLOWPILOT_LIVE_SENTRY_ORG")
	if org == "" {
		t.Skip("FLOWPILOT_LIVE_SENTRY_ORG not set")
	}
	base := os.Getenv("FLOWPILOT_LIVE_SENTRY_BASE_URL")
	if base == "" {
		base = "https://de.sentry.io"
	}
	tok := readSecretFile(t, "FLOWPILOT_LIVE_SENTRY_TOKEN_FILE")
	if tok == "" {
		t.Skip("FLOWPILOT_LIVE_SENTRY_TOKEN_FILE not set")
	}
	c, err := NewSafeClient(base, tok, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	id := os.Getenv("FLOWPILOT_LIVE_SENTRY_ISSUE_ID")
	if id == "" {
		issues, err := c.ListProjectIssues(ctx, org, os.Getenv("FLOWPILOT_LIVE_SENTRY_PROJECT"), ListOptions{})
		if err != nil {
			t.Fatalf("list issues: %v", err)
		}
		if len(issues) == 0 {
			t.Skip("project has no issues; set FLOWPILOT_LIVE_SENTRY_ISSUE_ID or send a test event")
		}
		id = issues[0].ID
	}
	is, err := c.GetIssue(ctx, org, id)
	if err != nil || is.ID != id {
		t.Fatalf("get issue: %v", err)
	}
	ev, err := c.LatestEvent(ctx, org, id)
	if err != nil {
		t.Fatalf("latest event: %v", err)
	}
	// Whatever the real event contains, the redacted form must not carry
	// obvious secrets or e-mail addresses (what would reach an LLM).
	raw, _ := json.Marshal(RedactValue(func() any { var v any; b, _ := json.Marshal(ev); _ = json.Unmarshal(b, &v); return v }()))
	for name, re := range map[string]*regexp.Regexp{
		"email":       regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
		"bearer":      regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]{20,}`),
		"github":      regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),
		"aws key":     regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		"sentry auth": regexp.MustCompile(`sntry[su]_[A-Za-z0-9_=-]{20,}`),
	} {
		if re.Match(raw) {
			t.Errorf("redacted event still matches %s pattern", name)
		}
	}
	secret := readSecretFile(t, "FLOWPILOT_LIVE_SENTRY_CLIENT_SECRET_FILE")
	if secret == "" {
		t.Log("webhook check skipped: FLOWPILOT_LIVE_SENTRY_CLIENT_SECRET_FILE not set")
		return
	}
	body, _ := json.Marshal(map[string]any{"action": "created", "data": map[string]any{"issue": is}})
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	if err := VerifySignature(body, hex.EncodeToString(m.Sum(nil)), secret); err != nil {
		t.Fatal(err)
	}
	if VerifySignature(body, hex.EncodeToString(m.Sum(nil))[1:]+"0", secret) == nil {
		t.Fatal("tampered signature accepted")
	}
	got, ok, err := ParseIssueWebhook("issue", body)
	if err != nil || !ok || got.ID != id {
		t.Fatalf("parse webhook: %v %v", ok, err)
	}
}
