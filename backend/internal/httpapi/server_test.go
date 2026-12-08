package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/aijobs"
	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

const (
	jwtSecret  = "test-jwt-secret-test-jwt-secret-!!"
	hookSecret = "hook-secret"
	masterKey  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" // gitleaks:allow -- test fixture: bytes 0x00..0x1f, not a real key
)

type fixture struct {
	srv   *Server
	h     http.Handler
	store *store.Memory
	eng   *engine.Engine
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	kr, _ := secrets.ParseKeyring("k1:"+masterKey, "k1")
	signer, _ := secrets.NewWorkflowSigner("wk1", masterKey, nil)
	q := queue.NewMemory(func(_ context.Context, j queue.Job) queue.Result {
		// Stub worker: echoes a short answer for every AI job.
		return queue.Result{JobID: j.ID, OK: true, Output: map[string]any{"text": "Engineering"}}
	})
	reg := engine.NewRegistry()
	engine.RegisterBuiltins(reg)
	disp := &aijobs.Dispatcher{Queue: q, Store: st, Timeout: 2 * time.Second}
	aijobs.Register(reg, disp, notify.Multi{notify.Log{Logger: log}})
	reg.Register("sentry.detect", engine.HandlerFunc(func(context.Context, *engine.StepContext) (engine.Result, error) {
		return engine.Result{}, nil
	}))
	eng := engine.New(st, reg, log)
	eng.Verifier = signer
	sealer, _ := secrets.NewStateSealer([]byte(masterKey))
	eng.Sealer, eng.EnforceRunIdentity = sealer, true
	s := &Server{Store: st, Engine: eng, Queue: q, Keyring: kr, Signer: signer, Dispatcher: disp, Log: log,
		Verifier:      &auth.Verifier{Secret: []byte(jwtSecret), Issuer: "flowpilot", Audience: "flowpilot-api"},
		WebhookSecret: hookSecret, WebhookNonces: secrets.NewMemoryNonces(), CORSOrigins: []string{"http://localhost:5173"},
		RateLimit: NewRateLimiter(1000, time.Minute),
		// Pre-MFA tests run with MFA policy off; mfa_test.go covers the defaults.
		MFARequiredRoles: []string{}, AllowProdApprovalWithoutMFA: true}
	if err := st.SeedRBAC(context.Background(), auth.DefaultRolePermissions()); err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: s, h: s.Handler(), store: st, eng: eng}
	testFixture = f
	return f
}

func init() {
	auth.DefaultArgon2 = auth.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}
}

// testFixture is the most recent fixture; token() mints sessions in it.
var testFixture *fixture

// userWithSession creates (once) user "user-<role>" holding role and returns
// a valid access token bound to a fresh, active session.
func (f *fixture) userWithSession(t *testing.T, id string, roles ...string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := f.store.GetUser(ctx, id); err != nil {
		u := &model.User{ID: id, Email: id + "@example.com", Name: id, Roles: roles, CreatedAt: time.Now()}
		if err := f.store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	fam := auth.RandomID()
	_, h := auth.NewOpaqueToken()
	if err := f.store.CreateRefreshToken(ctx, &model.RefreshToken{ID: auth.RandomID(), UserID: id, FamilyID: fam, TokenHash: h, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tok, err := f.srv.Verifier.Issue(id, fam, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// publishForTest gives wf a signed publication by user-admin.
func (f *fixture) publishForTest(t *testing.T, wf *model.Workflow) {
	t.Helper()
	_ = token(t, auth.RoleAdmin) // ensures user-admin exists
	now := time.Now().UTC()
	wf.Enabled, wf.PublishedAt, wf.PublishedBy = true, &now, "user-admin"
	wf.Publication = &model.Publication{By: "user-admin", Perms: engine.Delegable, At: now, ExpiresAt: now.Add(time.Hour)}
	if err := f.srv.Signer.SignWorkflow(wf); err != nil {
		t.Fatal(err)
	}
}

func token(t *testing.T, role string) string {
	return testFixture.userWithSession(t, "user-"+role, role)
}

// createPublished creates a workflow from a template and publishes it.
func (f *fixture) createPublished(t *testing.T, tok, template string) model.Workflow {
	t.Helper()
	rec := f.do(t, "POST", "/api/v1/workflows", tok, map[string]any{"template": template})
	if rec.Code != 201 {
		t.Fatalf("create %s: %d %s", template, rec.Code, rec.Body)
	}
	var wf model.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &wf)
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/publish", tok, nil); rec.Code != 200 {
		t.Fatalf("publish %s: %d %s", template, rec.Code, rec.Body)
	}
	return wf
}

func (f *fixture) do(t *testing.T, method, path, tok string, body any, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rdr = strings.NewReader(b)
	default:
		buf, _ := json.Marshal(b)
		rdr = bytes.NewReader(buf)
	}
	req := httptest.NewRequest(method, path, rdr)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func TestAuthRequiredAndRBAC(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(t, "GET", "/api/v1/workflows", "", nil); rec.Code != 401 {
		t.Fatalf("no token: %d", rec.Code)
	}
	if rec := f.do(t, "GET", "/api/v1/workflows", "garbage.token.here", nil); rec.Code != 401 {
		t.Fatalf("bad token: %d", rec.Code)
	}
	// Authentication is not authorization: a valid viewer cannot manage providers or decide approvals.
	viewer := token(t, auth.RoleViewer)
	if rec := f.do(t, "GET", "/api/v1/workflows", viewer, nil); rec.Code != 200 {
		t.Fatalf("viewer read: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/providers", viewer, map[string]any{"name": "x"}); rec.Code != 403 {
		t.Fatalf("viewer provider create: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/approvals/x/decision", token(t, auth.RoleEditor), map[string]any{"decision": "approve"}); rec.Code != 403 {
		t.Fatalf("editor approve: %d", rec.Code)
	}
}

func TestProviderKeyNeverReturned(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	rec := f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "xai", "kind": "openai_compatible",
		"baseUrl": "https://api.x.ai/v1", "defaultModel": "grok-4", "apiKey": "xai-supersecretvalue1234"})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "supersecret") || strings.Contains(rec.Body.String(), "fpenc") {
		t.Fatal("create response leaked key material")
	}
	list := f.do(t, "GET", "/api/v1/providers", admin, nil).Body.String()
	if strings.Contains(list, "supersecret") || strings.Contains(list, "fpenc") || !strings.Contains(list, "••••1234") {
		t.Fatalf("list leaked or missing hint: %s", list)
	}
	// http base URL is refused for remote kinds (SSRF / cleartext key)...
	if rec := f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "bad", "kind": "openai_compatible", "baseUrl": "http://evil", "defaultModel": "m", "apiKey": "k"}); rec.Code != 400 {
		t.Fatalf("http remote accepted: %d", rec.Code)
	}
	// ...but allowed for local models (Ollama / LM Studio / llama.cpp), key optional.
	if rec := f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "ollama", "kind": "ollama", "baseUrl": "http://ollama:11434/v1", "defaultModel": "llama3.1"}); rec.Code != 201 {
		t.Fatalf("local provider: %d %s", rec.Code, rec.Body)
	}
}

func TestSecurityHeadersCORSAndBodyLimit(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, "GET", "/healthz", "", nil, "Origin", "https://evil.example")
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS allowed an unlisted origin")
	}
	rec = f.do(t, "GET", "/healthz", "", nil, "Origin", "http://localhost:5173")
	if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatal("CORS denied an allowed origin")
	}
	big := `{"name":"` + strings.Repeat("a", 300<<10) + `"}`
	if rec := f.do(t, "POST", "/api/v1/workflows", token(t, auth.RoleAdmin), big); rec.Code != 400 {
		t.Fatalf("oversized body: %d", rec.Code)
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t)
	f.srv.RateLimit = NewRateLimiter(3, time.Minute)
	h := f.srv.Handler()
	codes := []int{}
	for range 5 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/me", nil))
		codes = append(codes, rec.Code)
	}
	if codes[3] != 429 || codes[4] != 429 {
		t.Fatalf("codes = %v", codes)
	}
}

func sign(body string) string {
	m := hmac.New(sha256.New, []byte(hookSecret))
	m.Write([]byte(body))
	return hex.EncodeToString(m.Sum(nil))
}

func TestSentryWebhook(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	wf := &model.Workflow{ID: "wf-hook", Name: "hook", Enabled: true, PublishedAt: &now, Definition: model.Definition{Nodes: []model.Node{{ID: "t", Type: "trigger"}}}}
	f.publishForTest(t, wf)
	_ = f.store.CreateWorkflow(context.Background(), wf)
	body := `{"action":"created","data":{"issue":{"id":"123","shortId":"WEB-1","title":"boom"}}}`
	path := "/webhooks/sentry/wf-hook"
	if rec := f.do(t, "POST", path, "", body, "Sentry-Hook-Resource", "issue", "Sentry-Hook-Signature", "deadbeef"); rec.Code != 401 {
		t.Fatalf("bad signature: %d", rec.Code)
	}
	ts := "1"
	if rec := f.do(t, "POST", path, "", body, "Sentry-Hook-Resource", "issue", "Sentry-Hook-Signature", sign(body), "Sentry-Hook-Timestamp", ts); rec.Code != 401 {
		t.Fatalf("stale timestamp: %d", rec.Code)
	}
	hdr := []string{"Sentry-Hook-Resource", "issue", "Sentry-Hook-Signature", sign(body), "Request-ID", "req-1", "Sentry-Hook-Timestamp", jsonNum(now.Unix())}
	if rec := f.do(t, "POST", path, "", body, hdr...); rec.Code != 202 {
		t.Fatalf("valid hook: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", path, "", body, hdr...); !strings.Contains(rec.Body.String(), "duplicate") {
		t.Fatalf("replayed Request-ID accepted: %s", rec.Body)
	}
	f.eng.Wait()
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestTamperedWorkflowDoesNotRun(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	wf := f.createPublished(t, admin, "release-notes")
	// Simulate a direct DB edit that bypasses the API (and its signing).
	stored, _ := f.store.GetWorkflow(context.Background(), wf.ID)
	stored.Definition.Nodes[0].Name = "tampered"
	_ = f.store.UpdateWorkflow(context.Background(), stored)
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", admin, map[string]any{"input": map[string]any{"prs": "x"}}); rec.Code != 400 || !strings.Contains(rec.Body.String(), "signature") {
		t.Fatalf("tampered run: %d %s", rec.Code, rec.Body)
	}
}

func TestOnboardingTemplateEndToEnd(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	_ = f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "local", "kind": "ollama", "baseUrl": "http://localhost:11434/v1", "defaultModel": "llama3.1"})
	wf := f.createPublished(t, admin, "employee-onboarding")
	rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", token(t, auth.RoleEditor), map[string]any{"input": map[string]any{
		"name": "Thandi", "email": "thandi@example.com", "type": "contractor", "startDate": "2027-01-10", "jobTitle": "sr backend dev"}})
	if rec.Code != 202 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	var run model.Run
	_ = json.Unmarshal(rec.Body.Bytes(), &run)
	f.eng.Wait()
	got, _ := f.store.GetRun(context.Background(), run.ID)
	if got.Status != model.StatusSucceeded {
		t.Fatalf("run status %s: %s", got.Status, got.Error)
	}
	want := map[string]model.RunStatus{"fulltime": "skipped", "contractor": "succeeded", "internship": "skipped", "identify": "succeeded", "notify": "succeeded"}
	for id, st := range want {
		if got.Steps[id].Status != st {
			t.Errorf("%s = %s, want %s", id, got.Steps[id].Status, st)
		}
	}
	// Approval requires a human reviewer and is audit-logged.
	wf2 := f.createPublished(t, admin, "release-notes")
	f.do(t, "POST", "/api/v1/workflows/"+wf2.ID+"/runs", admin, map[string]any{"input": map[string]any{"prs": "a, b"}})
	f.eng.Wait()
	aps, _ := f.store.ListApprovals(context.Background(), model.ApprovalPending)
	if len(aps) != 1 {
		t.Fatalf("approvals = %d", len(aps))
	}
	if rec := f.do(t, "POST", "/api/v1/approvals/"+aps[0].ID+"/decision", token(t, auth.RoleApprover), map[string]any{"decision": "approve", "comment": "ok"}); rec.Code != 200 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	f.eng.Wait()
	audit, _ := f.store.ListAudit(context.Background(), aps[0].RunID, 10)
	found := false
	for _, a := range audit {
		if a.Action == "approval.approved" && a.ActorKind == model.ActorHuman && a.ActorID == "user:user-approver" {
			found = true
		}
	}
	if !found {
		t.Fatalf("approval not audit-logged with human actor: %+v", audit)
	}
}
