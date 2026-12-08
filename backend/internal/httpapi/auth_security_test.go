package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

const testPassword = "correct horse battery staple"

func (f *fixture) createLoginUser(t *testing.T, email string, roles ...string) *model.User {
	t.Helper()
	h, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	u := &model.User{ID: auth.RandomID(), Email: email, Name: "T", PasswordHash: h, Roles: roles, CreatedAt: time.Now()}
	if err := f.store.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *fixture) login(t *testing.T, email, pw string) *httptest.ResponseRecorder {
	return f.do(t, "POST", "/api/v1/auth/login", "", map[string]any{"email": email, "password": pw})
}

func cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (f *fixture) refreshWith(t *testing.T, refresh, csrf string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/v1/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: refresh})
	if csrf != "" {
		req.Header.Set(csrfHeader, csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func TestSecLoginCookiesLockoutAndGenericErrors(t *testing.T) {
	f := newFixture(t)
	f.createLoginUser(t, "ann@example.com", auth.RoleEditor)
	rec := f.login(t, "ANN@example.com ", testPassword)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	rc := cookie(rec, refreshCookie)
	if rc == nil || !rc.HttpOnly || !rc.Secure || rc.SameSite != http.SameSiteStrictMode || rc.Path != authPath {
		t.Fatalf("refresh cookie flags wrong: %+v", rc)
	}
	if strings.Contains(rec.Body.String(), rc.Value) {
		t.Fatal("refresh token leaked in body")
	}
	var sr sessionResp
	_ = json.Unmarshal(rec.Body.Bytes(), &sr)
	if me := f.do(t, "GET", "/api/v1/me", sr.AccessToken, nil); me.Code != 200 {
		t.Fatalf("me: %d", me.Code)
	}
	unknown := f.login(t, "nobody@example.com", testPassword)
	bad := f.login(t, "ann@example.com", "wrong-password-123")
	if unknown.Code != 401 || bad.Code != 401 || unknown.Body.String() != bad.Body.String() {
		t.Fatalf("login errors not generic: %s vs %s", unknown.Body, bad.Body)
	}
	for range 5 {
		f.login(t, "ann@example.com", "wrong-password-123")
	}
	if rec := f.login(t, "ann@example.com", testPassword); rec.Code != 401 {
		t.Fatalf("locked account logged in: %d", rec.Code)
	}
	var audit []model.AuditEntry
	audit, _ = f.store.ListAudit(context.Background(), "", 100)
	locked := false
	for _, a := range audit {
		if a.Action == "auth.login.locked" {
			locked = true
		}
	}
	if !locked {
		t.Fatal("lockout not audited")
	}
}

func TestSecLoginRateLimit(t *testing.T) {
	f := newFixture(t)
	f.srv.LoginLimit = NewLoginLimiter(3, time.Minute)
	codes := []int{}
	for range 5 {
		codes = append(codes, f.login(t, "x@example.com", "whatever-password").Code)
	}
	if codes[3] != 429 || codes[4] != 429 {
		t.Fatalf("codes = %v", codes)
	}
}

func TestSecRefreshRotationReuseDetectionCSRFAndLogout(t *testing.T) {
	f := newFixture(t)
	f.createLoginUser(t, "bob@example.com", auth.RoleViewer)
	rec := f.login(t, "bob@example.com", testPassword)
	var s1 sessionResp
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)
	r1 := cookie(rec, refreshCookie).Value

	if rec := f.refreshWith(t, r1, ""); rec.Code != 403 {
		t.Fatalf("refresh without CSRF: %d", rec.Code)
	}
	if rec := f.refreshWith(t, r1, "forged"); rec.Code != 403 {
		t.Fatalf("refresh with forged CSRF: %d", rec.Code)
	}
	if rec := f.refreshWith(t, r1, s1.CSRFToken, "Origin", "https://evil.example"); rec.Code != 403 {
		t.Fatalf("refresh from foreign origin: %d", rec.Code)
	}
	rec2 := f.refreshWith(t, r1, s1.CSRFToken)
	if rec2.Code != 200 {
		t.Fatalf("refresh: %d %s", rec2.Code, rec2.Body)
	}
	r2 := cookie(rec2, refreshCookie).Value
	if r2 == r1 {
		t.Fatal("refresh token not rotated")
	}
	var s2 sessionResp
	_ = json.Unmarshal(rec2.Body.Bytes(), &s2)
	// Replaying the old (rotated) token = theft signal: whole family revoked.
	if rec := f.refreshWith(t, r1, s1.CSRFToken); rec.Code != 401 {
		t.Fatalf("reused refresh token accepted: %d", rec.Code)
	}
	if rec := f.refreshWith(t, r2, s2.CSRFToken); rec.Code != 401 {
		t.Fatalf("family not revoked after reuse: %d", rec.Code)
	}
	if rec := f.do(t, "GET", "/api/v1/workflows", s2.AccessToken, nil); rec.Code != 401 {
		t.Fatalf("access token of revoked session still valid: %d", rec.Code)
	}

	// Logout revokes the session immediately.
	rec = f.login(t, "bob@example.com", testPassword)
	var s3 sessionResp
	_ = json.Unmarshal(rec.Body.Bytes(), &s3)
	req := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
	req.AddCookie(cookie(rec, refreshCookie))
	req.Header.Set(csrfHeader, s3.CSRFToken)
	out := httptest.NewRecorder()
	f.h.ServeHTTP(out, req)
	if out.Code != 204 {
		t.Fatalf("logout: %d", out.Code)
	}
	if rec := f.do(t, "GET", "/api/v1/workflows", s3.AccessToken, nil); rec.Code != 401 {
		t.Fatalf("token valid after logout: %d", rec.Code)
	}
}

func TestSecExpiredTamperedAndDisabled(t *testing.T) {
	f := newFixture(t)
	tok := token(t, auth.RoleAdmin)
	if rec := f.do(t, "GET", "/api/v1/workflows", tok[:len(tok)-3]+"abc", nil); rec.Code != 401 {
		t.Fatalf("tampered: %d", rec.Code)
	}
	past := &auth.Verifier{Secret: []byte(jwtSecret), Issuer: "flowpilot", Audience: "flowpilot-api", Now: func() time.Time { return time.Now().Add(-2 * time.Hour) }}
	old, _ := past.Issue("user-admin", "x", time.Minute)
	if rec := f.do(t, "GET", "/api/v1/workflows", old, nil); rec.Code != 401 {
		t.Fatalf("expired: %d", rec.Code)
	}
	forged, _ := (&auth.Verifier{Secret: []byte(strings.Repeat("z", 40)), Issuer: "flowpilot", Audience: "flowpilot-api"}).Issue("user-admin", "x", time.Hour)
	if rec := f.do(t, "GET", "/api/v1/workflows", forged, nil); rec.Code != 401 {
		t.Fatalf("wrong key: %d", rec.Code)
	}
	u, _ := f.store.GetUser(context.Background(), "user-admin")
	u.Disabled = true
	_ = f.store.UpdateUser(context.Background(), u)
	if rec := f.do(t, "GET", "/api/v1/workflows", tok, nil); rec.Code != 401 {
		t.Fatalf("disabled user: %d", rec.Code)
	}
}

// Every API route must be wrapped in a permission check: a principal with
// no permissions is denied everywhere except identity introspection.
func TestSecEveryRouteRequiresPermission(t *testing.T) {
	f := newFixture(t)
	tok := f.userWithSession(t, "nobody", "no-such-role")
	routes := [][2]string{
		{"GET", "/api/v1/stats"}, {"GET", "/api/v1/templates"}, {"GET", "/api/v1/node-handlers"}, {"GET", "/api/v1/workflows"},
		{"POST", "/api/v1/workflows"}, {"POST", "/api/v1/workflows/validate"}, {"GET", "/api/v1/workflows/x"}, {"PUT", "/api/v1/workflows/x"},
		{"POST", "/api/v1/workflows/x/publish"}, {"DELETE", "/api/v1/workflows/x"}, {"POST", "/api/v1/workflows/x/runs"},
		{"GET", "/api/v1/runs"}, {"GET", "/api/v1/runs/x"}, {"POST", "/api/v1/runs/x/cancel"}, {"GET", "/api/v1/runs/x/logs"},
		{"GET", "/api/v1/runs/x/audit"}, {"GET", "/api/v1/audit"}, {"GET", "/api/v1/approvals"}, {"POST", "/api/v1/approvals/x/decision"},
		{"GET", "/api/v1/providers"}, {"POST", "/api/v1/providers"}, {"DELETE", "/api/v1/providers/x"}, {"POST", "/api/v1/providers/x/test"},
		{"GET", "/api/v1/issues"}, {"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"PATCH", "/api/v1/users/x"},
	}
	for _, r := range routes {
		if rec := f.do(t, r[0], r[1], tok, map[string]any{}); rec.Code != 403 {
			t.Errorf("%s %s = %d, want 403", r[0], r[1], rec.Code)
		}
	}
	if rec := f.do(t, "GET", "/api/v1/me", tok, nil); rec.Code != 200 {
		t.Errorf("me = %d", rec.Code)
	}
	if rec := f.do(t, "GET", "/api/v1/does-not-exist", "", nil); rec.Code != 401 {
		t.Errorf("unauthenticated unknown route = %d, want 401", rec.Code)
	}
}

func TestSecRoleEndpointMatrix(t *testing.T) {
	f := newFixture(t)
	type c struct {
		method, path string
		allowed      map[string]bool
	}
	all := map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true, auth.RoleDeveloper: true, auth.RoleApprover: true, auth.RoleViewer: true}
	cases := []c{
		{"GET", "/api/v1/workflows", all},
		{"POST", "/api/v1/workflows", map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true, auth.RoleDeveloper: true}},
		{"POST", "/api/v1/workflows/x/publish", map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true}},
		{"POST", "/api/v1/workflows/x/runs", map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true, auth.RoleDeveloper: true}},
		{"POST", "/api/v1/approvals/x/decision", map[string]bool{auth.RoleAdmin: true, auth.RoleApprover: true}},
		{"POST", "/api/v1/providers", map[string]bool{auth.RoleAdmin: true}},
		{"GET", "/api/v1/users", map[string]bool{auth.RoleAdmin: true}},
		{"GET", "/api/v1/audit", map[string]bool{auth.RoleAdmin: true}},
		{"GET", "/api/v1/issues", map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true, auth.RoleDeveloper: true, auth.RoleApprover: true}},
	}
	for role := range all {
		tok := token(t, role)
		for _, tc := range cases {
			rec := f.do(t, tc.method, tc.path, tok, map[string]any{})
			if denied := rec.Code == 403; denied == tc.allowed[role] {
				t.Errorf("%s %s %s = %d (allowed=%v)", role, tc.method, tc.path, rec.Code, tc.allowed[role])
			}
		}
	}
}

func TestSecObjectLevelIDOR(t *testing.T) {
	f := newFixture(t)
	devA := f.userWithSession(t, "dev-a", auth.RoleDeveloper)
	devB := f.userWithSession(t, "dev-b", auth.RoleDeveloper)
	edB := f.userWithSession(t, "ed-b", auth.RoleEditor)
	admin := token(t, auth.RoleAdmin)
	rec := f.do(t, "POST", "/api/v1/workflows", devA, map[string]any{"template": "release-notes"})
	var wf model.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &wf)
	if wf.OwnerID != "dev-a" || wf.Enabled {
		t.Fatalf("new workflow should be an owned draft: %+v", wf)
	}
	if rec := f.do(t, "PUT", "/api/v1/workflows/"+wf.ID, devB, map[string]any{"name": "pwned"}); rec.Code != 403 {
		t.Fatalf("other developer edited: %d", rec.Code)
	}
	if rec := f.do(t, "DELETE", "/api/v1/workflows/"+wf.ID, devB, nil); rec.Code != 403 {
		t.Fatalf("other developer deleted: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/publish", edB, nil); rec.Code != 403 {
		t.Fatalf("editor published someone else's workflow: %d", rec.Code)
	}
	if rec := f.do(t, "PUT", "/api/v1/workflows/"+wf.ID, devA, map[string]any{"enabled": true}); rec.Code != 400 {
		t.Fatalf("enable via PUT bypassed publish: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", devA, map[string]any{"input": map[string]any{"prs": "a"}}); rec.Code != 400 {
		t.Fatalf("draft workflow ran: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/publish", admin, nil); rec.Code != 200 {
		t.Fatalf("admin publish: %d %s", rec.Code, rec.Body)
	}
	// Runs: only the initiator (or admin) may cancel.
	rec = f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", devA, map[string]any{"input": map[string]any{"prs": "a"}})
	var run model.Run
	_ = json.Unmarshal(rec.Body.Bytes(), &run)
	f.eng.Wait()
	if run.StartedBy != "user:dev-a" {
		t.Fatalf("run actor = %q", run.StartedBy)
	}
	if rec := f.do(t, "POST", "/api/v1/runs/"+run.ID+"/cancel", devB, nil); rec.Code != 403 {
		t.Fatalf("other user cancelled run: %d", rec.Code)
	}
}

func TestSecPublishValidatesStrictly(t *testing.T) {
	f := newFixture(t)
	ed := token(t, auth.RoleEditor)
	def := map[string]any{"nodes": []map[string]any{{"id": "t", "type": "trigger"}, {"id": "ai", "type": "ai_task"}}, "edges": []map[string]any{{"from": "t", "to": "ai"}}}
	rec := f.do(t, "POST", "/api/v1/workflows", ed, map[string]any{"name": "draft", "definition": def})
	if rec.Code != 201 {
		t.Fatalf("draft save: %d %s", rec.Code, rec.Body)
	}
	var wf model.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &wf)
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/publish", ed, nil); rec.Code != 422 || !strings.Contains(rec.Body.String(), "prompt") {
		t.Fatalf("publish without prompt: %d %s", rec.Code, rec.Body)
	}
	cyc := map[string]any{"nodes": []map[string]any{{"id": "a", "type": "trigger"}, {"id": "b", "type": "action"}}, "edges": []map[string]any{{"from": "a", "to": "b"}, {"from": "b", "to": "a"}}}
	if rec := f.do(t, "PUT", "/api/v1/workflows/"+wf.ID, ed, map[string]any{"definition": cyc}); rec.Code != 400 {
		t.Fatalf("cycle saved: %d", rec.Code)
	}
	unk := map[string]any{"nodes": []map[string]any{{"id": "a", "type": "shell_exec"}}}
	if rec := f.do(t, "PUT", "/api/v1/workflows/"+wf.ID, ed, map[string]any{"definition": unk}); rec.Code != 400 {
		t.Fatalf("unknown node type saved: %d", rec.Code)
	}
}

func TestSecSelfApprovalDenied(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "local", "kind": "ollama", "baseUrl": "http://localhost:11434/v1", "defaultModel": "llama3.1"})
	wf := f.createPublished(t, admin, "release-notes")
	f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", admin, map[string]any{"input": map[string]any{"prs": "a"}})
	f.eng.Wait()
	aps, _ := f.store.ListApprovals(context.Background(), model.ApprovalPending)
	if len(aps) != 1 {
		t.Fatalf("approvals = %d", len(aps))
	}
	if rec := f.do(t, "POST", "/api/v1/approvals/"+aps[0].ID+"/decision", admin, map[string]any{"decision": "approve"}); rec.Code != 403 {
		t.Fatalf("initiator approved own run: %d", rec.Code)
	}
	appr := token(t, auth.RoleApprover)
	if rec := f.do(t, "POST", "/api/v1/approvals/"+aps[0].ID+"/decision", appr, map[string]any{"decision": "approve"}); rec.Code != 200 {
		t.Fatalf("approver: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", "/api/v1/approvals/"+aps[0].ID+"/decision", appr, map[string]any{"decision": "approve"}); rec.Code != 409 {
		t.Fatalf("decision replayed: %d", rec.Code)
	}
	f.eng.Wait()
}

func TestSecUsersAPI(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	if rec := f.do(t, "POST", "/api/v1/users", admin, map[string]any{"email": "c@example.com", "name": "C", "password": "short", "roles": []string{"viewer"}}); rec.Code != 400 {
		t.Fatalf("weak password: %d", rec.Code)
	}
	if rec := f.do(t, "POST", "/api/v1/users", admin, map[string]any{"email": "c@example.com", "name": "C", "password": testPassword, "roles": []string{"superuser"}}); rec.Code != 400 {
		t.Fatalf("unknown role: %d", rec.Code)
	}
	rec := f.do(t, "POST", "/api/v1/users", admin, map[string]any{"email": "c@example.com", "name": "C", "password": testPassword, "roles": []string{"viewer"}})
	if rec.Code != 201 || strings.Contains(rec.Body.String(), "argon2") {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "PATCH", "/api/v1/users/user-admin", admin, map[string]any{"roles": []string{"viewer"}}); rec.Code != 400 {
		t.Fatalf("self-demotion allowed: %d", rec.Code)
	}
}

func TestSecWebhookHardening(t *testing.T) {
	f := newFixture(t)
	body := `{"action":"created","data":{"issue":{"id":"123","shortId":"WEB-1","title":"boom"}}}`
	hdr := func(rid string) []string {
		return []string{"Sentry-Hook-Resource", "issue", "Sentry-Hook-Signature", sign(body), "Request-ID", rid, "Sentry-Hook-Timestamp", jsonNum(time.Now().Unix())}
	}
	f.srv.WebhookSecret = ""
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, hdr("r1")...); rec.Code != 401 {
		t.Fatalf("empty secret accepted: %d", rec.Code)
	}
	f.srv.WebhookSecret = hookSecret
	a := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, "Sentry-Hook-Signature", "00")
	b := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, "Sentry-Hook-Signature", sign(body), "Sentry-Hook-Timestamp", "1")
	if a.Code != 401 || b.Code != 401 || a.Body.String() != b.Body.String() {
		t.Fatalf("401s not uniform: %s / %s", a.Body, b.Body)
	}
	// Enabled but not published: start fails, the dedup entry is forgotten
	// so Sentry's retry is accepted once the workflow is fixed.
	wf := &model.Workflow{ID: "wf-x", Name: "x", Enabled: true, Definition: model.Definition{Nodes: []model.Node{{ID: "t", Type: "trigger"}}}}
	_ = f.srv.Signer.SignWorkflow(wf)
	_ = f.store.CreateWorkflow(context.Background(), wf)
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, hdr("r2")...); rec.Code != 503 {
		t.Fatalf("unpublished start: %d", rec.Code)
	}
	if runs, _ := f.store.ListRuns(context.Background(), "wf-x", 10); len(runs) != 0 {
		t.Fatalf("gate let an unpublished graph enqueue %d runs", len(runs))
	}
	f.publishForTest(t, wf)
	_ = f.store.UpdateWorkflow(context.Background(), wf)
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, hdr("r2")...); rec.Code != 202 {
		t.Fatalf("retry after fix: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", body, hdr("bad id with spaces")...); rec.Code != 400 {
		t.Fatalf("bad request id: %d", rec.Code)
	}
	bad := `{"action":"created","data":{"issue":{"id":"../../etc","shortId":"WEB-1","title":"boom"}}}`
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", bad, "Sentry-Hook-Resource", "issue", "Sentry-Hook-Signature", sign(bad), "Sentry-Hook-Timestamp", jsonNum(time.Now().Unix())); rec.Code != 400 {
		t.Fatalf("traversal issue id: %d", rec.Code)
	}
	big := strings.Repeat("a", 2<<20)
	if rec := f.do(t, "POST", "/webhooks/sentry/wf-x", "", big, "Sentry-Hook-Signature", sign(big)); rec.Code != 413 {
		t.Fatalf("oversized body: %d", rec.Code)
	}
	f.eng.Wait()
}
