package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// sessionAt mints a session for an existing user whose last password proof
// was at authTime.
func (f *fixture) sessionAt(t *testing.T, userID string, authTime time.Time) string {
	t.Helper()
	fam := auth.RandomID()
	_, h := auth.NewOpaqueToken()
	if err := f.store.CreateRefreshToken(context.Background(), &model.RefreshToken{ID: auth.RandomID(), UserID: userID, FamilyID: fam, TokenHash: h,
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), AuthTime: authTime}); err != nil {
		t.Fatal(err)
	}
	tok, err := f.srv.Verifier.IssueAt(userID, fam, authTime, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// gateRun publishes trigger -> approval(cfg), starts it as admin and returns the pending approval.
func (f *fixture) gateRun(t *testing.T, admin string, cfg map[string]any) *model.Approval {
	t.Helper()
	cfg["title"] = "Gate"
	def := map[string]any{"nodes": []any{
		map[string]any{"id": "t", "type": "trigger", "name": "T", "position": map[string]any{"x": 0, "y": 0}},
		map[string]any{"id": "g", "type": "approval", "name": "Gate", "position": map[string]any{"x": 1, "y": 0}, "config": cfg},
	}, "edges": []any{map[string]any{"from": "t", "to": "g"}}}
	rec := f.do(t, "POST", "/api/v1/workflows", admin, map[string]any{"name": "gate", "definition": def})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var wf model.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &wf)
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/publish", admin, nil); rec.Code != 200 {
		t.Fatalf("publish: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", "/api/v1/workflows/"+wf.ID+"/runs", admin, map[string]any{"input": map[string]any{}}); rec.Code != 201 && rec.Code != 202 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	f.eng.Wait()
	aps, _ := f.store.ListApprovals(context.Background(), model.ApprovalPending)
	if len(aps) != 1 {
		t.Fatalf("approvals = %d", len(aps))
	}
	return &aps[0]
}

func decide(f *fixture, t *testing.T, id, tok string, body map[string]any) (int, string) {
	rec := f.do(t, "POST", "/api/v1/approvals/"+id+"/decision", tok, body)
	return rec.Code, rec.Body.String()
}

// SB item 9 + approvals: reviewers are never widened beyond min_role.
func TestSecApprovalMinRoleIsEnforced(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	ap := f.gateRun(t, admin, map[string]any{"minRole": "admin"})
	if code, body := decide(f, t, ap.ID, token(t, auth.RoleApprover), map[string]any{"decision": "approve"}); code != 403 || !strings.Contains(body, "admin") {
		t.Fatalf("approver below min_role decided: %d %s", code, body)
	}
	admin2 := f.userWithSession(t, "admin-two", auth.RoleAdmin)
	if code, body := decide(f, t, ap.ID, admin2, map[string]any{"decision": "approve"}); code != 200 {
		t.Fatalf("admin: %d %s", code, body)
	}
	f.eng.Wait()
}

// Production approvals need a fresh password proof; /auth/reauth provides it.
func TestSecProductionApprovalNeedsFreshSession(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	ap := f.gateRun(t, admin, map[string]any{"kind": "production"})
	u := f.createLoginUser(t, "rel@example.com", auth.RoleApprover)
	stale := f.sessionAt(t, u.ID, time.Now().Add(-2*time.Hour))
	if code, body := decide(f, t, ap.ID, stale, map[string]any{"decision": "approve"}); code != 401 || !strings.Contains(body, "reauth_required") {
		t.Fatalf("stale session approved production: %d %s", code, body)
	}
	if rec := f.do(t, "POST", "/api/v1/auth/reauth", stale, map[string]any{"password": "wrong password!!"}); rec.Code != 401 {
		t.Fatalf("reauth wrong password: %d", rec.Code)
	}
	rec := f.do(t, "POST", "/api/v1/auth/reauth", stale, map[string]any{"password": testPassword})
	if rec.Code != 200 {
		t.Fatalf("reauth: %d %s", rec.Code, rec.Body)
	}
	var out struct{ AccessToken string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	// Freshness is read from the server-side session, so even the OLD access
	// token is now fresh, and a forged auth_time claim could not help.
	if code, body := decide(f, t, ap.ID, out.AccessToken, map[string]any{"decision": "approve"}); code != 200 {
		t.Fatalf("fresh approve: %d %s", code, body)
	}
	f.eng.Wait()
	// A forged auth_time claim on a stale session does not make it fresh.
	ap2 := f.gateRun(t, admin, map[string]any{"kind": "production"})
	u2 := f.createLoginUser(t, "rel2@example.com", auth.RoleApprover)
	old := f.sessionAt(t, u2.ID, time.Now().Add(-3*time.Hour))
	claims, _ := f.srv.Verifier.Verify(old)
	forged, _ := f.srv.Verifier.IssueAt(u2.ID, claims.Sid, time.Now(), time.Hour)
	if code, _ := decide(f, t, ap2.ID, forged, map[string]any{"decision": "approve"}); code != 401 {
		t.Fatalf("claim-only auth_time accepted: %d", code)
	}
}

type fakeFacts struct {
	f   *gitops.PRFacts
	err error
}

func (x fakeFacts) PRFacts(context.Context, string, int) (*gitops.PRFacts, error) { return x.f, x.err }

// SB item 4: SoD and SHA binding use the PR author/committers and the LIVE
// head SHA from the VCS; without a VCS the decision fails closed.
func TestSecPRBoundApprovalUsesLiveVCSFacts(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	ap := f.gateRun(t, admin, map[string]any{"kind": "staging"})
	// Bind the gate to PR o/r#7 the way a sentry.pr stage would (and re-seal,
	// as the engine does when it creates the gate).
	f.store.TamperApproval(ap.ID, func(a *model.Approval) {
		a.Context["repo"], a.Context["prNumber"], a.Context["commitSha"] = "o/r", float64(7), "abc123"
		f.eng.SealForTest(a)
	})
	appr := token(t, auth.RoleApprover) // user-approver@example.com
	body := map[string]any{"decision": "approve", "commitSha": "abc123"}
	if code, _ := decide(f, t, ap.ID, appr, body); code != 503 {
		t.Fatalf("no VCS must fail closed: %d", code)
	}
	f.srv.VCSFacts = fakeFacts{f: &gitops.PRFacts{HeadSHA: "abc123", Emails: []string{"user-approver@example.com"}}}
	if code, _ := decide(f, t, ap.ID, appr, body); code != 403 {
		t.Fatalf("committer approved own PR: %d", code)
	}
	f.srv.VCSFacts = fakeFacts{f: &gitops.PRFacts{HeadSHA: "fff999", Emails: []string{"bot@example.com"}}}
	if code, _ := decide(f, t, ap.ID, appr, body); code != 409 {
		t.Fatalf("approved a moved head: %d", code)
	}
	f.srv.VCSFacts = fakeFacts{f: &gitops.PRFacts{HeadSHA: "abc123", Emails: []string{"bot@example.com"}}}
	if code, b := decide(f, t, ap.ID, appr, body); code != 200 {
		t.Fatalf("legit approve: %d %s", code, b)
	}
	f.eng.Wait()
}

// The approval policy is read from the signed workflow, not the approval row.
func TestSecApprovalPolicyNotTakenFromRow(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	ap := f.gateRun(t, admin, map[string]any{"minRole": "admin"})
	f.store.TamperApproval(ap.ID, func(a *model.Approval) { a.Context["minRole"] = "viewer" }) // DB edit
	if code, _ := decide(f, t, ap.ID, token(t, auth.RoleApprover), map[string]any{"decision": "approve"}); code != 403 {
		t.Fatalf("row edit widened reviewers: %d", code)
	}
}

// SB item 9: tenant claim is enforced; auth_time survives refresh unchanged.
func TestSecTenantClaimAndAuthTimeAcrossRefresh(t *testing.T) {
	f := newFixture(t)
	f.srv.Verifier.Tenant = "t1"
	u := f.createLoginUser(t, "ten@example.com", auth.RoleViewer)
	other := &auth.Verifier{Secret: f.srv.Verifier.Secret, Issuer: "flowpilot", Audience: "flowpilot-api", Tenant: "t2"}
	tok := f.sessionAt(t, u.ID, time.Now())
	claims, _ := f.srv.Verifier.Verify(tok)
	cross, _ := other.Issue(u.ID, claims.Sid, time.Hour)
	if rec := f.do(t, "GET", "/api/v1/me", cross, nil); rec.Code != 401 {
		t.Fatalf("cross-tenant token accepted: %d", rec.Code)
	}
	if rec := f.do(t, "GET", "/api/v1/me", tok, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"tenant":"t1"`) {
		t.Fatalf("own tenant: %d %s", rec.Code, rec.Body)
	}
	rec := f.login(t, "ten@example.com", testPassword)
	if rec.Code != 200 {
		t.Fatalf("login %d", rec.Code)
	}
	rc, cc := cookie(rec, refreshCookie), cookie(rec, csrfCookie)
	var s1 sessionResp
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)
	old := time.Now().Add(-90 * time.Minute).UTC().Truncate(time.Second)
	c1, err := f.srv.Verifier.Verify(s1.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.TouchFamilyAuthTime(context.Background(), c1.Sid, old); err != nil {
		t.Fatal(err)
	}
	r2 := f.refreshWith(t, rc.Value, cc.Value)
	if r2.Code != 200 {
		t.Fatalf("refresh %d", r2.Code)
	}
	var s2 sessionResp
	_ = json.Unmarshal(r2.Body.Bytes(), &s2)
	me := f.do(t, "GET", "/api/v1/me", s2.AccessToken, nil)
	var p auth.Principal
	_ = json.Unmarshal(me.Body.Bytes(), &p)
	if !p.AuthTime.Equal(old) {
		t.Fatalf("refresh changed auth_time: %v want %v", p.AuthTime, old)
	}
}
