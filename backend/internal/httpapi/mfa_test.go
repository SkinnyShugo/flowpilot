package httpapi

import (
	"encoding/base32"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
)

func totpNow(t *testing.T, secretB32 string, offset int64) string {
	t.Helper()
	sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	if err != nil {
		t.Fatal(err)
	}
	return auth.HOTP(sec, uint64(auth.TOTPStep(time.Now())+offset), auth.TOTPDigits)
}

// enrollMFA runs enroll + activate for the session tok and returns the
// base32 secret and recovery codes.
func (f *fixture) enrollMFA(t *testing.T, tok string) (string, []string) {
	t.Helper()
	rec := f.do(t, "POST", "/api/v1/auth/mfa/enroll", tok, map[string]any{})
	if rec.Code != 200 {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var en struct{ Secret, OtpauthURI string }
	_ = json.Unmarshal(rec.Body.Bytes(), &en)
	if !strings.HasPrefix(en.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("uri: %s", en.OtpauthURI)
	}
	if rec := f.do(t, "POST", "/api/v1/auth/mfa/activate", tok, map[string]any{"code": "000000"}); rec.Code != 401 {
		t.Fatalf("wrong activation code accepted: %d", rec.Code)
	}
	rec = f.do(t, "POST", "/api/v1/auth/mfa/activate", tok, map[string]any{"code": totpNow(t, en.Secret, -1)})
	if rec.Code != 200 {
		t.Fatalf("activate: %d %s", rec.Code, rec.Body)
	}
	var act struct{ RecoveryCodes []string }
	_ = json.Unmarshal(rec.Body.Bytes(), &act)
	if len(act.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes: %v", act.RecoveryCodes)
	}
	return en.Secret, act.RecoveryCodes
}

func loginJSON(t *testing.T, f *fixture, email string) map[string]any {
	rec := f.login(t, email, testPassword)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return m
}

func TestSecMFAEnrollLoginReplayAndRecovery(t *testing.T) {
	f := newFixture(t)
	u := f.createLoginUser(t, "mfa@example.com", auth.RoleEditor)
	first := loginJSON(t, f, u.Email)
	secret, codes := f.enrollMFA(t, first["accessToken"].(string))

	// Secrets at rest are envelopes bound to the user, recovery codes hashed.
	stored, _ := f.store.GetUser(t.Context(), u.ID)
	if !strings.HasPrefix(stored.MFASecret, "fpenc:v1:") || stored.MFAPending != "" || len(stored.MFARecovery) != 10 ||
		strings.Contains(strings.Join(stored.MFARecovery, ","), strings.ReplaceAll(codes[0], "-", "")) {
		t.Fatal("MFA secrets not protected at rest")
	}

	// Password alone no longer yields a session.
	ch := loginJSON(t, f, u.Email)
	if ch["mfaRequired"] != true || ch["accessToken"] != nil {
		t.Fatalf("password-only login got a session: %v", ch)
	}
	tok := ch["mfaToken"].(string)
	// The code used for activation (step-1) is already consumed: replay fails.
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": tok, "code": totpNow(t, secret, -1)}); rec.Code != 401 {
		t.Fatalf("replayed TOTP accepted: %d", rec.Code)
	}
	rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": tok, "code": totpNow(t, secret, 0)})
	if rec.Code != 200 || cookie(rec, refreshCookie) == nil {
		t.Fatalf("mfa login: %d %s", rec.Code, rec.Body)
	}
	// The challenge token is single-use.
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": tok, "code": totpNow(t, secret, 1)}); rec.Code != 401 {
		t.Fatalf("challenge token reused: %d", rec.Code)
	}
	// A tampered challenge token is refused.
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": tok + "x", "code": "123456"}); rec.Code != 401 {
		t.Fatalf("tampered token: %d", rec.Code)
	}
	// Recovery code: works once.
	ch = loginJSON(t, f, u.Email)
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "recoveryCode": strings.ToLower(codes[3])}); rec.Code != 200 {
		t.Fatalf("recovery code: %d %s", rec.Code, rec.Body)
	}
	ch = loginJSON(t, f, u.Email)
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "recoveryCode": codes[3]}); rec.Code != 401 {
		t.Fatalf("recovery code reused: %d", rec.Code)
	}
	// Regression (found by the live E2E): after a failed attempt, a successful
	// recovery-code login reset the counter by writing the stale user back,
	// which restored the consumed code. It must stay consumed.
	ch = loginJSON(t, f, u.Email)
	f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "code": "000000"})
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "recoveryCode": codes[5]}); rec.Code != 200 {
		t.Fatalf("recovery code after a failure: %d %s", rec.Code, rec.Body)
	}
	if st, _ := f.store.GetUser(t.Context(), u.ID); len(st.MFARecovery) != 8 || st.MFAFailed != 0 {
		t.Fatalf("recovery codes left=%d failed=%d, want 8/0", len(st.MFARecovery), st.MFAFailed)
	}
	ch = loginJSON(t, f, u.Email)
	if rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "recoveryCode": codes[5]}); rec.Code != 401 {
		t.Fatalf("recovery code restored and reused: %d", rec.Code)
	}
	audit, _ := f.store.ListAudit(t.Context(), "", 200)
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	for _, want := range []string{"auth.mfa.enroll_started", "auth.mfa.enabled", "auth.mfa.challenge", "auth.mfa.verified", "auth.mfa.failed"} {
		if !seen[want] {
			t.Errorf("missing audit %s", want)
		}
	}
}

func TestSecMFALockout(t *testing.T) {
	f := newFixture(t)
	u := f.createLoginUser(t, "lock@example.com", auth.RoleEditor)
	secret, _ := f.enrollMFA(t, loginJSON(t, f, u.Email)["accessToken"].(string))
	ch := loginJSON(t, f, u.Email)
	for i := 0; i < mfaMaxFailures; i++ {
		f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "code": "000000"})
	}
	rec := f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "code": totpNow(t, secret, 0)})
	if rec.Code != 429 {
		t.Fatalf("correct code accepted while locked: %d", rec.Code)
	}
}

// Parallel guesses must not lose counter updates (lost-update => unlimited tries).
func TestSecMFALockoutParallel(t *testing.T) {
	f := newFixture(t)
	u := f.createLoginUser(t, "plock@example.com", auth.RoleEditor)
	f.enrollMFA(t, loginJSON(t, f, u.Email)["accessToken"].(string))
	ch := loginJSON(t, f, u.Email)
	var wg sync.WaitGroup
	for i := 0; i < mfaMaxFailures; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": ch["mfaToken"], "code": "000000"})
		}()
	}
	wg.Wait()
	st, _ := f.store.GetUser(t.Context(), u.ID)
	if st.MFALockedUntil == nil || !time.Now().Before(*st.MFALockedUntil) {
		t.Fatalf("%d parallel failures did not lock the factor (failed=%d)", mfaMaxFailures, st.MFAFailed)
	}
}

// Admins (default policy) get no permissions until they enroll.
func TestSecMFARequiredForAdmins(t *testing.T) {
	f := newFixture(t)
	f.srv.MFARequiredRoles = nil // default: admin
	u := f.createLoginUser(t, "boss@example.com", auth.RoleAdmin)
	tok := loginJSON(t, f, u.Email)["accessToken"].(string)
	if rec := f.do(t, "GET", "/api/v1/users", tok, nil); rec.Code != 403 {
		t.Fatalf("admin without MFA used admin API: %d", rec.Code)
	}
	rec := f.do(t, "GET", "/api/v1/me", tok, nil)
	if !strings.Contains(rec.Body.String(), `"mfaSetupRequired":true`) {
		t.Fatalf("me: %s", rec.Body)
	}
	f.enrollMFA(t, tok)
	if rec := f.do(t, "GET", "/api/v1/users", tok, nil); rec.Code != 200 {
		t.Fatalf("admin after enrollment: %d", rec.Code)
	}
	// Required MFA cannot be self-disabled; another admin can reset it.
	if rec := f.do(t, "POST", "/api/v1/auth/mfa/disable", tok, map[string]any{"code": "123456"}); rec.Code != 403 {
		t.Fatalf("required MFA self-disabled: %d", rec.Code)
	}
	if rec := f.do(t, "PATCH", "/api/v1/users/"+u.ID, tok, map[string]any{"resetMfa": true}); rec.Code != 400 {
		t.Fatalf("self reset: %d", rec.Code)
	}
}

// Production approvals require MFA by default, and step-up then needs a code.
func TestSecProductionApprovalRequiresMFA(t *testing.T) {
	f := newFixture(t)
	f.srv.AllowProdApprovalWithoutMFA = false
	admin := token(t, auth.RoleAdmin)
	ap := f.gateRun(t, admin, map[string]any{"kind": "production"})
	u := f.createLoginUser(t, "prod@example.com", auth.RoleApprover)
	tok := loginJSON(t, f, u.Email)["accessToken"].(string)
	if code, body := decide(f, t, ap.ID, tok, map[string]any{"decision": "approve"}); code != 403 || !strings.Contains(body, "multi-factor") {
		t.Fatalf("approved production without MFA: %d %s", code, body)
	}
	secret, _ := f.enrollMFA(t, tok)
	stale := f.sessionAt(t, u.ID, time.Now().Add(-2*time.Hour))
	if rec := f.do(t, "POST", "/api/v1/auth/reauth", stale, map[string]any{"password": testPassword}); rec.Code != 401 || !strings.Contains(rec.Body.String(), "mfa_required") {
		t.Fatalf("password-only step-up for an MFA user: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", "/api/v1/auth/reauth", stale, map[string]any{"password": testPassword, "code": totpNow(t, secret, 0)}); rec.Code != 200 {
		t.Fatalf("step-up with TOTP: %d %s", rec.Code, rec.Body)
	}
	if code, body := decide(f, t, ap.ID, stale, map[string]any{"decision": "approve"}); code != 200 {
		t.Fatalf("approve after MFA step-up: %d %s", code, body)
	}
	f.eng.Wait()
}

func TestSecPasswordLoginCanBeDisabled(t *testing.T) {
	f := newFixture(t)
	f.srv.DisablePasswordLogin = true
	u := f.createLoginUser(t, "sso@example.com", auth.RoleEditor)
	if rec := f.login(t, u.Email, testPassword); rec.Code != 403 {
		t.Fatalf("password login while disabled: %d", rec.Code)
	}
}
