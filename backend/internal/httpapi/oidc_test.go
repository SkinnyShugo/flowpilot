package httpapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/oidc"
)

// mockIdP is a minimal OpenID provider: discovery, JWKS, authorize (auto
// consent), and a token endpoint that enforces PKCE S256 and client auth.
type mockIdP struct {
	srv  *httptest.Server
	mu   sync.Mutex
	key  *rsa.PrivateKey
	kid  string
	old  []jose.JSONWebKey // still published after rotation
	auth map[string]map[string]string
	// knobs for negative tests
	sub, email string
	verified   bool
	groups     []string
	tamper     func(c map[string]any)
	hs256      bool
	jwksHits   int
}

func newMockIdP(t *testing.T) *mockIdP {
	m := &mockIdP{auth: map[string]map[string]string{}, sub: "idp-user-1", email: "sso.user@example.com", verified: true}
	m.rotate()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": m.srv.URL, "authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint": m.srv.URL + "/token", "jwks_uri": m.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.jwksHits++
		keys := append([]jose.JSONWebKey{{Key: &m.key.PublicKey, KeyID: m.kid, Algorithm: "RS256", Use: "sig"}}, m.old...)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("client_id") != "fp-client" {
			http.Error(w, "bad request", 400)
			return
		}
		code := auth.RandomID()
		m.mu.Lock()
		m.auth[code] = map[string]string{"challenge": q.Get("code_challenge"), "nonce": q.Get("nonce"), "redirect": q.Get("redirect_uri")}
		m.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, _ := r.BasicAuth()
		m.mu.Lock()
		a := m.auth[r.Form.Get("code")]
		delete(m.auth, r.Form.Get("code"))
		m.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if a == nil || id != "fp-client" || secret != "mock-client-secret" || base64.RawURLEncoding.EncodeToString(sum[:]) != a["challenge"] ||
			r.Form.Get("redirect_uri") != a["redirect"] {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": m.idToken(t, a["nonce"])})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIdP) rotate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key != nil {
		m.old = append(m.old, jose.JSONWebKey{Key: &m.key.PublicKey, KeyID: m.kid, Algorithm: "RS256", Use: "sig"})
	}
	m.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	m.kid = fmt.Sprintf("k%d", time.Now().UnixNano())
}

func (m *mockIdP) idToken(t *testing.T, nonce string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	c := map[string]any{"iss": m.srv.URL, "sub": m.sub, "aud": "fp-client", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nonce": nonce, "email": m.email, "email_verified": m.verified, "name": "Sso User", "groups": m.groups}
	if m.tamper != nil {
		m.tamper(c)
	}
	var key jose.SigningKey
	if m.hs256 {
		key = jose.SigningKey{Algorithm: jose.HS256, Key: []byte("mock-client-secret-mock-client-secret")}
	} else {
		key = jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: m.key, KeyID: m.kid}}
	}
	sig, err := jose.NewSigner(key, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Error(err)
		return ""
	}
	s, err := jwt.Signed(sig).Claims(c).Serialize()
	if err != nil {
		t.Error(err)
		return ""
	}
	return s
}

func (f *fixture) withOIDC(t *testing.T, m *mockIdP, extra string) {
	t.Helper()
	t.Setenv("FP_TEST_OIDC_SECRET", "mock-client-secret")
	cfg := fmt.Sprintf(`[{"id":"mock","name":"Mock IdP","kind":"generic","issuer":%q,"clientId":"fp-client","clientSecretEnv":"FP_TEST_OIDC_SECRET",
		"groupsClaim":"groups","roleMapping":{"fp-editors":"workflow_editor","fp-admins":"admin"},"allowInsecureIssuer":true%s}]`, m.srv.URL, extra)
	ps, err := oidc.Parse(cfg, "http://app.test", false)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.OIDC, f.srv.PublicURL = ps, "http://app.test"
	f.h = f.srv.Handler()
}

// ssoLogin drives start -> IdP authorize -> callback and returns the final
// callback response. mutate may change the callback query (attacks).
func (f *fixture) ssoLogin(t *testing.T, m *mockIdP, mutate func(q url.Values, c *http.Cookie) *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	rec := f.do(t, "GET", "/api/v1/auth/oidc/mock/start", "", nil)
	if rec.Code != 302 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	flow := cookie(rec, oidcCookie)
	if flow == nil || !flow.HttpOnly || !flow.Secure || flow.SameSite != http.SameSiteLaxMode {
		t.Fatalf("flow cookie: %+v", flow)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if !strings.HasPrefix(loc.String(), m.srv.URL+"/authorize") {
		t.Fatalf("not sent to IdP: %s", loc)
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(loc.String())
	if err != nil || resp.StatusCode != 302 {
		t.Fatalf("authorize: %v %v", err, resp)
	}
	resp.Body.Close()
	cb, _ := url.Parse(resp.Header.Get("Location"))
	q := cb.Query()
	if mutate != nil {
		flow = mutate(q, flow)
	}
	req := httptest.NewRequest("GET", cb.Path+"?"+q.Encode(), nil)
	if flow != nil {
		req.AddCookie(&http.Cookie{Name: flow.Name, Value: flow.Value})
	}
	out := httptest.NewRecorder()
	f.h.ServeHTTP(out, req)
	return out
}

func TestSecOIDCLoginProvisionsViewerAndMapsGroups(t *testing.T) {
	f := newFixture(t)
	m := newMockIdP(t)
	m.groups = []string{"fp-editors", "/unmapped"}
	f.withOIDC(t, m, "")
	rec := f.ssoLogin(t, m, nil)
	if rec.Code != 303 || rec.Header().Get("Location") != "http://app.test/" || cookie(rec, refreshCookie) == nil {
		t.Fatalf("sso login: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	u, err := f.store.GetUserByEmail(t.Context(), "sso.user@example.com")
	if err != nil || strings.Join(u.Roles, ",") != "viewer,workflow_editor" || u.PasswordHash != "" || !u.Federated {
		t.Fatalf("JIT user: %+v %v", u, err)
	}
	// Second login: same (issuer, sub) -> same user, no duplicate.
	if rec := f.ssoLogin(t, m, nil); rec.Code != 303 || cookie(rec, refreshCookie) == nil {
		t.Fatalf("second login: %d", rec.Code)
	}
	if us, _ := f.store.ListUsers(t.Context()); len(us) != 1 {
		t.Fatalf("duplicate users: %d", len(us))
	}
	// Providers endpoint is public and lists the button.
	if rec := f.do(t, "GET", "/api/v1/auth/providers", "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"id":"mock"`) {
		t.Fatalf("providers: %d %s", rec.Code, rec.Body)
	}
}

func TestSecOIDCRejectsForgedOrMismatchedResponses(t *testing.T) {
	f := newFixture(t)
	m := newMockIdP(t)
	f.withOIDC(t, m, "")
	expectFail := func(name, want string, rec *httptest.ResponseRecorder) {
		t.Helper()
		loc := rec.Header().Get("Location")
		if rec.Code != 303 || !strings.Contains(loc, "sso_error="+want) || cookie(rec, refreshCookie) != nil {
			t.Errorf("%s: %d %s", name, rec.Code, loc)
		}
	}
	expectFail("state mismatch", "expired", f.ssoLogin(t, m, func(q url.Values, c *http.Cookie) *http.Cookie { q.Set("state", "attacker"); return c }))
	expectFail("no flow cookie (login CSRF)", "expired", f.ssoLogin(t, m, func(q url.Values, c *http.Cookie) *http.Cookie { return nil }))
	expectFail("forged flow cookie", "expired", f.ssoLogin(t, m, func(q url.Values, c *http.Cookie) *http.Cookie {
		c.Value = c.Value[:len(c.Value)-4] + "AAAA"
		return c
	}))
	expectFail("code replay / bad code", "invalid", f.ssoLogin(t, m, func(q url.Values, c *http.Cookie) *http.Cookie { q.Set("code", "bogus"); return c }))
	for name, tamper := range map[string]func(map[string]any){
		"wrong nonce":    func(c map[string]any) { c["nonce"] = "other" },
		"wrong audience": func(c map[string]any) { c["aud"] = "someone-else" },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example.com" },
		"expired":        func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() },
	} {
		m.tamper = tamper
		expectFail(name, "invalid", f.ssoLogin(t, m, nil))
	}
	m.tamper = nil
	m.hs256 = true // alg confusion: HMAC with a guessable key
	expectFail("HS256 token", "invalid", f.ssoLogin(t, m, nil))
	m.hs256 = false
	expectFail("IdP error", "denied", f.ssoLogin(t, m, func(q url.Values, c *http.Cookie) *http.Cookie { q.Set("error", "access_denied"); return c }))
	audit, _ := f.store.ListAudit(t.Context(), "", 200)
	n := 0
	for _, a := range audit {
		if a.Action == "auth.oidc.failed" {
			n++
		}
	}
	if n < 10 {
		t.Fatalf("failures not audited: %d", n)
	}
}

func TestOIDCJWKSRotation(t *testing.T) {
	f := newFixture(t)
	m := newMockIdP(t)
	f.withOIDC(t, m, "")
	if rec := f.ssoLogin(t, m, nil); cookie(rec, refreshCookie) == nil {
		t.Fatal("first login")
	}
	hits := m.jwksHits
	m.rotate() // new kid: verifier must refetch the JWKS once
	if rec := f.ssoLogin(t, m, nil); cookie(rec, refreshCookie) == nil {
		t.Fatalf("login after IdP key rotation: %s", rec.Header().Get("Location"))
	}
	if m.jwksHits != hits+1 {
		t.Fatalf("JWKS refetches: %d -> %d", hits, m.jwksHits)
	}
}

func TestSecOIDCAccountLinkingAndDomains(t *testing.T) {
	f := newFixture(t)
	m := newMockIdP(t)
	local := f.createLoginUser(t, "sso.user@example.com", auth.RoleAdmin)
	f.withOIDC(t, m, "")
	// An IdP account with the same email must NOT take over the local admin.
	if rec := f.ssoLogin(t, m, nil); !strings.Contains(rec.Header().Get("Location"), "sso_error=link_required") {
		t.Fatalf("email takeover: %s", rec.Header().Get("Location"))
	}
	f.withOIDC(t, m, `,"linkByEmail":true`)
	m.verified = false
	if rec := f.ssoLogin(t, m, nil); cookie(rec, refreshCookie) != nil {
		t.Fatal("linked on an unverified email")
	}
	m.verified = true
	if rec := f.ssoLogin(t, m, nil); cookie(rec, refreshCookie) == nil {
		t.Fatalf("verified link: %s", rec.Header().Get("Location"))
	}
	if uid, _ := f.store.GetIdentity(t.Context(), m.srv.URL, m.sub); uid != local.ID {
		t.Fatal("identity not linked to the local user")
	}
	f.withOIDC(t, m, `,"allowedDomains":["corp.example"]`)
	m.sub, m.email = "other-sub", "x@example.com"
	if rec := f.ssoLogin(t, m, nil); !strings.Contains(rec.Header().Get("Location"), "sso_error=forbidden") {
		t.Fatalf("domain allow-list: %s", rec.Header().Get("Location"))
	}
}

func TestSecOIDCUserWithMFAGetsChallenge(t *testing.T) {
	f := newFixture(t)
	m := newMockIdP(t)
	f.withOIDC(t, m, "")
	f.ssoLogin(t, m, nil)
	u, _ := f.store.GetUserByEmail(t.Context(), m.email)
	sec, _ := auth.NewTOTPSecret()
	env, _ := f.srv.Keyring.Encrypt(sec, "mfa:"+u.ID)
	u.MFAEnabled, u.MFASecret = true, env
	_ = f.store.UpdateUserMFA(t.Context(), u)
	rec := f.ssoLogin(t, m, nil)
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://app.test/login#mfa=") || cookie(rec, refreshCookie) != nil {
		t.Fatalf("SSO bypassed MFA: %s", loc)
	}
	tok, _ := url.QueryUnescape(strings.TrimPrefix(loc, "http://app.test/login#mfa="))
	code := auth.HOTP(sec, uint64(auth.TOTPStep(time.Now())), auth.TOTPDigits)
	rec = f.do(t, "POST", "/api/v1/auth/mfa", "", map[string]any{"mfaToken": tok, "code": code})
	if rec.Code != 200 {
		t.Fatalf("mfa after sso: %d %s", rec.Code, rec.Body)
	}
	var sess struct{ AccessToken string }
	_ = json.Unmarshal(rec.Body.Bytes(), &sess)
	// SSO-only user: step-up needs the second factor (there is no password).
	if rec := f.do(t, "POST", "/api/v1/auth/reauth", sess.AccessToken, map[string]any{}); rec.Code != 401 || !strings.Contains(rec.Body.String(), "mfa_required") {
		t.Fatalf("sso step-up without code: %d %s", rec.Code, rec.Body)
	}
	next := auth.HOTP(sec, uint64(auth.TOTPStep(time.Now())+1), auth.TOTPDigits)
	if rec := f.do(t, "POST", "/api/v1/auth/reauth", sess.AccessToken, map[string]any{"code": next}); rec.Code != 200 {
		t.Fatalf("sso step-up with TOTP: %d %s", rec.Code, rec.Body)
	}
}

func TestOIDCConfigValidation(t *testing.T) {
	for name, cfg := range map[string]string{
		"http issuer":              `[{"id":"a","issuer":"http://idp.example.com","clientId":"c"}]`,
		"bad id":                   `[{"id":"A B","issuer":"https://idp.example.com","clientId":"c"}]`,
		"no client":                `[{"id":"a","issuer":"https://idp.example.com"}]`,
		"entra no tenant":          `[{"id":"a","kind":"entra","clientId":"c"}]`,
		"mapping, no groups claim": `[{"id":"a","kind":"generic","issuer":"https://idp.example.com","clientId":"c","roleMapping":{"g":"admin"}}]`,
		"dup id":                   `[{"id":"a","issuer":"https://i.example.com","clientId":"c"},{"id":"a","issuer":"https://i.example.com","clientId":"c"}]`,
	} {
		if _, err := oidc.Parse(cfg, "https://app.example.com", true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ps, err := oidc.Parse(`[{"id":"g","kind":"google","clientId":"c"},{"id":"e","kind":"entra","tenant":"tid","clientId":"c"}]`, "https://app.example.com", true)
	if err != nil || ps[0].Cfg.Issuer != "https://accounts.google.com" || ps[1].Cfg.Issuer != "https://login.microsoftonline.com/tid/v2.0" ||
		ps[0].RedirectURL() != "https://app.example.com/api/v1/auth/oidc/g/callback" || ps[0].Cfg.DefaultRole != "viewer" ||
		ps[1].Cfg.GroupsClaim != "groups" || ps[0].Cfg.GroupsClaim != "" {
		t.Fatalf("presets: %v", err)
	}
	if _, err := oidc.Parse(`[{"id":"a","issuer":"https://i.example.com","clientId":"c"}]`, "http://app.example.com", true); err == nil {
		t.Fatal("http public URL accepted in production")
	}
}
