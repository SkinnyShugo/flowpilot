package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// Cookie names. The refresh cookie is HttpOnly + Secure + SameSite=Strict and
// scoped to /api/v1/auth, so it is only sent to refresh/logout. The CSRF
// cookie is readable by the SPA (needed after a reload) and its value is
// HMAC(jwtSecret, "csrf:"+session) - a signed double-submit token bound to
// the login session, verified on every cookie-authenticated request.
const (
	refreshCookie = "fp_refresh"
	csrfCookie    = "fp_csrf"
	csrfHeader    = "X-CSRF-Token"
	authPath      = "/api/v1/auth"
)

// Login lockout policy.
const (
	maxFailedLogins = 5
	lockoutDuration = 15 * time.Minute
)

func (s *Server) accessTTL() time.Duration {
	if s.AccessTTL > 0 {
		return s.AccessTTL
	}
	return 10 * time.Minute
}

func (s *Server) refreshTTL() time.Duration {
	if s.RefreshTTL > 0 {
		return s.RefreshTTL
	}
	return 7 * 24 * time.Hour
}

func (s *Server) csrfFor(session string) string {
	m := hmac.New(sha256.New, s.Verifier.Secret)
	m.Write([]byte("csrf:" + session))
	return hex.EncodeToString(m.Sum(nil))
}

// ResolvePrincipal loads the caller's current state from the store. It is
// the auth.Resolver used by the middleware: a disabled user, a revoked
// session or a removed role takes effect on the next request.
func (s *Server) ResolvePrincipal(ctx context.Context, c *auth.Claims) (*auth.Principal, error) {
	u, err := s.Store.GetUser(ctx, c.Sub)
	if err != nil || u.Disabled {
		return nil, auth.ErrToken
	}
	authTime, err := s.Store.FamilyAuthTime(ctx, c.Sid) // also proves the session is active
	if err != nil {
		return nil, auth.ErrToken
	}
	perms, err := s.Store.UserPermissions(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	setup := !u.MFAEnabled && s.mfaRequiredFor(u.Roles)
	if setup {
		perms = []string{} // deny everything until MFA is enrolled
	}
	return &auth.Principal{Subject: u.ID, Name: u.Name, Email: u.Email, Roles: u.Roles, Permissions: perms, SessionID: c.Sid,
		Tenant: c.Tid, AuthTime: authTime, MFAEnabled: u.MFAEnabled, MFASetupRequired: setup, HasPassword: u.PasswordHash != ""}, nil
}

// LoginLimiter throttles login attempts per client IP (in addition to the
// per-account lockout). Fixed window; in-memory per API instance.
type LoginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

// NewLoginLimiter allows max attempts per window per key.
func NewLoginLimiter(max int, window time.Duration) *LoginLimiter {
	return &LoginLimiter{max: max, window: window, hits: map[string][]time.Time{}}
}

// Allow records an attempt and reports whether it is within the limit.
func (l *LoginLimiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cut := now.Add(-l.window)
	h := slices.DeleteFunc(l.hits[key], func(t time.Time) bool { return t.Before(cut) })
	if len(h) >= l.max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	if len(l.hits) > 100000 { // bound memory under a spray
		clear(l.hits)
	}
	return true
}

func (s *Server) authAudit(r *http.Request, action, actor string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	details["ip"] = clientIP(r)
	_ = s.Store.AppendAudit(r.Context(), &model.AuditEntry{Time: time.Now().UTC(), ActorKind: model.ActorHuman, ActorID: actor,
		Action: action, Resource: "auth", Details: details})
}

type sessionResp struct {
	AccessToken string          `json:"accessToken"`
	ExpiresIn   int             `json:"expiresIn"`
	CSRFToken   string          `json:"csrfToken"`
	User        *auth.Principal `json:"user"`
}

// issueSession creates a refresh token in family (new family when empty),
// sets cookies and returns the access token.
// authTime is carried over on refresh; zero (new login) means "now".
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, u *model.User, family string, authTime time.Time) (*sessionResp, *model.RefreshToken, error) {
	if family == "" {
		family = uuid.NewString()
	}
	raw, hash := auth.NewOpaqueToken()
	now := time.Now().UTC()
	if authTime.IsZero() {
		authTime = now
	}
	rt := &model.RefreshToken{ID: uuid.NewString(), UserID: u.ID, FamilyID: family, TokenHash: hash, ExpiresAt: now.Add(s.refreshTTL()), CreatedAt: now, AuthTime: authTime}
	at, err := s.Verifier.IssueAt(u.ID, family, authTime, s.accessTTL())
	if err != nil {
		return nil, nil, err
	}
	perms, err := s.Store.UserPermissions(r.Context(), u.ID)
	if err != nil {
		return nil, nil, err
	}
	setup := !u.MFAEnabled && s.mfaRequiredFor(u.Roles)
	if setup {
		perms = []string{} // same rule as ResolvePrincipal
	}
	csrf := s.csrfFor(family)
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: raw, Path: authPath, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.refreshTTL().Seconds())})
	// #nosec G124 -- the CSRF token must be readable by the SPA (double-submit); it is not a credential.
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: csrf, Path: "/", HttpOnly: false, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.refreshTTL().Seconds())})
	return &sessionResp{AccessToken: at, ExpiresIn: int(s.accessTTL().Seconds()), CSRFToken: csrf,
		User: &auth.Principal{Subject: u.ID, Name: u.Name, Email: u.Email, Roles: u.Roles, Permissions: perms, SessionID: family,
			MFAEnabled: u.MFAEnabled, MFASetupRequired: setup, HasPassword: u.PasswordHash != ""}}, rt, nil
}

func clearAuthCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "", Path: authPath, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	// #nosec G124 -- deletion of the JS-readable CSRF cookie
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: "", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.LoginLimit.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || len(req.Email) > 254 || len(req.Password) > 256 {
		errJSON(w, 400, "invalid request")
		return
	}
	if s.DisablePasswordLogin {
		errJSON(w, 403, "password login is disabled; use single sign-on")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	const generic = "invalid email or password"
	u, err := s.Store.GetUserByEmail(r.Context(), email)
	if err != nil {
		auth.BurnPasswordCheck(req.Password) // equalize timing for unknown users
		s.authAudit(r, "auth.login.failed", "anonymous", map[string]any{"reason": "unknown_user"})
		errJSON(w, 401, generic)
		return
	}
	now := time.Now().UTC()
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		auth.BurnPasswordCheck(req.Password)
		s.authAudit(r, "auth.login.locked", "user:"+u.ID, nil)
		errJSON(w, 401, generic) // same message: don't reveal lock state to guessers
		return
	}
	ok, _ := auth.VerifyPassword(req.Password, u.PasswordHash)
	if !ok || u.Disabled {
		u.FailedLogins++
		details := map[string]any{"reason": "bad_password", "failures": u.FailedLogins}
		if u.Disabled {
			details["reason"] = "disabled"
		}
		if u.FailedLogins >= maxFailedLogins {
			until := now.Add(lockoutDuration)
			u.LockedUntil, u.FailedLogins = &until, 0
			details["lockedUntil"] = until
		}
		_ = s.Store.UpdateUser(r.Context(), u)
		s.authAudit(r, "auth.login.failed", "user:"+u.ID, details)
		errJSON(w, 401, generic)
		return
	}
	u.FailedLogins, u.LockedUntil = 0, nil
	if !u.MFAEnabled {
		u.LastLoginAt = &now
	}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.completeLogin(w, r, u, "password")
}

// checkCSRF validates Origin (when sent) and the signed double-submit token
// for cookie-authenticated endpoints.
func (s *Server) checkCSRF(r *http.Request, family string) bool {
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(s.CORSOrigins, o) && !sameOrigin(r, o) {
		return false
	}
	got := r.Header.Get(csrfHeader)
	return got != "" && hmac.Equal([]byte(got), []byte(s.csrfFor(family)))
}

func sameOrigin(r *http.Request, origin string) bool {
	host := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return host == r.Host
}

func (s *Server) refreshFromCookie(r *http.Request) (*model.RefreshToken, error) {
	c, err := r.Cookie(refreshCookie)
	if err != nil || len(c.Value) < 40 || len(c.Value) > 64 {
		return nil, errors.New("no refresh token")
	}
	return s.Store.GetRefreshTokenByHash(r.Context(), auth.HashToken(c.Value))
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	rt, err := s.refreshFromCookie(r)
	if err != nil {
		clearAuthCookies(w)
		errJSON(w, 401, "session expired")
		return
	}
	if !s.checkCSRF(r, rt.FamilyID) {
		s.authAudit(r, "auth.csrf.rejected", "user:"+rt.UserID, nil)
		errJSON(w, 403, "CSRF check failed")
		return
	}
	now := time.Now()
	if rt.RevokedAt != nil || rt.ReplacedBy != "" {
		// Reuse of a rotated token => likely theft: kill the whole session.
		_ = s.Store.RevokeFamily(r.Context(), rt.FamilyID)
		s.authAudit(r, "auth.refresh.reuse_detected", "user:"+rt.UserID, map[string]any{"session": rt.FamilyID})
		clearAuthCookies(w)
		errJSON(w, 401, "session expired")
		return
	}
	if now.After(rt.ExpiresAt) {
		clearAuthCookies(w)
		errJSON(w, 401, "session expired")
		return
	}
	u, err := s.Store.GetUser(r.Context(), rt.UserID)
	if err != nil || u.Disabled {
		_ = s.Store.RevokeFamily(r.Context(), rt.FamilyID)
		clearAuthCookies(w)
		errJSON(w, 401, "session expired")
		return
	}
	resp, next, err := s.issueSession(w, r, u, rt.FamilyID, rt.AuthTime) // refresh never makes a session "fresher"
	if err != nil {
		errJSON(w, 500, "internal error")
		return
	}
	if err := s.Store.RotateRefreshToken(r.Context(), rt.ID, next); err != nil {
		if errors.Is(err, store.ErrConflict) { // concurrent reuse
			_ = s.Store.RevokeFamily(r.Context(), rt.FamilyID)
			s.authAudit(r, "auth.refresh.reuse_detected", "user:"+rt.UserID, map[string]any{"session": rt.FamilyID})
		}
		clearAuthCookies(w)
		errJSON(w, 401, "session expired")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, resp)
}

// reauth is the step-up endpoint: the signed-in user proves their password
// again, which bumps auth_time for the session family. Bearer-authenticated
// (no ambient credential, so no CSRF), rate-limited, and failures count
// towards the account lockout exactly like a login.
func (s *Server) reauth(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if p == nil || p.Dev || p.SessionID == "" {
		errJSON(w, 401, "unauthenticated")
		return
	}
	if !s.LoginLimit.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var req struct {
		Password     string `json:"password"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if err := decode(r, &req); err != nil || len(req.Password) > 256 || len(req.Code) > 16 || len(req.RecoveryCode) > 32 {
		errJSON(w, 400, "invalid request")
		return
	}
	u, err := s.Store.GetUser(r.Context(), p.Subject)
	if err != nil {
		errJSON(w, 401, "unauthenticated")
		return
	}
	now := time.Now().UTC()
	// Step-up = password (if the account has one) AND the second factor
	// (if enrolled). SSO users without a password must use MFA.
	hasPassword := u.PasswordHash != ""
	if !hasPassword && !u.MFAEnabled {
		errJSON(w, 403, "enroll MFA to re-authenticate this account")
		return
	}
	if u.MFAEnabled && req.Code == "" && req.RecoveryCode == "" {
		writeJSON(w, 401, map[string]any{"error": "mfa_required"})
		return
	}
	if hasPassword && u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		auth.BurnPasswordCheck(req.Password)
		errJSON(w, 401, "invalid password")
		return
	}
	if ok, _ := auth.VerifyPassword(req.Password, u.PasswordHash); hasPassword && (!ok || u.Disabled) {
		u.FailedLogins++
		if u.FailedLogins >= maxFailedLogins {
			until := now.Add(lockoutDuration)
			u.LockedUntil, u.FailedLogins = &until, 0
		}
		_ = s.Store.UpdateUser(r.Context(), u)
		s.authAudit(r, "auth.reauth.failed", "user:"+u.ID, nil)
		errJSON(w, 401, "invalid password")
		return
	}
	if u.Disabled {
		errJSON(w, 401, "unauthenticated")
		return
	}
	if u.MFAEnabled {
		if err := s.checkMFA(r, u, req.Code, req.RecoveryCode); err != nil {
			errJSON(w, 401, "invalid code")
			return
		}
	}
	u.FailedLogins, u.LockedUntil = 0, nil
	_ = s.Store.UpdateUser(r.Context(), u)
	if err := s.Store.TouchFamilyAuthTime(r.Context(), p.SessionID, now); err != nil {
		errJSON(w, 401, "session expired")
		return
	}
	at, err := s.Verifier.IssueAt(u.ID, p.SessionID, now, s.accessTTL())
	if err != nil {
		errJSON(w, 500, "internal error")
		return
	}
	s.authAudit(r, "auth.reauth", "user:"+u.ID, map[string]any{"session": p.SessionID, "mfa": u.MFAEnabled})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"accessToken": at, "expiresIn": int(s.accessTTL().Seconds()), "authTime": now})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	rt, err := s.refreshFromCookie(r)
	if err == nil {
		if !s.checkCSRF(r, rt.FamilyID) {
			errJSON(w, 403, "CSRF check failed")
			return
		}
		_ = s.Store.RevokeFamily(r.Context(), rt.FamilyID)
		s.authAudit(r, "auth.logout", "user:"+rt.UserID, map[string]any{"session": rt.FamilyID})
	}
	clearAuthCookies(w)
	w.WriteHeader(204)
}

// ---- users (users:manage) ----

var validRoles = map[string]bool{auth.RoleAdmin: true, auth.RoleEditor: true, auth.RoleDeveloper: true, auth.RoleApprover: true, auth.RoleViewer: true, auth.RoleOperator: true}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N} .'\-]{0,80}$`)

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, us)
}

func checkRoles(roles []string) bool {
	if len(roles) == 0 || len(roles) > 5 {
		return false
	}
	for _, x := range roles {
		if !validRoles[x] {
			return false
		}
	}
	return true
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string   `json:"email"`
		Name     string   `json:"name"`
		Password string   `json:"password"`
		Roles    []string `json:"roles"`
	}
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, "invalid request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 254 {
		errJSON(w, 400, "invalid email")
		return
	}
	if !nameRe.MatchString(req.Name) || !checkRoles(req.Roles) {
		errJSON(w, 400, "invalid name or roles")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	u := &model.User{ID: uuid.NewString(), Email: email, Name: req.Name, PasswordHash: hash, Roles: req.Roles, CreatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "user.create", "user:"+u.ID, "", map[string]any{"roles": u.Roles})
	writeJSON(w, 201, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	var req struct {
		Roles    []string `json:"roles,omitempty"`
		Disabled *bool    `json:"disabled,omitempty"`
		Unlock   bool     `json:"unlock,omitempty"`
		ResetMFA bool     `json:"resetMfa,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, "invalid request")
		return
	}
	p := principal(r)
	if p.Subject == u.ID && (req.Disabled != nil || (req.Roles != nil && !slices.Contains(req.Roles, auth.RoleAdmin))) {
		errJSON(w, 400, "you cannot disable or demote yourself")
		return
	}
	if req.Roles != nil {
		if !checkRoles(req.Roles) {
			errJSON(w, 400, "invalid roles")
			return
		}
		if err := s.Store.SetUserRoles(r.Context(), u.ID, req.Roles); err != nil {
			s.storeErr(w, err)
			return
		}
		u.Roles = req.Roles
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}
	if req.Unlock {
		u.LockedUntil, u.FailedLogins = nil, 0
	}
	if req.ResetMFA {
		if p.Subject == u.ID {
			errJSON(w, 400, "you cannot reset your own MFA; ask another admin")
			return
		}
		if err := s.resetMFA(r.Context(), u); err != nil {
			s.storeErr(w, err)
			return
		}
		s.audit(r, "auth.mfa.reset", "user:"+u.ID, "", nil)
	}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	if u.Disabled {
		// Disabling kills sessions immediately (resolver also checks).
		s.Log.Info("user disabled", "user", u.ID)
	}
	s.audit(r, "user.update", "user:"+u.ID, "", map[string]any{"roles": req.Roles, "disabled": req.Disabled, "unlock": req.Unlock, "resetMfa": req.ResetMFA})
	writeJSON(w, 200, u)
}

// BootstrapAdmin creates the first admin when the user table is empty.
func BootstrapAdmin(ctx context.Context, st store.Store, email, password string) (bool, error) {
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return false, err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
		return false, errors.New("FLOWPILOT_BOOTSTRAP_ADMIN_EMAIL is not a valid address")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return false, err
	}
	u := &model.User{ID: uuid.NewString(), Email: email, Name: "Administrator", PasswordHash: hash, Roles: []string{auth.RoleAdmin}, CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, u); err != nil {
		return false, err
	}
	return true, st.AppendAudit(ctx, &model.AuditEntry{Time: u.CreatedAt, ActorKind: model.ActorSystem, ActorID: "system:bootstrap",
		Action: "user.bootstrap_admin", Resource: "user:" + u.ID})
}
