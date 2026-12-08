# 04 — Authentication: Argon2id, JWT, refresh rotation, CSRF, step-up

> **Course:** [index](00-index.md) · previous: [03](03-http-api-middleware.md) · next: [05 — Authorization and audit](05-authz-rbac-audit.md)

## Learning goals

- Explain why passwords are *hashed slowly* and what Argon2id's parameters do.
- Verify a JWT by hand: split, check `alg`, HMAC, claims.
- Implement refresh-token rotation with reuse detection.
- Explain CSRF and why bearer-only APIs are immune while cookie endpoints are not.
- Describe step-up authentication (`auth_time`) for high-risk actions.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/auth/password.go` | Argon2id hashing, constant-time verify, dummy hash |
| `backend/internal/auth/auth.go` | JWT issue/verify, opaque tokens |
| `backend/internal/httpapi/authapi.go` | login, refresh, reauth, logout, CSRF |

## Concepts first

**Hash vs encrypt.** Encryption is reversible with a key; a hash is not. We
store a *hash* of each password, so a database leak does not reveal passwords.

**Slow hashes.** A GPU can try billions of SHA-256 guesses per second. A
*password hash* like **Argon2id** is deliberately expensive in **memory**
(`m`, here 64 MiB) and **time** (`t` passes), so each guess costs the attacker
real resources. A random **salt** per user means identical passwords hash
differently and pre-computed tables are useless.

**PHC string.** `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>` stores the
algorithm and parameters with the hash, so parameters can be raised later
without breaking old hashes.

**Constant-time comparison.** `a == b` on byte slices stops at the first
difference — the time leaks how many bytes matched. `subtle.ConstantTimeCompare`
and `hmac.Equal` always take the same time.

**JWT** = `base64url(header).base64url(claims).base64url(signature)`. With
HS256 the signature is `HMAC-SHA256(secret, header + "." + claims)`. The
classic bugs: trusting `"alg":"none"`, or letting the token choose the
algorithm. Claims: `sub` (user), `exp` (expiry), `iss`/`aud` (who issued it,
for whom), plus ours: `sid` (session), `tid` (tenant), `auth_time`.

**Access vs refresh tokens.** Access tokens are short-lived (10 min) and kept
in memory by the SPA. Refresh tokens are long-lived, random (not JWTs), stored
only as a SHA-256 hash, and sent as an `HttpOnly` cookie that JavaScript cannot
read.

**Rotation + reuse detection.** Every refresh returns a *new* refresh token and
marks the old one replaced. If an old one is ever presented again, someone
copied it — revoke the whole session *family*.

**CSRF.** A browser attaches cookies automatically, so a malicious page can
make your browser POST to `/auth/refresh`. Defences here: `SameSite=Strict`
cookies, an `Origin` allow-list, and a **double-submit token** that the SPA must
copy from a readable cookie into the `X-CSRF-Token` header — a cross-site page
cannot read that cookie.

**Step-up.** For dangerous actions (production approvals) a valid session is
not enough; the user must have proven their password *recently*. The server
stores `auth_time` per session family and only password re-entry moves it.

## The code, walked through

### Hashing

<!-- excerpt path="backend/internal/auth/password.go" from="func HashPassword(" to="^}" -->
`backend/internal/auth/password.go` lines 35–47

```go
func HashPassword(pw string) (string, error) {
	if len(pw) < MinPasswordLen || len(pw) > 256 {
		return "", ErrWeakPassword
	}
	p := DefaultArgon2
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b.EncodeToString(salt), b.EncodeToString(key)), nil
}
```
<!-- /excerpt -->

1. Length bounds first: under 12 is weak; over 256 is refused to bound the work and
   storage one request can cause.
2. 16 random bytes of salt from `crypto/rand` (never `math/rand`).
3. `argon2.IDKey(password, salt, time, memory, threads, keyLen)`.
4. Raw (unpadded) base64 for both parts inside the PHC string.

### Verifying

<!-- excerpt path="backend/internal/auth/password.go" from="func VerifyPassword(" to="^}" -->
`backend/internal/auth/password.go` lines 52–77

```go
func VerifyPassword(pw, phc string) (bool, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errHash
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil || m == 0 || m > 1<<21 || t == 0 || t > 20 || th == 0 {
		return false, errHash
	}
	b := base64.RawStdEncoding
	salt, err := b.DecodeString(parts[4])
	if err != nil {
		return false, errHash
	}
	want, err := b.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, errHash
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, th, uint32(len(want))) // #nosec G115 -- bounded above
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
```
<!-- /excerpt -->

- The stored string is parsed **defensively**: wrong algorithm, version or
  absurd parameters (`m > 2 GiB`, `t > 20`) are rejected — otherwise a tampered
  row could make one login consume all server memory.
- The hash is recomputed with the stored salt and parameters and compared in
  constant time.

<!-- excerpt path="backend/internal/auth/password.go" from="func dummyHash() string {" to="^func BurnPasswordCheck" -->
`backend/internal/auth/password.go` lines 86–92

```go
func dummyHash() string {
	dummyOnce.Do(func() { dummyPHC, _ = HashPassword("flowpilot-dummy-password-not-used") })
	return dummyPHC
}

// BurnPasswordCheck spends the same work as a real verification.
func BurnPasswordCheck(pw string) { _, _ = VerifyPassword(pw, dummyHash()) }
```
<!-- /excerpt -->

For an unknown email, login still runs one full Argon2 verification against a
dummy hash, so response time does not reveal which emails have accounts.

### Verifying a JWT

<!-- excerpt path="backend/internal/auth/auth.go" from="func (v *Verifier) Verify(" to="^}" -->
`backend/internal/auth/auth.go` lines 62–109

```go
func (v *Verifier) Verify(tok string) (*Claims, error) {
	if len(v.Secret) < 32 {
		return nil, errors.New("JWT secret not configured (>= 32 bytes)")
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || len(tok) > 4096 {
		return nil, ErrToken
	}
	enc := base64.RawURLEncoding
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, ErrToken
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "HS256" { // blocks alg=none / alg confusion
		return nil, ErrToken
	}
	m := hmac.New(sha256.New, v.Secret)
	m.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := enc.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return nil, ErrToken
	}
	cb, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, ErrToken
	}
	var c Claims
	if json.Unmarshal(cb, &c) != nil {
		return nil, ErrToken
	}
	t := v.now().Unix()
	if c.Exp == 0 || t >= c.Exp || (c.Nbf != 0 && t < c.Nbf) || c.Typ != "access" || c.Sub == "" {
		return nil, ErrToken
	}
	if v.Issuer != "" && c.Iss != v.Issuer {
		return nil, ErrToken
	}
	if v.Audience != "" && !audOK(c.Aud, v.Audience) {
		return nil, ErrToken
	}
	if v.Tenant != "" && c.Tid != v.Tenant {
		return nil, ErrToken
	}
	return &c, nil
}
```
<!-- /excerpt -->

Step by step: refuse a short secret; require exactly three parts and cap the
size; decode the header and **pin `alg` to HS256** (blocks `none` and
algorithm confusion); recompute the HMAC and compare with `hmac.Equal`; only
*then* parse the claims; check `exp`/`nbf`, `typ == "access"`, a subject,
issuer, audience and tenant. Every failure returns the same `ErrToken`.

### Login

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) login(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 179–239

```go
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
```
<!-- /excerpt -->

- Per-IP limiter before any work.
- One generic message (`invalid email or password`) for unknown user, wrong
  password, locked or disabled — and the locked path still burns a hash.
- 5 failures lock the account for 15 minutes; every outcome is audited with a
  reason (the audit log may know more than the client).
- `issueSession` creates the session family, the refresh token row, the
  cookies and a short access token.

### Issuing a session

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) issueSession(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 140–171

```go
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
```
<!-- /excerpt -->

- `NewOpaqueToken` returns the raw token (for the cookie) and its SHA-256 (for
  the DB). A DB leak therefore yields no usable refresh tokens.
- The refresh cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, and
  `Path=/api/v1/auth` so it is not even sent to other endpoints.
- The CSRF cookie is deliberately readable (`HttpOnly: false`) — it is not a
  credential; it is HMAC(`csrf:` + session) and only useful alongside the
  refresh cookie.

### CSRF check and refresh rotation

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) checkCSRF(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 243–249

```go
func (s *Server) checkCSRF(r *http.Request, family string) bool {
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(s.CORSOrigins, o) && !sameOrigin(r, o) {
		return false
	}
	got := r.Header.Get(csrfHeader)
	return got != "" && hmac.Equal([]byte(got), []byte(s.csrfFor(family)))
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) refresh(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 264–313

```go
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
```
<!-- /excerpt -->

Order matters: find the token by hash → CSRF → **reuse check** (a revoked or
already-replaced token kills the family and is audited as
`reuse_detected`) → expiry → user still enabled → issue the next token with the
**same `auth_time`** (refreshing never makes a session "fresher") → rotate
atomically. If two requests race with the same token, the store returns
`ErrConflict` and the family is revoked.

### Step-up re-authentication

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) reauth(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 319–396

```go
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
```
<!-- /excerpt -->

Bearer-authenticated (no cookie, so no CSRF), rate-limited, and failures
count towards lockout like logins. On success `TouchFamilyAuthTime` stores the
new `auth_time` server-side and a new access token carries it. The approvals
handler (lesson 05) reads `auth_time` from the **database**, not from the
token, when it decides whether the session is fresh.

## Why it is designed this way

- Opaque refresh tokens can be revoked instantly; JWT access tokens are
  short so their non-revocability matters little — and the middleware checks
  the session row on every request anyway.
- Tokens in memory (not `localStorage`) limit what an XSS can steal.

## Security notes

Tests: `TestSecLoginCookiesLockoutAndGenericErrors`, `TestSecLoginRateLimit`,
`TestSecRefreshRotationReuseDetectionCSRFAndLogout`, `TestAccessTokenVerification`,
`TestSecTenantClaimAndAuthTimeAcrossRefresh`, `TestSecProductionApprovalNeedsFreshSession`.
Open items: OIDC/SSO and MFA (SECURITY.md FP-P7), per-instance limiter (FP-P5),
JWT and CSRF share one secret (FP-P6).

## Try it

```bash
cd backend
go test -run 'TestSecRefreshRotation|TestSecLogin' -v ./internal/httpapi/
```

Decode a token yourself (it is only base64, not encryption):

```bash
TOKEN='<paste an accessToken from the login response>'
echo "$TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; echo
```

Break it: in `Verify`, delete `t >= c.Exp || ` from the claims check and run
`go test ./internal/auth/` — the expired-token case fails. Revert.

## Recap

- Argon2id + salt + PHC; constant-time compare; a dummy hash hides user existence.
- JWT verification order: structure → alg pin → signature → claims.
- Refresh tokens: opaque, hashed at rest, rotated, reuse revokes the family.
- CSRF: SameSite + Origin + double-submit; bearer APIs are not CSRF-able.
- Step-up: server-side `auth_time`, bumped only by `/auth/reauth`.
