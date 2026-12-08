# 23 — MFA: TOTP, recovery codes, enforcement and step-up

> **Course:** [index](00-index.md) · previous: [22 — Ed25519 job signing](22-job-signing.md) · next: [24 — OIDC single sign-on](24-oidc-sso.md)

## Learning goals

- Implement TOTP (RFC 6238) on top of HOTP (RFC 4226) and explain the time window.
- Block code replay with an atomic "last used step" in the database.
- Store second-factor secrets encrypted (envelope, lesson 12/21) and recovery codes hashed (Argon2id).
- Count failures atomically and lock the factor, so parallel guessing cannot exceed the limit.
- Enforce MFA per role and for production approvals, and require it on step-up re-authentication.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/auth/totp.go` | HOTP/TOTP, secret generation, `otpauth://` URI |
| `backend/internal/httpapi/mfaapi.go` | challenge token, `checkMFA`, enroll/activate/disable/reset, lockout |
| `backend/internal/httpapi/authapi.go` | login → challenge, reauth with code, role restriction in `ResolvePrincipal` |
| `backend/internal/store/postgres_auth.go` | `ConsumeMFAStep`, `ConsumeRecoveryCode`, `RecordMFAFailure` (atomic SQL) |
| `backend/internal/store/migrations/0005_mfa_oidc.sql` | MFA columns, `user_identities` |
| `frontend/src/pages/Security.tsx` | enrollment UI (QR, manual key, recovery codes) |
| `frontend/src/pages/Login.tsx` | the second step of sign-in |

## Concepts first

**HOTP.** `HMAC-SHA1(secret, counter)` → take 4 bytes at an offset given by
the last nibble ("dynamic truncation") → mod 10^6. Same secret + same counter
= same 6 digits, on the server and in the phone app.

**TOTP** is HOTP with `counter = unix_time / 30`. Clocks drift, so the server
accepts the previous, current and next step (±30 s). That means a code is
valid for up to 90 s — long enough to be phished and replayed, so the server
must remember the **last step it accepted** and refuse anything ≤ it.

**Why SHA-1?** Every authenticator app supports it; HMAC-SHA1 is not broken by
SHA-1 collisions (HMAC needs a PRF, not collision resistance).

**Compare-and-swap in SQL.** `UPDATE … SET last=$2 WHERE id=$1 AND last < $2`
is atomic: two requests with the same code race, exactly one updates a row.
`RowsAffected()==1` is the "you won" signal. The same pattern removes a
recovery code (`array_remove … WHERE $2 = ANY(…)`) and counts failures.

**Lost updates.** Reading a row into a Go struct, changing a field and writing
the *whole* struct back overwrites anything another request changed in
between. That is exactly the bug the live E2E found here (below).

## The code, walked through

### HOTP and the TOTP window

<!-- excerpt path="backend/internal/auth/totp.go" from="func HOTP(" to="^}" -->
`backend/internal/auth/totp.go` lines 47–60

```go
func HOTP(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/auth/totp.go" from="func VerifyTOTP(" to="^}" -->
`backend/internal/auth/totp.go` lines 68–87

```go
func VerifyTOTP(secret []byte, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPDigits {
		return 0, false
	}
	cur := TOTPStep(now)
	var found int64
	ok := 0
	for d := int64(-TOTPSkew); d <= TOTPSkew; d++ {
		s := cur + d
		if s < 0 {
			continue
		}
		// Constant-time compare and no early exit: timing reveals nothing.
		if subtle.ConstantTimeCompare([]byte(HOTP(secret, uint64(s), TOTPDigits)), []byte(code)) == 1 {
			found, ok = s, 1
		}
	}
	return found, ok == 1
}
```
<!-- /excerpt -->

`VerifyTOTP` returns the matching **step**, not just ok: the caller hands the
step to `ConsumeMFAStep`, which refuses it if that step (or a later one) was
already used. Comparison is constant time.

### Checking a code (login, reauth, disable)

<!-- excerpt path="backend/internal/httpapi/mfaapi.go" from="func (s *Server) checkMFA(" to="^}" -->
`backend/internal/httpapi/mfaapi.go` lines 130–173

```go
func (s *Server) checkMFA(r *http.Request, u *model.User, code, recovery string) error {
	ctx := r.Context()
	now := time.Now().UTC()
	if u.MFALockedUntil != nil && now.Before(*u.MFALockedUntil) {
		s.authAudit(r, "auth.mfa.locked", "user:"+u.ID, nil)
		return errMFALocked
	}
	ok, method := false, "totp"
	switch {
	case recovery != "":
		method = "recovery_code"
		c := normalizeRecovery(recovery)
		if len(c) == recoveryCodeLen {
			for _, h := range u.MFARecovery {
				pfx, phc, _ := strings.Cut(h, ":")
				if hmac.Equal([]byte(pfx), []byte(c[:recoveryPrefix])) {
					if good, _ := auth.VerifyPassword(c, phc); good {
						ok, _ = s.Store.ConsumeRecoveryCode(ctx, u.ID, h)
					}
					break
				}
			}
		}
	case code != "":
		secret, err := s.Keyring.Decrypt(u.MFASecret, "mfa:"+u.ID)
		if err == nil {
			if step, good := auth.VerifyTOTP(secret, code, now); good {
				ok, _ = s.Store.ConsumeMFAStep(ctx, u.ID, step) // false => replayed code
			}
		}
		clear(secret)
	}
	if !ok {
		s.mfaFailure(r, u.ID, method)
		return errMFAInvalid
	}
	// Counter columns only: writing the whole (stale) user here would restore
	// a recovery code consumed above.
	if u.MFAFailed != 0 || u.MFALockedUntil != nil {
		_ = s.Store.ResetMFAFailures(ctx, u.ID)
	}
	s.authAudit(r, "auth.mfa.verified", "user:"+u.ID, map[string]any{"method": method})
	return nil
}
```
<!-- /excerpt -->

1. A locked factor refuses everything, even a valid code (audited `auth.mfa.locked`).
2. Recovery codes are stored as `prefix:argon2id-hash`. The 4-char prefix finds the candidate without hashing all ten; Argon2id makes an offline attack on a stolen table slow. Consumption is atomic.
3. TOTP: decrypt the secret (AAD binds it to the user id — a secret copied to another row will not decrypt), verify, then consume the step.
4. **Counter-only writes.** The success path calls `ResetMFAFailures`, never `UpdateUserMFA(u)`: `u` was read *before* the recovery code was consumed, so writing it back would restore the code.

<!-- excerpt path="backend/internal/httpapi/mfaapi.go" from="func (s *Server) mfaFailure(" to="^}" -->
`backend/internal/httpapi/mfaapi.go` lines 177–185

```go
func (s *Server) mfaFailure(r *http.Request, userID, method string) {
	locked, n, err := s.Store.RecordMFAFailure(r.Context(), userID, mfaMaxFailures, time.Now().Add(mfaLockout))
	details := map[string]any{"method": method, "failures": n}
	if err == nil && locked != nil && time.Now().Before(*locked) && n == 0 {
		details["lockedUntil"] = *locked
		s.authAudit(r, "auth.mfa.locked", "user:"+userID, details)
	}
	s.authAudit(r, "auth.mfa.failed", "user:"+userID, details)
}
```
<!-- /excerpt -->

`RecordMFAFailure` is one SQL statement that increments, and at the limit
resets the counter and sets `mfa_locked_until` (5 failures → 15 min).

### Login becomes two steps

<!-- excerpt path="backend/internal/httpapi/mfaapi.go" from="func (s *Server) completeLogin(" to="^}" -->
`backend/internal/httpapi/mfaapi.go` lines 188–201

```go
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, u *model.User, method string) {
	if u.MFAEnabled {
		tok, err := s.mfaToken(u.ID, method)
		if err != nil {
			errJSON(w, 500, "internal error")
			return
		}
		s.authAudit(r, "auth.mfa.challenge", "user:"+u.ID, map[string]any{"method": method})
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"mfaRequired": true, "mfaToken": tok, "expiresIn": int(mfaTokenTTL.Seconds())})
		return
	}
	s.startSession(w, r, u, method)
}
```
<!-- /excerpt -->

The password step returns a **challenge token**, not a session: an HMAC-signed
`{user, exp (5 min), nonce, method}`, keyed by a value derived from the JWT
secret with a distinct label. It cannot be used as a bearer token, and the
nonce is remembered in Redis after use, so it works once.

### Enforcement

- `FLOWPILOT_MFA_REQUIRED_ROLES` (default `admin`): a user holding one of these roles without MFA gets **no permissions** and `mfaSetupRequired: true`; the SPA sends them to *Account security*. Deny by default — nothing works until they enroll.
- Production approvals (`FLOWPILOT_MFA_PROD_APPROVALS`, default on, cannot be turned off in production) need an enrolled approver, and the step-up re-auth (lesson 16) then needs password **and** code. SSO-only users re-auth with the code alone.
- Disable needs a fresh session + a code and is refused while the role requires MFA; an admin can reset another user's MFA (not their own). Every step is audited: `auth.mfa.enroll_started|enabled|challenge|verified|failed|locked|disabled|reset`.

## Why it is designed this way

- **TOTP first, WebAuthn next.** TOTP works with any phone and no browser API, but it is phishable (a proxy can relay the code within 90 s). WebAuthn/passkeys are origin-bound and phishing-resistant. Design note for adding them: a `webauthn_credentials(user_id, credential_id, public_key, sign_count, aaguid, transports)` table, `go-webauthn/webauthn` for ceremonies, the same challenge-token step and the same `checkMFA` audit/lockout hooks, and "require WebAuthn" as a per-role policy for admins later.
- **Secrets encrypted, not hashed.** The server must recompute HMACs, so TOTP secrets must be recoverable — envelope encryption under the KEK (Vault/AWS in production) is the next best thing. Recovery codes only need comparison, so they are hashed.

## Security notes

| Attack | Control | Test |
|---|---|---|
| Stolen password | second factor; challenge ≠ session | `TestSecMFAEnrollLoginReplayAndRecovery`, e2e_mfa "challenge token does not authenticate" |
| Code replay | atomic last-step CAS | same test (replay case), e2e_mfa "same TOTP code cannot be replayed" |
| Recovery code reuse | atomic removal; counter-only writes | regression in `TestSecMFAEnrollLoginReplayAndRecovery`, e2e_mfa |
| Brute force (also parallel) | atomic counter, 5 → 15 min lock, IP login limiter | `TestSecMFALockout`, `TestSecMFALockoutParallel`, e2e_mfa |
| Admin without MFA | role restriction (empty permissions) | `TestSecMFARequiredForAdmins`, e2e_mfa |
| Prod approval with a stolen session | MFA on step-up | `TestSecProductionApprovalRequiresMFA` |
| DB dump | secrets encrypted (AAD = user), codes Argon2id | store assertions in the first test |

Residual: TOTP is phishable in real time; no WebAuthn yet.

## Try it

```bash
cd backend && go test -race -run 'MFA|TOTP' -v ./internal/auth ./internal/httpapi
```

**Break it:** in `checkMFA`, replace `s.Store.ResetMFAFailures(ctx, u.ID)` with
`s.Store.UpdateUserMFA(ctx, u)` and re-run: the recovery-code regression fails.
Revert.

## Recap

- TOTP = HOTP(time/30) with a ±1 step window; remember the last step to stop replay.
- Encrypt what you must recompute, hash what you only compare.
- Atomic single-column updates beat read-modify-write for counters and one-time codes.
- Enforce MFA by removing permissions, not by hiding buttons.
