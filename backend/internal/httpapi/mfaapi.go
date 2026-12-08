package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// MFA: TOTP (RFC 6238) + 10 one-time recovery codes.
//
//   - TOTP secrets are envelope-encrypted with the keyring (AAD binds them to
//     the user) and never returned after enrollment.
//   - Recovery codes are shown once and stored as "<prefix>:<argon2id PHC>";
//     the public 4-char prefix selects the one hash to check.
//   - 5 failed codes lock MFA for 15 minutes; every event is audited.
//   - Users whose role is in MFARequiredRoles get NO permissions until they
//     enroll (deny by default), only /me, reauth and the enrollment routes.
const (
	mfaMaxFailures  = 5
	mfaLockout      = 15 * time.Minute
	mfaTokenTTL     = 5 * time.Minute
	recoveryCodes   = 10
	recoveryPrefix  = 4
	recoveryCodeLen = 16 // base32 chars (80 bits)
)

var (
	errMFALocked  = errors.New("mfa locked")
	errMFAInvalid = errors.New("invalid code")
)

func (s *Server) mfaRequiredFor(roles []string) bool {
	req := s.MFARequiredRoles
	if req == nil {
		req = []string{auth.RoleAdmin}
	}
	for _, r := range roles {
		if slices.Contains(req, r) {
			return true
		}
	}
	return false
}

func (s *Server) mfaKey(label string) []byte {
	m := hmac.New(sha256.New, s.Verifier.Secret)
	m.Write([]byte("flowpilot:" + label + ":v1"))
	return m.Sum(nil)
}

type mfaPending struct {
	UID    string `json:"u"`
	Exp    int64  `json:"e"`
	Nonce  string `json:"n"`
	Method string `json:"m"` // password | oidc:<provider>
}

// mfaToken is a short-lived, single-use proof that the first factor passed.
func (s *Server) mfaToken(uid, method string) (string, error) {
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	body, _ := json.Marshal(mfaPending{UID: uid, Exp: time.Now().Add(mfaTokenTTL).Unix(), Nonce: base64.RawURLEncoding.EncodeToString(n), Method: method})
	m := hmac.New(sha256.New, s.mfaKey("mfa-pending"))
	m.Write(body)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil)), nil
}

func (s *Server) parseMFAToken(tok string) (*mfaPending, error) {
	b64, mac, ok := strings.Cut(tok, ".")
	if !ok || len(tok) > 1024 {
		return nil, errMFAInvalid
	}
	body, err1 := base64.RawURLEncoding.DecodeString(b64)
	sig, err2 := base64.RawURLEncoding.DecodeString(mac)
	if err1 != nil || err2 != nil {
		return nil, errMFAInvalid
	}
	m := hmac.New(sha256.New, s.mfaKey("mfa-pending"))
	m.Write(body)
	if !hmac.Equal(sig, m.Sum(nil)) {
		return nil, errMFAInvalid
	}
	var p mfaPending
	if json.Unmarshal(body, &p) != nil || time.Now().Unix() >= p.Exp {
		return nil, errMFAInvalid
	}
	return &p, nil
}

func normalizeRecovery(c string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c)))
}

// newRecoveryCodes returns display codes and their stored hashes.
func newRecoveryCodes() ([]string, []string, error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var show, stored []string
	for i := 0; i < recoveryCodes; i++ {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		c := enc.EncodeToString(b)[:recoveryCodeLen]
		h, err := auth.HashPassword(c)
		if err != nil {
			return nil, nil, err
		}
		show = append(show, c[0:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:16])
		stored = append(stored, c[:recoveryPrefix]+":"+h)
	}
	return show, stored, nil
}

// checkMFA verifies a TOTP or recovery code for an enrolled user, with
// lockout, replay prevention and auditing. It never says which part failed.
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

// mfaFailure counts a failed code atomically (parallel guesses cannot
// exceed the limit) and audits it; reaching the limit locks the factor.
func (s *Server) mfaFailure(r *http.Request, userID, method string) {
	locked, n, err := s.Store.RecordMFAFailure(r.Context(), userID, mfaMaxFailures, time.Now().Add(mfaLockout))
	details := map[string]any{"method": method, "failures": n}
	if err == nil && locked != nil && time.Now().Before(*locked) && n == 0 {
		details["lockedUntil"] = *locked
		s.authAudit(r, "auth.mfa.locked", "user:"+userID, details)
	}
	s.authAudit(r, "auth.mfa.failed", "user:"+userID, details)
}

// completeLogin issues a session, or an MFA challenge for enrolled users.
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

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *model.User, method string) {
	resp, rt, err := s.issueSession(w, r, u, "", time.Time{})
	if err == nil {
		err = s.Store.CreateRefreshToken(r.Context(), rt)
	}
	if err != nil {
		s.Log.Error("issue session", "err", err)
		errJSON(w, 500, "internal error")
		return
	}
	s.authAudit(r, "auth.login", "user:"+u.ID, map[string]any{"session": rt.FamilyID, "method": method, "mfa": u.MFAEnabled})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, resp)
}

// mfaLogin completes a login with the second factor.
func (s *Server) mfaLogin(w http.ResponseWriter, r *http.Request) {
	if !s.LoginLimit.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var req struct {
		MFAToken     string `json:"mfaToken"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if err := decode(r, &req); err != nil || len(req.Code) > 16 || len(req.RecoveryCode) > 32 {
		errJSON(w, 400, "invalid request")
		return
	}
	pend, err := s.parseMFAToken(req.MFAToken)
	if err != nil {
		errJSON(w, 401, "MFA challenge expired, sign in again")
		return
	}
	u, err := s.Store.GetUser(r.Context(), pend.UID)
	if err != nil || u.Disabled || !u.MFAEnabled {
		errJSON(w, 401, "MFA challenge expired, sign in again")
		return
	}
	switch err := s.checkMFA(r, u, req.Code, req.RecoveryCode); {
	case errors.Is(err, errMFALocked):
		errJSON(w, 429, "too many invalid codes, try again later")
		return
	case err != nil:
		errJSON(w, 401, "invalid code")
		return
	}
	// Single use: a captured challenge token cannot start a second session.
	if s.WebhookNonces != nil {
		if fresh, err := s.WebhookNonces.Remember(r.Context(), "mfa:"+pend.Nonce, mfaTokenTTL+time.Minute); err != nil || !fresh {
			errJSON(w, 401, "MFA challenge expired, sign in again")
			return
		}
	}
	now := time.Now().UTC()
	u.LastLoginAt = &now
	_ = s.Store.UpdateUser(r.Context(), u)
	s.startSession(w, r, u, pend.Method+"+mfa")
}

func (s *Server) currentUser(r *http.Request) (*model.User, *auth.Principal, error) {
	p, _ := auth.FromContext(r.Context())
	if p == nil || p.Dev || p.SessionID == "" {
		return nil, nil, errors.New("unauthenticated")
	}
	u, err := s.Store.GetUser(r.Context(), p.Subject)
	return u, p, err
}

const mfaFresh = 10 * time.Minute

// mfaEnroll starts enrollment: a new secret is stored (encrypted) as pending
// and returned ONCE for the authenticator app.
func (s *Server) mfaEnroll(w http.ResponseWriter, r *http.Request) {
	u, p, err := s.currentUser(r)
	if err != nil {
		errJSON(w, 401, "unauthenticated")
		return
	}
	if u.MFAEnabled {
		errJSON(w, 409, "MFA is already enabled")
		return
	}
	if !p.FreshWithin(mfaFresh, time.Now()) {
		writeJSON(w, 401, map[string]any{"error": "reauth_required", "maxAgeSeconds": int(mfaFresh.Seconds())})
		return
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		errJSON(w, 500, "internal error")
		return
	}
	env, err := s.Keyring.Encrypt(secret, "mfa-pending:"+u.ID)
	if err != nil {
		errJSON(w, 500, "encryption failed")
		return
	}
	u.MFAPending = env
	if err := s.Store.UpdateUserMFA(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.authAudit(r, "auth.mfa.enroll_started", "user:"+u.ID, nil)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"secret": auth.TOTPSecretBase32(secret), "otpauthUri": auth.TOTPURI(s.mfaIssuer(), u.Email, secret),
		"digits": auth.TOTPDigits, "period": auth.TOTPPeriod})
	clear(secret)
}

func (s *Server) mfaIssuer() string {
	if s.MFAIssuer != "" {
		return s.MFAIssuer
	}
	return "FlowPilot"
}

// mfaActivate proves the app is set up (one valid code) and returns the
// recovery codes once.
func (s *Server) mfaActivate(w http.ResponseWriter, r *http.Request) {
	u, _, err := s.currentUser(r)
	if err != nil {
		errJSON(w, 401, "unauthenticated")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil || len(req.Code) > 16 {
		errJSON(w, 400, "invalid request")
		return
	}
	if u.MFAEnabled || u.MFAPending == "" {
		errJSON(w, 409, "no MFA enrollment in progress")
		return
	}
	if u.MFALockedUntil != nil && time.Now().Before(*u.MFALockedUntil) {
		errJSON(w, 429, "too many invalid codes, try again later")
		return
	}
	secret, err := s.Keyring.Decrypt(u.MFAPending, "mfa-pending:"+u.ID)
	if err != nil {
		errJSON(w, 409, "enrollment expired, start again")
		return
	}
	defer clear(secret)
	step, ok := auth.VerifyTOTP(secret, req.Code, time.Now())
	if ok {
		ok, _ = s.Store.ConsumeMFAStep(r.Context(), u.ID, step)
	}
	if !ok {
		s.mfaFailure(r, u.ID, "enroll")
		errJSON(w, 401, "invalid code")
		return
	}
	env, err := s.Keyring.Encrypt(secret, "mfa:"+u.ID)
	if err != nil {
		errJSON(w, 500, "encryption failed")
		return
	}
	show, stored, err := newRecoveryCodes()
	if err != nil {
		errJSON(w, 500, "internal error")
		return
	}
	u.MFAEnabled, u.MFASecret, u.MFAPending, u.MFARecovery, u.MFAFailed, u.MFALockedUntil = true, env, "", stored, 0, nil
	if err := s.Store.UpdateUserMFA(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.authAudit(r, "auth.mfa.enabled", "user:"+u.ID, nil)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"enabled": true, "recoveryCodes": show})
}

// mfaDisable needs a valid code and a fresh session; it is refused while the
// user's role requires MFA (an admin must reset it instead).
func (s *Server) mfaDisable(w http.ResponseWriter, r *http.Request) {
	u, p, err := s.currentUser(r)
	if err != nil {
		errJSON(w, 401, "unauthenticated")
		return
	}
	var req struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if err := decode(r, &req); err != nil || len(req.Code) > 16 || len(req.RecoveryCode) > 32 {
		errJSON(w, 400, "invalid request")
		return
	}
	if !u.MFAEnabled {
		errJSON(w, 409, "MFA is not enabled")
		return
	}
	if s.mfaRequiredFor(u.Roles) {
		errJSON(w, 403, "MFA is required for your role")
		return
	}
	if !p.FreshWithin(mfaFresh, time.Now()) {
		writeJSON(w, 401, map[string]any{"error": "reauth_required", "maxAgeSeconds": int(mfaFresh.Seconds())})
		return
	}
	if err := s.checkMFA(r, u, req.Code, req.RecoveryCode); err != nil {
		errJSON(w, 401, "invalid code")
		return
	}
	u.MFAEnabled, u.MFASecret, u.MFAPending, u.MFARecovery = false, "", "", nil
	if err := s.Store.UpdateUserMFA(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.authAudit(r, "auth.mfa.disabled", "user:"+u.ID, nil)
	w.WriteHeader(204)
}

// resetMFA is the admin recovery path (users:manage), used from updateUser.
func (s *Server) resetMFA(ctx context.Context, u *model.User) error {
	u.MFAEnabled, u.MFASecret, u.MFAPending, u.MFARecovery, u.MFAFailed, u.MFALockedUntil = false, "", "", nil, 0, nil
	return s.Store.UpdateUserMFA(ctx, u)
}
