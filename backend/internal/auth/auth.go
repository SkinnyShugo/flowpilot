// Package auth provides authentication (Argon2id passwords, short-lived HS256
// access JWTs, rotating refresh tokens) and DB-backed RBAC for the API.
//
// Access tokens are verified on every request (alg pinned to HS256, exp/nbf/
// iss/aud checked, key >= 32 bytes) and then the user's CURRENT permissions
// and session state are loaded from the store, so role changes, disabling a
// user and logout (session revocation) take effect immediately rather than at
// token expiry.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Verifier validates HS256 access tokens.
type Verifier struct {
	Secret   []byte
	Issuer   string
	Audience string
	// Tenant, when set, is required in the "tid" claim (cross-tenant tokens
	// are rejected). FlowPilot is single-tenant per deployment today.
	Tenant string
	Now    func() time.Time
}

// Claims are the access-token claims.
type Claims struct {
	Sub string `json:"sub"`
	Sid string `json:"sid"` // refresh-token family (login session)
	Jti string `json:"jti"`
	Iss string `json:"iss"`
	Aud any    `json:"aud"`
	Exp int64  `json:"exp"`
	Nbf int64  `json:"nbf,omitempty"`
	Iat int64  `json:"iat"`
	Typ string `json:"typ"`                 // must be "access"
	Tid string `json:"tid,omitempty"`       // tenant
	At  int64  `json:"auth_time,omitempty"` // last password proof (informational; the server-side family value is authoritative)
}

// ErrToken is returned for any invalid token (no detail is leaked).
var ErrToken = errors.New("invalid token")

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify parses and validates an access token.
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

func audOK(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// Issue mints an access token for a user session (tenant = v.Tenant).
func (v *Verifier) Issue(sub, sid string, ttl time.Duration) (string, error) {
	return v.IssueAt(sub, sid, time.Time{}, ttl)
}

// IssueAt mints an access token carrying tid and auth_time.
func (v *Verifier) IssueAt(sub, sid string, authTime time.Time, ttl time.Duration) (string, error) {
	if len(v.Secret) < 32 {
		return "", errors.New("JWT secret not configured (>= 32 bytes)")
	}
	enc := base64.RawURLEncoding
	now := v.now()
	c := Claims{Sub: sub, Sid: sid, Jti: RandomID(), Iss: v.Issuer, Aud: v.Audience, Iat: now.Unix(), Exp: now.Add(ttl).Unix(), Typ: "access", Tid: v.Tenant}
	if !authTime.IsZero() {
		c.At = authTime.Unix()
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signing := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(body)
	m := hmac.New(sha256.New, v.Secret)
	m.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(m.Sum(nil)), nil
}

// RandomID returns 128 random bits as hex.
func RandomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewOpaqueToken returns a 256-bit random token (base64url) and its SHA-256 hash (hex).
func NewOpaqueToken() (raw, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, HashToken(raw)
}

// HashToken hashes an opaque token for storage/lookup.
func HashToken(raw string) string {
	s := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(s[:])
}

// Resolver loads the current principal for verified claims (user exists and
// is enabled, session not revoked, permissions from the DB).
type Resolver func(ctx context.Context, c *Claims) (*Principal, error)

// Middleware authenticates bearer tokens. When devPrincipal is non-nil (only
// allowed outside production) requests WITHOUT a token get that identity.
// Cookies are never accepted for API authentication, so the API is not
// CSRF-able; only /auth/refresh and /auth/logout read the refresh cookie and
// they require a CSRF token.
func Middleware(v *Verifier, resolve Resolver, devPrincipal *Principal) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if strings.HasPrefix(h, "Bearer ") {
				c, err := v.Verify(strings.TrimPrefix(h, "Bearer "))
				if err != nil {
					writeErr(w, http.StatusUnauthorized, "invalid or expired token")
					return
				}
				p, err := resolve(r.Context(), c)
				if err != nil {
					writeErr(w, http.StatusUnauthorized, "invalid or expired token")
					return
				}
				next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
				return
			}
			if devPrincipal != nil {
				next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), devPrincipal)))
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="flowpilot"`)
			writeErr(w, http.StatusUnauthorized, "authentication required")
		})
	}
}

// Require wraps a handler with a permission check (deny by default).
func Require(perm Permission, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok || !p.Can(perm) {
			writeErr(w, http.StatusForbidden, "forbidden: requires "+string(perm))
			return
		}
		h(w, r)
	}
}

// Authenticated wraps a handler that only needs a valid identity (e.g. /me).
func Authenticated(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := FromContext(r.Context()); !ok {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		h(w, r)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
