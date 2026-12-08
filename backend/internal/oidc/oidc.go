// Package oidc implements OpenID Connect single sign-on (authorization code
// flow with PKCE) for Google, Microsoft Entra ID, Keycloak and any
// standards-compliant IdP.
//
// Security properties (each has a test in oidc_test.go / httpapi):
//   - PKCE (S256), state and nonce are generated per login and kept in an
//     AES-GCM sealed, HttpOnly cookie bound to the provider id (10 min).
//   - The ID token is verified by go-oidc: signature against the IdP's JWKS
//     (cached, refetched on an unknown kid = key rotation), iss, aud, exp,
//     and an allow-list of signing algorithms; nonce is checked here.
//   - Users are matched by the immutable (issuer, sub) pair, never by email,
//     unless linkByEmail is enabled AND the IdP says email_verified.
package oidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ProviderConfig is one entry of FLOWPILOT_OIDC_PROVIDERS (a JSON array).
type ProviderConfig struct {
	ID   string `json:"id"`   // URL-safe id used in /auth/oidc/{id}/...
	Name string `json:"name"` // button label
	// Kind: google | entra | keycloak | generic. google/entra fill in the
	// issuer (entra needs Tenant).
	Kind   string `json:"kind"`
	Issuer string `json:"issuer"`
	Tenant string `json:"tenant,omitempty"` // Entra directory (tenant) id
	// DiscoveryURL fetches discovery/JWKS from an internal address while the
	// tokens still carry Issuer (e.g. API container -> http://keycloak:8180,
	// browser -> http://localhost:8180). Optional.
	DiscoveryURL string `json:"discoveryUrl,omitempty"`

	ClientID string `json:"clientId"`
	// The client secret comes from a file (preferred) or an env var; never
	// from the JSON itself. Public clients (PKCE only) may omit both.
	ClientSecretFile string `json:"clientSecretFile,omitempty"`
	ClientSecretEnv  string `json:"clientSecretEnv,omitempty"`

	Scopes      []string          `json:"scopes,omitempty"`      // default openid email profile
	GroupsClaim string            `json:"groupsClaim,omitempty"` // e.g. "groups" (Keycloak/Entra)
	RoleMapping map[string]string `json:"roleMapping,omitempty"` // IdP group -> FlowPilot role
	DefaultRole string            `json:"defaultRole,omitempty"` // default viewer
	// SyncRoles re-applies RoleMapping on every login (else only at JIT creation).
	SyncRoles      bool     `json:"syncRoles,omitempty"`
	AllowedDomains []string `json:"allowedDomains,omitempty"` // email domains allowed to sign in
	// LinkByEmail links a first-time SSO login to an EXISTING local account
	// with the same verified email. Off by default (account-takeover risk if
	// the IdP lets users set arbitrary emails).
	LinkByEmail bool `json:"linkByEmail,omitempty"`
	// TrustUnverifiedEmail allows JIT creation when the IdP sends no
	// email_verified claim (Entra ID). Only for IdPs where users cannot set
	// their own email address.
	TrustUnverifiedEmail bool `json:"trustUnverifiedEmail,omitempty"`
	// AllowInsecureIssuer permits http:// issuers (local Keycloak/dex in
	// development only; refused in production).
	AllowInsecureIssuer bool `json:"allowInsecureIssuer,omitempty"`
}

// Identity is what a verified login yields.
type Identity struct {
	Issuer, Subject, Email, Name string
	EmailVerified                bool
	Groups                       []string
}

// Provider is a configured IdP. Discovery runs lazily (and is retried) so
// an IdP outage does not stop the API from starting.
type Provider struct {
	Cfg      ProviderConfig
	secret   string
	redirect string
	client   *http.Client

	mu       sync.Mutex
	op       *gooidc.Provider
	verifier *gooidc.IDTokenVerifier
}

var idRe = func(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Parse reads FLOWPILOT_OIDC_PROVIDERS. publicURL is the browser-facing
// origin (FLOWPILOT_PUBLIC_URL) used to build redirect URIs.
func Parse(raw, publicURL string, production bool) ([]*Provider, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfgs []ProviderConfig
	if err := json.Unmarshal([]byte(raw), &cfgs); err != nil {
		return nil, errors.New("FLOWPILOT_OIDC_PROVIDERS must be a JSON array of providers")
	}
	pu, err := url.Parse(publicURL)
	if publicURL == "" || err != nil || pu.Host == "" || (pu.Scheme != "https" && (production || pu.Scheme != "http")) {
		return nil, errors.New("FLOWPILOT_PUBLIC_URL must be the https origin users open (http allowed outside production)")
	}
	seen := map[string]bool{}
	var out []*Provider
	for _, c := range cfgs {
		if !idRe(c.ID) || seen[c.ID] {
			return nil, fmt.Errorf("oidc provider id %q must be unique, lowercase [a-z0-9-]", c.ID)
		}
		seen[c.ID] = true
		switch c.Kind {
		case "google":
			if c.Issuer == "" {
				c.Issuer = "https://accounts.google.com"
			}
		case "entra":
			if c.Issuer == "" {
				if c.Tenant == "" {
					return nil, fmt.Errorf("oidc %s: entra needs tenant (directory id)", c.ID)
				}
				c.Issuer = "https://login.microsoftonline.com/" + url.PathEscape(c.Tenant) + "/v2.0"
			}
		case "keycloak", "generic", "":
		default:
			return nil, fmt.Errorf("oidc %s: unknown kind %q", c.ID, c.Kind)
		}
		iu, err := url.Parse(c.Issuer)
		if err != nil || iu.Host == "" || (iu.Scheme != "https" && !(c.AllowInsecureIssuer && !production && iu.Scheme == "http")) {
			return nil, fmt.Errorf("oidc %s: issuer must be an https URL", c.ID)
		}
		if c.ClientID == "" {
			return nil, fmt.Errorf("oidc %s: clientId is required", c.ID)
		}
		if len(c.Scopes) == 0 {
			c.Scopes = []string{gooidc.ScopeOpenID, "email", "profile"}
		}
		if !slices.Contains(c.Scopes, gooidc.ScopeOpenID) {
			c.Scopes = append([]string{gooidc.ScopeOpenID}, c.Scopes...)
		}
		if c.DefaultRole == "" {
			c.DefaultRole = "viewer"
		}
		if c.GroupsClaim == "" && (c.Kind == "keycloak" || c.Kind == "entra") {
			c.GroupsClaim = "groups" // Keycloak group mapper / Entra groups claim
		}
		if len(c.RoleMapping) > 0 && c.GroupsClaim == "" {
			// Fail loudly: a mapping that can never match silently gives everyone the default role.
			return nil, fmt.Errorf("oidc %s: roleMapping needs groupsClaim", c.ID)
		}
		if c.Name == "" {
			c.Name = c.ID
		}
		p := &Provider{Cfg: c, client: &http.Client{Timeout: 10 * time.Second},
			redirect: strings.TrimRight(publicURL, "/") + "/api/v1/auth/oidc/" + c.ID + "/callback"}
		switch {
		case c.ClientSecretFile != "":
			b, err := os.ReadFile(c.ClientSecretFile)
			if err != nil {
				return nil, fmt.Errorf("oidc %s: clientSecretFile: %w", c.ID, err)
			}
			p.secret = strings.TrimSpace(string(b))
		case c.ClientSecretEnv != "":
			p.secret = os.Getenv(c.ClientSecretEnv)
		}
		out = append(out, p)
	}
	return out, nil
}

// String never prints the client secret.
func (p *Provider) String() string { return "oidc.Provider(" + p.Cfg.ID + ")" }

// RedirectURL is the callback registered at the IdP.
func (p *Provider) RedirectURL() string { return p.redirect }

func (p *Provider) ctx(ctx context.Context) context.Context {
	return gooidc.ClientContext(ctx, p.client)
}

func (p *Provider) ensure(ctx context.Context) (*gooidc.Provider, *gooidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.op != nil {
		return p.op, p.verifier, nil
	}
	dctx, from := p.ctx(ctx), p.Cfg.Issuer
	if p.Cfg.DiscoveryURL != "" {
		// The expected issuer stays Cfg.Issuer; only the fetch address differs.
		dctx, from = gooidc.InsecureIssuerURLContext(dctx, p.Cfg.Issuer), p.Cfg.DiscoveryURL
	}
	op, err := gooidc.NewProvider(dctx, from) // discovery; checks the issuer matches
	if err != nil {
		return nil, nil, fmt.Errorf("oidc %s: discovery failed", p.Cfg.ID)
	}
	// RemoteKeySet caches the JWKS and refetches when a token has an
	// unknown kid, which is how IdP key rotation is picked up.
	v := op.VerifierContext(p.ctx(context.Background()), &gooidc.Config{ClientID: p.Cfg.ClientID,
		SupportedSigningAlgs: []string{gooidc.RS256, gooidc.RS384, gooidc.RS512, gooidc.ES256, gooidc.ES384, gooidc.PS256, gooidc.EdDSA}})
	p.op, p.verifier = op, v
	return op, v, nil
}

func (p *Provider) oauth(op *gooidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: p.Cfg.ClientID, ClientSecret: p.secret, Endpoint: op.Endpoint(),
		RedirectURL: p.redirect, Scopes: p.Cfg.Scopes}
}

// Flow is the per-login secret state kept in the sealed cookie.
type Flow struct {
	Provider string `json:"p"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"e"`
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start returns the IdP authorization URL and the flow state to seal.
func (p *Provider) Start(ctx context.Context) (string, *Flow, error) {
	op, _, err := p.ensure(ctx)
	if err != nil {
		return "", nil, err
	}
	f := &Flow{Provider: p.Cfg.ID, State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), Exp: time.Now().Add(FlowTTL).Unix()}
	u := p.oauth(op).AuthCodeURL(f.State, gooidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier))
	return u, f, nil
}

// FlowTTL bounds how long a login may take at the IdP.
const FlowTTL = 10 * time.Minute

// Errors returned by Finish (reasons are audited; users see a generic message).
var (
	ErrState  = errors.New("state mismatch")
	ErrToken  = errors.New("id token invalid")
	ErrNonce  = errors.New("nonce mismatch")
	ErrDomain = errors.New("email domain not allowed")
)

// Finish exchanges the code (with the PKCE verifier) and verifies the ID token.
func (p *Provider) Finish(ctx context.Context, f *Flow, state, code string) (*Identity, error) {
	if f == nil || f.Provider != p.Cfg.ID || time.Now().Unix() >= f.Exp || state == "" || !equal(state, f.State) {
		return nil, ErrState
	}
	op, v, err := p.ensure(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := p.oauth(op).Exchange(p.ctx(ctx), code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return nil, fmt.Errorf("oidc %s: code exchange failed", p.Cfg.ID)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, ErrToken
	}
	idt, err := v.Verify(p.ctx(ctx), raw) // signature (JWKS), iss, aud, exp, alg
	if err != nil {
		return nil, ErrToken
	}
	if !equal(idt.Nonce, f.Nonce) {
		return nil, ErrNonce
	}
	var c map[string]any
	if err := idt.Claims(&c); err != nil {
		return nil, ErrToken
	}
	id := &Identity{Issuer: idt.Issuer, Subject: idt.Subject}
	id.Email, _ = c["email"].(string)
	id.Email = strings.ToLower(strings.TrimSpace(id.Email))
	id.Name, _ = c["name"].(string)
	switch ev := c["email_verified"].(type) {
	case bool:
		id.EmailVerified = ev
	case string: // some IdPs send "true"
		id.EmailVerified = ev == "true"
	}
	if p.Cfg.GroupsClaim != "" {
		if gs, ok := c[p.Cfg.GroupsClaim].([]any); ok {
			for _, g := range gs {
				if s, ok := g.(string); ok {
					id.Groups = append(id.Groups, strings.TrimPrefix(s, "/")) // Keycloak full paths
				}
			}
		}
	}
	if len(p.Cfg.AllowedDomains) > 0 {
		at := strings.LastIndexByte(id.Email, '@')
		if at < 0 || !id.EmailVerified || !slices.Contains(p.Cfg.AllowedDomains, id.Email[at+1:]) {
			return nil, ErrDomain
		}
	}
	return id, nil
}

// CheckRoles reports mapped or default roles that FlowPilot does not know
// (a typo would otherwise silently grant nothing).
func (p *Provider) CheckRoles(valid func(string) bool) error {
	if !valid(p.Cfg.DefaultRole) {
		return fmt.Errorf("oidc %s: unknown defaultRole %q", p.Cfg.ID, p.Cfg.DefaultRole)
	}
	for g, r := range p.Cfg.RoleMapping {
		if !valid(r) {
			return fmt.Errorf("oidc %s: roleMapping[%q] = unknown role %q", p.Cfg.ID, g, r)
		}
	}
	return nil
}

// Roles maps IdP groups to FlowPilot roles, always including DefaultRole.
func (p *Provider) Roles(groups []string, valid func(string) bool) []string {
	out := []string{p.Cfg.DefaultRole}
	for _, g := range groups {
		if r, ok := p.Cfg.RoleMapping[g]; ok && valid(r) && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

func equal(a, b string) bool {
	return len(a) == len(b) && subtleEq(a, b)
}

// ---- sealed flow cookie ----

// Sealer encrypts the flow cookie (AES-256-GCM, AAD "fp-oidc-flow").
type Sealer struct{ aead cipher.AEAD }

func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("oidc cookie key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: g}, nil
}

func (s *Sealer) Seal(f *Flow) (string, error) {
	pt, _ := json.Marshal(f)
	n := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(n, n, pt, []byte("fp-oidc-flow"))), nil
}

func (s *Sealer) Open(v string) (*Flow, error) {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) < s.aead.NonceSize() {
		return nil, ErrState
	}
	pt, err := s.aead.Open(nil, b[:s.aead.NonceSize()], b[s.aead.NonceSize():], []byte("fp-oidc-flow"))
	if err != nil {
		return nil, ErrState
	}
	var f Flow
	if json.Unmarshal(pt, &f) != nil {
		return nil, ErrState
	}
	return &f, nil
}
