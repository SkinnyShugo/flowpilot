package auth

import "context"

// ExternalIdentity is what an external IdP asserts about a user.
type ExternalIdentity struct {
	Issuer  string
	Subject string
	Email   string
	Name    string
	Groups  []string
}

// IdentityProvider is the OAuth 2.0 / OIDC placeholder. A production
// implementation (e.g. coreos/go-oidc + x/oauth2) must: use the authorization
// code flow with PKCE, validate state and nonce, verify the ID token
// signature against the issuer's JWKS, check iss/aud/exp, and map groups to
// FlowPilot roles explicitly (no implicit admin). After Exchange, the API
// creates a FlowPilot session (refresh family) exactly like password login.
// NOT IMPLEMENTED in this version.
type IdentityProvider interface {
	Name() string
	AuthCodeURL(state, nonce, pkceChallenge string) string
	Exchange(ctx context.Context, code, pkceVerifier, nonce string) (*ExternalIdentity, error)
}
