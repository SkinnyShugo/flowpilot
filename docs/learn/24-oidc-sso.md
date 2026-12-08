# 24 — OIDC single sign-on (Google, Entra ID, Keycloak, generic)

> **Course:** [index](00-index.md) · previous: [23 — MFA](23-mfa-totp.md)

## Learning goals

- Walk through the OpenID Connect authorization-code flow with PKCE, state and nonce.
- Validate an ID token: signature (JWKS, with key rotation), `iss`, `aud`, `exp`, `nonce`, allowed algorithms.
- Keep per-login state in a sealed, short-lived cookie instead of server memory.
- Map an IdP identity to a local user safely: `(issuer, sub)`, verified-email linking, JIT provisioning with group → role mapping.
- Run a real IdP locally (Keycloak compose profile) and test the flow end to end.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/oidc/oidc.go` | provider config/presets, `Start`, `Finish`, role mapping, `Sealer` |
| `backend/internal/httpapi/oidcapi.go` | `/auth/providers`, `/auth/oidc/{id}/start`, `/callback`, `oidcUser` |
| `backend/internal/httpapi/oidc_test.go` | mock IdP, attack cases, JWKS rotation |
| `deploy/keycloak/realm-flowpilot.json` | dev realm: client, PKCE S256, groups mapper |
| `docker-compose.yml` (`sso` profile) | Keycloak 26 for local development |
| `frontend/src/pages/Login.tsx` | SSO buttons, `#mfa=` / `#sso_error=` handling |

## Concepts first

**OAuth 2 vs OIDC.** OAuth gives an app an *access token* to call an API.
OIDC adds an **ID token** — a signed JWT saying *who* logged in (`iss`, `sub`,
`aud`, `email`, `email_verified`, `nonce`). We only need the ID token.

**The flow.**
1. `/start`: generate `state`, `nonce` and a PKCE `code_verifier`; redirect the browser to the IdP with `code_challenge = BASE64URL(SHA256(verifier))`.
2. The user signs in at the IdP, which redirects to `/callback?code=…&state=…`.
3. `/callback`: check `state`, exchange `code` + `code_verifier` for tokens (server-to-server, with the client secret), verify the ID token and its `nonce`.

| Value | Stops |
|---|---|
| `state` | login CSRF (attacker's code injected into your browser) |
| PKCE verifier | stolen authorization code being redeemed by someone else |
| `nonce` | ID-token replay / injection |
| `aud` = our client id | a token minted for another app |
| allowed algs (RS/ES/PS only) | `alg: none` / HS256-with-public-key confusion |

**JWKS.** The IdP publishes its public keys at `jwks_uri`. go-oidc caches
them and refetches when it sees an unknown `kid`, so IdP key rotation needs
no restart (tested).

## The code, walked through

### Start

<!-- excerpt path="backend/internal/oidc/oidc.go" from="func (p *Provider) Start(" to="^}" -->
`backend/internal/oidc/oidc.go` lines 244–252

```go
func (p *Provider) Start(ctx context.Context) (string, *Flow, error) {
	op, _, err := p.ensure(ctx)
	if err != nil {
		return "", nil, err
	}
	f := &Flow{Provider: p.Cfg.ID, State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), Exp: time.Now().Add(FlowTTL).Unix()}
	u := p.oauth(op).AuthCodeURL(f.State, gooidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier))
	return u, f, nil
}
```
<!-- /excerpt -->

The `Flow` (state, nonce, verifier, expiry) goes into an **AES-GCM sealed
cookie** (`fp_oidc`, `HttpOnly`, `Secure`, `SameSite=Lax`, path
`/api/v1/auth/oidc`, 10 min). No server-side session table; the user can't
read or change it. `Lax` is required: the IdP's redirect back is a cross-site
top-level GET.

### Finish

<!-- excerpt path="backend/internal/oidc/oidc.go" from="func (p *Provider) Finish(" to="^}" -->
`backend/internal/oidc/oidc.go` lines 266–319

```go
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
```
<!-- /excerpt -->

`state` is compared in constant time; the code exchange sends the PKCE
verifier; go-oidc's verifier checks signature, `iss`, `aud`, `exp`; then we
check `nonce`, optional allowed email domains, and read the groups claim
(Keycloak full paths lose their leading `/`).

### Who is this? (`oidcUser`)

<!-- excerpt path="backend/internal/httpapi/oidcapi.go" from="func (s *Server) oidcUser(" to="^}" -->
`backend/internal/httpapi/oidcapi.go` lines 185–232

```go
func (s *Server) oidcUser(r *http.Request, p *oidc.Provider, id *oidc.Identity) (*model.User, string, error) {
	ctx := r.Context()
	valid := func(role string) bool { return validRoles[role] }
	if uid, err := s.Store.GetIdentity(ctx, id.Issuer, id.Subject); err == nil {
		u, err := s.Store.GetUser(ctx, uid)
		if err != nil {
			return nil, "", err
		}
		if p.Cfg.SyncRoles {
			roles := p.Roles(id.Groups, valid)
			if strings.Join(roles, ",") != strings.Join(u.Roles, ",") {
				if err := s.Store.SetUserRoles(ctx, u.ID, roles); err != nil {
					return nil, "", err
				}
				u.Roles = roles
				return u, "roles_synced", nil
			}
		}
		return u, "", nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	if id.Email == "" || (!id.EmailVerified && !p.Cfg.TrustUnverifiedEmail) {
		return nil, "", errors.New("identity has no verified email")
	}
	if existing, err := s.Store.GetUserByEmail(ctx, id.Email); err == nil {
		if !p.Cfg.LinkByEmail || !id.EmailVerified {
			return nil, "", errEmailInUse
		}
		if err := s.Store.CreateIdentity(ctx, id.Issuer, id.Subject, existing.ID); err != nil {
			return nil, "", err
		}
		return existing, "linked", nil
	}
	name := id.Name
	if !nameRe.MatchString(name) {
		name = ""
	}
	u := &model.User{ID: uuid.NewString(), Email: id.Email, Name: name, PasswordHash: "", Roles: p.Roles(id.Groups, valid), CreatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		return nil, "", err
	}
	if err := s.Store.CreateIdentity(ctx, id.Issuer, id.Subject, u.ID); err != nil {
		return nil, "", err
	}
	u.Federated = true
	return u, "provisioned", nil
}
```
<!-- /excerpt -->

1. **Known identity** `(issuer, sub)` → that user. `sub` is stable; email can change or be reassigned.
2. **Existing account with the same email** → link only if the provider has `linkByEmail` **and** the IdP says `email_verified`. Otherwise `sso_error=link_required`: an IdP that lets users set any email must not take over local accounts.
3. **New user** → JIT-provisioned with no password, roles = `defaultRole` (`viewer`) plus every role `roleMapping` gives its IdP groups. Unknown role names are rejected at startup (`CheckRoles`), and a `roleMapping` without a groups claim is a startup error.
4. `syncRoles` re-applies the mapping on every login, so removing someone from an IdP group demotes them.

Then the same `completeLogin` path as passwords: an MFA-enrolled user is sent
to `/login#mfa=<challenge>` and must still enter a TOTP code (lesson 23). The
callback never puts tokens in a URL; the session arrives as the usual
refresh + CSRF cookies.

### Configuration

```bash
FLOWPILOT_PUBLIC_URL=https://flowpilot.example.com      # callback = $PUBLIC_URL/api/v1/auth/oidc/<id>/callback
FLOWPILOT_OIDC_PROVIDERS='[
 {"id":"google","kind":"google","clientId":"…apps.googleusercontent.com","clientSecretFile":"/run/secrets/oidc_google","allowedDomains":["example.com"]},
 {"id":"entra","kind":"entra","tenant":"<directory-id>","clientId":"…","clientSecretFile":"/run/secrets/oidc_entra","roleMapping":{"<group-object-id>":"approver"}},
 {"id":"keycloak","kind":"keycloak","issuer":"https://sso.example.com/realms/flowpilot","clientId":"flowpilot","clientSecretFile":"/run/secrets/oidc_keycloak","roleMapping":{"fp-approvers":"approver"},"syncRoles":true}
]'
FLOWPILOT_PASSWORD_LOGIN=false   # optional: SSO only (refused at startup if no provider is configured)
```

Presets fill in the issuer for `google` and `entra` and the `groups` claim for
`keycloak`/`entra`. `discoveryUrl` lets the API fetch discovery/JWKS from an
internal address (e.g. `http://keycloak:8180/...` in compose) while tokens keep
the browser-facing issuer. Production refuses `http://` issuers and public URLs.

## Why it is designed this way

- **go-oidc + x/oauth2** instead of hand-rolled JWT parsing: discovery, JWKS caching/rotation and claim checks are the parts most often gotten wrong.
- **Stateless sealed cookie** instead of a server table: no cleanup job, works across API replicas, and the 10-minute expiry bounds abandoned flows.
- **Fixed redirect URI** built from `FLOWPILOT_PUBLIC_URL`, never from the `Host` header (host-header injection would otherwise redirect codes to an attacker).

## Security notes

| Attack | Control | Test |
|---|---|---|
| Login CSRF / tampered state | state in sealed cookie, constant-time compare | `oidc_test.go` (state mismatch), e2e_sso "tampered state refused" |
| Code interception | PKCE S256 + client secret | e2e_sso start checks, mock IdP verifies the verifier |
| Token replay / injection | nonce, single-use flow cookie | `oidc_test.go` (nonce), e2e_sso "replayed callback refused" |
| Forged / wrong-audience token, alg confusion | JWKS signature, `aud`, allowed algs | `oidc_test.go` attack cases |
| Account takeover via email | `(iss, sub)`; link only if `linkByEmail` + verified | `oidc_test.go` linking, e2e_sso unverified cases |
| Stale privileges | `syncRoles` | e2e_sso "group removed → viewer" |
| SSO bypassing MFA | MFA challenge after callback | e2e_sso "SSO + TOTP" |

## Try it

```bash
cd backend && go test -race -run OIDC -v ./internal/httpapi
# real IdP: set KEYCLOAK_ADMIN_PASSWORD in .env, then
docker compose --profile sso up -d keycloak
# admin console http://localhost:8180 → realm flowpilot → clients → flowpilot → Credentials:
# copy the secret into ./secrets/oidc_keycloak and add the provider JSON above.
```

## Recap

- Authorization code + PKCE + state + nonce, verified ID token: each value stops a specific attack.
- Identify federated users by `(issuer, sub)`; email is only for verified, opt-in linking.
- Deny by default: JIT users get `viewer` unless a group mapping says otherwise.
