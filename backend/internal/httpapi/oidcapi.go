package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/oidc"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

const (
	oidcCookie = "fp_oidc"
	oidcPath   = "/api/v1/auth/oidc"
)

var errEmailInUse = errors.New("email belongs to an existing account")

// ValidRole reports whether role is a FlowPilot role (for config checks).
func ValidRole(role string) bool { return validRoles[role] }

// authProviders is public: the login page shows SSO buttons from it.
func (s *Server) authProviders(w http.ResponseWriter, _ *http.Request) {
	type pv struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	out := []pv{}
	for _, p := range s.OIDC {
		out = append(out, pv{p.Cfg.ID, p.Cfg.Name, p.Cfg.Kind})
	}
	writeJSON(w, 200, map[string]any{"passwordLogin": !s.DisablePasswordLogin, "providers": out})
}

func (s *Server) oidcProvider(id string) *oidc.Provider {
	for _, p := range s.OIDC {
		if p.Cfg.ID == id {
			return p
		}
	}
	return nil
}

func (s *Server) oidcSealer() *oidc.Sealer {
	sl, _ := oidc.NewSealer(s.mfaKey("oidc-cookie"))
	return sl
}

// spaRedirect sends the browser back to the SPA (fragment, so the value
// never reaches server logs or Referer headers).
func (s *Server) spaRedirect(w http.ResponseWriter, r *http.Request, path, fragment string) {
	u := strings.TrimRight(s.PublicURL, "/") + path
	if fragment != "" {
		u += "#" + fragment
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	p := s.oidcProvider(r.PathValue("id"))
	if p == nil {
		errJSON(w, 404, "unknown sign-in provider")
		return
	}
	if !s.LoginLimit.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	authURL, flow, err := p.Start(r.Context())
	if err != nil {
		s.Log.Warn("oidc start failed", "provider", p.Cfg.ID, "err", err)
		s.spaRedirect(w, r, "/login", "sso_error=unavailable")
		return
	}
	sealed, err := s.oidcSealer().Seal(flow)
	if err != nil {
		errJSON(w, 500, "internal error")
		return
	}
	// Lax (not Strict): the cookie must come back on the IdP's top-level
	// redirect to /callback. HttpOnly + Secure + path-scoped + 10 min.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: sealed, Path: oidcPath, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(oidc.FlowTTL.Seconds())})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	p := s.oidcProvider(r.PathValue("id"))
	if p == nil {
		errJSON(w, 404, "unknown sign-in provider")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: oidcPath, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	fail := func(reason, code string) {
		s.authAudit(r, "auth.oidc.failed", "anonymous", map[string]any{"provider": p.Cfg.ID, "reason": reason})
		s.spaRedirect(w, r, "/login", "sso_error="+code)
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		fail("idp_error", "denied")
		return
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil || len(c.Value) > 4096 {
		fail("no_flow_cookie", "expired")
		return
	}
	flow, err := s.oidcSealer().Open(c.Value)
	if err != nil {
		fail("bad_flow_cookie", "expired")
		return
	}
	id, err := p.Finish(r.Context(), flow, q.Get("state"), q.Get("code"))
	switch {
	case errors.Is(err, oidc.ErrState):
		fail("state_mismatch", "expired")
		return
	case errors.Is(err, oidc.ErrNonce):
		fail("nonce_mismatch", "invalid")
		return
	case errors.Is(err, oidc.ErrDomain):
		fail("domain_not_allowed", "forbidden")
		return
	case err != nil:
		s.Log.Warn("oidc callback failed", "provider", p.Cfg.ID, "err", err)
		fail("token_invalid", "invalid")
		return
	}
	u, event, err := s.oidcUser(r, p, id)
	if errors.Is(err, errEmailInUse) {
		fail("email_in_use", "link_required")
		return
	}
	if err != nil {
		s.Log.Warn("oidc user resolution failed", "provider", p.Cfg.ID, "err", err)
		fail("provisioning_failed", "invalid")
		return
	}
	if u.Disabled {
		fail("disabled", "forbidden")
		return
	}
	if event != "" {
		s.authAudit(r, "auth.oidc."+event, "user:"+u.ID, map[string]any{"provider": p.Cfg.ID, "issuer": id.Issuer, "roles": u.Roles})
	}
	method := "oidc:" + p.Cfg.ID
	if u.MFAEnabled {
		tok, err := s.mfaToken(u.ID, method)
		if err != nil {
			errJSON(w, 500, "internal error")
			return
		}
		s.authAudit(r, "auth.mfa.challenge", "user:"+u.ID, map[string]any{"method": method})
		s.spaRedirect(w, r, "/login", "mfa="+url.QueryEscape(tok))
		return
	}
	now := time.Now().UTC()
	u.LastLoginAt = &now
	_ = s.Store.UpdateUser(r.Context(), u)
	_, rt, err := s.issueSession(w, r, u, "", time.Time{})
	if err == nil {
		err = s.Store.CreateRefreshToken(r.Context(), rt)
	}
	if err != nil {
		s.Log.Error("issue session", "err", err)
		fail("session_failed", "invalid")
		return
	}
	s.authAudit(r, "auth.login", "user:"+u.ID, map[string]any{"session": rt.FamilyID, "method": method, "mfa": false})
	s.spaRedirect(w, r, "/", "")
}

// oidcUser finds the local user for a verified identity: by (issuer, sub);
// else link by verified email (opt-in); else JIT-provision with mapped roles.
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
