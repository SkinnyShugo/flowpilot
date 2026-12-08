// Package httpapi exposes FlowPilot's REST API.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/aijobs"
	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/oidc"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
	"github.com/SkinnyShugo/flowpilot/backend/internal/templates"
	"github.com/SkinnyShugo/flowpilot/backend/internal/trust"
)

// Server wires dependencies into HTTP handlers.
type Server struct {
	Store      store.Store
	Engine     *engine.Engine
	Queue      queue.Queue
	Keyring    *secrets.Keyring
	Signer     *secrets.WorkflowSigner
	Dispatcher *aijobs.Dispatcher
	Sentry     *sentry.Client // nil if not configured
	Log        *slog.Logger

	Verifier      *auth.Verifier
	DevPrincipal  *auth.Principal // only outside production
	WebhookSecret string
	WebhookNonces secrets.NonceStore
	CORSOrigins   []string
	Production    bool
	RateLimit     *RateLimiter

	LoginLimit        *LoginLimiter
	AccessTTL         time.Duration
	RefreshTTL        time.Duration
	AllowSelfApproval bool // single-operator installs only; default false (separation of duties)

	// VCSFacts supplies the live PR head SHA, author and committers for
	// approvals bound to a PR. nil => gitops.NoVCS (fail closed).
	VCSFacts gitops.PRFactsSource
	// FreshSession is the max age of the last password proof for production
	// approvals (default 10 minutes).
	FreshSession time.Duration
	// KMSStatus reports key providers for the admin KMS page (nil => keyring only).
	KMSStatus func() kms.Status

	// MFARequiredRoles must enroll MFA before they get any permission
	// (nil => admin). Production approvals require MFA unless
	// AllowProdApprovalWithoutMFA (safe default: false).
	MFARequiredRoles            []string
	AllowProdApprovalWithoutMFA bool
	MFAIssuer                   string
	// DisablePasswordLogin turns off local password login (SSO only).
	DisablePasswordLogin bool
	// OIDC single sign-on providers; PublicURL is the browser-facing origin.
	OIDC      []*oidc.Provider
	PublicURL string
}

// Handler builds the HTTP handler with the full middleware chain.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.Handle("POST /webhooks/sentry/{workflowId}", maxBody(1<<20, http.HandlerFunc(s.sentryWebhook)))

	// Cookie-based session endpoints (CSRF-protected, not behind bearer auth).
	mux.Handle("POST /api/v1/auth/login", maxBody(8<<10, http.HandlerFunc(s.login)))
	mux.Handle("POST /api/v1/auth/refresh", maxBody(1<<10, http.HandlerFunc(s.refresh)))
	mux.Handle("POST /api/v1/auth/logout", maxBody(1<<10, http.HandlerFunc(s.logout)))
	mux.Handle("POST /api/v1/auth/mfa", maxBody(4<<10, http.HandlerFunc(s.mfaLogin)))
	mux.HandleFunc("GET /api/v1/auth/providers", s.authProviders)
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/start", s.oidcStart)
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/callback", s.oidcCallback)

	// Every route below is wrapped in Require(permission) (deny by default;
	// TestSecEveryRouteRequiresPermission enforces it). Object-level checks
	// (owner / separation of duties) happen inside the handlers.
	api := http.NewServeMux()
	R := auth.Require
	api.HandleFunc("GET /api/v1/me", auth.Authenticated(s.me))
	api.HandleFunc("GET /api/v1/auth/me", auth.Authenticated(s.me))
	api.Handle("POST /api/v1/auth/reauth", maxBody(8<<10, auth.Authenticated(s.reauth)))
	api.Handle("POST /api/v1/auth/mfa/enroll", maxBody(1<<10, auth.Authenticated(s.mfaEnroll)))
	api.Handle("POST /api/v1/auth/mfa/activate", maxBody(1<<10, auth.Authenticated(s.mfaActivate)))
	api.Handle("POST /api/v1/auth/mfa/disable", maxBody(1<<10, auth.Authenticated(s.mfaDisable)))
	api.HandleFunc("GET /api/v1/stats", R(auth.PermWorkflowsRead, s.stats))
	api.HandleFunc("GET /api/v1/templates", R(auth.PermWorkflowsRead, s.listTemplates))
	api.HandleFunc("GET /api/v1/node-handlers", R(auth.PermWorkflowsRead, s.nodeHandlers))
	api.HandleFunc("GET /api/v1/workflows", R(auth.PermWorkflowsRead, s.listWorkflows))
	api.HandleFunc("POST /api/v1/workflows", R(auth.PermWorkflowsCreate, s.createWorkflow))
	api.HandleFunc("POST /api/v1/workflows/validate", R(auth.PermWorkflowsRead, s.validateWorkflow))
	api.HandleFunc("GET /api/v1/workflows/{id}", R(auth.PermWorkflowsRead, s.getWorkflow))
	api.HandleFunc("PUT /api/v1/workflows/{id}", R(auth.PermWorkflowsEdit, s.updateWorkflow))
	api.HandleFunc("POST /api/v1/workflows/{id}/publish", R(auth.PermWorkflowsPublish, s.publishWorkflow))
	api.HandleFunc("DELETE /api/v1/workflows/{id}", R(auth.PermWorkflowsEdit, s.deleteWorkflow))
	api.HandleFunc("POST /api/v1/workflows/{id}/runs", R(auth.PermWorkflowsRun, s.startRun))
	api.HandleFunc("GET /api/v1/runs", R(auth.PermWorkflowsRead, s.listRuns))
	api.HandleFunc("GET /api/v1/runs/{id}", R(auth.PermWorkflowsRead, s.getRun))
	api.HandleFunc("POST /api/v1/runs/{id}/cancel", R(auth.PermWorkflowsRun, s.cancelRun))
	api.HandleFunc("GET /api/v1/runs/{id}/logs", R(auth.PermWorkflowsRead, s.runLogs))
	api.HandleFunc("GET /api/v1/runs/{id}/audit", R(auth.PermWorkflowsRead, s.runAudit))
	api.HandleFunc("GET /api/v1/audit", R(auth.PermAuditRead, s.allAudit))
	api.HandleFunc("GET /api/v1/approvals", R(auth.PermWorkflowsRead, s.listApprovals))
	api.HandleFunc("POST /api/v1/approvals/{id}/decision", R(auth.PermApprovalsDecide, s.decide))
	api.HandleFunc("GET /api/v1/providers", R(auth.PermWorkflowsRead, s.listProviders))
	api.HandleFunc("POST /api/v1/providers", R(auth.PermProvidersManage, s.createProvider))
	api.HandleFunc("DELETE /api/v1/providers/{id}", R(auth.PermProvidersManage, s.deleteProvider))
	api.HandleFunc("PUT /api/v1/providers/{id}/langchain", R(auth.PermProvidersManage, s.setProviderLangChain))
	api.HandleFunc("POST /api/v1/providers/{id}/test", R(auth.PermProvidersManage, s.testProvider))
	api.HandleFunc("GET /api/v1/issues", R(auth.PermIssuesRead, s.listIssues))
	api.HandleFunc("GET /api/v1/users", R(auth.PermUsersManage, s.listUsers))
	api.HandleFunc("POST /api/v1/users", R(auth.PermUsersManage, s.createUser))
	api.HandleFunc("PATCH /api/v1/users/{id}", R(auth.PermUsersManage, s.updateUser))
	api.HandleFunc("GET /api/v1/admin/kms", R(auth.PermSecretsManage, s.kmsStatus))
	api.HandleFunc("POST /api/v1/admin/kms/rewrap", R(auth.PermSecretsManage, s.kmsRewrap))
	mux.Handle("/api/", maxBody(256<<10, auth.Middleware(s.Verifier, s.ResolvePrincipal, s.DevPrincipal)(api)))

	var h http.Handler = mux
	h = cors(s.CORSOrigins, h)
	if s.RateLimit != nil {
		h = rateLimit(s.RateLimit, h)
	}
	h = securityHeaders(s.Production, h)
	return requestLog(s.Log, h)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *Server) storeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		errJSON(w, 404, "not found")
	case errors.Is(err, store.ErrConflict):
		errJSON(w, 409, "already exists")
	default:
		s.Log.Error("store error", "err", err)
		errJSON(w, 500, "internal error") // never leak internals
	}
}

func principal(r *http.Request) *auth.Principal {
	p, _ := auth.FromContext(r.Context())
	return p
}

func (s *Server) audit(r *http.Request, action, resource, runID string, details map[string]any) {
	p := principal(r)
	actor := "anonymous"
	if p != nil {
		actor = p.Actor()
	}
	_ = s.Store.AppendAudit(r.Context(), &model.AuditEntry{Time: time.Now().UTC(), ActorKind: model.ActorHuman, ActorID: actor,
		Action: action, Resource: resource, RunID: runID, Details: details})
}

// ---- health ----

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{"store": "ok", "queue": "ok"}
	code := 200
	if err := s.Store.Ping(ctx); err != nil {
		checks["store"], code = "unavailable", 503
	}
	if err := s.Queue.Ping(ctx); err != nil {
		checks["queue"], code = "unavailable", 503
	}
	writeJSON(w, code, checks)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, principal(r)) }

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	st, err := s.Store.Stats(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, st)
}

// ---- templates & workflows ----

func (s *Server) listTemplates(w http.ResponseWriter, _ *http.Request) {
	ts, err := templates.Builtins()
	if err != nil {
		errJSON(w, 500, "templates unavailable")
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) nodeHandlers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Engine.Registry().Keys())
}

func (s *Server) listWorkflows(w http.ResponseWriter, r *http.Request) {
	ws, err := s.Store.ListWorkflows(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, ws)
}

type workflowReq struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Template    string            `json:"template,omitempty"`
	Definition  *model.Definition `json:"definition,omitempty"`
	Enabled     *bool             `json:"enabled,omitempty"`
}

func (s *Server) checkHandlers(def model.Definition) error {
	for _, n := range def.Nodes {
		if _, err := s.Engine.Registry().Resolve(n); err != nil {
			return fmt.Errorf("node %q: %w", n.ID, err)
		}
	}
	return nil
}

func (s *Server) createWorkflow(w http.ResponseWriter, r *http.Request) {
	var req workflowReq
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	// New workflows are drafts owned by the creator; only Publish enables them.
	wf := &model.Workflow{ID: uuid.NewString(), Name: strings.TrimSpace(req.Name), Description: req.Description, OwnerID: principal(r).Subject}
	if req.Template != "" {
		ts, _ := templates.Builtins()
		for _, t := range ts {
			if t.ID == req.Template {
				wf.Definition, wf.Template = t.Definition, t.ID
				if wf.Name == "" {
					wf.Name, wf.Description = t.Name, t.Description
				}
			}
		}
		if wf.Template == "" {
			errJSON(w, 400, "unknown template")
			return
		}
	} else if req.Definition != nil {
		wf.Definition = *req.Definition
	}
	if wf.Name == "" || len(wf.Name) > 120 {
		errJSON(w, 400, "name is required (max 120 chars)")
		return
	}
	if err := engine.Validate(wf.Definition); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if err := s.checkHandlers(wf.Definition); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	now := time.Now().UTC()
	wf.CreatedAt, wf.UpdatedAt = now, now
	if err := s.Signer.SignWorkflow(wf); err != nil {
		errJSON(w, 500, "signing failed")
		return
	}
	if err := s.Store.CreateWorkflow(r.Context(), wf); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "workflow.create", "workflow:"+wf.ID, "", map[string]any{"name": wf.Name, "template": wf.Template})
	writeJSON(w, 201, wf)
}

func (s *Server) getWorkflow(w http.ResponseWriter, r *http.Request) {
	wf, err := s.Store.GetWorkflow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, wf)
}

// canModify is the object-level check: the owner, or a holder of
// workflows:manage_all (admin). Workflows without an owner (seeded
// templates) are admin-managed.
func canModify(p *auth.Principal, wf *model.Workflow) bool {
	return p.Can(auth.PermWorkflowsManage) || (wf.OwnerID != "" && wf.OwnerID == p.Subject)
}

// updateWorkflow saves a DRAFT: the definition is structurally validated
// (DAG, known node types, registered handlers) and re-signed, and the
// workflow is disabled until it is published again.
func (s *Server) updateWorkflow(w http.ResponseWriter, r *http.Request) {
	wf, err := s.Store.GetWorkflow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if !canModify(principal(r), wf) {
		errJSON(w, 403, "forbidden: not the owner of this workflow")
		return
	}
	var req workflowReq
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if req.Enabled != nil && *req.Enabled {
		errJSON(w, 400, "use POST /workflows/{id}/publish to enable a workflow")
		return
	}
	if req.Name != "" {
		wf.Name = strings.TrimSpace(req.Name)
	}
	if len(wf.Name) > 120 {
		errJSON(w, 400, "name too long (max 120 chars)")
		return
	}
	wf.Description = req.Description
	if req.Definition != nil {
		if err := engine.Validate(*req.Definition); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		if err := s.checkHandlers(*req.Definition); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		wf.Definition = *req.Definition
	}
	wf.Enabled = false
	wf.UpdatedAt = time.Now().UTC()
	if err := s.Signer.SignWorkflow(wf); err != nil {
		errJSON(w, 500, "signing failed")
		return
	}
	if err := s.Store.UpdateWorkflow(r.Context(), wf); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "workflow.save_draft", "workflow:"+wf.ID, "", nil)
	writeJSON(w, 200, wf)
}

// publishWorkflow runs strict validation, signs the definition with the
// server's Ed25519 key and enables the workflow. Runs only start from
// published (enabled + signature-verified) workflows.
func (s *Server) publishWorkflow(w http.ResponseWriter, r *http.Request) {
	wf, err := s.Store.GetWorkflow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	p := principal(r)
	if !canModify(p, wf) {
		errJSON(w, 403, "forbidden: not the owner of this workflow")
		return
	}
	if err := engine.ValidateForPublish(wf.Definition); err != nil {
		errJSON(w, 422, err.Error())
		return
	}
	if err := s.checkHandlers(wf.Definition); err != nil {
		errJSON(w, 422, err.Error())
		return
	}
	// The publisher must hold every permission the graph's nodes need; the
	// run identity is a frozen snapshot of the DELEGABLE subset only.
	need := engine.GraphPerms(wf.Definition)
	for _, perm := range need {
		if !slices.Contains(p.Permissions, perm) {
			errJSON(w, 403, "forbidden: publishing this workflow requires "+perm)
			return
		}
	}
	var frozen []string
	for _, perm := range engine.Delegable {
		if slices.Contains(p.Permissions, perm) {
			frozen = append(frozen, perm)
		}
	}
	slices.Sort(frozen)
	now := time.Now().UTC().Truncate(time.Second)
	wf.Enabled, wf.PublishedAt, wf.PublishedBy, wf.UpdatedAt = true, &now, p.Subject, now
	wf.Publication = &model.Publication{By: p.Subject, Perms: frozen, At: now, ExpiresAt: now.Add(engine.PublicationTTL)}
	if err := s.Signer.SignWorkflow(wf); err != nil {
		errJSON(w, 500, "signing failed")
		return
	}
	if err := s.Store.UpdateWorkflow(r.Context(), wf); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "workflow.publish", "workflow:"+wf.ID, "", map[string]any{"signature": wf.Signature, "keyId": wf.SigningKeyID})
	writeJSON(w, 200, wf)
}

// validateWorkflow lets the builder show server-side errors before saving.
func (s *Server) validateWorkflow(w http.ResponseWriter, r *http.Request) {
	var def model.Definition
	if err := decode(r, &def); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	res := map[string]any{"draft": "ok", "publish": "ok"}
	if err := engine.Validate(def); err != nil {
		res["draft"], res["publish"] = err.Error(), err.Error()
	} else if err := s.checkHandlers(def); err != nil {
		res["draft"], res["publish"] = err.Error(), err.Error()
	} else if err := engine.ValidateForPublish(def); err != nil {
		res["publish"] = err.Error()
	}
	writeJSON(w, 200, res)
}

func (s *Server) deleteWorkflow(w http.ResponseWriter, r *http.Request) {
	wf, err := s.Store.GetWorkflow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if !canModify(principal(r), wf) {
		errJSON(w, 403, "forbidden: not the owner of this workflow")
		return
	}
	// Run history (approvals, logs, audit) is append-only evidence: a
	// workflow that has runs can be unpublished, not deleted.
	if runs, err := s.Store.ListRuns(r.Context(), wf.ID, 1); err == nil && len(runs) > 0 {
		errJSON(w, 409, "workflow has run history; unpublish it instead of deleting")
		return
	}
	if err := s.Store.DeleteWorkflow(r.Context(), wf.ID); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "workflow.delete", "workflow:"+wf.ID, "", nil)
	w.WriteHeader(204)
}

// triggerDefaults returns config.defaults of the workflow's trigger node:
// per-workflow, non-secret run configuration (e.g. Sentry org/project, repo).
func triggerDefaults(wf *model.Workflow) map[string]any {
	for _, n := range wf.Definition.Nodes {
		if n.Type == model.NodeTrigger {
			if d, ok := n.Config["defaults"].(map[string]any); ok {
				return maps.Clone(d)
			}
		}
	}
	return map[string]any{}
}

func (s *Server) startRunFor(ctx context.Context, wf *model.Workflow, input map[string]any) (*model.Run, error) {
	if !wf.Enabled || wf.PublishedAt == nil {
		return nil, errors.New("workflow is not published")
	}
	merged := triggerDefaults(wf)
	maps.Copy(merged, input)
	return s.Engine.Start(ctx, wf, merged)
}

func (s *Server) startRun(w http.ResponseWriter, r *http.Request) {
	wf, err := s.Store.GetWorkflow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	var req struct {
		Input map[string]any `json:"input"`
	}
	if err := decode(r, &req); err != nil && !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "EOF") {
		errJSON(w, 400, err.Error())
		return
	}
	run, err := s.startRunFor(engine.WithActor(r.Context(), principal(r).Actor()), wf, req.Input)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.audit(r, "run.start", "workflow:"+wf.ID, run.ID, nil)
	writeJSON(w, 202, run)
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.Store.ListRuns(r.Context(), r.URL.Query().Get("workflowId"), limit)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, runs)
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.Store.GetRun(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.Store.GetRun(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	p := principal(r)
	if run.StartedBy != p.Actor() && !p.Can(auth.PermWorkflowsManage) {
		errJSON(w, 403, "forbidden: only the initiator or an admin can cancel this run")
		return
	}
	if err := s.Engine.Cancel(r.Context(), run.ID); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "run.cancel", "run:"+run.ID, run.ID, nil)
	w.WriteHeader(204)
}

func (s *Server) runLogs(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	logs, err := s.Store.ListLogs(r.Context(), r.PathValue("id"), after, 1000)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, logs)
}

func (s *Server) runAudit(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.ListAudit(r.Context(), r.PathValue("id"), 200)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) allAudit(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.ListAudit(r.Context(), "", 500)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, a)
}

// ---- approvals ----

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	aps, err := s.Store.ListApprovals(r.Context(), model.ApprovalStatus(r.URL.Query().Get("status")))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, aps)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Decision  string `json:"decision"`
		Comment   string `json:"comment"`
		CommitSHA string `json:"commitSha,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if req.Decision != "approve" && req.Decision != "reject" {
		errJSON(w, 400, `decision must be "approve" or "reject"`)
		return
	}
	if len(req.Comment) > 2000 {
		errJSON(w, 400, "comment too long")
		return
	}
	p := principal(r)
	ap0, err := s.Store.GetApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if ap0.Status != model.ApprovalPending {
		errJSON(w, 409, engine.ErrAlreadyDecided.Error())
		return
	}
	// Policy (kind, min_role) comes from the SIGNED workflow definition, not
	// from the approval row, so a database edit cannot weaken the gate.
	node, err := s.approvalNode(r.Context(), ap0)
	if err != nil {
		s.Log.Warn("approval policy lookup failed", "approval", ap0.ID, "err", err)
		errJSON(w, 409, "approval policy cannot be verified")
		return
	}
	kind, _ := node.Config["kind"].(string)
	minRole := engine.MinRoleOf(node)
	deny := func(code int, reason, msg string) {
		s.audit(r, "approval.denied", "approval:"+ap0.ID, ap0.RunID, map[string]any{"reason": reason})
		errJSON(w, code, msg)
	}
	// Reviewers are never widened beyond min_role: approvals:decide is
	// necessary but not sufficient.
	if !p.Dev && auth.MaxRank(p.Roles) < auth.RoleRank[minRole] {
		deny(403, "below_min_role", "forbidden: this approval requires role "+minRole+" or higher")
		return
	}
	// Separation of duties: whoever started a run cannot approve its gates.
	if started, _ := ap0.Context["startedBy"].(string); started == p.Actor() && !s.AllowSelfApproval && !p.Dev {
		s.audit(r, "approval.self_approval_denied", "approval:"+ap0.ID, ap0.RunID, nil)
		errJSON(w, 403, "forbidden: you started this run, another approver must decide")
		return
	}
	// Production approvals need MFA (when enforced) and a fresh step-up.
	if kind == engine.ApprovalProduction && req.Decision == "approve" && !s.AllowProdApprovalWithoutMFA && !p.MFAEnabled && !p.Dev {
		deny(403, "mfa_required", "forbidden: production approvals require multi-factor authentication; enroll MFA first")
		return
	}
	if kind == engine.ApprovalProduction && req.Decision == "approve" {
		maxAge := s.FreshSession
		if maxAge <= 0 {
			maxAge = 10 * time.Minute
		}
		if !p.FreshWithin(maxAge, time.Now()) {
			s.audit(r, "approval.reauth_required", "approval:"+ap0.ID, ap0.RunID, nil)
			writeJSON(w, 401, map[string]any{"error": "reauth_required", "maxAgeSeconds": int(maxAge.Seconds())})
			return
		}
	}
	// PR-bound approvals: SoD against the PR author/committers and binding to
	// the LIVE head SHA, both fetched from the VCS now (fail closed).
	if repo, n := prBinding(ap0.Context); repo != "" && n > 0 && req.Decision == "approve" {
		src := s.VCSFacts
		if src == nil {
			src = gitops.NoVCS{}
		}
		facts, err := src.PRFacts(r.Context(), repo, n)
		if err != nil {
			s.Log.Warn("PR facts unavailable", "approval", ap0.ID, "err", err)
			deny(503, "vcs_unavailable", "cannot verify the pull request right now; refusing to approve")
			return
		}
		email := strings.ToLower(p.Email)
		if !p.Dev && email != "" && slices.Contains(facts.Emails, email) {
			deny(403, "pr_author_or_committer", "forbidden: you authored or committed to this pull request")
			return
		}
		if req.CommitSHA == "" || req.CommitSHA != facts.HeadSHA {
			deny(409, "head_moved", "the pull request head is not the commit you reviewed; reload and review again")
			return
		}
	}
	// The actor is ALWAYS the authenticated principal, never a body field.
	ap, err := s.Engine.Decide(r.Context(), ap0.ID, req.Decision == "approve", p.Actor(), req.Comment, req.CommitSHA)
	switch {
	case errors.Is(err, engine.ErrSHAMismatch):
		errJSON(w, 409, err.Error())
	case errors.Is(err, engine.ErrAlreadyDecided):
		errJSON(w, 409, err.Error())
	case errors.Is(err, engine.ErrHumanRequired):
		errJSON(w, 403, err.Error())
	case err != nil:
		s.storeErr(w, err)
	default:
		writeJSON(w, 200, ap)
	}
}

// webhookGate is the GatedEnqueuer check for machine-started runs.
func (s *Server) webhookGate(ctx context.Context, wf *model.Workflow) error {
	if wf.PublishedAt == nil || wf.Publication == nil {
		return errors.New("workflow is not published")
	}
	if s.Signer != nil {
		if err := s.Signer.VerifyWorkflow(wf); err != nil {
			return err
		}
	}
	if err := engine.ValidateForRun(wf.Definition); err != nil {
		return err
	}
	if !slices.Contains(wf.Publication.Perms, string(auth.PermWorkflowsRun)) {
		return errors.New("publication does not delegate workflows:run")
	}
	return nil
}

// approvalNode loads the approval's node from the (signature-verified)
// workflow definition of its run.
func (s *Server) approvalNode(ctx context.Context, ap *model.Approval) (model.Node, error) {
	run, err := s.Store.GetRun(ctx, ap.RunID)
	if err != nil {
		return model.Node{}, err
	}
	wf, err := s.Store.GetWorkflow(ctx, run.WorkflowID)
	if err != nil {
		return model.Node{}, err
	}
	if s.Engine != nil && s.Engine.Verifier != nil {
		if err := s.Engine.Verifier.VerifyWorkflow(wf); err != nil {
			return model.Node{}, err
		}
	}
	for _, n := range wf.Definition.Nodes {
		if n.ID == ap.NodeID {
			if n.Type != model.NodeApproval {
				return model.Node{}, errors.New("approval node is not an approval")
			}
			return n, nil
		}
	}
	return model.Node{}, errors.New("approval node not in workflow")
}

func prBinding(c map[string]any) (string, int) {
	repo, _ := c["repo"].(string)
	switch n := c["prNumber"].(type) {
	case float64:
		return repo, int(n)
	case int:
		return repo, n
	case int64:
		return repo, int(n)
	}
	return repo, 0
}

// ---- providers ----

var providerKinds = map[string]bool{"openai_compatible": true, "anthropic": true, "gemini": true, "ollama": true, "local": true}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Store.ListProviders(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, ps)
}

// ValidateBaseURL: https only for remote kinds; local kinds may use http.
func ValidateBaseURL(kind, raw string) error {
	if raw == "" {
		if kind == "ollama" || kind == "local" {
			return errors.New("baseUrl is required for local models")
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("baseUrl must be an absolute URL without credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if kind == "ollama" || kind == "local" {
			return nil
		}
	}
	return errors.New("baseUrl must use https (http is only allowed for local models)")
}

func (s *Server) createProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string         `json:"name"`
		Kind         string         `json:"kind"`
		BaseURL      string         `json:"baseUrl"`
		DefaultModel string         `json:"defaultModel"`
		APIKey       string         `json:"apiKey"`
		Options      map[string]any `json:"options"`
	}
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 80 || !providerKinds[req.Kind] || req.DefaultModel == "" {
		errJSON(w, 400, "name, kind (openai_compatible|anthropic|gemini|ollama|local) and defaultModel are required")
		return
	}
	if err := ValidateBaseURL(req.Kind, req.BaseURL); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if v, ok := req.Options["langchain"]; ok {
		if _, isBool := v.(bool); !isBool {
			errJSON(w, 400, "options.langchain must be a boolean")
			return
		}
	}
	if req.APIKey == "" && req.Kind != "ollama" && req.Kind != "local" {
		errJSON(w, 400, "apiKey is required for remote providers")
		return
	}
	now := time.Now().UTC()
	p := &model.Provider{ID: uuid.NewString(), Name: req.Name, Kind: req.Kind, BaseURL: req.BaseURL, DefaultModel: req.DefaultModel,
		Options: req.Options, CreatedAt: now, UpdatedAt: now}
	if req.APIKey != "" {
		if !principal(r).Can(auth.PermSecretsManage) {
			errJSON(w, 403, "forbidden: storing an API key requires secrets:manage")
			return
		}
		env, err := s.Keyring.Encrypt([]byte(req.APIKey), "provider:"+p.ID)
		if err != nil {
			errJSON(w, 500, "encryption failed")
			return
		}
		p.EncryptedKey, p.KeyHint = env, secrets.KeyHint(req.APIKey)
	}
	req.APIKey = "" // drop plaintext reference ASAP
	if err := s.Store.CreateProvider(r.Context(), p); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "provider.create", "provider:"+p.ID, "", map[string]any{"name": p.Name, "kind": p.Kind})
	writeJSON(w, 201, p) // EncryptedKey has json:"-"
}

// setProviderLangChain toggles the optional LangChain engine for one provider.
// The worker must also have the [langchain] extra and FLOWPILOT_LANGCHAIN_ENABLED=1.
func (s *Server) setProviderLangChain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil || req.Enabled == nil {
		errJSON(w, 400, `body must be {"enabled": true|false}`)
		return
	}
	id := r.PathValue("id")
	if err := s.Store.SetProviderOption(r.Context(), id, "langchain", *req.Enabled); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "provider.update", "provider:"+id, "", map[string]any{"langchain": *req.Enabled})
	p, err := s.Store.GetProvider(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, p) // EncryptedKey has json:"-"
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteProvider(r.Context(), r.PathValue("id")); err != nil {
		s.storeErr(w, err)
		return
	}
	s.audit(r, "provider.delete", "provider:"+r.PathValue("id"), "", nil)
	w.WriteHeader(204)
}

func (s *Server) testProvider(w http.ResponseWriter, r *http.Request) {
	prov, err := s.Dispatcher.ResolveProvider(r.Context(), r.PathValue("id"))
	if err != nil {
		errJSON(w, 404, "provider not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := s.Dispatcher.Do(ctx, queue.JobProviderTest, prov, "", "", map[string]any{})
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "result": out})
}

// ---- issues (Sentry) ----

func (s *Server) listIssues(w http.ResponseWriter, r *http.Request) {
	if s.Sentry == nil {
		errJSON(w, 503, "Sentry is not configured (SENTRY_AUTH_TOKEN)")
		return
	}
	org, project := r.URL.Query().Get("org"), r.URL.Query().Get("project")
	if org == "" || project == "" {
		errJSON(w, 400, "org and project query parameters are required")
		return
	}
	issues, err := s.Sentry.ListProjectIssues(r.Context(), org, project, sentry.ListOptions{Query: r.URL.Query().Get("query"), MaxPages: 1, Limit: 50})
	if err != nil {
		var apiErr *sentry.APIError
		if errors.As(err, &apiErr) {
			errJSON(w, 502, fmt.Sprintf("sentry returned HTTP %d", apiErr.Status))
			return
		}
		errJSON(w, 502, "sentry request failed")
		return
	}
	type row struct {
		sentry.Issue
		Impact float64 `json:"impact"`
	}
	out := make([]row, 0, len(issues))
	for _, is := range issues {
		is.Title = sentry.RedactString(is.Title)
		is.Culprit = sentry.RedactString(is.Culprit)
		out = append(out, row{Issue: is, Impact: sentry.ImpactScore(sentry.ImpactInput{Users: is.UserCount, Events: sentry.Atoi(is.Count), Level: is.Level, Regression: is.Substatus == "regressed"})})
	}
	writeJSON(w, 200, out)
}

// ---- Sentry webhook ----

var (
	webhookWorkflowRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	requestIDRe       = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
)

// sentryWebhook receives Sentry integration webhooks.
// Controls (ported/merged from the Sentry Autofix module's hardened webhook):
// body cap (maxBody, 1 MiB) -> HMAC-SHA256 over the RAW body with a
// constant-time compare (empty secret = refuse) -> uniform 401 for every
// authentication failure -> timestamp freshness (defence in depth; not signed
// by Sentry) -> Request-ID replay dedup that is Forgotten if the run cannot be
// started -> strict identifier validation. Webhook bodies are never logged.
func (s *Server) sentryWebhook(w http.ResponseWriter, r *http.Request) {
	unauthorized := func() { errJSON(w, http.StatusUnauthorized, "unauthorized") }
	if s.WebhookSecret == "" {
		unauthorized() // misconfiguration must not turn into "accept everything"
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		errJSON(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	if sentry.VerifySignature(body, r.Header.Get("Sentry-Hook-Signature"), s.WebhookSecret) != nil ||
		sentry.VerifyTimestamp(r.Header.Get("Sentry-Hook-Timestamp"), 10*time.Minute, time.Now()) != nil {
		unauthorized()
		return
	}
	wfID := r.PathValue("workflowId")
	if !webhookWorkflowRe.MatchString(wfID) {
		errJSON(w, http.StatusNotFound, "workflow not found")
		return
	}
	issue, trigger, err := sentry.ParseIssueWebhook(r.Header.Get("Sentry-Hook-Resource"), body)
	if err != nil {
		errJSON(w, http.StatusBadRequest, "malformed payload")
		return
	}
	if !trigger {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	if !trust.ValidIssueID(issue.ID) {
		errJSON(w, http.StatusBadRequest, "malformed payload")
		return
	}
	wf, err := s.Store.GetWorkflow(r.Context(), wfID)
	if err != nil || !wf.Enabled {
		errJSON(w, http.StatusNotFound, "workflow not found")
		return
	}
	// Gated enqueue (after HMAC): only a published, signature-valid graph
	// with a valid run identity that passes fresh validation can be started
	// by the webhook; otherwise nothing is enqueued and the nonce is not
	// consumed, so Sentry's retry works once a human publishes.
	if err := s.webhookGate(r.Context(), wf); err != nil {
		s.Log.Warn("webhook refused by gate", "workflow", wf.ID, "err", err)
		errJSON(w, http.StatusServiceUnavailable, "could not start run")
		return
	}
	nonce := ""
	if rid := r.Header.Get("Request-ID"); rid != "" && s.WebhookNonces != nil {
		if !requestIDRe.MatchString(rid) {
			errJSON(w, http.StatusBadRequest, "malformed request id")
			return
		}
		nonce = "sentry-hook:" + rid
		fresh, err := s.WebhookNonces.Remember(r.Context(), nonce, 24*time.Hour)
		if err != nil {
			errJSON(w, http.StatusServiceUnavailable, "try again")
			return
		}
		if !fresh {
			writeJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
			return
		}
	}
	run, err := s.startRunFor(engine.WithActor(context.WithoutCancel(r.Context()), "system:sentry-webhook"), wf, map[string]any{"issueId": issue.ID})
	if err != nil {
		if nonce != "" {
			_ = s.WebhookNonces.Forget(context.WithoutCancel(r.Context()), nonce) // let Sentry's retry through
		}
		errJSON(w, http.StatusServiceUnavailable, "could not start run")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted", "runId": run.ID})
}
