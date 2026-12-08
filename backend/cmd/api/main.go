// Command api runs the FlowPilot REST API and workflow orchestrator.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/aijobs"
	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/autofix"
	"github.com/SkinnyShugo/flowpilot/backend/internal/config"
	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/httpapi"
	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
	"github.com/SkinnyShugo/flowpilot/backend/internal/logging"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
	"github.com/SkinnyShugo/flowpilot/backend/internal/oidc"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sandbox"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
	"github.com/SkinnyShugo/flowpilot/backend/internal/templates"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(os.Stdout, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	km, err := kms.Build(ctx, cfg.KMS)
	if err != nil {
		return fmt.Errorf("kms: %w", err)
	}
	if km.Status.Dev {
		log.Warn(kms.DevWarning, "kekProvider", cfg.KMS.KEKProvider, "signingProvider", cfg.KMS.SigningProvider)
	}
	keyring, err := secrets.BuildKeyring(cfg.MasterKeys, cfg.ActiveKeyID, km.KEK)
	if err != nil {
		return err
	}
	signer := secrets.NewWorkflowSignerFrom(km.Signer)
	kmsStatus := func() kms.Status {
		st := km.Status
		st.ActiveKEK, st.ReadableKEKs = keyring.ActiveID(), keyring.KeyIDs()
		return st
	}

	var st store.Store
	if cfg.Store == "memory" {
		log.Warn("using in-memory store: data is lost on restart")
		st = store.NewMemory()
	} else {
		pg, err := store.NewPostgres(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		st = pg
	}
	defer st.Close()

	var q queue.Queue
	var nonces secrets.NonceStore = secrets.NewMemoryNonces()
	if cfg.RedisURL != "" {
		var workers map[string]queue.WorkerScope
		if cfg.WorkersJSON != "" {
			if err := json.Unmarshal([]byte(cfg.WorkersJSON), &workers); err != nil {
				return errors.New(`FLOWPILOT_WORKERS must be JSON {"worker-id": {"tenant": "default", "jobTypes": ["ai.complete"]}}`)
			}
		} else {
			log.Warn("FLOWPILOT_WORKERS not set: workers share one result key (dev only); configure scoped worker identities")
		}
		rq, err := queue.NewRedisScoped(ctx, cfg.RedisURL, cfg.JobHMACKey, cfg.Tenant, workers)
		if err != nil {
			return err
		}
		if cfg.JobSigning == "ed25519" {
			js, err := secrets.NewJobSigner(km.Signer, 0)
			if err != nil {
				return err
			}
			rq.UseJobSigner(js)
			log.Info("jobs are Ed25519-signed; workers need FLOWPILOT_JOB_VERIFY_KEYS (fpctl job-pubkey)", "kid", js.KeyID())
		} else {
			log.Warn("FLOWPILOT_JOB_SIGNING=hmac: workers hold the shared job key and could forge jobs (dev only)")
		}
		q, nonces = rq, rq
	} else {
		log.Warn("REDIS_URL not set: AI jobs will fail (no workers attached)")
		q = queue.NewMemory(func(_ context.Context, j queue.Job) queue.Result {
			return queue.Result{JobID: j.ID, Error: "no AI worker attached (set REDIS_URL and start ai-workers)"}
		})
	}
	defer q.Close()

	// Notifiers: structured log always; Slack if configured.
	notifiers := notify.Multi{notify.Log{Logger: log}}
	if cfg.SlackWebhookURL != "" {
		notifiers = append(notifiers, notify.SlackWebhook{URL: cfg.SlackWebhookURL})
	}

	reg := engine.NewRegistry()
	engine.RegisterBuiltins(reg)
	disp := &aijobs.Dispatcher{Queue: q, Store: st, Timeout: cfg.AITimeout, Keyring: keyring}
	aijobs.Register(reg, disp, notifiers)

	var sentryClient *sentry.Client
	deps := &autofix.Deps{Store: st, Notifier: notifiers, Tests: sandbox.Runner{Mode: cfg.SandboxMode, Image: cfg.SandboxImage},
		Agent:    autofix.WorkerAgent{D: disp, AllowRemote: os.Getenv("FLOWPILOT_ALLOW_REMOTE_LLM_FOR_SENTRY") == "true"},
		Policies: map[string]gitops.MergePolicy{}, SentryBaseURL: cfg.SentryBaseURL}
	if cfg.SentryToken != "" {
		sc, err := sentry.NewSafeClient(cfg.SentryBaseURL, cfg.SentryToken, os.Getenv("SENTRY_ALLOW_INTERNAL_BASE_URL") == "true")
		if err != nil {
			log.Error("invalid SENTRY_BASE_URL", "err", err)
			os.Exit(1)
		}
		sentryClient = sc
		deps.Issues = sentryClient
		deps.Watcher = autofix.SentryStagingWatcher{Source: sentryClient}
	}
	var ts gitops.TokenSource
	var vcsFacts gitops.PRFactsSource = gitops.NoVCS{} // fail closed until a VCS is configured
	switch {
	case cfg.GitHubAppID != "" && len(cfg.GitHubAppKey) > 0:
		ts = &gitops.GitHubApp{AppID: cfg.GitHubAppID, InstallationID: cfg.GitHubInstallationID, PrivateKeyPEM: cfg.GitHubAppKey, APIBase: cfg.GitHubAPIBase}
	case cfg.GitHubToken != "":
		log.Warn("using a static GitHub token; prefer a GitHub App installation token")
		ts = gitops.StaticToken(cfg.GitHubToken)
	}
	if ts != nil {
		gh := gitops.NewGitHub(cfg.GitHubAPIBase, ts)
		vcs := autofix.GitHubVCS{GH: gh}
		deps.VCS, deps.Work = vcs, autofix.GitWorkspace{Root: cfg.WorkDir, VCS: vcs}
		vcsFacts = gh
	}
	if raw := os.Getenv("FLOWPILOT_REPO_POLICIES"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deps.Policies); err != nil {
			return errors.New("FLOWPILOT_REPO_POLICIES must be JSON {\"owner/repo\": {\"autoMergeStaging\": bool, \"stagingBranch\": str}}")
		}
	}
	autofix.Register(reg, deps)

	eng := engine.New(st, reg, log)
	eng.Verifier = signer
	// Run/approval seals use a key derived from the API-only signing key
	// (workers never see it; the database never stores it).
	sealer, err := secrets.NewStateSealer([]byte(cfg.StateSealKey))
	if err != nil {
		return err
	}
	eng.Sealer, eng.EnforceRunIdentity = sealer, true

	if os.Getenv("FLOWPILOT_SEED_TEMPLATES") != "false" {
		if err := seed(ctx, st, signer); err != nil {
			log.Warn("seeding templates failed", "err", err)
		}
	}
	resume(ctx, st, eng, log)

	// RBAC: the role -> permission mapping lives in the DB; seed defaults
	// (idempotent - existing custom grants are kept).
	if err := st.SeedRBAC(ctx, auth.DefaultRolePermissions()); err != nil {
		return err
	}
	if email := os.Getenv("FLOWPILOT_BOOTSTRAP_ADMIN_EMAIL"); email != "" {
		pwFile := os.Getenv("FLOWPILOT_BOOTSTRAP_ADMIN_PASSWORD_FILE")
		if pwFile == "" {
			return errors.New("FLOWPILOT_BOOTSTRAP_ADMIN_PASSWORD_FILE is required with FLOWPILOT_BOOTSTRAP_ADMIN_EMAIL")
		}
		pw, err := os.ReadFile(pwFile) // #nosec G304,G703 -- operator-supplied path
		if err != nil {
			return errors.New("cannot read FLOWPILOT_BOOTSTRAP_ADMIN_PASSWORD_FILE")
		}
		created, err := httpapi.BootstrapAdmin(ctx, st, email, strings.TrimRight(string(pw), "\r\n"))
		if err != nil {
			return err
		}
		if created {
			log.Info("bootstrap admin created", "email", email)
		}
	}
	if len(cfg.JWTSecret) < 32 {
		return errors.New("FLOWPILOT_JWT_SECRET must be >= 32 bytes (run: make keygen)")
	}
	var dev *auth.Principal
	if cfg.DevAuth && !cfg.Production() {
		log.Warn("FLOWPILOT_DEV_AUTH is on: requests WITHOUT a token act as a dev admin. Never use in production.")
		dev = &auth.Principal{Subject: "dev-admin", Name: "Dev Admin", Roles: []string{auth.RoleAdmin}, Dev: true,
			Permissions: auth.DefaultRolePermissions()[auth.RoleAdmin]}
	}
	oidcProviders, err := oidc.Parse(cfg.OIDCProvidersJSON, cfg.PublicURL, cfg.Production())
	if err != nil {
		return err
	}
	for _, p := range oidcProviders {
		if err := p.CheckRoles(httpapi.ValidRole); err != nil {
			return err
		}
		log.Info("SSO provider configured", "id", p.Cfg.ID, "issuer", p.Cfg.Issuer, "redirectUri", p.RedirectURL())
	}
	if !cfg.PasswordLogin && len(oidcProviders) == 0 {
		return errors.New("FLOWPILOT_PASSWORD_LOGIN=false needs at least one FLOWPILOT_OIDC_PROVIDERS entry")
	}
	srv := &httpapi.Server{Store: st, Engine: eng, Queue: q, Keyring: keyring, Signer: signer, Dispatcher: disp, Sentry: sentryClient, Log: log,
		Verifier:     &auth.Verifier{Secret: cfg.JWTSecret, Issuer: cfg.JWTIssuer, Audience: cfg.JWTAudience, Tenant: cfg.Tenant},
		DevPrincipal: dev, WebhookSecret: cfg.SentryWebhookSecret, WebhookNonces: nonces, CORSOrigins: cfg.CORSOrigin,
		Production: cfg.Production(), RateLimit: httpapi.NewRateLimiter(300, time.Minute),
		LoginLimit: httpapi.NewLoginLimiter(10, time.Minute), AllowSelfApproval: os.Getenv("FLOWPILOT_ALLOW_SELF_APPROVAL") == "true",
		VCSFacts: vcsFacts, KMSStatus: kmsStatus,
		MFARequiredRoles: cfg.MFARequiredRoles, AllowProdApprovalWithoutMFA: !cfg.MFAProdApprovals, DisablePasswordLogin: !cfg.PasswordLogin,
		OIDC: oidcProviders, PublicURL: cfg.PublicURL, MFAIssuer: cfg.MFAIssuer}

	if cfg.SentryPollInterval > 0 && sentryClient != nil && cfg.SentryPollWorkflow != "" {
		wf, err := st.GetWorkflow(ctx, cfg.SentryPollWorkflow)
		if err == nil {
			defaults := map[string]any{}
			for _, n := range wf.Definition.Nodes {
				if n.Type == model.NodeTrigger {
					defaults, _ = n.Config["defaults"].(map[string]any)
				}
			}
			org, _ := defaults["sentryOrg"].(string)
			project, _ := defaults["sentryProject"].(string)
			p := &autofix.Poller{Source: sentryClient, Store: st, WorkflowID: wf.ID, Org: org, Project: project, Interval: cfg.SentryPollInterval, Log: log,
				Start: func(ctx context.Context, id string, in map[string]any) error {
					w, err := st.GetWorkflow(ctx, id)
					if err != nil {
						return err
					}
					merged := map[string]any{}
					for k, v := range defaults {
						merged[k] = v
					}
					for k, v := range in {
						merged[k] = v
					}
					_, err = eng.Start(engine.WithActor(ctx, "system:sentry-poller"), w, merged)
					return err
				}}
			go p.Run(ctx)
			log.Info("sentry poller started", "interval", cfg.SentryPollInterval.String())
		} else {
			log.Warn("SENTRY_POLL_WORKFLOW_ID not found; poller disabled")
		}
	}

	httpSrv := &http.Server{Addr: cfg.HTTPAddr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	errCh := make(chan error, 1)
	go func() {
		log.Info("FlowPilot API listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return httpSrv.Shutdown(sctx)
}

// seed creates the built-in templates as workflows on an empty database.
func seed(ctx context.Context, st store.Store, signer *secrets.WorkflowSigner) error {
	existing, err := st.ListWorkflows(ctx)
	if err != nil || len(existing) > 0 {
		return err
	}
	ts, err := templates.Builtins()
	if err != nil {
		return err
	}
	for _, t := range ts {
		now := time.Now().UTC()
		wf := &model.Workflow{ID: uuid.NewString(), Name: t.Name, Description: strings.TrimSpace(t.Description), Template: t.ID,
			Definition: t.Definition, Enabled: true, CreatedAt: now, UpdatedAt: now, PublishedAt: &now, PublishedBy: "system:seed"}
		if err := signer.SignWorkflow(wf); err != nil {
			return err
		}
		if err := st.CreateWorkflow(ctx, wf); err != nil {
			return err
		}
	}
	return nil
}

// resume restarts runs that were in flight when the process stopped.
func resume(ctx context.Context, st store.Store, eng *engine.Engine, log *slog.Logger) {
	runs, err := st.ListRuns(ctx, "", 500)
	if err != nil {
		return
	}
	for _, r := range runs {
		if r.Status == model.StatusRunning || r.Status == model.StatusPending {
			if err := eng.Requeue(ctx, r.ID); err != nil {
				log.Warn("not resuming run", "run_id", r.ID, "err", err)
			} else {
				log.Info("resuming run", "run_id", r.ID)
			}
		}
	}
}
