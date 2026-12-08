# Building FlowPilot

This is the complete guide: local development, configuration, architecture and
the design of every security-relevant subsystem. Status: **NOT PRODUCTION
READY** (see [SECURITY.md](SECURITY.md)).

## 1. Prerequisites

| Tool | Version |
|---|---|
| Go | 1.27.4+ (pinned via `toolchain go1.27.4`; 1.27.3 has GO-2026-6859 in `net/http`) |
| Python | 3.13 |
| Node.js | 22+ |
| Postgres / Redis | 17 / 8 (or `docker compose`) |
| git | required at runtime by the API (hardened git layer) |
| Docker | for Compose and the test sandbox (`SANDBOX_MODE=docker`) |

## 2. Local development

```bash
cp .env.example .env && make keygen >> .env && make admin-password
docker compose up -d postgres redis          # or run them natively
make dev-api      # backend: go run ./cmd/api
make dev-worker   # ai-workers: python -m flowpilot_workers.worker
make dev-web      # frontend: vite (http://localhost:5173, proxies /api)
```

The API refuses to start without `FLOWPILOT_JWT_SECRET` (>= 32 bytes), the
master key ring, the signing key and the job HMAC key. `make keygen` prints
fresh random values; nothing is hard-coded.

First login: set `FLOWPILOT_BOOTSTRAP_ADMIN_EMAIL` and
`FLOWPILOT_BOOTSTRAP_ADMIN_PASSWORD_FILE` (a file, never an env var). The admin
is created only when the users table is empty. Create other users via
`POST /api/v1/users` (Admin).

`FLOWPILOT_DEV_AUTH=true` (development only, refused when
`FLOWPILOT_ENV=production`) makes requests *without* a token act as a dev admin.

## 3. Tests

```bash
make test         # go test -race ./... ; pytest ; vitest
make security     # govulncheck, gosec, bandit, pip-audit, npm audit (see SECURITY.md §6)
```

## 4. Architecture

- **backend/** (Go): `cmd/api` (HTTP API + orchestrator), `cmd/fpctl` (keygen,
  password). Packages: `engine` (DAG), `httpapi`, `auth`, `store` (Postgres +
  memory, embedded migrations), `queue` (Redis Streams), `secrets` (crypto),
  `aijobs` (AI dispatch), `autofix` (Sentry pipeline), `sentry`, `gitops`,
  `trust` (single trust boundary for model output), `sandbox`, `notify`.
- **ai-workers/** (Python): consume signed jobs, call providers, return signed
  results. Handler allowlist: `ai.complete`, `ai.code_fix`, `provider.test`, `ml.anomaly`.
- **frontend/** (React 19 + TS + Vite + Tailwind v4 + shadcn/ui + @xyflow/react, Monaco).

## 5. Workflow engine

- Definitions are DAGs (`nodes`, `edges`). Saving a **draft** checks: no cycles,
  unique ids, known node types, registered handlers. **Publishing** additionally
  checks: exactly one trigger, required config (`if_else.path`, `ai_*.prompt`
  unless `uses`, `validate.required`, notify title/message), both If/Else
  branches present, every node reachable.
- **If/Else**: evaluates `config.path` (e.g. `$input.type`) with an operator
  (`truthy`, `eq`, `neq`, `contains`, `gt`, `lt`, ...). Edges carry
  `branch: "true" | "false"`; the untaken branch is marked *skipped* and the skip
  propagates to nodes reachable only through it.
- **Approval** nodes pause the run and create an approval. Decisions require a
  human principal with `approvals:decide`; the run initiator cannot decide its
  own gates (`FLOWPILOT_ALLOW_SELF_APPROVAL=false`); when an upstream step
  produced a `commitSha`, the approve request must echo that SHA.
- Node types: `trigger`, `validate`, `identify`, `ai_process`, `ai_task`,
  `action` (`uses:` a registered handler), `if_else`, `approval`, `notify`.

## 6. Cryptography (standard libraries only)

| Purpose | Algorithm | Notes |
|---|---|---|
| Provider API keys, sealed job payloads/results | AES-256-GCM, 96-bit random nonce | Envelope `fpenc:v1`, key id for rotation, AAD binds context (`provider:<id>`, `job:<id>`, `result:<id>`) |
| Workflow integrity | Ed25519 over canonical JSON | Signed on save/publish, verified before every run/resume |
| Job messages | HMAC-SHA256 over `fp-job:v1\n<ts>\n<nonce>\n<payload>` | ±5 min window, nonce stored in Redis (replay) |
| Passwords | Argon2id (m=64 MiB, t=3, p=2), PHC string | Dummy verification for unknown users (timing) |
| Access tokens | HS256 JWT, `alg` pinned, iss/aud/exp checked | 10 min TTL; user/session state re-checked per request |
| Refresh tokens | 256-bit random, SHA-256 stored | Rotated on every use, reuse revokes the family |
| Webhooks | HMAC-SHA256 hex over raw body, constant time | Sentry `Sentry-Hook-Signature` |

Go and Python interoperate (test vectors in both test suites).

## 7. Authentication and authorization

- **Login** `POST /api/v1/auth/login` → `{accessToken, expiresIn, csrfToken, user}`;
  sets `fp_refresh` (HttpOnly, Secure, SameSite=Strict, Path=/api/v1/auth) and
  `fp_csrf` (readable by the SPA). Generic error for every failure; per-IP rate
  limit (10/min) and per-account lockout (5 failures → 15 min). All attempts audited.
- **Refresh** `POST /api/v1/auth/refresh` requires `X-CSRF-Token` =
  HMAC(jwtSecret, "csrf:"+session) and an allowed `Origin` (if sent). The refresh
  token rotates; replaying an old one revokes the whole session (audited).
- **Logout** revokes the session; existing access tokens stop working on the next
  request because the middleware checks that the session is active.
- **API calls** use `Authorization: Bearer` only (cookies are not accepted), so
  they are not CSRF-able. The SPA keeps the access token **in memory**
  (never localStorage/sessionStorage) and restores the session via refresh.
- **RBAC** lives in the DB (`roles`, `permissions`, `role_permissions`,
  `user_roles`), seeded from `auth.DefaultRolePermissions()` at startup:

| Permission | Admin | Workflow Editor | Developer | Approver | Viewer |
|---|---|---|---|---|---|
| workflows:read | ✓ | ✓ | ✓ | ✓ | ✓ |
| workflows:create / edit / run | ✓ | ✓ | ✓ | | |
| workflows:publish | ✓ | ✓ | | | |
| workflows:manage_all (others' workflows) | ✓ | | | | |
| approvals:decide | ✓ | | | ✓ | |
| providers:manage, secrets:manage, users:manage, audit:read | ✓ | | | | |
| issues:read | ✓ | ✓ | ✓ | ✓ | |

- **Deny by default**: every API route is wrapped in `auth.Require(perm)`
  (test-enforced). Object-level checks: only the owner (or `workflows:manage_all`)
  may edit/publish/delete a workflow; only the initiator (or admin) may cancel a run.
- **Workers** authenticate to the API's queue with the shared HMAC key; jobs carry
  the initiating actor (`user:<id>` / `system:<component>`) for audit.
- **OIDC**: `auth.IdentityProvider` is a placeholder interface (code flow + PKCE,
  JWKS validation, explicit group→role mapping). Not implemented.
- The UI hides actions you lack permission for. **This is UX only**; the server
  enforces everything.

## 8. AI providers

Add providers on the Providers page (`providers:manage`; storing an API key also
needs `secrets:manage`). Remote kinds require `https://`; local kinds (`ollama`,
`local`) may use `http://` and need no key. Plugins register via the Python
entry-point group `flowpilot.providers`.

## 9. Optional TensorFlow

`pip install -e "ai-workers[ml]"` installs `tensorflow-cpu`. `ml.anomaly` uses a
small dense autoencoder when TF is importable, otherwise a robust z-score.
Severity uses a heuristic unless `FLOWPILOT_SEVERITY_MODEL` points to a saved
model. `FLOWPILOT_DISABLE_TF=1` forces the fallback.

## 10. Sentry autofix pipeline

See [docs/sentry-autofix.md](docs/sentry-autofix.md). Key points: per-run
org/project/repo, `SENTRY_BASE_URL` (e.g. `https://de.sentry.io`), least-scope
tokens (`event:read`, `project:read`), events redacted before any LLM call,
remote LLMs refused for Sentry data unless `FLOWPILOT_ALLOW_REMOTE_LLM_FOR_SENTRY=true`,
test commands only from operator config (`FLOWPILOT_REPO_POLICIES[...].testCommands`),
fix branches `fix/sentry-*` only, production promotion is a human approval.

## 11. Production checklist (not yet sufficient)

`FLOWPILOT_ENV=production`, TLS in front of the web/API, `SANDBOX_MODE=docker`,
GitHub App (not a PAT) limited to `contents:write` on `fix/sentry-*` via branch
rulesets and no `workflows` permission, branch protection on `main`/`staging`,
Redis password + TLS, Postgres TLS, backups, secret files mounted read-only,
log shipping. Then work through the open items in SECURITY.md.
