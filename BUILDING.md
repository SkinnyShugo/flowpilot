# Building FlowPilot

This is the complete guide: local development, configuration, architecture and
the design of every security-relevant subsystem. Status: **NOT PRODUCTION
READY** (see [SECURITY.md](SECURITY.md)).

New to the code? Follow the course in [docs/learn](docs/learn/00-index.md):
one lesson per subsystem, with excerpts checked against the source by
`scripts/check-lessons` (`make check`).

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
is created only when the users table is empty. Create other users on the
**Users** page (Admin, `users:manage`) or via `POST /api/v1/users`.

Workers need a scoped identity in production (§7a):
`FLOWPILOT_JOB_HMAC_KEY=... make worker-key ID=worker-1 TENANT=default` prints
`FLOWPILOT_WORKER_ID/TENANT/KEY` for that worker only; list it in the API's
`FLOWPILOT_WORKERS`. In development you can leave both unset (shared-key mode,
with a warning).

`FLOWPILOT_DEV_AUTH=true` (development only, refused when
`FLOWPILOT_ENV=production`) makes requests *without* a token act as a dev admin.

## 3. Tests

```bash
make test         # go test -race ./... ; pytest ; vitest
make security     # govulncheck, gosec, bandit, pip-audit, npm audit (see SECURITY.md §6)
```

Optional real-server tests (skipped when unset; **the targets are wiped**, use
throwaway databases):

```bash
FLOWPILOT_TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/fp_test?sslmode=disable \
FLOWPILOT_TEST_REDIS_URL=redis://:pass@127.0.0.1:6379/15 \
  go test -race ./internal/store/ ./internal/queue/
```

End-to-end check (what SECURITY.md §6 reports): start Postgres + Redis, the API
with `FLOWPILOT_STORE=postgres`, `FLOWPILOT_DEV_AUTH` **unset**, a bootstrap
admin password file and `FLOWPILOT_WORKERS`; a worker with its own
`FLOWPILOT_WORKER_*`; a local fake LLM as a `local` provider. Then drive the API
as a client: login → CSRF refresh → create users → RBAC 403s → provider test →
publish + run the onboarding template → gate workflow with a second approver →
audit → logout. Start processes with a clean environment (`env -i ...`) so a
stray `FLOWPILOT_DEV_AUTH` in your shell cannot leak in, and grep the logs for
every secret value afterwards.

Migrations are embedded (`backend/internal/store/migrations`, applied in order
at startup): `0001_init`, `0002_auth`, `0003_auth_time` (server-side
`auth_time` per session family), `0004_integrity` (state seals, append-only
`audit_log`/`run_logs`, immutable decided approvals).

### Docker / Compose

Verified 2026-12-08 with Docker 26.1.5 + Compose 2.26.1:

```bash
cp .env.example .env && make keygen >> .env      # then delete the placeholder lines keygen replaced
make admin-password                               # ./secrets/admin_password (must be readable by the api container user)
FLOWPILOT_JOB_HMAC_KEY=<from .env> make worker-key ID=worker-1 TENANT=default >> .env
docker compose up -d --build                      # api :8080, web :3000 (127.0.0.1 only)
```

The API waits up to 30 s for Postgres at startup, then exits with an error.
If containers cannot reach each other (`Operation timed out` between services),
check for host firewall rules dropping bridge forwarding (e.g. a leftover
`iptables-legacy` `FORWARD DROP` policy) — that is a host issue, not Compose.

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
- **Joins**: a node runs when any input is active; guarded handlers (and
  `config.join: "all"`) require all inputs. Edges may carry optional
  `sourcePort`/`targetPort`.
- **Security invariants** (`engine/invariants.go`) run at publish **and on every
  run after signature verification** (`ValidateForRun`): Create PR has a single
  input from a passing Run Tests, tests sit behind Diff Guard, Diff Guard behind
  Validate Plan, approvals have a role floor, test commands cannot come from
  node config. Trust between steps is looked up by handler type (`uses`), never
  by node id.
- **Run identity**: publishing records a signed publication (publisher, frozen
  delegable perms, 90-day expiry). Runs execute with those perms ∩ the
  publisher's current perms. Re-publish after changing roles or after the v2
  signature change.
- **State seals**: runs and approvals carry an HMAC seal (key derived from the
  signing key); a DB edit makes the engine refuse the row (`ErrStateTampered`).

### Builder

Workflows → open a draft. Drag nodes from the palette onto the canvas, connect
handles (edges animate orange), select + `Delete`/`Backspace` to remove,
`Ctrl/Cmd+Z` / `Ctrl/Cmd+Shift+Z` for undo/redo. Node settings are validated
with zod in the side panel; server validation errors from save/publish are
shown inline on the offending node. Publishing needs `workflows:publish`.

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

| Permission | Admin | Workflow Editor | Developer | Approver | Operator | Viewer |
|---|---|---|---|---|---|---|
| workflows:read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| workflows:run | ✓ | ✓ | ✓ | | ✓ | |
| workflows:create / edit | ✓ | ✓ | ✓ | | | |
| workflows:publish | ✓ | ✓ | | | | |
| workflows:manage_all (others' workflows) | ✓ | | | | | |
| approvals:decide | ✓ | | | ✓ | | |
| providers:manage, secrets:manage, users:manage, audit:read | ✓ | | | | | |
| issues:read | ✓ | ✓ | ✓ | ✓ | ✓ | |

Role ranks (approval `minRole` floors): viewer 0 < operator 1 < developer =
workflow_editor 2 < approver 3 < admin 4. The Sentry module's
`release_manager` maps to **approver**.

- **Tenant / auth_time**: access tokens carry `tid` (`FLOWPILOT_TENANT`,
  default `default`) and `auth_time`. The authoritative `auth_time` is stored
  per session family, survives refresh rotation, and is only bumped by
  `POST /api/v1/auth/reauth` (password).
- **Approvals**: policy (`kind`, `minRole`, `separationOfDuties`,
  `requireFreshSession`) comes from the signed node. Production approvals need
  a session younger than 10 min (else 401 `reauth_required`; the UI prompts for
  the password). PR-bound approvals fetch the PR author, commit emails and head
  SHA from GitHub; with no VCS configured they fail closed (503).

- **Deny by default**: every API route is wrapped in `auth.Require(perm)`
  (test-enforced). Object-level checks: only the owner (or `workflows:manage_all`)
  may edit/publish/delete a workflow; only the initiator (or admin) may cancel a run.
- **Workers** (§7a) verify API-signed jobs and sign results with their own
  scoped key; jobs carry the initiating actor (`user:<id>` / `system:<component>`) for audit.
- **OIDC**: `auth.IdentityProvider` is a placeholder interface (code flow + PKCE,
  JWKS validation, explicit group→role mapping). Not implemented.
- The UI hides actions you lack permission for. **This is UX only**; the server
  enforces everything.

## 7a. Scoped workers and per-tenant queues

- Jobs go to the Redis stream `flowpilot:jobs:<tenant>`; a worker reads only
  `FLOWPILOT_TENANT`'s stream and drops jobs for another tenant.
- API: `FLOWPILOT_WORKERS='{"worker-1":{"tenant":"default","jobTypes":["ai.complete","provider.test"]}}'`
  (required when `FLOWPILOT_ENV=production`).
- Worker: `FLOWPILOT_WORKER_ID`, `FLOWPILOT_WORKER_KEY` (= HMAC(job key,
  `flowpilot:worker-key:v1\n<tenant>\n<id>`), from `make worker-key`), `FLOWPILOT_TENANT`.
- A result is accepted only if its `kid` is a configured worker of the job's
  tenant whose `jobTypes` includes the job type, it verifies with that worker's
  key, and its `worker_id` equals the `kid`. Results for jobs this API instance
  did not enqueue are refused.
- Upgrade note: jobs left in the old un-suffixed `flowpilot:jobs` stream are
  not consumed; drain workers before upgrading.

## 8. AI providers

Add providers on the Providers page (`providers:manage`; storing an API key also
needs `secrets:manage`). Remote kinds require `https://`; local kinds (`ollama`,
`local`) may use `http://` and need no key. Plugins register via the Python
entry-point group `flowpilot.providers`.

## 8a. Optional LangChain engine

AI Process / AI Task nodes have an **Engine** setting: `native` (default, the
built-in SDK adapters) or `langchain`. The LangChain engine is an adapter in the
worker (`ai-workers/flowpilot_workers/langchain_engine.py`) behind the same job
interface; it is **off by default** and needs all three of:

1. The extra: `pip install -e "ai-workers[langchain]"` (Docker:
   `WORKER_EXTRAS=langchain docker compose build worker`). It installs
   `langchain-core`, `langchain-openai`, `langchain-anthropic`,
   `langchain-google-genai` and `langchain-ollama` (pinned major versions).
2. `FLOWPILOT_LANGCHAIN_ENABLED=1` in the worker environment.
3. The per-provider toggle on the Providers page (`providers:manage`; calls
   `PUT /api/v1/providers/{id}/langchain {"enabled": true}`, audited as
   `provider.update`).

"Test connection" reports the worker's LangChain status (not installed /
disabled / ready / test call result) under each provider. A node set to
`langchain` fails with a clear message when any of the three is missing; the
worker keeps working without the extra.

What it supports: a simple chain (`ChatPromptTemplate | chat model`) and
tool calling with **declarative** tools:

```json
{"engine": "langchain", "prompt": "Where is order {{$input.id}}?",
 "tools": [{"name": "lookup_order", "description": "Find an order",
            "parameters": {"type": "object", "properties": {"id": {"type": "string"}}}}],
 "toolChoice": "auto"}
```

FlowPilot never executes tools: the node output gets `tool_calls`
(`[{name, args, id}]`, only bound names) for downstream Validate / If-Else /
Approval nodes. Kind mapping: `openai_compatible`/`local` → `ChatOpenAI`
(with `base_url`), `anthropic` → `ChatAnthropic`, `gemini` →
`ChatGoogleGenerativeAI`, `ollama` → `ChatOllama` (the `/v1` suffix is removed).
Keys come only from the encrypted store; LangSmith tracing is forced off unless
`FLOWPILOT_LANGCHAIN_TRACING=1`; the autofix pipeline always uses `native`.
See SECURITY.md FP-LC and lesson [20](docs/learn/20-langchain.md).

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
