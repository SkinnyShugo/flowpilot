# FlowPilot

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.27.4-00ADD8)
![Python](https://img.shields.io/badge/Python-3.13-3776AB)
![React](https://img.shields.io/badge/React-19-61DAFB)
![Status](https://img.shields.io/badge/status-NOT%20PRODUCTION%20READY-red)

**FlowPilot** is an open-source, self-hostable AI workflow platform: a visual
n8n/Opero-style builder, a Go orchestration engine with human approval gates,
Python AI workers that talk to *any* model (OpenAI-compatible APIs including
xAI, Anthropic, Gemini, and local models via Ollama / LM Studio / llama.cpp),
and a built-in **Sentry → AI fix → PR → staging** pipeline where production
promotion is always a human decision.

> **Status: NOT PRODUCTION READY.** See [SECURITY.md](SECURITY.md) for the
> security assessment, open findings and what still needs live verification.

![Dashboard](docs/screenshots/dashboard.png)

## Features

- **Visual builder** (React Flow): Trigger, Validate, Identify, AI Process, AI Task,
  Action, If/Else (true/false branches), Approval and Notify nodes; zoom, pan,
  minimap, Save Draft / Publish. The server validates every save (DAG, no cycles,
  known node types) and strictly validates on publish.
- **Signed workflows**: published definitions are signed with Ed25519 and the
  signature is verified before every run and resume. Tampered rows do not run.
- **Any AI provider**: provider plugins (OpenAI-compatible, Anthropic, Gemini,
  Ollama/local) with API keys sealed with AES-256-GCM (envelope + key rotation).
- **Queue with integrity**: Redis Streams jobs are **Ed25519-signed** by the API
  (workers hold public keys only; expiry + nonce stop replay), results are
  HMAC-signed with per-worker keys, and event-bearing payloads are encrypted.
- **Key management**: the envelope KEK and the signing key can live in
  **HashiCorp Vault Transit** or **AWS KMS**; local keys are for development only
  and refused in production. Re-wrap after rotation from the UI or `fpctl rewrap`.
- **SSO + MFA**: OpenID Connect (Google, Microsoft Entra ID, Keycloak, any OIDC
  provider) with PKCE, JIT provisioning and group → role mapping; TOTP MFA with
  recovery codes, required for admins and production approvals by default.
- **AuthN/AuthZ**: Argon2id passwords, 10-minute JWT access tokens (memory only in
  the browser), rotating refresh tokens in HttpOnly/Secure/SameSite=Strict cookies
  with reuse detection, CSRF protection, login rate-limit + lockout, DB-backed RBAC
  (Admin, Workflow Editor, Developer, Approver, Operator, Viewer), owner checks, separation of
  duties on approvals, full audit log.
- **Sentry autofix**: detect → hunt → scope → plan → fix → test (sandboxed) → PR →
  staging merge (policy) → re-test → notify → *human* production gate bound to the
  exact commit SHA. AI output is untrusted and passes a single trust boundary
  (path policy, diff validator, `git apply --numstat` cross-check, post-commit
  verification, hooks disabled).
- **Optional TensorFlow** anomaly / severity models with a pure-Python fallback.
- **Ops**: structured JSON logs, `/healthz` + `/readyz`, env-based config, Docker
  Compose with dropped capabilities and read-only containers.

## Architecture

```mermaid
flowchart LR
  UI[React UI<br/>builder, dashboard, logs] -->|Bearer JWT| API[Go API + engine]
  UI -->|refresh cookie + CSRF| API
  Sentry[(Sentry)] -->|HMAC webhook| API
  API --> PG[(Postgres<br/>workflows, runs, users, audit)]
  API -->|HMAC-signed jobs| R[(Redis Streams)]
  R --> W[Python AI workers]
  W -->|signed results| R
  W --> LLM[OpenAI-compatible / Anthropic / Gemini / Ollama]
  API -->|go-git + GitHub App| GH[(GitHub)]
  API -->|docker --network none| SB[Test sandbox]
```

## Quick start (Docker Compose)

```bash
git clone https://github.com/SkinnyShugo/flowpilot.git && cd flowpilot
cp .env.example .env
make keygen >> .env            # fresh encryption, signing, HMAC and JWT keys
make admin-password            # writes secrets/admin_password (chmod 600)
# edit .env: FLOWPILOT_BOOTSTRAP_ADMIN_EMAIL, providers, optional Sentry/GitHub
docker compose up -d --build
open http://localhost:3000     # sign in with the bootstrap admin (API: :8080)
```

Local models: `docker compose --profile ollama up -d`, then add an **Ollama**
provider with base URL `http://ollama:11434/v1`.

See **[BUILDING.md](BUILDING.md)** for development setup, the crypto design,
the If/Else engine, TensorFlow, auth, and the Sentry pipeline.

## Screenshots

| Login | Users & roles | Workflows |
|---|---|---|
| ![](docs/screenshots/login.png) | ![](docs/screenshots/users.png) | ![](docs/screenshots/workflows.png) |
| **Builder** | **Runs** | **Approvals** |
| ![](docs/screenshots/builder.png) | ![](docs/screenshots/runs.png) | ![](docs/screenshots/approvals.png) |
| **Providers** | **Coding** | **Log grid** |
| ![](docs/screenshots/providers.png) | ![](docs/screenshots/coding.png) | ![](docs/screenshots/log-grid.png) |
| **SSO sign-in** | **Keycloak (IdP)** | **Signed in via SSO** |
| ![](docs/screenshots/sso-login.png) | ![](docs/screenshots/keycloak-login.png) | ![](docs/screenshots/sso-dashboard.png) |
| **MFA enrollment** | **MFA challenge** | **Key management (Vault)** |
| ![](docs/screenshots/mfa-enroll.png) | ![](docs/screenshots/mfa-challenge.png) | ![](docs/screenshots/kms-settings.png) |

(Captured 2026-12-08 with headless Chrome against a local Postgres + Redis + worker stack, Vault Transit and Keycloak 26.4; example data and throwaway test users only — the enrollment screenshot shows a never-activated secret of a since-disabled test account.)

## Repository layout

```
backend/      Go API, DAG engine, auth, Sentry client, git/GitHub, sandbox, queue
ai-workers/   Python workers: provider plugins, crypto interop, redaction, ML
frontend/     React + TypeScript + Vite + Tailwind v4 + shadcn/ui + React Flow
docs/         Screenshots, Sentry autofix notes, learn/ (the course)
```

## Learn the codebase

[**docs/learn**](docs/learn/00-index.md) is a numbered course that teaches the
concepts first (Go, HTTP, JWT, RBAC, DAGs, Redis Streams, HMAC, React, Docker,
STRIDE…) and then walks through the real code with excerpts that CI keeps in
sync with the source. Start at [00-index](docs/learn/00-index.md).

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md): dev loop, tests, commit rules.
- CI: [ci/github-actions-ci.yml](ci/github-actions-ci.yml) — move it to `.github/workflows/` to enable (see [ci/README.md](ci/README.md)).
- [SECURITY.md](SECURITY.md): threat model, findings, how to report a vulnerability.

## License

[MIT](LICENSE) © 2026 Kamogelo Kingsley Kgwedi (SkinnyShugo)
