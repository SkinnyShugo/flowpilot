# Learn FlowPilot — a course through a real codebase

FlowPilot is small enough to read end to end and big enough to be real: a Go
API and workflow engine, Python AI workers, a React + TypeScript builder,
Postgres, Redis, Docker, applied cryptography and an optional TensorFlow
module. This course teaches the **languages and ideas first**, then walks the
**actual committed code** line by line.

Every code block in these lessons is generated from the repository by
`scripts/learn_excerpts.py`, with its file and line range in the caption. CI
fails when an excerpt drifts from the code, so what you read is what runs.

## Who it is for

You can already program in at least one language. You do **not** need to know
Go, Python, TypeScript, React, TensorFlow or cryptography — each lesson
introduces what it uses.

## Prerequisites

| Tool | Why | Check |
|---|---|---|
| git | clone, diffs | `git --version` |
| Go 1.27.4+ | backend lessons | `go version` |
| Python 3.13 | worker lessons | `python3 --version` |
| Node.js 22+ | frontend lessons | `node --version` |
| Docker (optional) | lesson 18 | `docker --version` |
| Postgres 17 + Redis 8 (optional) | lessons 05, 07 "try it" against real servers | – |

```bash
git clone https://github.com/SkinnyShugo/flowpilot && cd flowpilot
make test      # Go, Python and frontend tests should all pass before you start
```

## Reading order

| # | Lesson | You learn | Languages / tools |
|---|---|---|---|
| 01 | [Repo layout and architecture](01-architecture.md) | how the pieces talk, trust boundaries | – |
| 02 | [Go config, logging and health](02-go-config-logging-health.md) | Go basics, env config, slog, graceful shutdown | Go |
| 03 | [HTTP API and middleware](03-http-api-middleware.md) | `net/http`, handlers, middleware chains | Go |
| 04 | [Authentication](04-authn.md) | Argon2id, JWT, refresh rotation, CSRF, step-up | Go, crypto |
| 05 | [Authorization (RBAC) and audit](05-authz-rbac-audit.md) | permissions, roles, deny-by-default, append-only audit | Go, SQL |
| 06 | [Engine: DAGs, If/Else, joins, signing](06-engine-dag.md) | graphs, topological order, Ed25519, invariants | Go, crypto |
| 07 | [Queue and worker protocol](07-queue-workers.md) | Redis Streams, HMAC messages, scoped workers | Go, Redis |
| 08 | [Sentry client and webhook HMAC](08-sentry-webhook.md) | HTTP clients, SSRF, webhook verification | Go |
| 09 | [Autofix pipeline, diff guard, gitops](09-autofix-gitops.md) | untrusted model output, git hardening | Go |
| 10 | [Python worker loop](10-python-worker.md) | Python basics, pydantic, Redis consumer groups | Python |
| 11 | [Provider adapters and plugins](11-providers-plugins.md) | protocols, entry points, SDKs | Python |
| 12 | [Python crypto: AES-GCM envelopes](12-python-crypto.md) | authenticated encryption, AAD, Go interop | Python, crypto |
| 13 | [TensorFlow anomaly module](13-tensorflow-anomaly.md) | tensors, autoencoders, graceful fallback | Python, TensorFlow |
| 14 | [React app, auth context, protected routes](14-react-app-auth.md) | TS types, React components, context, routing | TS, React |
| 15 | [The React Flow builder](15-react-flow-builder.md) | state, drag-and-drop, undo/redo, zod | TS, React |
| 16 | [Dashboard, approvals and logs UI](16-dashboard-approvals-logs.md) | data fetching, step-up UX | TS, React |
| 17 | [Testing](17-testing.md) | Go tests, pytest, vitest, real-server tests | all |
| 18 | [Docker and Compose](18-docker-compose.md) | images, multi-stage builds, hardening | Docker |
| 19 | [Security model](19-security-model.md) | STRIDE, trust boundaries, where each control lives | – |

Optional: [20 — LangChain engine](20-langchain.md) (only if you install the
`langchain` extra).

Hardening track (after 19):

| # | Lesson | You learn | Languages / tools |
|---|---|---|---|
| 21 | [Key providers: local, Vault, AWS KMS](21-kms.md) | KEK vs DEK, AAD in a KMS, fail closed, re-wrap | Go, Python, Vault, AWS |
| 22 | [Ed25519 job signing](22-job-signing.md) | asymmetric job auth, replay and downgrade defences | Go, Python, crypto |
| 23 | [MFA: TOTP and recovery codes](23-mfa-totp.md) | RFC 6238, replay CAS, atomic lockout, role enforcement | Go, SQL, React |
| 24 | [OIDC single sign-on](24-oidc-sso.md) | auth code + PKCE, ID-token validation, JIT + group mapping | Go, Keycloak, React |

## How each lesson is built

Learning goals → files covered → **concepts first** → the code, walked through →
why it is designed that way → security notes → **try it** → recap. The
[template](_template.md) is what contributors use; see CONTRIBUTING.md for the
rule that every feature ships with a lesson.
