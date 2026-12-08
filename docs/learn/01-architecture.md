# 01 — Repo layout and architecture

> **Course:** [index](00-index.md) · next: [02 — Go config, logging and health](02-go-config-logging-health.md)

## Learning goals

- Name the five runtime processes and what each one is allowed to do.
- Find any feature's code by following the directory layout.
- Explain the trust boundaries and why LLM output sits on the wrong side of all of them.
- Trace one request (run a workflow) from the browser to a worker and back.

## Files covered

| Path | What it is |
|---|---|
| `backend/cmd/api` | the API + orchestrator binary (Go) |
| `backend/cmd/fpctl` | admin helper: key generation, passwords, worker keys |
| `backend/internal/*` | Go packages (one concern each) |
| `ai-workers/flowpilot_workers` | Python workers that call AI providers |
| `frontend/src` | React + TypeScript single-page app |
| `docker-compose.yml` | how the processes run together |

## Concepts first

**Monorepo.** One git repository holds several programs in different
languages. Each top-level folder has its own build tool: `go` for `backend/`,
`pip`/`pyproject.toml` for `ai-workers/`, `npm` for `frontend/`. The `Makefile`
at the root ties them together (`make test` runs all three suites).

**Go packages.** In Go a directory is a package. `internal/` is special: code
under `backend/internal/` can only be imported by code inside `backend/`, which
keeps the API surface small. `cmd/<name>/main.go` is the convention for
binaries.

**Trust boundary.** A line across which data must be checked because the other
side might be hostile. FlowPilot treats the browser, Sentry webhooks, the
Redis queue, workers, git repositories and — most importantly — **every
LLM response** as untrusted.

**Orchestrator vs worker.** The API decides *what* happens (which workflow
step runs, who may approve). Workers only do *compute* (call a model, run an
anomaly detector). Workers have no database access and cannot approve or
publish anything.

## The code, walked through

### The binary's entry point

<!-- excerpt path="backend/cmd/api/main.go" from="func main() {" to="^}" -->
`backend/cmd/api/main.go` lines 38–43

```go
func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}
```
<!-- /excerpt -->

`main` does one thing: call `run()` and turn an error into a log line and exit
code 1. Putting the real work in `run() error` means every failure path is a
plain `return err` — no `os.Exit` scattered around, so deferred cleanups run.

### The processes (from Compose)

<!-- excerpt path="docker-compose.yml" from="  api:" to="^  web:" -->
`docker-compose.yml` lines 40–71

```yaml
  api:
    build: ./backend
    <<: *hardening
    read_only: true
    tmpfs: ["/tmp"]
    env_file: [.env]
    environment:
      FLOWPILOT_STORE: postgres
      DATABASE_URL: postgres://flowpilot:${POSTGRES_PASSWORD}@postgres:5432/flowpilot?sslmode=disable
      REDIS_URL: redis://:${REDIS_PASSWORD}@redis:6379/0
      FLOWPILOT_WORKDIR: /work
    volumes: ["work:/work"]
    secrets: [admin_password]   # make admin-password; mounted at /run/secrets/admin_password
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    ports: ["127.0.0.1:8080:8080"]

  worker:
    build:
      context: ./ai-workers
      args: { EXTRAS: "${WORKER_EXTRAS:-}" }
    <<: *hardening
    read_only: true
    tmpfs: ["/tmp"]
    env_file: [worker.env]   # NOT .env: workers never see API-only secrets (worker.env.example)
    environment:
      REDIS_URL: redis://:${REDIS_PASSWORD}@redis:6379/0
    depends_on:
      redis: { condition: service_healthy }

  web:
```
<!-- /excerpt -->

- **api** gets the database URL and Redis URL. It is the only process that
  talks to Postgres. `read_only: true` and `tmpfs` mean the container cannot
  write to its own filesystem except `/tmp` and the `work` volume.
- **worker** gets only Redis. Its identity (`FLOWPILOT_WORKER_ID/KEY`) comes
  from `.env` and is scoped to one tenant and a list of job types (lesson 07).
- `depends_on … condition: service_healthy` delays start until Postgres and
  Redis pass their health checks.

### One request, end to end

1. The browser (lesson 14) sends `POST /api/v1/workflows/{id}/run` with a
   bearer token.
2. Middleware (lesson 03) logs, rate-limits, checks CORS and size; `auth`
   (lessons 04–05) resolves the user **from the database** and checks
   `workflows:run`.
3. The engine (lesson 06) verifies the workflow's Ed25519 signature, re-checks
   the security invariants, and walks the DAG.
4. An AI node becomes a signed job on the tenant's Redis stream (lesson 07).
5. A Python worker (lesson 10) verifies the job, calls the provider (lesson 11)
   after redaction, and pushes a result signed with its own key.
6. The engine verifies the result, stores step output, and continues — or
   pauses at an approval node for a human (lesson 16).

## Why it is designed this way

- **Go for the control plane** — static binary, strong standard library for
  HTTP and crypto, easy concurrency. **Python for AI** — every provider SDK and
  TensorFlow live there. A queue between them keeps the languages decoupled.
- **One engine, one auth system, one audit log.** When the Sentry module was
  merged, its ideas were re-implemented inside these rather than adding a
  second stack — two authorization systems always drift apart.

## Security notes

- The **API is the only writer** to the database. A compromised worker can
  return a bad *result* for a job type it is allowed to run, but cannot edit
  workflows, approve or read other tenants' jobs.
- LLM output is validated by `backend/internal/trust` before it touches git,
  URLs, logs or the UI (lesson 09).

## Try it

```bash
ls backend/internal                # one directory per concern
grep -rn "func Require" backend/internal/auth   # where permissions are enforced
make test                          # all three test suites
```

Break it: in `docker-compose.yml`, imagine adding `DATABASE_URL` to the
`worker` service. Which boundary from this lesson would that erase? (Answer:
workers would gain direct DB write access — the API would no longer be the
single enforcement point.)

## Recap

- Five processes: api, worker, web, postgres, redis (+ optional ollama).
- `backend/internal/<concern>`; `ai-workers/flowpilot_workers`; `frontend/src`.
- The API decides; workers compute; humans approve.
- Everything from an LLM is untrusted input.
