# 18 — Docker and Compose

> **Course:** [index](00-index.md) · previous: [17](17-testing.md) · next: [19 — Security model](19-security-model.md)

## Learning goals

- Read multi-stage Dockerfiles and know why the final image is small.
- Run containers as non-root, read-only, with no capabilities.
- Use Compose health checks and dependency ordering.
- Pass secrets as files, not in images or the repository.

## Files covered

| File | What it does |
|---|---|
| `backend/Dockerfile` | Go build → small Alpine runtime |
| `ai-workers/Dockerfile` | Python build with optional extras |
| `docker-compose.yml` | the stack, hardening anchors |

## Concepts first

**Image vs container.** An image is a read-only filesystem + metadata; a
container is a running instance.

**Multi-stage builds.** `FROM golang AS build` compiles; `FROM alpine` copies
only the binary. Compilers and source never reach production.

**Layer caching.** `COPY go.mod go.sum` + `go mod download` *before* `COPY . .`
means dependency downloads are cached until the module files change.

**Least privilege for containers.** `USER 10001` (not root),
`read_only: true` + `tmpfs`, `cap_drop: [ALL]`, `no-new-privileges`.

**YAML anchors.** `x-hardening: &hardening` defines a block; `<<: *hardening`
merges it into each service.

## The code, walked through

<!-- excerpt path="backend/Dockerfile" from="FROM golang:1.27.4-alpine AS build" to="^ENTRYPOINT" -->
`backend/Dockerfile` lines 2–18

```dockerfile
FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/fpctl ./cmd/fpctl

FROM alpine:3.22
# git: the hardened git layer (gitops/hardened.go) shells out to it; ca-certificates: TLS to Sentry/GitHub/LLM APIs.
RUN apk add --no-cache ca-certificates git && adduser -D -u 10001 flowpilot && mkdir -p /work && chown flowpilot /work
COPY --from=build /out/api /out/fpctl /usr/local/bin/
USER 10001
ENV HTTP_ADDR=:8080 FLOWPILOT_WORKDIR=/work
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/api"]
```
<!-- /excerpt -->

- The Go version is pinned to the patched toolchain (1.27.3 had GO-2026-6859).
- `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`: a static binary without local
  paths or debug symbols.
- Runtime needs `git` (the hardened git layer shells out to it) and CA
  certificates; a dedicated UID owns `/work` only.

<!-- excerpt path="ai-workers/Dockerfile" from="FROM python:3.13-slim AS build" to="^CMD" -->
`ai-workers/Dockerfile` lines 2–15

```dockerfile
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY flowpilot_workers ./flowpilot_workers
ARG EXTRAS=""
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir --prefix=/install ".${EXTRAS:+[$EXTRAS]}"

FROM python:3.13-slim
RUN useradd --uid 10002 --create-home worker
COPY --from=build /install /usr/local
USER 10002
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import os,redis;redis.Redis.from_url(os.environ['REDIS_URL']).ping()" || exit 1
CMD ["python", "-m", "flowpilot_workers.worker"]
```
<!-- /excerpt -->

`--prefix=/install` installs into a directory that is copied wholesale;
`EXTRAS` lets `WORKER_EXTRAS=ml` (TensorFlow) or `langchain` opt in at build
time.

<!-- excerpt path="docker-compose.yml" from="x-hardening: &hardening" to="^    environment:" -->
`docker-compose.yml` lines 5–15

```yaml
x-hardening: &hardening
  restart: unless-stopped
  security_opt: ["no-new-privileges:true"]
  cap_drop: ["ALL"]

services:
  postgres:
    image: postgres:17-alpine
    <<: *hardening
    cap_add: ["CHOWN", "SETUID", "SETGID", "FOWNER", "DAC_OVERRIDE"]
    environment:
```
<!-- /excerpt -->

Postgres needs a few capabilities back (it switches users at start-up); Redis
gets a password from `.env` and append-only persistence; both have health
checks so the API starts only when they are ready (`condition: service_healthy`).
Ports are published on `127.0.0.1` only — put a TLS reverse proxy in front.

## Why it is designed this way

One `docker compose up` gives a hardened single host. Kubernetes users can map
the same settings to `securityContext`.

## Security notes

- Secrets: `.env` (git-ignored) and `./secrets/admin_password` mounted as a
  Compose secret; never baked into images.
- Verified 2026-12-08: all images build and the stack becomes healthy
  (SECURITY.md FP-P10). Still open: image scanning and a TLS example.

## Try it

```bash
cp .env.example .env
make -s keygen > .env.secrets     # copy the values into .env, then delete .env.secrets
make admin-password
FLOWPILOT_JOB_HMAC_KEY=<value from .env> make -s worker-key ID=worker-1 TENANT=default   # add output to .env
docker compose up -d --build && docker compose ps
docker compose exec api id      # uid=10001 — not root
docker compose exec api touch /x   # fails: read-only filesystem
```

## Recap

- Multi-stage, pinned, static, non-root, read-only, no capabilities.
- Health checks gate start-up order.
- Secrets as files; ports on localhost; TLS in front.
