# Contributing to FlowPilot

Thanks for helping! FlowPilot is MIT licensed; by contributing you agree your
work is released under the same license.

## Dev loop

```bash
make keygen > .env.local        # never commit it (.env* is git-ignored)
make dev-api                    # Go API on :8080 (memory store unless DATABASE_URL)
make dev-worker                 # Python worker (needs REDIS_URL)
make dev-web                    # Vite on :5173 (proxies /api)
make test                       # go test -race, pytest, vitest
make lint security              # go vet, oxlint, govulncheck, gosec, bandit, pip-audit, npm audit
```

## Rules

- **Never commit secrets.** `.env.example` holds placeholders only. CI runs gitleaks.
- **Security controls need regression tests.** Name them `TestSec*` (Go),
  `test_security*` (Python), or put them in `frontend/src/test/security.test.ts`.
- **AI/LLM output is untrusted.** Anything model-authored must go through
  `backend/internal/trust` before it touches git, URLs, logs or the UI.
- **Server-side authorization only.** UI permission checks are UX; every API
  route must be wrapped in `auth.Require(...)` (enforced by
  `TestSecEveryRouteRequiresPermission`).
- Production promotion must stay a human approval. PRs that automate it will be closed.
- Keep PRs focused, describe the threat-model impact, and update SECURITY.md if a
  control changes.

## Reporting vulnerabilities

Please do **not** open a public issue. Use GitHub's private vulnerability
reporting on this repository (Security → Report a vulnerability).
