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

## Lessons (docs/learn) — required with every feature

FlowPilot doubles as a course ([docs/learn](docs/learn/00-index.md)). The rule:

- **Every new feature, language, library or tool ships with a new or updated
  lesson** under `docs/learn/`, written from [`_template.md`](docs/learn/_template.md):
  concepts first, then the real code, walked through, then a "try it".
- Code in lessons is **never pasted by hand**. Mark an excerpt with
  `<!-- excerpt path="..." from="..." to="..." -->` … `<!-- /excerpt -->` and run
  `make learn-excerpts`. Captions show the exact file and line range.
- `scripts/check-lessons` (in `make check` and CI) fails when `backend/`,
  `ai-workers/` or `frontend/src/` change with no change under `docs/learn/`,
  and when any excerpt no longer matches the code. When an excerpt moves,
  re-read the walkthrough next to it — the checker cannot tell whether your
  prose is still true.
- Pure refactors, dependency bumps or typo fixes that teach nothing new may opt
  out with `[no-lesson]` in a commit message or the PR body. Say why.

## Reporting vulnerabilities

Please do **not** open a public issue. Use GitHub's private vulnerability
reporting on this repository (Security → Report a vulnerability).
