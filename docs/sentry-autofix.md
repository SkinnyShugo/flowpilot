# Sentry autofix pipeline

Template `sentry-autofix` (backend/internal/templates/builtin/sentry-autofix.yaml).

| # | Stage | Handler | Notes |
|---|---|---|---|
| 1 | Detect | `sentry.detect` | Issue from webhook (`issueId`) or poller; IDs validated |
| 2 | Hunt | `sentry.hunt` | Latest event, in-app frames → repo paths, suspect commits via blame |
| 3 | Scope | `sentry.scope` | Impact score; If/Else `fixable` gate |
| 4 | Plan | `sentry.plan` | LLM plan; files must be a subset of hunted files (no widening) |
| 5 | Fix | `sentry.fix` | LLM full-file edits → `trust.ValidateEdits` (path policy, size caps) |
| 6 | Test | `sentry.test` | Sandbox (`docker --network none`, no secrets); commands from operator policy only; fails closed if none |
| 7 | PR | `sentry.pr` | `fix/sentry-<shortId>` branch, explicit-path commit, hooks disabled, post-commit verification, fenced model text |
| 8 | Staging | `sentry.staging_merge` | Only if repo policy `autoMergeStaging=true` and checks green; never `main`/production |
| 9 | Re-test | `sentry.retest` | Watches Sentry for recurrence on staging; bounded retries |
| 10 | Notify | `sentry.notify` | PR link, diff summary, manual steps |
| – | Production gate | approval | **Human only**, bound to the PR commit SHA. FlowPilot never deploys or merges to production |

## Configuration

- `SENTRY_BASE_URL` (`https://de.sentry.io` / `https://us.sentry.io`), `https` only, SSRF-guarded dialer, no redirects.
- `SENTRY_AUTH_TOKEN`: internal-integration token with `event:read`, `project:read` (no write scopes; the client has no write methods).
- `SENTRY_WEBHOOK_SECRET`: integration client secret; webhook URL `POST /webhooks/sentry/{workflowId}`.
- Per-run `sentryOrg`, `sentryProject`, `repo`, `baseBranch` (trigger defaults or run input).
- `FLOWPILOT_REPO_POLICIES`: `{"owner/repo": {"autoMergeStaging": false, "stagingBranch": "staging", "testCommands": ["go test ./..."]}}`.
- GitHub: prefer a GitHub App (`GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY_FILE`). Permissions: `contents:write`, `pull_requests:write`, `checks:read`; **no** `workflows`. Restrict writes to `fix/sentry-*` with a branch ruleset; protect `main` and `staging` (required reviews + status checks, no force push).

## Data handling (POPIA / GDPR)

Stack traces, breadcrumbs and messages are redacted (emails, tokens, keys,
card numbers, IPs, …) before any LLM call; job payloads containing event data
are AES-GCM sealed in Redis; webhook bodies are never logged; remote LLMs are
refused for Sentry data unless explicitly allowed.
