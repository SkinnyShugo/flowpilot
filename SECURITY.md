# FlowPilot security assessment

**Production status: NOT PRODUCTION READY**

Assessment date: 2026-12-08. Scope: this repository at the commit that contains
this file (backend Go API/engine, Python AI workers, React UI, Docker Compose,
CI), including the hardened Sentry autofix module merged into it.

> Principles applied: evidence beats assumptions; client-side checks are not
> security; authentication is not authorization; AI/LLM output is untrusted;
> scanners and tests do not prove security. Nothing here claims FlowPilot is
> secure. `references/SECURITY.md` (the methodology reference named in the
> brief) was **not available** to this assessment; the methodology was applied
> from the brief's text.

## Reporting a vulnerability

Use GitHub private vulnerability reporting on this repository (Security →
Report a vulnerability). Please do not open public issues for vulnerabilities.

## 1. Detected stack / activated workflows

```
Detected Stack:
  - Go 1.27.4 HTTP API (net/http, slog, pgx v5, go-redis, go-git v5, x/crypto/argon2)
  - Python 3.13 workers (openai, anthropic, google-genai, cryptography, redis, pydantic; optional tensorflow-cpu)
  - React 19 + TypeScript + Vite 8 SPA (@xyflow/react, Monaco, shadcn/ui)
  - Postgres 17, Redis 8 Streams, Docker Compose, GitHub Actions
  - External: Sentry API + webhooks, GitHub REST/App, LLM provider APIs, Slack/SMTP
Activated Security Workflows:
  - Authentication & session management (Argon2id, JWT, refresh rotation, CSRF, lockout)
  - Authorization (RBAC, object-level/IDOR, separation of duties, deny by default)
  - Cryptography review (AES-GCM envelopes, Ed25519 signing, HMAC jobs/webhooks)
  - Input validation & injection (SQL, path traversal, git argument/patch injection, SSRF)
  - LLM / AI output trust boundary (prompt injection, model-authored diffs, PR text)
  - Secrets management & logging/PII (redaction, POPIA/GDPR)
  - Supply chain (govulncheck, gosec, pip-audit, bandit, npm audit, gitleaks)
  - Container & deployment hardening (Compose, Dockerfiles, CI permissions)
  - Web security (CSP, security headers, CORS, XSS via untrusted URLs)
Skipped Workflows (reason):
  - Mobile / native client review: no mobile app in scope
  - Multi-tenant isolation testing: FlowPilot is single-tenant by design (documented, see FP-P4)
  - Live cloud / IAM review: no cloud deployment exists
  - Live penetration test against Sentry/GitHub/LLM endpoints: no live credentials were used
  - Payment / PCI flows: none in the product
```

## 2. Threat model (STRIDE)

Assets: provider API keys, Sentry/GitHub tokens, user credentials and sessions,
workflow definitions (they drive actions), source code repositories, Sentry
event data (may contain personal data), the audit log.

Trust boundaries: browser ↔ API; Sentry ↔ webhook; API ↔ Redis ↔ workers;
workers ↔ LLM providers; API ↔ git/GitHub; API ↔ test sandbox; **LLM output ↔
everything** (treated as attacker-controlled).

| STRIDE | Threat | Controls | Evidence |
|---|---|---|---|
| Spoofing | Forged JWT, alg=none, stolen refresh token, forged webhook, forged job | HS256 pinned, iss/aud/exp, key ≥ 32 B; refresh rotation + reuse detection; HMAC webhook (constant time, empty secret refused); HMAC jobs with nonce | `TestAccessTokenVerification`, `TestSecRefreshRotationReuseDetectionCSRFAndLogout`, `TestSecWebhookHardening`, `TestJobAuth*`, `test_jobauth.py` |
| Spoofing | Password guessing / credential stuffing | Argon2id, per-IP limit, lockout, generic errors, dummy hash for unknown users | `TestSecLoginCookiesLockoutAndGenericErrors`, `TestSecLoginRateLimit` |
| Tampering | Edited workflow rows, modified job payloads | Ed25519 signature verified before run/resume; HMAC + AES-GCM AAD binding | `TestTamperedWorkflowDoesNotRun`, `TestEnvelopeTamperWrongKeyAndNonceUniqueness`, `test_sealed_job_roundtrip_and_redacted_errors` |
| Tampering | Model-authored patch touching CI, secrets, hooks, symlinks | `internal/trust` policy, strict diff validator, numstat cross-check, post-commit `diff-tree` verification, hooks/ambient config disabled | `TestSecValidateDiffRejectsAttacks`, `TestSecAttackPatchesLeaveRepoUntouched`, `TestSecCommitVerificationRejectsExtraPaths`, `TestSecSymlinksAreNeverFollowed` |
| Repudiation | Who approved / published / changed secrets | Append-only audit of auth events, publish, approvals, provider/user changes, with human actor ids | `TestOnboardingTemplateEndToEnd`, lockout audit assertion |
| Information disclosure | Keys in API responses/logs, PII to LLMs, tokens in errors | Keys sealed, never returned (hint only); fmt/JSON/slog redaction of key types; redaction before LLM; worker error redaction; webhook bodies not logged | `TestProviderKeyNeverReturned`, `TestSecKeyMaterialNeverFormatted`, `test_handlers.py` |
| Information disclosure | SSRF via Sentry base URL / provider base URL | https-only, private-IP dialer guard, no redirects (token not forwarded) | `TestSecBaseURLValidation`, `TestSecDialerRefusesInternalAddresses`, `TestSecRedirectsAreNotFollowedAndTokenNotForwarded` |
| Denial of service | Large bodies, login floods, unbounded loops | Body caps (256 KiB API, 1 MiB webhook), global + login rate limits, bounded retries/fix loops, timeouts | `TestSecurityHeadersCORSAndBodyLimit`, `TestRateLimit`, webhook 413 test |
| Elevation of privilege | Missing permission checks, IDOR, self-approval, automated production promotion | Deny-by-default `Require(perm)` on every route; owner checks; initiator cannot approve; system actors cannot decide; SHA-bound one-time decisions | `TestSecEveryRouteRequiresPermission`, `TestSecRoleEndpointMatrix`, `TestSecObjectLevelIDOR`, `TestSecSelfApprovalDenied`, `TestSecApprovalBoundToCommitSHA` |

## 3. Findings

Classification: CONFIRMED (reproduced/proved), LIKELY (strong evidence, not
exploited), POTENTIAL (plausible, unproven), NOT REPRODUCED, NOT APPLICABLE,
INFORMATIONAL.

### 3.1 FlowPilot findings found and fixed during this assessment

| ID | Finding | Severity | Class | Fix | Regression test |
|---|---|---|---|---|---|
| FP-01 | `CommitAll` staged with `git add -A` (any stray/untracked file, incl. secrets, could be committed) | High | CONFIRMED (code) | Removed; explicit-path `CommitPaths` + post-commit verification | `TestSecCommitVerificationRejectsExtraPaths` |
| FP-02 | `ReadFile`/`WriteFile` followed a symlink at the final path component | High | CONFIRMED (test) | `Lstat` regular-file check, `O_NOFOLLOW`, refuse symlinks | `TestSecSymlinksAreNeverFollowed` |
| FP-03 | Unanchored test-path rule: `tests/.env`, `tests/Dockerfile` and test files outside the plan were accepted as "tests" | High | CONFIRMED (test) | Anchored rules + plan-bound `trust.ValidateEdits` | `TestSecValidateEdits` |
| FP-04 | `url.PathEscape` does not escape `..`: Sentry path traversal via issue/project ids | Medium | CONFIRMED (test) | Identifier regexes before URL building | `TestSecPathSegmentsCannotTraverse` |
| FP-05 | Webhook: non-uniform 401 bodies (oracle), dedup poisoned when run start failed, IDs unvalidated | Medium | CONFIRMED (test) | Uniform 401, `Forget` on failure, ID validation | `TestSecWebhookHardening` |
| FP-06 | Sandbox test commands taken from run input (any `workflows:run` holder could run arbitrary commands) | High | CONFIRMED (code) | Commands only from operator policy; fail closed when none | autofix tests |
| FP-07 | Sentry client followed redirects with the token and had no SSRF guard | Medium | CONFIRMED (test) | `NewSafeClient`, no redirects, dialer guard | `TestSecRedirects…`, `TestSecDialer…` |
| FP-08 | Plan file widening fell back silently to the model's list | Medium | CONFIRMED (code) | `trust.ValidatePlanFiles` rejects widening | `TestSecValidatePlanFiles` |
| FP-09 | Placeholder auth: unsigned role claims trusted from JWT, token in `sessionStorage` | High | CONFIRMED (code) | Real login, DB-resolved permissions per request, in-memory token | auth test suite |
| FP-10 | Worker crashed on Redis socket timeout (availability) | Low | CONFIRMED (E2E) | `socket_timeout=30` + retry | E2E run |
| FP-11 | Workflows could be enabled via `PUT` and run as unreviewed drafts | Medium | CONFIRMED (code) | Draft/publish split; runs only from published workflows | `TestSecObjectLevelIDOR` |
| FP-12 | Job payloads with Sentry event data stored in Redis in plaintext (module SA-P5) | Medium | CONFIRMED (code) | AES-GCM sealing with job-bound AAD, results sealed too | `TestSecSealedJobsCarryActorAndHidePayload`, `test_sealed_job_roundtrip_and_redacted_errors` |
| FP-13 | Go toolchain go1.27.3 affected by **GO-2026-6859** (`net/http`), reachable from our code | Medium | CONFIRMED (govulncheck) | Pinned `toolchain go1.27.4`, Docker `golang:1.27.4-alpine`; govulncheck now clean | govulncheck in CI |
| FP-14 | `dompurify` ≤ 3.4.18 (via `monaco-editor`) — GHSA-qm7q-q8h9-jg8q, GHSA-hrxw-jjj6-2g2j | High (advisory) | CONFIRMED (npm audit) | `overrides: dompurify ^3.5.1`; npm audit clean | npm audit in CI |
| FP-15 | `pip` 25.1.1 in the worker venv/image had 7 advisories | Low (build tool only) | CONFIRMED (pip-audit) | `pip install --upgrade pip` in the image; pip-audit clean | pip-audit |

### 3.2 Hardened Sentry module findings (merged)

From the Sentry bot's module assessment (SA-01…SA-17). "Status here" says how
the control exists in FlowPilot after the merge.

| ID | Finding | Class (module) | Status here |
|---|---|---|---|
| SA-01 | Diff validator bypass (renames, modes, symlinks, binary, CI-as-tests) | CONFIRMED | Ported: `trust.ValidateDiff`, `gitops.ApplyPatch` numstat cross-check (`TestSecValidateDiffRejectsAttacks`, `TestSecAttackPatchesLeaveRepoUntouched`) |
| SA-02 | Orchestrator didn't validate worker/LLM output | CONFIRMED | `internal/trust` is the single boundary for plan, edits, branch, PR text |
| SA-03 | Production gate fail-open / stale decisions | CONFIRMED | Engine: only approve/reject, one-time, human-only, SHA-bound (`TestSecApprovalBoundToCommitSHA`) |
| SA-04 | Over-privileged lease API | CONFIRMED | N/A as designed: FlowPilot has no lease HTTP API; Redis is internal, job types allowlisted on both sides (`queue.AllowedJobTypes`, worker `HANDLERS`). Per-worker identity open (FP-P4) |
| SA-05 | Unbounded fix→staging loop | CONFIRMED | Bounded retries (2) |
| SA-06 | Sentry client SSRF/redirects | CONFIRMED | Ported (FP-07) |
| SA-07 | Slack webhook SSRF/mrkdwn injection | CONFIRMED | `hooks.slack.com` allowlist, no redirects, mrkdwn escaping (`TestSecSlackWebhookURLValidationAndEscaping`) |
| SA-08 | Key material printable | CONFIRMED | Keyring/signer/JobAuth redact in fmt/JSON/slog (`TestSecKeyMaterialNeverFormatted`). Config struct redaction: open (FP-P9) |
| SA-09 | Empty webhook secret accepts forgeries | CONFIRMED | Refused (`TestSecWebhookHardening`) |
| SA-10 | Dedup poisoned before enqueue | CONFIRMED | `Forget` on failure (FP-05) |
| SA-11 | Python urllib redirects/file:// | CONFIRMED | Not applicable: workers use official SDKs/httpx; providers validated server-side (https for remote) |
| SA-12 | Worker API on public listener | CONFIRMED | Not applicable (no worker HTTP API); Redis bound to the compose network |
| SA-13 | `git add -A`, hooks, ambient config | CONFIRMED | Ported (FP-01, hardened `r.git`) |
| SA-14 | Unvalidated identifiers | LIKELY | `trust.Valid*`, `SafeBranch`, webhook/request-id regexes |
| SA-15 | Prompt injection surface, raw PR markdown | LIKELY | Bounded/fenced prompts, `trust.Fence`, `SafeLink`; residual risk FP-P3 |
| SA-16 | Sentry write methods without opt-in | CONFIRMED | Client is read-only by construction |
| SA-17 | Worker failure messages carry secrets | LIKELY | `_safe_fail` redaction |
| SA-P12 | GO-2026-6859 | CONFIRMED (tool) | Verified independently with govulncheck → FP-13 |

### 3.3 Open findings

| ID | Finding | Severity | Class | Recommendation |
|---|---|---|---|---|
| FP-P1 | Sandbox isolation of AI-modified code is only as strong as Docker (`--network none`, no secrets). Untested against container escapes; `SANDBOX_MODE=local` is unsafe | High | LIKELY | gVisor/Firecracker, seccomp, resource limits; never `local` in production |
| FP-P2 | GitHub App flow, branch rulesets, staging merge and PR creation not exercised against live GitHub | High | CONFIRMED (absent evidence) | Integration test against a scratch repo |
| FP-P3 | Residual prompt injection: a plausible wrong fix inside allowed files passes validators | Medium | INFORMATIONAL | Human code review is the control; keep production promotion human |
| FP-P4 | Workers share one HMAC key; any worker can process any job. Single-tenant only | Medium | POTENTIAL | Per-worker keys / mTLS, tenant scoping |
| FP-P5 | Login limiter and lockout are per API instance (in memory) and lockout enables targeted account DoS | Medium | POTENTIAL | Redis-backed limiter, CAPTCHA/backoff, admin unlock (exists) |
| FP-P6 | JWT secret shared with CSRF derivation; no key rotation for JWT/CSRF | Low | INFORMATIONAL | Separate keys + `kid` rotation, or EdDSA |
| FP-P7 | OIDC/SSO and MFA not implemented | Medium | CONFIRMED (absent) | Implement `IdentityProvider`, WebAuthn/TOTP |
| FP-P8 | Webhook timestamp is not covered by Sentry's HMAC; replay after the dedup TTL (24 h) is possible within the timestamp window only if headers are forged | Low | INFORMATIONAL | Keep the 10-min window + Request-ID dedup |
| FP-P9 | `config.Config` does not implement redacting `String`/`LogValue` | Low | POTENTIAL | Add redaction + test (never logged today) |
| FP-P10 | Docker images and Compose not built/run in this assessment; TLS termination not provided | Medium | CONFIRMED (absent evidence) | Build in CI, add a TLS reverse proxy example |
| FP-P11 | TensorFlow model loading (`FLOWPILOT_SEVERITY_MODEL`) trusts the file (Keras deserialization) | Low | POTENTIAL | Load only operator-controlled models; `safe_mode=True` |
| FP-P12 | CSP for the SPA allows `'unsafe-inline'` styles (Monaco/Tailwind runtime) | Low | INFORMATIONAL | Nonce-based styles when feasible |
| FP-P13 | SQL injection in store | – | NOT REPRODUCED | All queries parameterised (pgx); not fuzzed |
| FP-P14 | Mobile / payments | – | NOT APPLICABLE | – |

## 4. Authentication & authorization design (threat-model entries)

See BUILDING.md §7 for the mechanics. Threat-specific notes:

- **Token theft via XSS**: access token in memory only (short-lived, 10 min);
  refresh token HttpOnly so script cannot read it. XSS can still act as the
  user while the tab is open — CSP and output encoding are the controls.
- **CSRF**: API accepts bearer tokens only; refresh/logout require a signed
  double-submit token bound to the session plus Origin check, cookies are
  SameSite=Strict and path-scoped.
- **Session revocation**: logout, refresh-token reuse and disabling a user take
  effect on the next request (session + user state checked per request).
- **Privilege changes**: permissions are resolved from the DB on every request,
  never from token claims.
- **IDOR**: owner checks on workflows, initiator checks on run cancellation,
  admin-only user management with self-demotion/disable prevention.
- **Approvals**: human principal + `approvals:decide`, initiator ≠ approver,
  one-time decision, bound to the commit SHA under review, audited.
- **The UI is UX only.** Hidden buttons are not a control.

## 5. Production promotion

FlowPilot never merges or deploys to production. The production gate is an
approval node; no system actor can decide it (`ErrHumanRequired`). The GitHub
App must not have permissions that allow it to push to protected branches.

## 6. Tool results (2026-12-08)

| Tool | Result |
|---|---|
| `go test -race ./...` | all packages pass |
| `govulncheck ./...` (go1.27.3) | **1 vulnerability: GO-2026-6859** in `net/http`, fixed in go1.27.4 |
| `govulncheck ./...` (go1.27.4) | No vulnerabilities found |
| `gosec ./...` | 10 issues, triaged: G703/G304 ×2 (`config.go` reads operator-supplied `*_FILE` paths — accepted), G204 ×2 (`sandbox/runner.go` runs operator-configured test commands without a shell — accepted, see FP-P1), G104 ×2 (unchecked `Close`/cleanup errors — low), G124 ×2 (CSRF cookie intentionally readable by JS — annotated) |
| `pytest` | 22 passed |
| `bandit -r flowpilot_workers` | 1 low (B112 try/except/continue in plugin discovery — intentional) |
| `pip-audit` | clean after upgrading pip (was 7 advisories in pip 25.1.1) |
| `vitest` | 14 passed |
| `npm audit` | clean after `dompurify` override (was 1 high, 1 moderate) |
| `gitleaks` | see commit-time scan in CI; local pre-commit scan clean |
| Live E2E (Postgres + Redis + API + worker + fake LLM) | onboarding workflow incl. If/Else and AI nodes succeeded; provider key absent from all logs (run before auth was added; re-run pending) |

## 7. Not verified

Docker image builds and Compose; live Sentry, GitHub and LLM provider calls;
the TensorFlow code path; browser behaviour of Secure cookies over plain HTTP
on non-localhost hosts; load/DoS behaviour; the OIDC interface (stub).
