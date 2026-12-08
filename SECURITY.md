# FlowPilot security assessment

**Production status: NOT PRODUCTION READY**

## 0. Readiness and gap table (updated 2026-12-08, hardening round)

Confidence classes: **live** = exercised against the real service/server on
this box; **integration** = real dependency in a container (Postgres, Redis,
Vault, LocalStack, Keycloak); **mock** = fakes only; **prepared** = gated test
written, never run (needs credentials); **absent** = no evidence.

| Gap (from the previous assessment) | Status | Evidence | Confidence |
|---|---|---|---|
| SSO | **Implemented**: OIDC auth code + PKCE S256, state, nonce, `iss`/`aud`/`exp`, RS/ES/PS algs only, JWKS cache + rotation; Google/Entra/Keycloak/generic via `FLOWPILOT_OIDC_PROVIDERS`; JIT (`viewer` + group→role mapping, optional sync); link by verified email only; password login can be disabled | `oidc_test.go` (mock IdP, attack cases, rotation); `e2e_sso.py` **22/22 against Keycloak 26.4** | integration (Keycloak). Google/Entra: **mock only** (presets, not tested against the real IdPs) |
| MFA | **Implemented**: TOTP (RFC 6238) with envelope-encrypted secrets, 10 Argon2id recovery codes, atomic replay block, atomic lockout (5 → 15 min), required for `admin` by default (no permissions until enrolled), required for production approvals and step-up; admin reset; all events audited | `mfa_test.go`, `totp_test.go` (RFC vectors), store contract on Postgres; `e2e_mfa.py` **27/27** live | integration. WebAuthn: **design note only** (lesson 23) |
| Keys in a KMS | **Implemented**: KEK and Ed25519 signing via Vault Transit or AWS KMS; `local` refused in production (fail closed); re-wrap API/CLI after rotation | `TestLiveVaultTransit`, `TestLiveRewrapLocalToVault` (Vault 1.21), `TestLiveLocalStackKMS` (KEK), `e2e_kms.py` 11/11 | integration (Vault, LocalStack KEK). **AWS Ed25519 signing: mock only** (LocalStack lacks ECC_NIST_EDWARDS25519) |
| Job forgery by a worker (FP-P4 residual) | **Resolved**: jobs Ed25519-signed (nonce + expiry, ≤15 min), workers hold public keys only; separate `worker.env` | `jobsign_test.go`, `redis_ed25519_test.go`, Go↔Python vector, e2e "worker rejects forged job" | integration (Redis) |
| Live GitHub tests (FP-P2) | **Prepared**: branch + PR on a throwaway repo, cleanup | `gitops/live_test.go` (skips without env) | prepared |
| Live Sentry tests | **Prepared**: EU issue fetch, redaction of a real event, webhook signature path | `sentry/live_test.go` | prepared |
| Live LLM test | **Prepared**: one 16-token call with a redacted prompt | `tests/test_live_llm.py` | prepared |
| CI | **Off**: the workflow is in `ci/` and must be moved to `.github/workflows` by a maintainer (the automation token lacks that permission) | – | absent |
| Image scanning | **Done once, not in CI** (Trivy, HIGH/CRITICAL with fixes) | api 0, web 0, worker 1 unattributed (see §6) | integration (point in time) |
| TLS | Not provided in Compose; production must terminate TLS in front of `web` (BUILDING.md §11) | – | absent |
| Distributed rate limits (FP-P5) | **Open**: per-instance limiter | – | absent |

Why still not production ready: CI is off, the live GitHub/Sentry/LLM suites
have never run, Google/Entra and AWS Ed25519 signing are untested against the
real services, there is no TLS example, rate limits are per instance, the
sandbox (FP-P1) is Docker-only, and there has been no external review or
penetration test.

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
  - Full multi-tenant data isolation: the data model is single-tenant; tokens carry a tenant (`tid`) and
    workers are tenant-scoped (per-tenant streams, tested against real Redis) — see FP-P4 / SB-03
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
| FP-16 | MFA: after a failed attempt, a successful recovery-code login reset the failure counter by writing the stale user row back, **restoring the consumed recovery code** (reusable) | High | CONFIRMED (live E2E) | Counter-only atomic writes (`RecordMFAFailure`, `ResetMFAFailures`) | regression in `TestSecMFAEnrollLoginReplayAndRecovery`, `e2e_mfa.py` |
| FP-17 | MFA failure counter was read-modify-write: parallel guesses could lose updates and exceed the lockout limit | Medium | CONFIRMED (code) | Single-statement SQL increment + lock | `TestSecMFALockoutParallel`, store contract (Postgres) |
| FP-18 | OIDC `roleMapping` was silently ignored when `groupsClaim` was unset (everyone got the default role; found against Keycloak) | Low | CONFIRMED (live E2E) | `groups` default for keycloak/entra; mapping without a claim is a startup error | `TestOIDCConfigValidation`, `e2e_sso.py` |
| FP-19 | GitHub refresh tokens (`ghr_`) were not redacted before LLM calls (Go + Python) | Low | CONFIRMED (test) | Added to both redactors | `TestRedactGitHubTokenFamilies` |

### 3.2 Hardened Sentry module findings (merged)

From the Sentry bot's module assessment (SA-01…SA-17). "Status here" says how
the control exists in FlowPilot after the merge.

| ID | Finding | Class (module) | Status here |
|---|---|---|---|
| SA-01 | Diff validator bypass (renames, modes, symlinks, binary, CI-as-tests) | CONFIRMED | Ported: `trust.ValidateDiff`, `gitops.ApplyPatch` numstat cross-check (`TestSecValidateDiffRejectsAttacks`, `TestSecAttackPatchesLeaveRepoUntouched`) |
| SA-02 | Orchestrator didn't validate worker/LLM output | CONFIRMED | `internal/trust` is the single boundary for plan, edits, branch, PR text |
| SA-03 | Production gate fail-open / stale decisions | CONFIRMED | Engine: only approve/reject, one-time, human-only, SHA-bound (`TestSecApprovalBoundToCommitSHA`) |
| SA-04 | Over-privileged lease API | CONFIRMED | FlowPilot has no lease HTTP API; Redis is internal, job types allowlisted on both sides. **Scoped worker identities** (2026-12-08): per-tenant streams, per-worker result keys, per-worker job-type allow-lists (`TestRedisScopedResults`, `TestRedisPerTenantStreams`, real Redis) |
| SA-05 | Unbounded fix→staging loop | CONFIRMED | Bounded retries (2) |
| SA-06 | Sentry client SSRF/redirects | CONFIRMED | Ported (FP-07) |
| SA-07 | Slack webhook SSRF/mrkdwn injection | CONFIRMED | `hooks.slack.com` allowlist, no redirects, mrkdwn escaping (`TestSecSlackWebhookURLValidationAndEscaping`) |
| SA-08 | Key material printable | CONFIRMED | Keyring/signer/JobAuth redact in fmt/JSON/slog (`TestSecKeyMaterialNeverFormatted`). Config struct redaction: fixed (FP-P9, `TestSecConfigNeverLeaksSecrets`) |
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
| FP-P2 | GitHub App flow, branch rulesets, staging merge and PR creation not exercised against live GitHub. **Gated suite now exists** (`gitops/live_test.go`: clone, `fix/*` push, PR open/read/checks, cleanup) but has **not been run** | High | CONFIRMED (absent evidence) | Run `make test-live` with a throwaway repo (BUILDING.md §3) |
| FP-P3 | Residual prompt injection: a plausible wrong fix inside allowed files passes validators | Medium | INFORMATIONAL | Human code review is the control; keep production promotion human |
| FP-P4 | ~~Workers share one HMAC key~~ **Mitigated 2026-12-08**; **job-forgery residual resolved** later the same day: jobs are Ed25519-signed (`FLOWPILOT_JOB_SIGNING=ed25519`, required in production) and Compose workers read only `worker.env`. Original text:: each worker signs results with its own derived key (`fpctl worker-key`), bound to one tenant and a job-type allow-list; jobs go to `flowpilot:jobs:<tenant>`; `FLOWPILOT_WORKERS` is required in production. **Residual:** jobs are still signed with the shared job key and workers currently receive the same `.env` (master keys) in Compose, so a compromised worker host can still forge *jobs*; data model is single-tenant | Medium → Low | MITIGATED | Give workers only their worker key + a verify-only job key (Ed25519 job signatures), per-tenant sealing keys, mTLS to Redis |
| FP-P5 | Login limiter and lockout are per API instance (in memory) and lockout enables targeted account DoS | Medium | POTENTIAL | Redis-backed limiter, CAPTCHA/backoff, admin unlock (exists) |
| FP-P6 | JWT secret shared with CSRF derivation; no key rotation for JWT/CSRF | Low | INFORMATIONAL | Separate keys + `kid` rotation, or EdDSA |
| FP-P7 | ~~OIDC/SSO and MFA not implemented~~ **Resolved 2026-12-08** (§0). Residual: TOTP is phishable in real time (no WebAuthn yet); SSO tested against Keycloak only; with password login disabled an SSO admin must exist | Medium → Low | MITIGATED | WebAuthn for admins; test Google/Entra tenants |
| FP-P8 | Webhook timestamp is not covered by Sentry's HMAC; replay after the dedup TTL (24 h) is possible within the timestamp window only if headers are forged | Low | INFORMATIONAL | Keep the 10-min window + Request-ID dedup |
| FP-P9 | ~~`config.Config` lacked redacting `String`/`LogValue`~~ **Fixed** (e5ae42a) | Low | RESOLVED | `TestSecConfigNeverLeaksSecrets` |
| FP-P10 | *(Update, hardening round: images scanned with Trivy and patched — §6; TLS proxy example in BUILDING.md §11; still no CI image build/scan.)* Docker/Compose: **built and run 2026-12-08** (Docker 26.1.5, Compose 2.26.1): all three images build; `docker compose up` reaches healthy api/web/worker/postgres/redis; login through nginx, provider test round-trip through the scoped worker. Found + fixed: API hung silently on an unreachable Postgres (now 30 s bounded retry), `.env.example` pointed `GITHUB_APP_PRIVATE_KEY_FILE` at a missing file. **Still open:** no TLS termination example, images not scanned (Trivy/Grype), no CI image build | Medium | PARTIAL | Add a TLS reverse proxy example, image scanning and a CI build |
| FP-P11 | TensorFlow model loading (`FLOWPILOT_SEVERITY_MODEL`) trusts the file (Keras deserialization) | Low | POTENTIAL | Load only operator-controlled models; `safe_mode=True` |
| FP-P12 | CSP for the SPA allows `'unsafe-inline'` styles (Monaco/Tailwind runtime) | Low | INFORMATIONAL | Nonce-based styles when feasible |
| FP-P13 | SQL injection in store | – | NOT REPRODUCED | All queries parameterised (pgx); not fuzzed |
| FP-P14 | Mobile / payments | – | NOT APPLICABLE | – |
| FP-LC | Optional LangChain engine (`pip install .[langchain]`, 2026-12-08) adds a large third-party dependency tree in the worker and a second path to the model APIs. Threats: key leakage via env-var fallbacks or tracing, prompt/data exfiltration via LangSmith, code execution via agent/tool integrations, hub prompt pulls, tool-call injection | Medium | MITIGATED (design + tests) | Off by default: needs the extra, `FLOWPILOT_LANGCHAIN_ENABLED=1` **and** a per-provider toggle (`providers:manage`, audited). Keys only from the encrypted store, passed in memory (no `*_API_KEY` env); same redaction before calls; only `langchain-core` + provider integrations (no agents, hub, community); tools are declarative JSON schemas and are **never executed** — tool calls are filtered to bound names, size-capped and returned as untrusted output; LangSmith tracing forced off per call unless `FLOWPILOT_LANGCHAIN_TRACING=1`; errors reduced to type names; autofix (`ai.code_fix`) always uses the native engine. Tests: `test_langchain_engine.py`, `test_langchain_missing.py`, `TestAIEngineConfig`, `TestLangChainEngineNeedsProviderToggleAndPassesTools`, `TestProviderLangChainToggle`, `langchain.test.tsx`. Residual: supply-chain risk of the extra (pin + `pip-audit`), provider SDK behaviour inside LangChain not tested against live APIs |

### 3.4 Sentry-builder module (SB-*) integration status *(2026-12-08)*

The Sentry bot's builder/authz module (`/workspace/sentry-autofix-module`,
`SECURITY.md` addendum 2) was integrated **selectively**: FlowPilot keeps ONE
authn/authz system (`internal/auth`), ONE audit log, ONE engine and ONE
crypto/signing implementation. The module's ideas were re-implemented in those;
no parallel stack was imported.

| ID | Item | Status in FlowPilot | Evidence |
|---|---|---|---|
| SB-01 | Test gate bypass by graph topology | **RESOLVED.** Create PR runs only when its direct `sentry.test` predecessor passed; security invariants (sole input, must-pass-through, approval floor) are checked at publish **and on every run after signature verification** (`ValidateForRun`) | `TestSB01CreatePROnlyFromTestPass`, `TestPRRefusesWithoutPassingTests`, `TestUnsafeStoredGraphNeverExecutes`, `TestSecurityInvariantsAcceptGuardedChain` |
| SB-02 | Approval not bound to commit, no step-up | **RESOLVED.** Policy (kind, minRole) read from the signed node, not the row; production needs a fresh session (`POST /auth/reauth`, 401 `reauth_required`); PR-bound approvals check the live head SHA, author and committers from the VCS | `TestSecApprovalPolicyNotTakenFromRow`, `TestSecApprovalMinRoleIsEnforced`, `TestSecProductionApprovalNeedsFreshSession`, `TestSecPRBoundApprovalUsesLiveVCSFacts`, `reauth.test.ts` |
| SB-03 | Shared worker token could lease any tenant's jobs | **RESOLVED (Redis).** Scoped worker identities + per-tenant streams. FlowPilot's queue is Redis Streams, so the module's Postgres `LeaseForTenant` predicate is **N/A**; the equivalent isolation is tested against real Redis | `TestRedisPerTenantStreams`, `TestRedisScopedResults`, `TestRedisLegacySharedKey`, `test_worker_scope.py` |
| SB-P1 | Run/approval state integrity | **RESOLVED.** Runs and approvals carry an HMAC seal (key derived from the signing key, never in the DB) verified on Execute/Decide/Cancel/Requeue; Postgres triggers make `audit_log`/`run_logs` append-only and decided approvals immutable | `TestSealedStateTamperingIsRefused`, `TestSealedStateLegitFlowWorks`, `TestPostgresAppendOnlyAndSeals` (real Postgres) |
| SB-P2 | Executor not wired to real handlers / Guard unset | **PARTIAL.** There is one engine; the Sentry template uses the real handlers with Validate Plan + Diff Guard nodes; typed trust (`FromUses`, `AncestorFromUses`) instead of node ids; `EnforceRunIdentity` on. Not run end-to-end against a live repo (FP-P2) | `TestFromUsesIgnoresImpersonatingIDs`, `TestTestsRequireDiffGuardAndFixRequiresValidatedPlan` |
| SB-P3 | Signing key single in-process seed | **RESOLVED (Vault/AWS).** `FLOWPILOT_SIGNING_PROVIDER=vault\|awskms` signs workflows and jobs in the KMS; `local` refused in production. Residuals: the state-seal key is still local (`FLOWPILOT_STATE_SEAL_KEY`), the Vault signer needs a restart after key rotation, one KMS call per AWS job signature | `TestLiveVaultTransit`, `kms_test.go` (fake AWS), `e2e_kms.py` |
| SB-P4 | In-memory reference stores | **RESOLVED for stores/audit** (Postgres, contract-tested memory vs Postgres; append-only audit). Audit chain is not externally anchored | `conformance_test.go`, `TestPostgresAppendOnlyAndSeals` |
| SB-P5 | OIDC stub; step-up only as good as `auth_time` | **RESOLVED**: OIDC implemented; step-up needs the TOTP code when enrolled (SSO-only users: code alone). `auth_time` is server-authoritative (stored per session family, carried across refresh, bumped only by password re-auth) | `TestSecTenantClaimAndAuthTimeAcrossRefresh` |
| SB-P6 | No rate limiting per identity | **PARTIAL.** Global + login rate limits and lockout exist (per instance, FP-P5); no per-identity budget on approvals/publish | `TestRateLimit`, `TestSecLoginRateLimit` |
| SB-P7 | Token decoded into a Go string | **OPEN / accepted** (Low). Bodies never logged; TLS required in production | – |
| SB-P8 | SoD trusts host-supplied facts | **RESOLVED.** `gitops.PRFactsSource` fetches PR author, commit emails and head SHA live; no VCS configured → 503 (fail closed); committer → 403; moved head → 409 | `TestSecPRBoundApprovalUsesLiveVCSFacts` |
| SB-P9 | admin ⊇ release_manager | **INFORMATIONAL.** Same here (admin can approve); SoD still applies to admins | `TestSecSelfApprovalDenied` |
| SB-P10 | Verified webhook for an unpublished graph → 503 | **ACCEPTED.** FlowPilot does the same: HMAC first, then the gate (published + publication + signature + `ValidateForRun` + delegates `workflows:run`), otherwise 503 and nothing is enqueued | `TestSecWebhookHardening` (gating cases) |
| SB-P11 | Role assignment out of scope | **RESOLVED.** Role changes need `users:manage` (admin), are audited, self-demotion is blocked. Four-eyes for role changes not implemented | `TestSecUsersAPI` |

Also from the module: run identity = the publisher's **frozen delegable
permissions** (`workflows:read`, `workflows:run`, `issues:read`, captured in a
signed publication that expires after 90 days) ∩ the publisher's **current**
permissions; a disabled publisher or expired publication is refused
(`TestRunIdentityIsPublisherSnapshotIntersectCurrent`).

**Breaking change:** workflow signatures are now v2 and bind the publication
(`flowpilot-workflow:v2:<id>:<publication>:<definition>`). Workflows published
before this change no longer verify and must be **re-published**.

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
- **Step-up**: production approvals need a session authenticated within
  `FreshSession` (10 min); the SPA prompts for the password and, when
  enrolled, the TOTP code (`/auth/reauth`). Production approvals require an
  MFA-enrolled approver (`FLOWPILOT_MFA_PROD_APPROVALS`, cannot be disabled in production).
- **MFA**: TOTP secrets envelope-encrypted with AAD = user id; recovery codes
  Argon2id; replay and lockout enforced atomically in the database; roles in
  `FLOWPILOT_MFA_REQUIRED_ROLES` (default `admin`) get no permissions until enrolled.
- **SSO**: identities keyed by `(issuer, sub)`; email linking only when
  opted in **and** `email_verified`; JIT users get `viewer` plus mapped roles;
  the callback never puts tokens in URLs; flow state is an AES-GCM sealed,
  10-minute, path-scoped cookie.
- **Keys out of the DB**: JWT/CSRF secret, signing seed, state-seal key, job
  HMAC key and master KEKs come only from env/`*_FILE`; the DB stores only
  sealed provider keys and HMAC seals.
- **Workers** hold only their own result key (scoped identity); they cannot
  call the API, approve or publish.
- **Final role set** (rank for approval floors): `viewer` 0 < `operator` 1 <
  `developer` = `workflow_editor` 2 < `approver` 3 < `admin` 4. Module mapping:
  viewer→viewer, operator→operator (new: run published workflows, read issues),
  developer→developer, release_manager→approver, admin→admin.
- **The UI is UX only.** Hidden buttons are not a control.

## 5. Production promotion

FlowPilot never merges or deploys to production. The production gate is an
approval node; no system actor can decide it (`ErrHumanRequired`). The GitHub
App must not have permissions that allow it to push to protected branches.

The production gate is a **sign-off only**: the approving human (fresh session,
`minRole` approver, not the initiator, PR author or a committer, live head SHA
unchanged) records the decision. Any actual promotion is performed by that
human outside FlowPilot, under their own identity — FlowPilot never acts with
the approver's credentials.

## 6. Tool results (2026-12-08, hardening round — see the table below the previous results)

| Tool (hardening round) | Result |
|---|---|
| `go test -race ./...` (real Postgres 17 + Redis, Vault, LocalStack) | 136 top-level tests (160 incl. subtests) pass, 0 fail, 3 skip: `TestLiveGitHubBranchAndPR`, `TestLiveSentryIssueFetchRedactAndWebhook` (no credentials), `TestLiveLocalStackKMS` (KEK part passes, then skips: LocalStack has no Ed25519 keys) |
| live KMS (`FLOWPILOT_TEST_VAULT_ADDR`, `FLOWPILOT_TEST_AWS_ENDPOINT`) | `TestLiveVaultTransit`, `TestLiveRewrapLocalToVault` pass against Vault 1.21 (wrap, sign, rotate, re-wrap); LocalStack 4 KEK passes |
| `pytest` | 100 passed, 1 skipped (`test_live_llm.py`, no credentials); includes Vault/LocalStack KEK tests and the Go↔Python Ed25519 job vector |
| `vitest` / `tsc` / `oxlint` | 39 passed / clean / 0 errors (3 pre-existing warnings) |
| `govulncheck` / `gosec` | no vulnerabilities / the same 8 triaged issues as below (no new ones) |
| `bandit` / `pip-audit` / `npm audit` | 1 low (B112, intentional) / no known vulnerabilities / 0 vulnerabilities |
| `gitleaks git` (full history) + `gitleaks dir` | no leaks found |
| Trivy (HIGH/CRITICAL, fixed only) | before patching: api 7 HIGH, worker 12 HIGH, web 70 HIGH + 1 CRITICAL (all fixed upstream, in base-image OS packages and vendored Python libs); after `apk upgrade` / `apt-get upgrade` / pip+setuptools upgrade in the Dockerfiles and a `urllib3>=2.8.0` floor: **api 0, web 0, worker 1** (setuptools 70.3.0 reported with no file path while the installed setuptools is 84.2.1 — probably a false positive, NOT verified). Point-in-time: rebuild + rescan regularly |
| Live E2E (API + scoped worker on PG/Redis, Vault KMS, Keycloak) | `e2e_auth` 26/26 (admin now enrolls TOTP), `e2e_mfa` 27/27, `e2e_sso` 22/22, `e2e_kms` 11/11, `e2e_langchain` 10/10. Found + fixed FP-16 and FP-18 |

### Previous round (commit 7ace74f+)

| Tool | Result |
|---|---|
| `go test -race ./...` | all packages pass, incl. Postgres contract/integrity tests (`FLOWPILOT_TEST_DATABASE_URL`) and Redis scope tests (`FLOWPILOT_TEST_REDIS_URL`) against real servers |
| `govulncheck ./...` (go1.27.3) | **1 vulnerability: GO-2026-6859** in `net/http`, fixed in go1.27.4 |
| `govulncheck ./...` (go1.27.4) | No vulnerabilities found |
| `gosec ./...` | 8 issues, triaged: G703/G304 ×2 (`config.go` reads operator-supplied `*_FILE` paths — accepted), G204 ×2 (`sandbox/runner.go` runs operator-configured test commands without a shell — accepted, see FP-P1), G104 ×2 (unchecked `Close`/cleanup errors — low) |
| `pytest` | 87 passed (incl. 19 LangChain tests with mocked chat models, extra installed: langchain-core 1.9.2, -openai 1.8.8, -anthropic 1.9.0, -google-genai 4.5.4, -ollama 1.2.0) |
| `bandit -r flowpilot_workers` | 1 low (B112 try/except/continue in plugin discovery — intentional) |
| `pip-audit` | clean after upgrading pip (was 7 advisories in pip 25.1.1); clean with the `[langchain]` extra installed |
| `vitest` / `tsc` | 33 passed / clean |
| `npm audit` | clean after `dompurify` override (was 1 high, 1 moderate) |
| `gitleaks git` (full history) | no leaks found; every commit is also scanned staged before commit |
| Live E2E (Postgres 17 + Redis + API + scoped worker + fake LLM, real login, no dev auth) | all 26 checks pass (re-run after the LangChain change; an earlier note said 27, which miscounted): login/lockout/CSRF refresh rotation, RBAC 403s, provider test and AI nodes via the worker, publish, SoD (initiator cannot approve), second approver approves, 409 on deleting a workflow with runs, audit, logout. Worker key, job key and JWT secret absent from API and worker logs |
| Live LangChain E2E (same rig, worker with the extra and `FLOWPILOT_LANGCHAIN_ENABLED=1`) | 10/10: status before toggle, audited toggle, provider test through a real `ChatOpenAI` → OpenAI-compatible stub, unknown engine refused at publish (422), LangChain run succeeds, toggle off → run fails with a clear message. **Found + fixed:** Postgres stored nil provider options as JSON `null`, so the toggle was silently lost (`TestStoreContractSetProviderOption` regression) |

**Build fix found during the clean-clone check:** a `secrets/` ignore pattern
had silently excluded `backend/internal/secrets` from git, so the public `main`
did not build. Now `/secrets/` (repo-root only); a clean clone builds and tests pass.

## 7. Not verified

TLS; live Sentry, GitHub and LLM provider calls (suites prepared, not run);
Google and Entra ID as real IdPs; AWS KMS Ed25519 signing against real AWS;
WebAuthn (not implemented); the TensorFlow code path; browser behaviour of
Secure cookies over plain HTTP on non-localhost hosts; load/DoS behaviour;
CI (workflow not installed).
