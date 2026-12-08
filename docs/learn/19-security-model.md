# 19 — The security model

> **Course:** [index](00-index.md) · previous: [18](18-docker-compose.md) · optional: [20 — LangChain engine](20-langchain.md)

## Learning goals

- Apply STRIDE to a real system and map each threat to a control and a test.
- Explain *integrity of state* (seals) in addition to integrity of definitions (signatures).
- Know what is **not** solved yet, and why "NOT PRODUCTION READY" is honest.

## Files covered

| File | What it does |
|---|---|
| `SECURITY.md` | the assessment: threat model, findings, open items, tool results |
| `backend/internal/secrets/seal.go` | HMAC seals for run/approval rows |
| `backend/internal/engine/integrity.go` | what a seal covers, run identity |

## Concepts first

**STRIDE**: Spoofing, Tampering, Repudiation, Information disclosure, Denial of
service, Elevation of privilege. For each trust boundary ask "how could each
of these happen here?"

**Trust boundaries in FlowPilot**: browser ↔ API, Sentry ↔ webhook, API ↔
Redis ↔ workers, workers ↔ LLMs, API ↔ git/GitHub, API ↔ sandbox, and **LLM
output ↔ everything**.

**Signatures vs seals.** Signatures (Ed25519, lesson 06) protect what a human
*published*. Seals (HMAC) protect what the system *computed* — "tests passed",
"approved by Alice" — against someone with database write access.

**Domain separation.** Different uses of a key get different labels
(`flowpilot:state-seal:v1`, `flowpilot:worker-key:v1`, `fp-job:v1`,
`flowpilot-workflow:v2`) so a value valid in one context is useless in another.

## The code, walked through

<!-- excerpt path="backend/internal/secrets/seal.go" from="func NewStateSealer(" to="^}" -->
`backend/internal/secrets/seal.go` lines 19–26

```go
func NewStateSealer(material []byte) (*StateSealer, error) {
	if len(material) < 32 {
		return nil, errors.New("state seal: key material must be >= 32 bytes")
	}
	m := hmac.New(sha256.New, material)
	m.Write([]byte("flowpilot:state-seal:v1"))
	return &StateSealer{key: m.Sum(nil)}, nil
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/secrets/seal.go" from="func (s *StateSealer) Seal(" to="^}" -->
`backend/internal/secrets/seal.go` lines 29–39

```go
func (s *StateSealer) Seal(kind string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(b)
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil)), nil
}
```
<!-- /excerpt -->

The sealing key is *derived* (HMAC with a fixed label) from operator key
material that the database never sees. `kind || 0x00 || json` prevents a run
seal from validating as an approval seal.

<!-- excerpt path="backend/internal/engine/integrity.go" from="type runSealView struct {" to="^}" -->
`backend/internal/engine/integrity.go` lines 23–28

```go
type runSealView struct {
	ID, WorkflowID, StartedBy, Error string
	Status                           model.RunStatus
	Input                            map[string]any
	Steps                            map[string]*model.StepState
}
```
<!-- /excerpt -->

The seal covers everything that drives execution: status, input, every
step's status and output. Change `passed: false` to `true` in SQL and the
engine refuses the run (`ErrStateTampered`) — and never re-seals tampered state.

## The map: threat → control → test

| STRIDE | Threat | Control (lesson) | Test |
|---|---|---|---|
| S | forged JWT / alg confusion | HS256 pin, claims, DB-resolved session (04) | `TestAccessTokenVerification` |
| S | stolen refresh token | rotation + reuse detection (04) | `TestSecRefreshRotationReuseDetectionCSRFAndLogout` |
| S | forged webhook / job / result | HMAC + timestamp + nonce, scoped worker keys (07, 08) | `TestSecWebhookHardening`, `TestRedisScopedResults` |
| T | edited workflow | Ed25519 v2, verify on every run (06) | `TestTamperedWorkflowDoesNotRun` |
| T | edited run/approval rows | HMAC seals + triggers (05, 19) | `TestSealedStateTamperingIsRefused`, `TestPostgresAppendOnlyAndSeals` |
| T | malicious model patch | trust policy, diff validator, git cross-checks (09) | `TestSecValidateDiffRejectsAttacks` |
| R | "I didn't approve that" | append-only audit with human actor (05) | `TestPostgresAppendOnlyAndSeals` |
| I | keys in logs / responses | typed redaction, sealed keys, redaction before LLM (02, 11) | `TestSecConfigNeverLeaksSecrets`, `test_key_is_decrypted_and_never_returned` |
| I | SSRF | dialer guard after DNS, no redirects (08) | `TestSecDialerRefusesInternalAddresses` |
| D | floods, huge bodies, loops | rate limits, body caps, bounded retries (03, 09) | `TestRateLimit`, `TestSecurityHeadersCORSAndBodyLimit` |
| E | missing checks, IDOR, self-approval | `Require` everywhere, owner checks, SoD, min-role, step-up, VCS facts (05) | `TestSecEveryRouteRequiresPermission`, `TestSecApprovalMinRoleIsEnforced` |
| E | graph bypasses the tests | invariants at publish and run, typed trust (06, 09) | `TestSB01CreatePROnlyFromTestPass` |

## What is still open

From SECURITY.md: OIDC/SSO and MFA; KMS/HSM for signing and master keys;
per-identity and multi-instance rate limiting (the limiter is in-process and keyed by `RemoteAddr`, lesson 03); jobs still signed with the shared job key (FP-P4 residual); full
multi-tenant data isolation; live GitHub/Sentry tests; image scanning and TLS
example; sandbox stronger than Docker. Production promotion is — and must stay
— a human decision.

## Try it

```bash
grep -n "^| SB-\|^| FP-P" SECURITY.md      # every open item with its status
cd backend && go test -run 'TestSealedState' -v ./internal/engine/
```

Threat-model exercise: pick a boundary from the list above and write one
STRIDE row for something this table does not cover yet. Open an issue (not for
vulnerabilities — use private reporting for those).

## Recap

- STRIDE per boundary; every control has a lesson and a test.
- Signatures protect intent; seals protect computed state.
- Domain-separated keys everywhere.
- Honest open items are part of the design.
