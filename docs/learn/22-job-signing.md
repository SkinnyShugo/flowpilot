# 22 — Ed25519 job signing (API → worker)

> **Course:** [index](00-index.md) · previous: [21 — Key providers](21-kms.md) · next: [23 — MFA](23-mfa-totp.md)

## Learning goals

- Explain why a shared HMAC key lets **any** worker forge jobs, and how an asymmetric signature fixes it.
- Build an unambiguous signing input with a version tag, timestamps, a nonce and a payload digest.
- Combine expiry, clock-skew checks and a nonce store into replay protection.
- Prevent **downgrade**: a verifier that accepts only the strong algorithm.
- Pin a cross-language wire format with a shared test vector (Go ↔ Python).

## Files covered

| File | What it does |
|---|---|
| `backend/internal/secrets/jobauth.go` | `JobSigner`, `JobVerifier`, the v2 signing input |
| `backend/internal/queue/redis.go` | `Enqueue` signs with Ed25519 when a `JobSigner` is set |
| `backend/cmd/api/main.go` | `FLOWPILOT_JOB_SIGNING` wiring |
| `ai-workers/flowpilot_workers/jobauth.py` | `JobVerifier`, `parse_verify_keys` |
| `ai-workers/flowpilot_workers/worker.py` | picks the verifier from `FLOWPILOT_JOB_VERIFY_KEYS` |

## Concepts first

**Symmetric vs asymmetric.** With HMAC (lesson 07) the same key signs and
verifies, so every worker that can *check* a job can also *create* one. A
compromised worker could enqueue `ai.code_fix` jobs for other tenants'
streams. With **Ed25519** the API keeps the private key (or a KMS does,
lesson 21) and workers get only the 32-byte **public** key: verifying is
possible, forging is not.

**What to sign.** Sign a byte string that cannot be confused with anything else:

```
fp-job:v2\n<ts>\n<exp>\n<nonce>\n<kid>\n<hex(sha256(payload))>
```

- `fp-job:v2` is a **domain separator**: a workflow signature (`flowpilot-workflow:v3:`) can never be replayed as a job.
- Newline-separated fixed fields: none of them can contain `\n` legitimately, so there is no ambiguity.
- The payload is hashed, so the input stays short (KMS signing limits) whatever the job size.
- `kid` is signed, so a message cannot be re-labelled to another trusted key.

**Replay protection** needs three checks: `ts` not in the future (beyond a
small skew), `exp` not passed and not more than 15 minutes after `ts`, and the
nonce not seen before (Redis `SET NX` with a TTL until expiry).

**Downgrade.** If a verifier accepted "either Ed25519 or HMAC", an attacker
holding the old HMAC key would simply send HMAC. The v2 verifier rejects any
message whose `alg` is not `ed25519`.

## The code, walked through

### The signing input

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func jobV2Input(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 190–193

```go
func jobV2Input(ts, exp, nonce, kid, payload string) []byte {
	d := sha256.Sum256([]byte(payload))
	return []byte("fp-job:v2\n" + ts + "\n" + exp + "\n" + nonce + "\n" + kid + "\n" + hex.EncodeToString(d[:]))
}
```
<!-- /excerpt -->

### Signing a job

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func (j *JobSigner) Sign(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 220–234

```go
func (j *JobSigner) Sign(ctx context.Context, payload []byte) (SignedMessage, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return SignedMessage{}, err
	}
	now := j.now()
	ts, exp := strconv.FormatInt(now.Unix(), 10), strconv.FormatInt(now.Add(j.ttl).Unix(), 10)
	nonce, kid := hex.EncodeToString(nb), j.s.KeyID()
	sig, err := j.s.Sign(ctx, jobV2Input(ts, exp, nonce, kid, string(payload)))
	if err != nil {
		return SignedMessage{}, fmt.Errorf("sign job: %w", err)
	}
	return SignedMessage{Payload: string(payload), Timestamp: ts, Nonce: nonce, KeyID: kid, Alg: AlgEd25519, Exp: exp,
		Signature: base64.StdEncoding.EncodeToString(sig)}, nil
}
```
<!-- /excerpt -->

The `kms.Signer` may be local, Vault Transit or AWS KMS — `Sign` does not care.

### Verifying (Go reference; the worker mirrors it)

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func (v *JobVerifier) Verify(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 245–282

```go
func (v *JobVerifier) Verify(ctx context.Context, m SignedMessage) ([]byte, error) {
	if m.Alg != AlgEd25519 {
		return nil, ErrJobSignature // no downgrade to v1 HMAC
	}
	pub, ok := v.Trusted[m.KeyID]
	if !ok {
		return nil, ErrJobSignature
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(pub, jobV2Input(m.Timestamp, m.Exp, m.Nonce, m.KeyID, m.Payload), sig) {
		return nil, ErrJobSignature
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	ts, err1 := strconv.ParseInt(m.Timestamp, 10, 64)
	exp, err2 := strconv.ParseInt(m.Exp, 10, 64)
	if err1 != nil || err2 != nil || exp <= ts || time.Duration(exp-ts)*time.Second > MaxJobTTL {
		return nil, ErrJobStale
	}
	if d := time.Unix(ts, 0).Sub(now); d > MaxSkew {
		return nil, ErrJobStale // from the future
	}
	if now.Unix() >= exp {
		return nil, ErrJobExpired
	}
	if v.Nonces != nil {
		fresh, err := v.Nonces.Remember(ctx, "job:"+m.Nonce, time.Until(time.Unix(exp, 0))+MaxSkew)
		if err != nil {
			return nil, err
		}
		if !fresh {
			return nil, ErrJobReplay
		}
	}
	return []byte(m.Payload), nil
}
```
<!-- /excerpt -->

Order matters: algorithm and trusted key first (cheap, no oracle), then the
signature, then time checks, and **only then** the nonce — so an attacker
cannot burn nonces with unsigned junk.

### The worker side

<!-- excerpt path="ai-workers/flowpilot_workers/jobauth.py" from="    def verify(self, msg: dict) -> str:" to="^        return payload" -->
`ai-workers/flowpilot_workers/jobauth.py` lines 70–85

```python
    def verify(self, msg: dict) -> str:
        try:
            payload, ts, nonce, sig = msg["payload"], msg["ts"], msg["nonce"], msg["sig"]
        except (KeyError, TypeError):
            raise JobAuthError("malformed message") from None
        if not hmac.compare_digest(self._mac(ts, nonce, payload), str(sig)):
            raise JobAuthError("bad signature")
        try:
            age = self._now() - int(ts)
        except ValueError:
            raise JobAuthError("bad timestamp") from None
        if abs(age) > MAX_SKEW_SECONDS:
            raise JobAuthError("stale message")
        if self._nonces is not None and not self._nonces.remember(nonce, 2 * MAX_SKEW_SECONDS):
            raise JobAuthError("replayed nonce")
        return payload
```
<!-- /excerpt -->

### Choosing the mode at start-up

<!-- excerpt path="ai-workers/flowpilot_workers/worker.py" from="    hmac_b64 = os.environ.get(" to="^        raise SystemExit" -->
`ai-workers/flowpilot_workers/worker.py` lines 88–97

```python
    hmac_b64 = os.environ.get("FLOWPILOT_JOB_HMAC_KEY", "")
    legacy = JobAuth(base64.b64decode(hmac_b64), RedisNonces(r)) if hmac_b64 else None
    if os.environ.get("FLOWPILOT_JOB_VERIFY_KEYS"):
        # v2: Ed25519 public keys only - this worker cannot forge jobs.
        auth = JobVerifier(parse_verify_keys(os.environ["FLOWPILOT_JOB_VERIFY_KEYS"]), RedisNonces(r))
    elif legacy is not None:
        log.warning("FLOWPILOT_JOB_VERIFY_KEYS not set: accepting HMAC-signed jobs with the shared key (legacy, dev only)")
        auth = legacy
    else:
        raise SystemExit("set FLOWPILOT_JOB_VERIFY_KEYS (output of `fpctl job-pubkey`)")
```
<!-- /excerpt -->

## Why it is designed this way

- **Reuse the workflow signer key.** Domain separation (`fp-job:v2` vs
  `flowpilot-workflow:v3`) makes one Ed25519 key safe for both, and keeps one
  key to protect in the KMS. Cost: with AWS KMS every job is one `Sign` call.
- **Results stay HMAC with per-worker keys** (lesson 07): the API must know
  *which* worker answered, and the per-worker key already binds tenant and job types.
- **A shared test vector** (`TestJobV2Vector` / `test_go_vector_verifies_and_replay_is_refused`)
  fails in both languages if either side changes a byte of the format.

## Security notes

| Attack | Control | Test |
|---|---|---|
| Worker forges a job | workers hold only public keys | e2e "worker rejects forged HMAC job" |
| Downgrade to HMAC | `alg` must be `ed25519` | `TestSecEd25519JobSigning` (downgrade case), `test_v1_hmac_job_is_refused_by_ed25519_verifier` |
| Replay | nonce store (Redis) | `TestRedisEd25519Jobs`, `test_go_vector_verifies_and_replay_is_refused` |
| Old/expired job | `exp`, 15-min max TTL, skew | `TestSecEd25519JobExpiryAndClock`, `test_expiry_future_and_ttl` |
| Tampered payload/exp/kid | all are inside the signature | `test_tampering_is_refused` |

`FLOWPILOT_JOB_SIGNING=hmac` exists only for old workers and is refused in production.

## Try it

```bash
cd backend && go test -run 'Ed25519|JobV2' -v ./internal/secrets
cd ../ai-workers && .venv/bin/python -m pytest -q tests/test_job_ed25519.py
# print the worker's verify keys (public only):
cd ../backend && FLOWPILOT_SIGNING_KEY=$(go run ./cmd/fpctl keygen | sed -n 's/^FLOWPILOT_SIGNING_KEY=//p') go run ./cmd/fpctl job-pubkey
```

**Break it:** remove `kid` from `jobV2Input` (Go only) and re-run both test
suites: `TestJobV2Vector` and the Python vector test fail. Revert.

## Recap

- Asymmetric signatures let workers verify without being able to forge.
- Version tag + fixed fields + payload digest = an unambiguous signing input.
- Expiry, skew and nonce together stop replay; check the nonce last.
- Accept only the strong algorithm; downgrade paths are vulnerabilities.
