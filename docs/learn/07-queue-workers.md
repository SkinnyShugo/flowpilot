# 07 — Queue and worker protocol

> **Course:** [index](00-index.md) · previous: [06](06-engine-dag.md) · next: [08 — Sentry client and webhook HMAC](08-sentry-webhook.md)

## Learning goals

- Use Redis Streams with consumer groups as a work queue.
- Authenticate messages with HMAC, a timestamp and a nonce (integrity, freshness, no replay).
- Derive per-worker keys and bind each worker to a tenant and job types.
- Explain why the *orchestrator* verifies results instead of trusting the queue.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/queue/queue.go` | `Job`, `Result`, `WorkerScope`, allowed job types |
| `backend/internal/queue/redis.go` | enqueue to tenant streams, verify results |
| `backend/internal/secrets/jobauth.go` | signed messages, `WorkerKey` |
| `ai-workers/flowpilot_workers/worker.py` | the other side (lesson 10) |

## Concepts first

**Redis Streams.** An append-only log per key. `XADD stream * field value`
appends; a **consumer group** (`XREADGROUP GROUP g consumer … >`) hands each
entry to exactly one consumer in the group; `XACK` marks it done. Results here
go back on a per-job list (`RPUSH` / `BLPOP`).

**HMAC.** `HMAC-SHA256(key, message)` proves the message came from someone
holding the key and was not modified. It does *not* hide the message.

**Freshness and replay.** A captured, validly signed message could be sent
again. Two defences: a timestamp checked against a window (±5 min) and a
random **nonce** remembered in Redis (`SET NX EX`) so each message is
accepted once.

**Key derivation.** From one master key, `HMAC(master, label)` gives as many
independent keys as you need. Knowing a derived key reveals nothing about the
master or about the other derived keys.

**Go `sync.Map`.** A concurrent map for "write once, read once" patterns like
"jobs waiting for a result".

## The code, walked through

### Messages and scopes

<!-- excerpt path="backend/internal/queue/queue.go" from="type WorkerScope struct {" to="^var ErrWorkerScope" -->
`backend/internal/queue/queue.go` lines 55–62

```go
type WorkerScope struct {
	Tenant   string   `json:"tenant"`
	JobTypes []string `json:"jobTypes"`
}

// ErrWorkerScope is returned when a result comes from an unknown worker or one
// outside the job's tenant / job type.
var ErrWorkerScope = errors.New("result from a worker outside its scope")
```
<!-- /excerpt -->

A worker identity is *data*: which tenant it serves and which job types it may
answer. Configure it with `FLOWPILOT_WORKERS` on the API.

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="type SignedMessage struct {" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 39–51

```go
type SignedMessage struct {
	Payload   string `json:"payload"`
	Timestamp string `json:"ts"`
	Nonce     string `json:"nonce"`
	Signature string `json:"sig"`
	// KeyID names the per-worker key that signed a RESULT (scoped worker
	// identities), or the Ed25519 key that signed a v2 JOB.
	KeyID string `json:"kid,omitempty"`
	// Alg is "ed25519" for v2 jobs (empty = v1 HMAC).
	Alg string `json:"alg,omitempty"`
	// Exp is the unix-seconds expiry of a v2 job.
	Exp string `json:"exp,omitempty"`
}
```
<!-- /excerpt -->

### Signing and verifying

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func macWith(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 79–83

```go
func macWith(key []byte, ts, nonce, payload string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "fp-job:v1\n%s\n%s\n%s", ts, nonce, payload)
	return hex.EncodeToString(m.Sum(nil))
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func (j *JobAuth) VerifyWith(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 102–125

```go
func (j *JobAuth) VerifyWith(ctx context.Context, m SignedMessage, key []byte) ([]byte, error) {
	want := macWith(key, m.Timestamp, m.Nonce, m.Payload)
	if !hmac.Equal([]byte(want), []byte(m.Signature)) {
		return nil, ErrJobSignature
	}
	ts, err := strconv.ParseInt(m.Timestamp, 10, 64)
	if err != nil {
		return nil, ErrJobStale
	}
	d := j.now().Sub(time.Unix(ts, 0))
	if d > MaxSkew || d < -MaxSkew {
		return nil, ErrJobStale
	}
	if j.nonces != nil {
		fresh, err := j.nonces.Remember(ctx, m.Nonce, 2*MaxSkew)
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

- The MAC input is `fp-job:v1\n<ts>\n<nonce>\n<payload>` — a version prefix
  and unambiguous separators (no way to shift bytes between fields).
- Order of checks: signature (constant time) → timestamp window → nonce. The
  nonce is only stored for messages that already verified, so an attacker
  cannot fill Redis with junk nonces.

<!-- excerpt path="backend/internal/secrets/jobauth.go" from="func WorkerKey(" to="^}" -->
`backend/internal/secrets/jobauth.go` lines 165–169

```go
func WorkerKey(master []byte, tenant, workerID string) []byte {
	m := hmac.New(sha256.New, master)
	fmt.Fprintf(m, "flowpilot:worker-key:v1\n%s\n%s", tenant, workerID)
	return m.Sum(nil)
}
```
<!-- /excerpt -->

The tenant **and** the worker id are inside the derivation, so the key for
`worker-1@acme` is useless for `worker-1@globex`. `fpctl worker-key` prints it
for the operator to hand to that one worker.

### Per-tenant streams

<!-- excerpt path="backend/internal/queue/redis.go" from="func (q *Redis) Enqueue(" to="^}" -->
`backend/internal/queue/redis.go` lines 97–121

```go
func (q *Redis) Enqueue(ctx context.Context, job Job) error {
	if !AllowedJobTypes[job.Type] {
		return ErrJobType
	}
	if job.Tenant == "" {
		job.Tenant = q.tenant
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	var msg secrets.SignedMessage
	if q.jobSigner != nil {
		msg, err = q.jobSigner.Sign(ctx, payload)
	} else {
		msg, err = q.auth.Sign(payload)
	}
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(msg)
	q.pending.Store(job.ID, job)
	return q.rdb.XAdd(ctx, &redis.XAddArgs{Stream: StreamFor(job.Tenant), MaxLen: streamMaxLen, Approx: true,
		Values: map[string]any{"msg": string(raw)}}).Err()
}
```
<!-- /excerpt -->

Jobs land on `flowpilot:jobs:<tenant>`; a worker only reads its own tenant's
stream (and drops a job whose `tenant` field disagrees). `pending` remembers
each job's type and tenant so the result can be checked against them.

### Verifying a result

<!-- excerpt path="backend/internal/queue/redis.go" from="func (q *Redis) verifyResult(" to="^}" -->
`backend/internal/queue/redis.go` lines 142–168

```go
func (q *Redis) verifyResult(ctx context.Context, msg secrets.SignedMessage, jobID string, job Job) (*Result, error) {
	var payload []byte
	var err error
	if len(q.workers) == 0 {
		payload, err = q.auth.Verify(ctx, msg) // legacy shared key
	} else {
		scope, ok := q.workers[msg.KeyID]
		if !ok || job.ID == "" || scope.Tenant != job.Tenant || !slices.Contains(scope.JobTypes, job.Type) {
			return nil, ErrWorkerScope
		}
		payload, err = q.auth.VerifyWith(ctx, msg, secrets.WorkerKey(q.master, scope.Tenant, msg.KeyID))
	}
	if err != nil {
		return nil, err
	}
	var res Result
	if err := json.Unmarshal(payload, &res); err != nil {
		return nil, err
	}
	if res.JobID != jobID {
		return nil, fmt.Errorf("result job id mismatch")
	}
	if len(q.workers) > 0 && res.WorkerID != msg.KeyID {
		return nil, ErrWorkerScope
	}
	return &res, nil
}
```
<!-- /excerpt -->

With scoped workers configured, a result is accepted only if:

1. its `kid` names a configured worker,
2. this API enqueued the job (`job.ID != ""`),
3. the worker's tenant equals the job's tenant,
4. the job type is in the worker's allow-list,
5. the HMAC verifies with **that worker's derived key**, and
6. the result body's `worker_id` equals the `kid`.

Without `FLOWPILOT_WORKERS` (development), the shared key is used and the API
logs a warning; production refuses to start that way.

## Why it is designed this way

- Redis is already needed for nonces and rate state; Streams give
  at-least-once delivery with consumer groups and no extra broker.
- The orchestrator re-checks everything because Redis is a shared, network
  reachable component: anything on it is treated as untrusted.

## Security notes

- Residual risk (SECURITY.md FP-P4): jobs are still signed with the shared job
  key, so a host holding it could forge *jobs*. Moving job signatures to
  Ed25519 (verify-only key on workers) is the next step.
- Tests against a **real Redis**: `TestRedisPerTenantStreams`,
  `TestRedisScopedResults`, `TestRedisLegacySharedKey`; key derivation is pinned
  across languages by `TestWorkerKeyVector` and `test_worker_key_matches_go_derivation`.

## Try it

```bash
docker run -d --rm --name fp-redis -p 6390:6379 redis:8-alpine
cd backend
FLOWPILOT_TEST_REDIS_URL=redis://127.0.0.1:6390/15 go test -run TestRedis -v ./internal/queue/
docker stop fp-redis
```

Then derive a key (needs a job key in the environment, e.g. from `make keygen`):

```bash
FLOWPILOT_JOB_HMAC_KEY=<base64 from keygen> go run ./cmd/fpctl worker-key worker-1 default
```

Break it: in `verifyResult`, delete `|| !slices.Contains(scope.JobTypes, job.Type)`
and re-run the Redis tests — "worker without the job type" now fails. Revert.

## Recap

- Streams + consumer groups = a simple, reliable work queue.
- HMAC + timestamp + nonce = integrity, freshness, single use.
- Derived per-worker keys bind results to a worker, a tenant and job types.
- The orchestrator verifies; the queue is untrusted.
- Jobs (API → worker) are now Ed25519-signed so workers hold no job-signing
  secret: see [22 — Ed25519 job signing](22-job-signing.md). This lesson's HMAC
  scheme still signs *results* (worker → API) and is the legacy `hmac` job mode.
