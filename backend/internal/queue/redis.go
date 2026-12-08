package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
)

// Redis key layout (shared with ai-workers/flowpilot_workers/queue.py).
const (
	StreamJobs    = "flowpilot:jobs"
	ConsumerGroup = "flowpilot-workers"
	resultPrefix  = "flowpilot:result:"
	noncePrefix   = "flowpilot:nonce:"
	resultTTL     = time.Hour
	streamMaxLen  = 10000
)

// Redis implements Queue with Redis Streams (jobs) and per-job lists
// (results). Every message in both directions is HMAC-signed.
type Redis struct {
	rdb    *redis.Client
	auth   *secrets.JobAuth
	master []byte
	tenant string
	// workers, when non-empty, enables scoped worker identities: results
	// must be signed with the named worker's derived key, and that worker
	// must belong to the job's tenant and allow the job's type.
	workers map[string]WorkerScope
	pending sync.Map // job id -> Job (type, tenant) awaiting a result
	// jobSigner, when set, signs jobs with Ed25519 (v2) instead of the
	// shared HMAC key, so workers only need a public key to verify jobs.
	jobSigner *secrets.JobSigner
}

// UseJobSigner switches job signing to Ed25519 (v2).
func (q *Redis) UseJobSigner(js *secrets.JobSigner) { q.jobSigner = js }

// StreamFor is the per-tenant job stream (per-tenant leasing).
func StreamFor(tenant string) string { return StreamJobs + ":" + tenant }

// NewRedis connects to Redis in legacy shared-key mode (tenant "default").
func NewRedis(ctx context.Context, url string, hmacKey []byte) (*Redis, error) {
	return NewRedisScoped(ctx, url, hmacKey, "default", nil)
}

// NewRedisScoped connects to Redis with a default tenant and scoped workers.
func NewRedisScoped(ctx context.Context, url string, hmacKey []byte, tenant string, workers map[string]WorkerScope) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("parse REDIS_URL: %w", err)
	}
	rdb := redis.NewClient(opt)
	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	q := &Redis{rdb: rdb, master: hmacKey, tenant: tenant, workers: workers}
	q.auth, err = secrets.NewJobAuth(hmacKey, q)
	if err != nil {
		return nil, err
	}
	tenants := map[string]bool{tenant: true}
	for _, w := range workers {
		tenants[w.Tenant] = true
	}
	for t := range tenants { // consumer groups up front (idempotent)
		if err := rdb.XGroupCreateMkStream(ctx, StreamFor(t), ConsumerGroup, "0").Err(); err != nil && !isBusyGroup(err) {
			return nil, err
		}
	}
	return q, nil
}

func isBusyGroup(err error) bool {
	return err != nil && err.Error() == "BUSYGROUP Consumer Group name already exists"
}

// Remember implements secrets.NonceStore using SET NX EX.
func (q *Redis) Remember(ctx context.Context, nonce string, ttl time.Duration) (bool, error) {
	return q.rdb.SetNX(ctx, noncePrefix+nonce, 1, ttl).Result()
}

// Forget implements secrets.NonceStore.
func (q *Redis) Forget(ctx context.Context, nonce string) error {
	return q.rdb.Del(ctx, noncePrefix+nonce).Err()
}

// Enqueue signs and appends a job to the stream.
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

// AwaitResult blocks on the job's result list and verifies the worker's signature.
func (q *Redis) AwaitResult(ctx context.Context, jobID string, timeout time.Duration) (*Result, error) {
	v, _ := q.pending.Load(jobID)
	job, _ := v.(Job)
	defer q.pending.Delete(jobID) // one await per job (aijobs.Dispatch)
	vals, err := q.rdb.BLPop(ctx, timeout, resultPrefix+jobID).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrTimeout
	}
	if err != nil {
		return nil, err
	}
	var msg secrets.SignedMessage
	if err := json.Unmarshal([]byte(vals[1]), &msg); err != nil {
		return nil, fmt.Errorf("malformed result: %w", err)
	}
	return q.verifyResult(ctx, msg, jobID, job)
}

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

// Ping checks connectivity.
func (q *Redis) Ping(ctx context.Context) error { return q.rdb.Ping(ctx).Err() }

// Close releases the connection.
func (q *Redis) Close() error { return q.rdb.Close() }
