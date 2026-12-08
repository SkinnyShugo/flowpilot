package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	rdb  *redis.Client
	auth *secrets.JobAuth
}

// NewRedis connects to Redis. url is e.g. redis://:password@redis:6379/0.
func NewRedis(ctx context.Context, url string, hmacKey []byte) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("parse REDIS_URL: %w", err)
	}
	rdb := redis.NewClient(opt)
	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	q := &Redis{rdb: rdb}
	q.auth, err = secrets.NewJobAuth(hmacKey, q)
	if err != nil {
		return nil, err
	}
	// Create the consumer group up front (idempotent).
	if err := rdb.XGroupCreateMkStream(ctx, StreamJobs, ConsumerGroup, "0").Err(); err != nil && !isBusyGroup(err) {
		return nil, err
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
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	msg, err := q.auth.Sign(payload)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(msg)
	return q.rdb.XAdd(ctx, &redis.XAddArgs{Stream: StreamJobs, MaxLen: streamMaxLen, Approx: true,
		Values: map[string]any{"msg": string(raw)}}).Err()
}

// AwaitResult blocks on the job's result list and verifies the worker's signature.
func (q *Redis) AwaitResult(ctx context.Context, jobID string, timeout time.Duration) (*Result, error) {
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
	payload, err := q.auth.Verify(ctx, msg)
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
	return &res, nil
}

// Ping checks connectivity.
func (q *Redis) Ping(ctx context.Context) error { return q.rdb.Ping(ctx).Err() }

// Close releases the connection.
func (q *Redis) Close() error { return q.rdb.Close() }
