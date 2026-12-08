package queue

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
)

// TestRedisEd25519Jobs: with a JobSigner, jobs on the stream are v2
// Ed25519 messages that verify with the public key only, exactly once.
func TestRedisEd25519Jobs(t *testing.T) {
	q, _ := testRedis(t, nil)
	ls, err := kms.NewLocalSigner("jk1", base64.StdEncoding.EncodeToString(make([]byte, 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	js, _ := secrets.NewJobSigner(ls, time.Minute)
	q.UseJobSigner(js)
	ctx := context.Background()
	if err := q.Enqueue(ctx, Job{ID: "e1", Type: "ai.complete"}); err != nil {
		t.Fatal(err)
	}
	res, err := q.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{Group: ConsumerGroup, Consumer: "t",
		Streams: []string{StreamFor("acme"), ">"}, Count: 1, Block: 200 * time.Millisecond}).Result()
	if err != nil || len(res) == 0 || len(res[0].Messages) == 0 {
		t.Fatalf("no job leased: %v", err)
	}
	var m secrets.SignedMessage
	if err := json.Unmarshal([]byte(res[0].Messages[0].Values["msg"].(string)), &m); err != nil {
		t.Fatal(err)
	}
	if m.Alg != secrets.AlgEd25519 || m.Exp == "" {
		t.Fatalf("job not Ed25519-signed: %+v", m)
	}
	v := &secrets.JobVerifier{Trusted: ls.Trusted(), Nonces: q}
	if _, err := v.Verify(ctx, m); err != nil {
		t.Fatalf("worker-side verify: %v", err)
	}
	if _, err := v.Verify(ctx, m); !errors.Is(err, secrets.ErrJobReplay) {
		t.Fatalf("replay via Redis nonces accepted: %v", err)
	}
}
