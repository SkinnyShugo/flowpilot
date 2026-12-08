package queue

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
)

// Real-Redis tests for scoped worker identities and per-tenant leasing.
// Set FLOWPILOT_TEST_REDIS_URL (e.g. redis://:example@127.0.0.1:6390/15).
// The DB is flushed: point it at a throwaway database.
func testRedis(t *testing.T, workers map[string]WorkerScope) (*Redis, []byte) {
	t.Helper()
	url := os.Getenv("FLOWPILOT_TEST_REDIS_URL")
	if url == "" {
		t.Skip("FLOWPILOT_TEST_REDIS_URL not set")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	c := redis.NewClient(opt)
	if err := c.FlushDB(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	q, err := NewRedisScoped(context.Background(), url, master, "acme", workers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q, master
}

// lease reads one job from a tenant stream exactly like the Python worker.
func lease(t *testing.T, q *Redis, tenant string) (Job, bool) {
	t.Helper()
	res, err := q.rdb.XReadGroup(context.Background(), &redis.XReadGroupArgs{Group: ConsumerGroup, Consumer: "t",
		Streams: []string{StreamFor(tenant), ">"}, Count: 1, Block: 200 * time.Millisecond}).Result()
	if errors.Is(err, redis.Nil) || len(res) == 0 || len(res[0].Messages) == 0 {
		return Job{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var m secrets.SignedMessage
	if err := json.Unmarshal([]byte(res[0].Messages[0].Values["msg"].(string)), &m); err != nil {
		t.Fatal(err)
	}
	var j Job
	if err := json.Unmarshal([]byte(m.Payload), &j); err != nil {
		t.Fatal(err)
	}
	return j, true
}

// respond pushes a result signed with key and kid, as a worker would.
func respond(t *testing.T, q *Redis, jobID, workerID, kid string, key []byte) {
	t.Helper()
	ja, err := secrets.NewJobAuth(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(Result{JobID: jobID, OK: true, WorkerID: workerID})
	m, err := ja.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	m.KeyID = kid
	raw, _ := json.Marshal(m)
	if err := q.rdb.RPush(context.Background(), resultPrefix+jobID, raw).Err(); err != nil {
		t.Fatal(err)
	}
}

func TestRedisPerTenantStreams(t *testing.T) {
	q, _ := testRedis(t, map[string]WorkerScope{"w1": {Tenant: "acme", JobTypes: []string{"ai.complete"}}, "w2": {Tenant: "globex", JobTypes: []string{"ai.complete"}}})
	ctx := context.Background()
	if err := q.Enqueue(ctx, Job{ID: "j1", Type: "ai.complete", Tenant: "globex"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := lease(t, q, "acme"); ok {
		t.Fatal("acme workers must not lease a globex job")
	}
	j, ok := lease(t, q, "globex")
	if !ok || j.ID != "j1" || j.Tenant != "globex" {
		t.Fatalf("globex job not leased from its own stream: %+v %v", j, ok)
	}
	// Default tenant applies when the job has none.
	if err := q.Enqueue(ctx, Job{ID: "j2", Type: "ai.complete"}); err != nil {
		t.Fatal(err)
	}
	if j, ok := lease(t, q, "acme"); !ok || j.ID != "j2" {
		t.Fatal("default-tenant job not on the default tenant stream")
	}
}

func TestRedisScopedResults(t *testing.T) {
	workers := map[string]WorkerScope{
		"w-acme":   {Tenant: "acme", JobTypes: []string{"ai.complete"}},
		"w-code":   {Tenant: "acme", JobTypes: []string{"ai.code_fix"}},
		"w-globex": {Tenant: "globex", JobTypes: []string{"ai.complete"}},
	}
	q, master := testRedis(t, workers)
	ctx := context.Background()
	key := func(id string) []byte { return secrets.WorkerKey(master, workers[id].Tenant, id) }
	cases := []struct {
		name, worker, kid string
		key               []byte
		ok                bool
	}{
		{"own scoped key", "w-acme", "w-acme", key("w-acme"), true},
		{"other tenant's worker", "w-globex", "w-globex", key("w-globex"), false},
		{"worker without the job type", "w-code", "w-code", key("w-code"), false},
		{"kid claims another worker", "w-acme", "w-acme", key("w-code"), false},
		{"result body names another worker", "w-code", "w-acme", key("w-acme"), false},
		{"shared master key, no kid", "", "", master, false},
		{"unknown worker", "w-x", "w-x", secrets.WorkerKey(master, "acme", "w-x"), false},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := "job-" + string(rune('a'+i))
			if err := q.Enqueue(ctx, Job{ID: id, Type: "ai.complete"}); err != nil {
				t.Fatal(err)
			}
			respond(t, q, id, c.worker, c.kid, c.key)
			res, err := q.AwaitResult(ctx, id, time.Second)
			if c.ok && (err != nil || !res.OK) {
				t.Fatalf("want accepted, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("want rejected, got accepted")
			}
		})
	}
	// A result for a job this API never enqueued is refused.
	respond(t, q, "ghost", "w-acme", "w-acme", key("w-acme"))
	if _, err := q.AwaitResult(ctx, "ghost", time.Second); !errors.Is(err, ErrWorkerScope) {
		t.Fatalf("ghost job result: %v", err)
	}
}

func TestRedisLegacySharedKey(t *testing.T) {
	q, master := testRedis(t, nil)
	ctx := context.Background()
	if err := q.Enqueue(ctx, Job{ID: "j", Type: "ai.complete"}); err != nil {
		t.Fatal(err)
	}
	respond(t, q, "j", "", "", master)
	if _, err := q.AwaitResult(ctx, "j", time.Second); err != nil {
		t.Fatalf("legacy mode must accept shared-key results: %v", err)
	}
}
