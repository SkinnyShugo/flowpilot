package aijobs

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

const mk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func TestSecSealedJobsCarryActorAndHidePayload(t *testing.T) {
	kr, _ := secrets.ParseKeyring("k1:"+mk, "k1")
	var seen queue.Job
	q := queue.NewMemory(func(_ context.Context, j queue.Job) queue.Result {
		seen = j
		env, _ := kr.Encrypt([]byte(`{"text":"ok"}`), "result:"+j.ID)
		return queue.Result{JobID: j.ID, OK: true, Sealed: env}
	})
	d := &Dispatcher{Queue: q, Store: store.NewMemory(), Timeout: time.Second, Keyring: kr}
	ctx := engine.WithActor(context.Background(), "user:u1")
	out, err := d.Do(ctx, queue.JobAICodeFix, nil, "r1", "n1", map[string]any{"redact": true, "event": "user email a@b.c"})
	if err != nil || out["text"] != "ok" {
		t.Fatalf("out=%v err=%v", out, err)
	}
	b, _ := json.Marshal(seen)
	if strings.Contains(string(b), "a@b.c") || seen.Sealed == "" || seen.Actor != "user:u1" {
		t.Fatalf("job not sealed / actor missing: %s", b)
	}
	if _, err := d.Do(ctx, "shell.exec", nil, "r1", "n1", map[string]any{}); err == nil {
		t.Fatal("job type outside allowlist was enqueued")
	}
}
