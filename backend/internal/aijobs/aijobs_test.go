package aijobs

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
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

func TestLangChainEngineNeedsProviderToggleAndPassesTools(t *testing.T) {
	var seen queue.Job
	q := queue.NewMemory(func(_ context.Context, j queue.Job) queue.Result {
		seen = j
		return queue.Result{JobID: j.ID, OK: true, Output: map[string]any{"text": "ok", "engine": "langchain"}}
	})
	st := store.NewMemory()
	ctx := context.Background()
	_ = st.CreateProvider(ctx, &model.Provider{ID: "p1", Name: "local", Kind: "ollama", DefaultModel: "m"})
	d := &Dispatcher{Queue: q, Store: st, Timeout: time.Second}
	r := engine.NewRegistry()
	Register(r, d, notify.Log{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	h, err := r.Resolve(model.Node{Type: model.NodeAIProcess})
	if err != nil {
		t.Fatal(err)
	}
	tools := []any{map[string]any{"name": "lookup_order", "parameters": map[string]any{"type": "object"}}}
	sc := &engine.StepContext{Run: &model.Run{ID: "r1", Input: map[string]any{}}, Log: func(string, string, map[string]any) {},
		Node: model.Node{ID: "n1", Type: model.NodeAIProcess, Config: map[string]any{"provider": "p1", "prompt": "hi", "engine": "langchain", "tools": tools, "toolChoice": "auto"}}}
	if _, err := h.Execute(ctx, sc); err == nil || !strings.Contains(err.Error(), "Providers page") {
		t.Fatalf("langchain ran without the provider toggle: %v", err)
	}
	if err := st.SetProviderOption(ctx, "p1", "langchain", true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Execute(ctx, sc); err != nil {
		t.Fatal(err)
	}
	if seen.Payload["engine"] != "langchain" || seen.Payload["tool_choice"] != "auto" || seen.Payload["tools"] == nil {
		t.Fatalf("payload: %v", seen.Payload)
	}
}
