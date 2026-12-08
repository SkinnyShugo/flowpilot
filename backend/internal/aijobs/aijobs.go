// Package aijobs dispatches AI work to the Python workers and registers the
// generic ai_process and notify node handlers.
package aijobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// Dispatcher sends jobs to workers and waits for results.
type Dispatcher struct {
	Queue   queue.Queue
	Store   store.Store
	Timeout time.Duration
	// Keyring seals payloads of jobs marked "redact" (event data, source
	// code) so they are not readable in Redis. Nil disables sealing (tests).
	Keyring *secrets.Keyring
}

// ResolveProvider picks a provider: explicit id/name, else the first one.
func (d *Dispatcher) ResolveProvider(ctx context.Context, sel string) (*queue.ProviderRef, error) {
	if sel != "" {
		if p, err := d.Store.GetProvider(ctx, sel); err == nil {
			return ref(p), nil
		}
	}
	list, err := d.Store.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range list {
		if sel == "" || p.Name == sel {
			full, err := d.Store.GetProvider(ctx, p.ID)
			if err != nil {
				return nil, err
			}
			return ref(full), nil
		}
	}
	if sel != "" {
		return nil, fmt.Errorf("provider %q not found", sel)
	}
	return nil, errors.New("no AI provider configured: add one on the Providers page")
}

func ref(p *model.Provider) *queue.ProviderRef {
	return &queue.ProviderRef{ID: p.ID, Kind: p.Kind, BaseURL: p.BaseURL, Model: p.DefaultModel, EncryptedKey: p.EncryptedKey, Options: p.Options}
}

// Do runs a job and returns its output.
func (d *Dispatcher) Do(ctx context.Context, jobType string, prov *queue.ProviderRef, runID, nodeID string, payload map[string]any) (map[string]any, error) {
	job := queue.Job{ID: uuid.NewString(), Type: jobType, RunID: runID, NodeID: nodeID, Provider: prov, Payload: payload,
		Actor: engine.ActorFrom(ctx), CreatedAt: time.Now().UTC()}
	sealed := false
	if r, _ := payload["redact"].(bool); r && d.Keyring != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		if job.Sealed, err = d.Keyring.Encrypt(b, "job:"+job.ID); err != nil {
			return nil, fmt.Errorf("seal job: %w", err)
		}
		job.Payload, sealed = map[string]any{}, true
	}
	if err := d.Queue.Enqueue(ctx, job); err != nil {
		return nil, fmt.Errorf("enqueue %s: %w", jobType, err)
	}
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	res, err := d.Queue.AwaitResult(ctx, job.ID, timeout)
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, fmt.Errorf("worker: %s", res.Error)
	}
	if sealed {
		if res.Sealed == "" {
			return nil, errors.New("worker returned an unsealed result for a sealed job")
		}
		b, err := d.Keyring.Decrypt(res.Sealed, "result:"+job.ID)
		if err != nil {
			return nil, errors.New("cannot open sealed result")
		}
		var out map[string]any
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, errors.New("sealed result is not JSON")
		}
		return out, nil
	}
	return res.Output, nil
}

var tmplRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_$.\-]+)\s*\}\}`)

// Render substitutes {{node.key}} / {{$input.key}} placeholders.
func Render(tmpl string, inputs map[string]map[string]any) string {
	return tmplRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		path := strings.TrimSpace(tmplRe.FindStringSubmatch(m)[1])
		if v, ok := engine.Resolve(inputs, path); ok {
			return fmt.Sprint(v)
		}
		return ""
	})
}

// Register installs ai_process and notify handlers.
func Register(r *engine.Registry, d *Dispatcher, n notify.Notifier) {
	aiHandler := engine.HandlerFunc(func(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
		cfg := sc.Node.Config
		runProv, _ := sc.Run.Input["providerId"].(string)
		prov, err := d.ResolveProvider(ctx, engine.StringConfig(cfg, "provider", runProv))
		if err != nil {
			return engine.Result{}, err
		}
		if m := engine.StringConfig(cfg, "model", ""); m != "" {
			prov.Model = m
		}
		eng, tools, err := engine.AIEngineConfig(cfg)
		if err != nil {
			return engine.Result{}, err
		}
		if eng == engine.AIEngineLangChain && prov.Options["langchain"] != true {
			return engine.Result{}, errors.New("this provider does not allow the LangChain engine: enable it on the Providers page")
		}
		payload := map[string]any{
			"system":      Render(engine.StringConfig(cfg, "system", "You are a precise assistant."), sc.Inputs),
			"prompt":      Render(engine.StringConfig(cfg, "prompt", ""), sc.Inputs),
			"json_output": cfg["json"] == true,
			"max_tokens":  cfg["maxTokens"],
			"temperature": cfg["temperature"],
			"engine":      eng,
		}
		if len(tools) > 0 {
			payload["tools"] = tools
			if tc := engine.StringConfig(cfg, "toolChoice", ""); tc != "" {
				payload["tool_choice"] = tc
			}
		}
		if payload["prompt"] == "" {
			return engine.Result{}, errors.New("ai_process node needs config.prompt")
		}
		sc.Log("info", "dispatching AI job", map[string]any{"provider": prov.Kind, "model": prov.Model, "engine": eng})
		out, err := d.Do(ctx, queue.JobAIComplete, prov, sc.Run.ID, sc.Node.ID, payload)
		if err != nil {
			return engine.Result{}, err
		}
		return engine.Result{Output: out}, nil
	})
	r.Register(string(model.NodeAIProcess), aiHandler)
	r.Register(string(model.NodeAITask), aiHandler) // AI Task: same executor, scoped prompt

	r.Register(string(model.NodeNotify), engine.HandlerFunc(func(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
		msg := notify.Message{
			Title: Render(engine.StringConfig(sc.Node.Config, "title", sc.Node.Name), sc.Inputs),
			Body:  Render(engine.StringConfig(sc.Node.Config, "message", ""), sc.Inputs),
			Meta:  map[string]any{"runId": sc.Run.ID, "nodeId": sc.Node.ID},
		}
		if err := n.Notify(ctx, msg); err != nil {
			return engine.Result{}, fmt.Errorf("notify: %w", err)
		}
		sc.Log("info", "notification sent", map[string]any{"title": msg.Title})
		return engine.Result{Output: map[string]any{"sent": true, "title": msg.Title, "message": msg.Body}}, nil
	}))
}
