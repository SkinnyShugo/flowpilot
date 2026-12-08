package engine

import (
	"context"
	"fmt"
	"strings"
)

// RegisterBuiltins installs handlers for the generic node types.
// ai_process and notify are wired by the caller because they need the queue
// and notifier; this file covers the dependency-free ones.
func RegisterBuiltins(r *Registry) {
	// trigger: passes the run input through as its output.
	r.Register("trigger", HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
		out := map[string]any{}
		for k, v := range sc.Run.Input {
			out[k] = v
		}
		return Result{Output: out}, nil
	}))

	// validate: asserts required input keys exist (config.required: [..]).
	r.Register("validate", HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
		var missing []string
		if req, ok := sc.Node.Config["required"].([]any); ok {
			for _, k := range req {
				key := fmt.Sprint(k)
				if v, ok := sc.Run.Input[key]; !ok || v == nil || v == "" {
					missing = append(missing, key)
				}
			}
		}
		if len(missing) > 0 {
			return Result{}, fmt.Errorf("missing required input: %s", strings.Join(missing, ", "))
		}
		return Result{Output: map[string]any{"valid": true}}, nil
	}))

	// if_else: conditional branch with true/false handles.
	r.Register("if_else", IfElseHandler)

	// approval: always pauses for a human.
	r.Register("approval", HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
		title := StringConfig(sc.Node.Config, "title", sc.Node.Name)
		ctxv := map[string]any{"runId": sc.Run.ID, "startedBy": sc.Run.StartedBy,
			"kind": approvalKind(sc.Node), "minRole": MinRoleOf(sc.Node)}
		// Bind the decision to the PR under review. Only a real PR stage
		// upstream (typed by handler, not by node id) can supply it; an AI
		// node emitting "commitSha" or "url" is ignored.
		if pr, ok := sc.AncestorFromUses(UsesPR); ok {
			if sha, ok := pr["commitSha"].(string); ok && sha != "" {
				ctxv["commitSha"] = sha
			}
			if u, ok := pr["url"].(string); ok && strings.HasPrefix(u, "https://") {
				ctxv["prUrl"] = u
			}
			if n, ok := pr["number"]; ok {
				ctxv["prNumber"] = n
			}
			if repo, ok := sc.Run.Input["repo"].(string); ok && repo != "" {
				ctxv["repo"] = repo
			}
		}
		return Result{Output: map[string]any{}, Gate: &Gate{Title: title,
			Summary: StringConfig(sc.Node.Config, "summary", "Manual review required"),
			Context: ctxv}}, nil
	}))

	// identify: extract identity fields from the run input / upstream outputs.
	r.Register("identify", HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
		id := map[string]any{}
		fields, _ := sc.Node.Config["fields"].([]any)
		if len(fields) == 0 {
			fields = []any{"name", "email"}
		}
		for _, f := range fields {
			k, _ := f.(string)
			if v, ok := Resolve(sc.Inputs, "$input."+k); ok {
				id[k] = v
			}
		}
		if e, ok := id["email"].(string); ok {
			id["email"] = strings.ToLower(strings.TrimSpace(e))
		}
		return Result{Output: map[string]any{"identity": id}}, nil
	}))

	// action with no "uses": a no-op that echoes its config (handy for drafts).
	r.Register("action", HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
		sc.Log("info", "generic action executed", nil)
		return Result{Output: map[string]any{"ok": true}}, nil
	}))
}
