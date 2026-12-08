package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

func def(nodes []model.Node, edges ...model.Edge) model.Definition {
	return model.Definition{Nodes: nodes, Edges: edges}
}

func TestValidateDetectsCycle(t *testing.T) {
	d := def([]model.Node{{ID: "a", Type: "trigger"}, {ID: "b", Type: "action"}},
		model.Edge{From: "a", To: "b"}, model.Edge{From: "b", To: "a"})
	if err := Validate(d); err == nil {
		t.Fatal("expected cycle error")
	}
}

func TestValidateRejectsUnknownType(t *testing.T) {
	if err := Validate(def([]model.Node{{ID: "a", Type: "bogus"}})); err == nil {
		t.Fatal("expected type error")
	}
}

func TestTopoSortDeterministic(t *testing.T) {
	d := def([]model.Node{{ID: "t", Type: "trigger"}, {ID: "x", Type: "action"}, {ID: "y", Type: "action"}, {ID: "z", Type: "notify"}},
		model.Edge{From: "t", To: "y"}, model.Edge{From: "t", To: "x"}, model.Edge{From: "x", To: "z"}, model.Edge{From: "y", To: "z"})
	got, err := TopoSort(d)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"t", "x", "y", "z"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

func newTestEngine(t *testing.T) (*Engine, *store.Memory) {
	t.Helper()
	s := store.NewMemory()
	r := NewRegistry()
	RegisterBuiltins(r)
	r.Register("notify", HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		return Result{Output: map[string]any{"sent": true}}, nil
	}))
	return New(s, r, slog.New(slog.NewTextHandler(io.Discard, nil))), s
}

func waitStatus(t *testing.T, s store.Store, id string, want model.RunStatus) *model.Run {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r, _ := s.GetRun(context.Background(), id)
		if r != nil && r.Status == want {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	r, _ := s.GetRun(context.Background(), id)
	t.Fatalf("run status = %v, want %v", r.Status, want)
	return nil
}

func TestRunWithApprovalGate(t *testing.T) {
	e, s := newTestEngine(t)
	ctx := context.Background()
	wf := &model.Workflow{ID: "wf1", Name: "gate", Definition: def([]model.Node{
		{ID: "t", Type: "trigger"}, {ID: "g", Type: "approval", Name: "Review"}, {ID: "n", Type: "notify"},
	}, model.Edge{From: "t", To: "g"}, model.Edge{From: "g", To: "n"})}
	if err := s.CreateWorkflow(ctx, wf); err != nil {
		t.Fatal(err)
	}
	run, err := e.Start(ctx, wf, map[string]any{"x": 1})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, run.ID, model.StatusWaitingApproval)
	aps, _ := s.ListApprovals(ctx, model.ApprovalPending)
	if len(aps) != 1 {
		t.Fatalf("approvals = %d", len(aps))
	}
	if _, err := e.Decide(ctx, aps[0].ID, true, "reviewer", "lgtm", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decide(ctx, aps[0].ID, true, "reviewer", "again", ""); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("double decide err = %v", err)
	}
	r := waitStatus(t, s, run.ID, model.StatusSucceeded)
	if r.Steps["n"].Status != model.StatusSucceeded {
		t.Fatalf("notify step = %v", r.Steps["n"].Status)
	}
}

func TestRejectStopsRun(t *testing.T) {
	e, s := newTestEngine(t)
	ctx := context.Background()
	wf := &model.Workflow{ID: "wf2", Definition: def([]model.Node{{ID: "g", Type: "approval"}, {ID: "n", Type: "notify"}}, model.Edge{From: "g", To: "n"})}
	_ = s.CreateWorkflow(ctx, wf)
	run, _ := e.Start(ctx, wf, nil)
	waitStatus(t, s, run.ID, model.StatusWaitingApproval)
	aps, _ := s.ListApprovals(ctx, model.ApprovalPending)
	if _, err := e.Decide(ctx, aps[0].ID, false, "reviewer", "no", ""); err != nil {
		t.Fatal(err)
	}
	r := waitStatus(t, s, run.ID, model.StatusRejected)
	if r.Steps["n"].Status != model.StatusSkipped {
		t.Fatalf("notify = %v, want skipped", r.Steps["n"].Status)
	}
}

func TestFailureAndRetry(t *testing.T) {
	e, s := newTestEngine(t)
	ctx := context.Background()
	calls := 0
	e.Registry().Register("flaky", HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		calls++
		if calls < 2 {
			return Result{}, errors.New("transient")
		}
		return Result{Output: map[string]any{"ok": true}}, nil
	}))
	e.Registry().Register("broken", HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		panic("boom")
	}))
	wf := &model.Workflow{ID: "wf3", Definition: def([]model.Node{
		{ID: "f", Type: "action", Uses: "flaky", Config: map[string]any{"retries": float64(1)}},
		{ID: "b", Type: "action", Uses: "broken"},
	}, model.Edge{From: "f", To: "b"})}
	_ = s.CreateWorkflow(ctx, wf)
	run, _ := e.Start(ctx, wf, nil)
	r := waitStatus(t, s, run.ID, model.StatusFailed)
	if r.Steps["f"].Status != model.StatusSucceeded || r.Steps["f"].Attempts != 2 {
		t.Fatalf("flaky step = %+v", r.Steps["f"])
	}
	if r.Steps["b"].Status != model.StatusFailed {
		t.Fatalf("broken step = %v", r.Steps["b"].Status)
	}
}

func TestHaltSkipsRest(t *testing.T) {
	e, s := newTestEngine(t)
	ctx := context.Background()
	e.Registry().Register("dup", HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		return Result{Halt: true, HaltReason: "duplicate"}, nil
	}))
	wf := &model.Workflow{ID: "wf4", Definition: def([]model.Node{{ID: "d", Type: "action", Uses: "dup"}, {ID: "n", Type: "notify"}}, model.Edge{From: "d", To: "n"})}
	_ = s.CreateWorkflow(ctx, wf)
	run, _ := e.Start(ctx, wf, nil)
	r := waitStatus(t, s, run.ID, model.StatusSucceeded)
	if r.Steps["n"].Status != model.StatusSkipped {
		t.Fatalf("n = %v", r.Steps["n"].Status)
	}
}

func TestValidateNodeRequiresInput(t *testing.T) {
	e, s := newTestEngine(t)
	ctx := context.Background()
	wf := &model.Workflow{ID: "wf5", Definition: def([]model.Node{{ID: "v", Type: "validate", Config: map[string]any{"required": []any{"repo"}}}})}
	_ = s.CreateWorkflow(ctx, wf)
	run, _ := e.Start(ctx, wf, map[string]any{})
	waitStatus(t, s, run.ID, model.StatusFailed)
}

func TestIfElseBranching(t *testing.T) {
	for _, tc := range []struct {
		sev       float64
		wantTrue  model.RunStatus
		wantFalse model.RunStatus
	}{{9, model.StatusSucceeded, model.StatusSkipped}, {2, model.StatusSkipped, model.StatusSucceeded}} {
		e, s := newTestEngine(t)
		ctx := context.Background()
		wf := &model.Workflow{ID: "wf-if", Definition: def([]model.Node{
			{ID: "t", Type: "trigger"},
			{ID: "c", Type: "if_else", Config: map[string]any{"path": "$input.severity", "operator": "gte", "value": float64(5)}},
			{ID: "hi", Type: "action"},
			{ID: "lo", Type: "action"},
			{ID: "after_hi", Type: "action"},
			{ID: "join", Type: "notify"},
		},
			model.Edge{From: "t", To: "c"},
			model.Edge{From: "c", To: "hi", Branch: "true"},
			model.Edge{From: "c", To: "lo", Branch: "false"},
			model.Edge{From: "hi", To: "after_hi"},
			model.Edge{From: "after_hi", To: "join"},
			model.Edge{From: "lo", To: "join"},
		)}
		_ = s.CreateWorkflow(ctx, wf)
		run, err := e.Start(ctx, wf, map[string]any{"severity": tc.sev})
		if err != nil {
			t.Fatal(err)
		}
		r := waitStatus(t, s, run.ID, model.StatusSucceeded)
		if r.Steps["hi"].Status != tc.wantTrue || r.Steps["after_hi"].Status != tc.wantTrue {
			t.Fatalf("sev %v: hi=%v after_hi=%v", tc.sev, r.Steps["hi"].Status, r.Steps["after_hi"].Status)
		}
		if r.Steps["lo"].Status != tc.wantFalse {
			t.Fatalf("sev %v: lo=%v", tc.sev, r.Steps["lo"].Status)
		}
		if r.Steps["join"].Status != model.StatusSucceeded {
			t.Fatalf("join should run on either branch, got %v", r.Steps["join"].Status)
		}
	}
}

func TestValidateBranchRules(t *testing.T) {
	bad := def([]model.Node{{ID: "c", Type: "if_else"}, {ID: "a", Type: "action"}}, model.Edge{From: "c", To: "a"})
	if err := Validate(bad); err == nil {
		t.Fatal("if_else edge without branch should fail")
	}
	bad2 := def([]model.Node{{ID: "x", Type: "action"}, {ID: "a", Type: "action"}}, model.Edge{From: "x", To: "a", Branch: "true"})
	if err := Validate(bad2); err == nil {
		t.Fatal("branch on non-if_else edge should fail")
	}
}

func TestEvaluateOperators(t *testing.T) {
	cases := []struct {
		l    any
		op   string
		r    any
		want bool
	}{
		{"high", "eq", "high", true}, {3.0, "lt", 5, true}, {"abc", "contains", "b", true},
		{"low", "in", []any{"low", "med"}, true}, {nil, "truthy", nil, false}, {0.4, "gte", "0.7", false},
	}
	for _, c := range cases {
		got, err := Evaluate(c.l, true, c.op, c.r)
		if err != nil || got != c.want {
			t.Errorf("Evaluate(%v %s %v) = %v, %v", c.l, c.op, c.r, got, err)
		}
	}
}

func TestSecApprovalBoundToCommitSHA(t *testing.T) {
	st := store.NewMemory()
	reg := NewRegistry()
	RegisterBuiltins(reg)
	ok := HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		return Result{Output: map[string]any{"ok": true}}, nil
	})
	for _, u := range []string{"sentry.scope", UsesPlan, UsesValidatePlan, UsesFix, UsesDiffGuard, UsesTest} {
		reg.Register(u, ok)
	}
	reg.Register(UsesPR, HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		return Result{Output: map[string]any{"commitSha": "abc123", "url": "https://github.com/o/r/pull/1", "number": 1}}, nil
	}))
	// An untyped node emitting a different SHA must not influence the binding.
	reg.Register("evil", HandlerFunc(func(context.Context, *StepContext) (Result, error) {
		return Result{Output: map[string]any{"commitSha": "evil000"}}, nil
	}))
	e := New(st, reg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d := sentryChain()
	d.Nodes = d.Nodes[:len(d.Nodes)-1] // drop merge
	d.Edges = d.Edges[:len(d.Edges)-1]
	d.Nodes = append(d.Nodes, model.Node{ID: "evil", Type: "action", Uses: "evil"}, model.Node{ID: "g", Type: "approval", Name: "Prod"})
	d.Edges = append(d.Edges, model.Edge{From: "pr", To: "evil"}, model.Edge{From: "evil", To: "g"})
	wf := &model.Workflow{ID: "w", Definition: d}
	_ = st.CreateWorkflow(context.Background(), wf)
	run, err := e.Start(WithActor(context.Background(), "user:starter"), wf, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Wait()
	aps, _ := st.ListApprovals(context.Background(), model.ApprovalPending)
	if len(aps) != 1 || aps[0].Context["commitSha"] != "abc123" || aps[0].Context["startedBy"] != "user:starter" {
		t.Fatalf("approval context: %+v", aps)
	}
	if _, err := e.Decide(context.Background(), aps[0].ID, true, "user:rev", "", ""); err != ErrSHAMismatch {
		t.Fatalf("approve without sha: %v", err)
	}
	if _, err := e.Decide(context.Background(), aps[0].ID, true, "user:rev", "", "deadbeef"); err != ErrSHAMismatch {
		t.Fatalf("approve wrong sha: %v", err)
	}
	if _, err := e.Decide(context.Background(), aps[0].ID, true, "system:bot", "", "abc123"); err != ErrHumanRequired {
		t.Fatalf("system actor: %v", err)
	}
	if _, err := e.Decide(context.Background(), aps[0].ID, true, "user:rev", "", "abc123"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decide(context.Background(), aps[0].ID, true, "user:rev", "", "abc123"); err != ErrAlreadyDecided {
		t.Fatalf("decision reused: %v", err)
	}
	e.Wait()
	got, _ := st.GetRun(context.Background(), run.ID)
	if got.StartedBy != "user:starter" {
		t.Fatalf("StartedBy = %q", got.StartedBy)
	}
}
