package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

func sealedEngine(t *testing.T) (*Engine, *store.Memory) {
	e, s := newTestEngine(t)
	sl, err := secrets.NewStateSealer([]byte("0123456789abcdef0123456789abcdef-test-only"))
	if err != nil {
		t.Fatal(err)
	}
	e.Sealer = sl
	return e, s
}

func gateWF() *model.Workflow {
	return &model.Workflow{ID: "wg", Name: "g", Definition: def([]model.Node{
		{ID: "t", Type: "trigger"}, {ID: "g", Type: "approval", Name: "Review"}, {ID: "n", Type: "notify"},
	}, model.Edge{From: "t", To: "g"}, model.Edge{From: "g", To: "n"})}
}

// SB-P1: a database writer marking a gate as passed (or an approval as
// approved) breaks the seal, and the engine refuses to act on the row.
func TestSealedStateTamperingIsRefused(t *testing.T) {
	e, s := sealedEngine(t)
	ctx := context.Background()
	wf := gateWF()
	_ = s.CreateWorkflow(ctx, wf)
	run, err := e.Start(WithActor(ctx, "user:starter"), wf, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, run.ID, model.StatusWaitingApproval)
	aps, _ := s.ListApprovals(ctx, model.ApprovalPending)

	// 1) approval row edited to "approved"
	s.TamperApproval(aps[0].ID, func(a *model.Approval) { a.Context["startedBy"] = "user:someone-else" })
	if _, err := e.Decide(ctx, aps[0].ID, true, "user:rev", "", ""); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("tampered approval decided: %v", err)
	}
	// 2) run row edited: gate marked succeeded, run set running
	s.TamperRun(run.ID, func(r *model.Run) {
		r.Steps["g"].Status, r.Status = model.StatusSucceeded, model.StatusRunning
	})
	if err := e.Execute(ctx, run.ID); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("tampered run executed: %v", err)
	}
	got, _ := s.GetRun(ctx, run.ID)
	if got.Steps["n"].Status != model.StatusPending {
		t.Fatalf("node after the gate ran: %v", got.Steps["n"].Status)
	}
}

func TestSealedStateLegitFlowWorks(t *testing.T) {
	e, s := sealedEngine(t)
	ctx := context.Background()
	wf := gateWF()
	_ = s.CreateWorkflow(ctx, wf)
	run, _ := e.Start(WithActor(ctx, "user:starter"), wf, nil)
	waitStatus(t, s, run.ID, model.StatusWaitingApproval)
	aps, _ := s.ListApprovals(ctx, model.ApprovalPending)
	if _, err := e.Decide(ctx, aps[0].ID, true, "user:rev", "ok", ""); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, run.ID, model.StatusSucceeded)
}

// Item 5: runs execute with the publication snapshot ∩ the publisher's
// current permissions, never as the starter.
func TestRunIdentityIsPublisherSnapshotIntersectCurrent(t *testing.T) {
	e, s := newTestEngine(t)
	e.EnforceRunIdentity = true
	ctx := context.Background()
	_ = s.SeedRBAC(ctx, auth.DefaultRolePermissions())
	_ = s.CreateUser(ctx, &model.User{ID: "pub", Email: "pub@example.com", Roles: []string{auth.RoleEditor}, CreatedAt: time.Now()})
	now := time.Now()
	mk := func(id string, perms []string, exp time.Time, nodes ...model.Node) *model.Workflow {
		d := model.Definition{Nodes: append([]model.Node{{ID: "t", Type: "trigger"}}, nodes...)}
		for _, n := range nodes {
			d.Edges = append(d.Edges, model.Edge{From: "t", To: n.ID})
		}
		wf := &model.Workflow{ID: id, Name: id, Definition: d, Publication: &model.Publication{By: "pub", Perms: perms, At: now, ExpiresAt: exp}}
		_ = s.CreateWorkflow(ctx, wf)
		return wf
	}
	ok := mk("ok", Delegable, now.Add(time.Hour), model.Node{ID: "a", Type: "action"})
	run, err := e.Start(WithActor(ctx, "system:sentry-webhook"), ok, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, run.ID, model.StatusSucceeded)

	if _, err := e.Start(ctx, mk("exp", Delegable, now.Add(-time.Minute), model.Node{ID: "a", Type: "action"}), nil); err == nil {
		t.Fatal("expired publication started")
	}
	// Snapshot lacks issues:read -> a sentry node is refused at run time.
	narrow := mk("narrow", []string{"workflows:run"}, now.Add(time.Hour), model.Node{ID: "d", Type: "action", Uses: "sentry.detect"})
	e.registry.Register("sentry.detect", HandlerFunc(func(context.Context, *StepContext) (Result, error) { return Result{}, nil }))
	r2, err := e.Start(ctx, narrow, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, r2.ID, model.StatusFailed)
	// A non-delegable permission in the snapshot is ignored.
	if eff, _ := e.runIdentity(ctx, mk("x", []string{"users:manage", "workflows:run"}, now.Add(time.Hour))); len(eff) != 1 {
		t.Fatalf("non-delegable permission delegated: %v", eff)
	}
	// Publisher demoted to viewer: new runs shrink (no workflows:run).
	_ = s.SetUserRoles(ctx, "pub", []string{auth.RoleViewer})
	if _, err := e.Start(ctx, ok, nil); err != nil {
		t.Fatal(err) // start is allowed; the node check fails the run
	}
	runs, _ := s.ListRuns(ctx, "ok", 10)
	waitStatus(t, s, runs[0].ID, model.StatusFailed)
	// Publisher disabled: refused at start.
	u, _ := s.GetUser(ctx, "pub")
	u.Disabled = true
	_ = s.UpdateUser(ctx, u)
	if _, err := e.Start(ctx, ok, nil); err == nil {
		t.Fatal("disabled publisher's workflow started")
	}
}
