package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
)

func testPG(t *testing.T) *Postgres {
	t.Helper()
	dsn := os.Getenv("FLOWPILOT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("FLOWPILOT_TEST_DATABASE_URL not set")
	}
	pg, err := NewPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	return pg
}

// SB item 8 / SB-P1 against real Postgres: audit and run logs are append-only,
// decided approvals are immutable, and seals survive the JSONB round trip.
func TestPostgresAppendOnlyAndSeals(t *testing.T) {
	pg := testPG(t)
	ctx := context.Background()
	if err := pg.AppendAudit(ctx, &model.AuditEntry{Time: time.Now(), ActorKind: model.ActorHuman, ActorID: "user:x", Action: "test", Resource: "r"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE audit_log SET action='forged' WHERE action='test'`); err == nil {
		t.Fatal("audit_log UPDATE allowed")
	}
	if _, err := pg.pool.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("audit_log DELETE allowed")
	}

	wf := &model.Workflow{ID: uuid.NewString(), Name: "w", Definition: model.Definition{Nodes: []model.Node{{ID: "t", Type: "trigger"}}}, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		Publication: &model.Publication{By: "u", Perms: []string{"workflows:run"}, At: time.Now().UTC().Truncate(time.Second), ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}}
	if err := pg.CreateWorkflow(ctx, wf); err != nil {
		t.Fatal(err)
	}
	got, err := pg.GetWorkflow(ctx, wf.ID)
	if err != nil || got.Publication == nil || got.Publication.By != "u" {
		t.Fatalf("publication not persisted: %+v %v", got, err)
	}

	sl, _ := secrets.NewStateSealer([]byte("0123456789abcdef0123456789abcdef-test-only"))
	start := time.Now().UTC()
	run := &model.Run{ID: uuid.NewString(), WorkflowID: wf.ID, Status: model.StatusRunning, Input: map[string]any{"n": 3, "s": "<a&b>", "f": 0.1},
		Steps:     map[string]*model.StepState{"t": {NodeID: "t", Status: model.StatusSucceeded, Output: map[string]any{"x": []any{1, "y"}}, StartedAt: &start}},
		CreatedAt: time.Now(), UpdatedAt: time.Now(), StartedBy: "user:x"}
	view := func(r *model.Run) any {
		return []any{r.ID, r.WorkflowID, r.Status, r.Input, r.Steps, r.Error, r.StartedBy}
	}
	run.Seal, _ = sl.Seal("run", view(run))
	if err := pg.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	back, _ := pg.GetRun(ctx, run.ID)
	if !sl.Verify("run", view(back), back.Seal) {
		t.Fatal("seal does not survive the JSONB round trip")
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE runs SET steps = jsonb_set(steps, '{t,status}', '"failed"') WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	tampered, _ := pg.GetRun(ctx, run.ID)
	if sl.Verify("run", view(tampered), tampered.Seal) {
		t.Fatal("tampered run still verifies")
	}

	if err := pg.AppendLog(ctx, &model.LogEntry{RunID: run.ID, Level: "info", Message: "m", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.pool.Exec(ctx, `DELETE FROM run_logs WHERE run_id=$1`, run.ID); err == nil {
		t.Fatal("run_logs DELETE allowed")
	}

	ap := &model.Approval{ID: uuid.NewString(), RunID: run.ID, NodeID: "g", Title: "G", Context: map[string]any{"minRole": "admin"}, Status: model.ApprovalPending, CreatedAt: time.Now()}
	if err := pg.CreateApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE approvals SET context='{"minRole":"viewer"}' WHERE id=$1`, ap.ID); err == nil {
		t.Fatal("approval context edit allowed")
	}
	now := time.Now()
	ap.Status, ap.DecidedBy, ap.DecidedAt = model.ApprovalApproved, "user:r", &now
	if err := pg.UpdateApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE approvals SET status='rejected' WHERE id=$1`, ap.ID); err == nil {
		t.Fatal("decided approval changed")
	}
	if _, err := pg.pool.Exec(ctx, `DELETE FROM approvals WHERE id=$1`, ap.ID); err == nil {
		t.Fatal("decided approval deleted")
	}
	if err := pg.UpdateApproval(ctx, ap); err == nil {
		t.Fatal("store re-decided an approval")
	}
}
