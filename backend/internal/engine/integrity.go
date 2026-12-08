package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Sealer HMAC-seals run and approval state (implemented by secrets.StateSealer).
type Sealer interface {
	Seal(kind string, v any) (string, error)
	Verify(kind string, v any, seal string) bool
}

// ErrStateTampered is returned when a sealed row no longer matches its seal.
var ErrStateTampered = errors.New("run/approval state failed its integrity check (possible database tampering)")

// runSealView is what the seal covers: everything that drives execution.
type runSealView struct {
	ID, WorkflowID, StartedBy, Error string
	Status                           model.RunStatus
	Input                            map[string]any
	Steps                            map[string]*model.StepState
}

type approvalSealView struct {
	ID, RunID, NodeID, DecidedBy string
	Status                       model.ApprovalStatus
	Context                      map[string]any
	DecidedAt                    *time.Time
}

func runView(r *model.Run) runSealView {
	return runSealView{ID: r.ID, WorkflowID: r.WorkflowID, StartedBy: r.StartedBy, Error: r.Error, Status: r.Status, Input: r.Input, Steps: r.Steps}
}

func approvalView(a *model.Approval) approvalSealView {
	var at *time.Time
	if a.DecidedAt != nil {
		t := a.DecidedAt.UTC().Truncate(time.Microsecond) // Postgres precision
		at = &t
	}
	return approvalSealView{ID: a.ID, RunID: a.RunID, NodeID: a.NodeID, DecidedBy: a.DecidedBy, Status: a.Status, Context: a.Context, DecidedAt: at}
}

func (e *Engine) sealRun(r *model.Run) error {
	if e.Sealer == nil {
		return nil
	}
	s, err := e.Sealer.Seal("run", runView(r))
	r.Seal = s
	return err
}

func (e *Engine) checkRun(r *model.Run) error {
	if e.Sealer == nil || e.Sealer.Verify("run", runView(r), r.Seal) {
		return nil
	}
	return ErrStateTampered
}

func (e *Engine) sealApproval(a *model.Approval) error {
	if e.Sealer == nil {
		return nil
	}
	s, err := e.Sealer.Seal("approval", approvalView(a))
	a.Seal = s
	return err
}

func (e *Engine) checkApproval(a *model.Approval) error {
	if e.Sealer == nil || e.Sealer.Verify("approval", approvalView(a), a.Seal) {
		return nil
	}
	return ErrStateTampered
}

// CheckApproval exposes the approval seal check to the API layer.
func (e *Engine) CheckApproval(a *model.Approval) error { return e.checkApproval(a) }

// Delegable permissions: the only ones a publication may freeze for runs.
// approvals, publish/edit, users, providers, secrets and audit are never
// delegated to a run.
var Delegable = []string{"workflows:read", "workflows:run", "issues:read"}

// RequiredPerms lists what the RUN IDENTITY needs to execute a node.
// Approval nodes need nothing from the run identity: a human decides.
func RequiredPerms(n model.Node) []string {
	if n.Type == model.NodeApproval || n.Type == model.NodeTrigger {
		return nil
	}
	if len(n.Uses) > 7 && n.Uses[:7] == "sentry." {
		return []string{"workflows:run", "issues:read"}
	}
	return []string{"workflows:run"}
}

// GraphPerms is the union of RequiredPerms over a definition (what the
// publisher must hold to publish it).
func GraphPerms(def model.Definition) []string {
	var out []string
	for _, n := range def.Nodes {
		for _, p := range RequiredPerms(n) {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

// PublicationTTL bounds how long a frozen snapshot stays valid.
const PublicationTTL = 90 * 24 * time.Hour

// runIdentity returns the effective permissions of a run: the publication's
// frozen delegable snapshot intersected with the publisher's CURRENT
// permissions (a demoted or disabled publisher shrinks every run).
func (e *Engine) runIdentity(ctx context.Context, wf *model.Workflow) ([]string, error) {
	pub := wf.Publication
	if pub == nil || pub.By == "" {
		return nil, errors.New("workflow has no publication (publish it first)")
	}
	if e.now().After(pub.ExpiresAt) {
		return nil, errors.New("publication expired; a human must re-publish the workflow")
	}
	u, err := e.store.GetUser(ctx, pub.By)
	if err != nil || u.Disabled {
		return nil, errors.New("publisher is no longer active; a human must re-publish the workflow")
	}
	cur, err := e.store.UserPermissions(ctx, pub.By)
	if err != nil {
		return nil, err
	}
	var eff []string
	for _, p := range pub.Perms {
		if slices.Contains(Delegable, p) && slices.Contains(cur, p) {
			eff = append(eff, p)
		}
	}
	return eff, nil
}

func checkNodePerms(eff []string, n model.Node) error {
	for _, p := range RequiredPerms(n) {
		if !slices.Contains(eff, p) {
			return fmt.Errorf("run identity lacks %q for node %q", p, n.ID)
		}
	}
	return nil
}

// SealForTest re-seals an approval (tests that simulate a legitimate
// engine-created binding).
func (e *Engine) SealForTest(a *model.Approval) { _ = e.sealApproval(a) }
