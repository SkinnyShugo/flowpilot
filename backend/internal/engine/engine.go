package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// ErrAlreadyDecided is returned when an approval was already resolved.
var ErrAlreadyDecided = errors.New("approval already decided")

// Engine executes workflow runs. Nodes run sequentially in topological
// order; state is persisted after every transition so a run can resume
// after an approval or a process restart.
type Engine struct {
	store    store.Store
	registry *Registry
	log      *slog.Logger
	now      func() time.Time

	mu    sync.Mutex
	locks map[string]*sync.Mutex
	wg    sync.WaitGroup

	// StepTimeout caps one node's execution (default 15m).
	StepTimeout time.Duration
	// Verifier, when set, checks the workflow's Ed25519 signature before
	// a run starts and before every resume.
	Verifier WorkflowVerifier
	// Sealer, when set, HMAC-seals run/approval rows and refuses to act on
	// a row whose seal does not verify (SB-P1).
	Sealer Sealer
	// EnforceRunIdentity makes every node check the run identity
	// (publication snapshot ∩ publisher's current permissions).
	EnforceRunIdentity bool
}

// WorkflowVerifier verifies a workflow definition's signature.
type WorkflowVerifier interface {
	VerifyWorkflow(wf *model.Workflow) error
}

// New builds an engine.
func New(s store.Store, r *Registry, log *slog.Logger) *Engine {
	return &Engine{store: s, registry: r, log: log, now: time.Now, locks: map[string]*sync.Mutex{}, StepTimeout: 15 * time.Minute}
}

// Registry exposes the handler registry.
func (e *Engine) Registry() *Registry { return e.registry }

func (e *Engine) runLock(id string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.locks[id]
	if !ok {
		l = &sync.Mutex{}
		e.locks[id] = l
	}
	return l
}

// Start creates a run and executes it in the background.
type actorKey struct{}

// WithActor records who initiates work ("user:<id>" or "system:<component>").
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorFrom returns the actor from ctx, or "system:engine".
func ActorFrom(ctx context.Context) string {
	if a, ok := ctx.Value(actorKey{}).(string); ok && a != "" {
		return a
	}
	return "system:engine"
}

// ErrSHAMismatch is returned when an approval bound to a commit SHA is
// decided for a different (or missing) SHA.
var ErrSHAMismatch = errors.New("approval is bound to a different commit SHA")

func (e *Engine) Start(ctx context.Context, wf *model.Workflow, input map[string]any) (*model.Run, error) {
	if err := Validate(wf.Definition); err != nil {
		return nil, fmt.Errorf("invalid workflow: %w", err)
	}
	if e.Verifier != nil {
		if err := e.Verifier.VerifyWorkflow(wf); err != nil {
			return nil, fmt.Errorf("workflow signature: %w", err)
		}
	}
	if input == nil {
		input = map[string]any{}
	}
	now := e.now().UTC()
	run := &model.Run{ID: uuid.NewString(), WorkflowID: wf.ID, Status: model.StatusPending, Input: input,
		Steps: map[string]*model.StepState{}, CreatedAt: now, UpdatedAt: now, StartedBy: ActorFrom(ctx)}
	for _, n := range wf.Definition.Nodes {
		run.Steps[n.ID] = &model.StepState{NodeID: n.ID, Status: model.StatusPending}
	}
	if e.EnforceRunIdentity {
		if _, err := e.runIdentity(ctx, wf); err != nil {
			return nil, err
		}
	}
	if err := e.sealRun(run); err != nil {
		return nil, err
	}
	if err := e.store.CreateRun(ctx, run); err != nil {
		return nil, err
	}
	e.Go(run.ID)
	return run, nil
}

// Go executes (or resumes) a run asynchronously, detached from the request context.
func (e *Engine) Go(runID string) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if err := e.Execute(context.Background(), runID); err != nil {
			e.log.Error("run execution failed", "run_id", runID, "err", err)
		}
	}()
}

// Wait blocks until background executions finish (used in tests and shutdown).
func (e *Engine) Wait() { e.wg.Wait() }

func (e *Engine) logRun(ctx context.Context, runID, nodeID, level, msg string, fields map[string]any) {
	entry := &model.LogEntry{RunID: runID, NodeID: nodeID, Level: level, Message: msg, Fields: fields, Time: e.now().UTC()}
	if err := e.store.AppendLog(ctx, entry); err != nil {
		e.log.Warn("append run log", "run_id", runID, "err", err)
	}
}

// Execute drives a run until it completes, fails, or pauses at a gate.
func (e *Engine) Execute(ctx context.Context, runID string) error {
	l := e.runLock(runID)
	l.Lock()
	defer l.Unlock()

	run, err := e.store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if err := e.checkRun(run); err != nil {
		e.log.Error("run seal mismatch; refusing to execute", "run_id", run.ID)
		e.logRun(ctx, run.ID, "", "error", "run state integrity check failed; execution refused", nil)
		return err // do not re-save: never re-seal tampered state
	}
	if run.Status.Terminal() || run.Status == model.StatusWaitingApproval {
		return nil
	}
	wf, err := e.store.GetWorkflow(ctx, run.WorkflowID)
	if err != nil {
		return err
	}
	// Re-verify on every execution/resume: a definition tampered with in
	// the database after the run started must not execute.
	if e.Verifier != nil {
		if err := e.Verifier.VerifyWorkflow(wf); err != nil {
			return e.fail(ctx, run, "", fmt.Errorf("workflow signature: %w", err))
		}
	}
	// Fresh validation (structure + security invariants) after the signature
	// check on every execution/resume, not only at publish: rules may have
	// tightened since, and a validly signed graph must still be safe.
	if err := ValidateForRun(wf.Definition); err != nil {
		return e.fail(ctx, run, "", fmt.Errorf("workflow failed validation: %w", err))
	}
	var identity []string
	if e.EnforceRunIdentity {
		if identity, err = e.runIdentity(ctx, wf); err != nil {
			return e.fail(ctx, run, "", fmt.Errorf("run identity: %w", err))
		}
	}
	order, err := TopoSort(wf.Definition)
	if err != nil {
		return e.fail(ctx, run, "", err)
	}
	nodes := map[string]model.Node{}
	for _, n := range wf.Definition.Nodes {
		nodes[n.ID] = n
		if run.Steps[n.ID] == nil { // definition edited after run started
			run.Steps[n.ID] = &model.StepState{NodeID: n.ID, Status: model.StatusPending}
		}
	}
	incoming := Incoming(wf.Definition)

	run.Status = model.StatusRunning
	if err := e.save(ctx, run); err != nil {
		return err
	}
	if run.Steps != nil && allPending(run) {
		e.logRun(ctx, run.ID, "", "info", "run started", map[string]any{"workflow": wf.Name})
	}

	for _, id := range order {
		st := run.Steps[id]
		if st.Status == model.StatusSucceeded || st.Status == model.StatusSkipped {
			continue
		}
		// Branch-aware activation: a root node always runs; otherwise a
		// node runs when at least one incoming edge is active (its source
		// succeeded and, for if_else sources, the branch matched). Nodes on
		// the untaken branch are skipped, and the skip propagates.
		if in := incoming[id]; len(in) > 0 {
			active, all := false, true
			for _, edge := range in {
				if edgeActive(edge, run.Steps[edge.From]) {
					active = true
				} else {
					all = false
				}
			}
			if AllOfUses[nodes[id].Uses] || nodes[id].Config["join"] == "all" {
				active = all // all-of join: every input must be active
			}
			if !active {
				st.Status = model.StatusSkipped
				continue
			}
		}
		node := nodes[id]
		if e.EnforceRunIdentity {
			if err := checkNodePerms(identity, node); err != nil {
				return e.fail(ctx, run, id, err)
			}
		}
		paused, halted, err := e.runStep(ctx, run, node, wf.Definition)
		if err != nil {
			return e.fail(ctx, run, id, err)
		}
		if paused {
			run.Status = model.StatusWaitingApproval
			return e.save(ctx, run)
		}
		if halted {
			for _, rest := range order {
				if run.Steps[rest].Status == model.StatusPending {
					run.Steps[rest].Status = model.StatusSkipped
				}
			}
			break
		}
	}
	run.Status = model.StatusSucceeded
	e.logRun(ctx, run.ID, "", "info", "run succeeded", nil)
	return e.save(ctx, run)
}

func allPending(r *model.Run) bool {
	for _, s := range r.Steps {
		if s.Status != model.StatusPending {
			return false
		}
	}
	return true
}

func (e *Engine) inputs(run *model.Run) map[string]map[string]any {
	in := map[string]map[string]any{"$input": run.Input}
	for id, s := range run.Steps {
		if s.Status == model.StatusSucceeded && s.Output != nil {
			in[id] = s.Output
		}
	}
	return in
}

// runStep executes one node with retries. Returns paused=true when a gate was raised.
func (e *Engine) runStep(ctx context.Context, run *model.Run, node model.Node, def model.Definition) (paused, halted bool, err error) {
	h, err := e.registry.Resolve(node)
	if err != nil {
		return false, false, err
	}
	st := run.Steps[node.ID]
	retries := intConfig(node.Config, "retries", 0)
	if retries > 5 {
		retries = 5
	}
	start := e.now().UTC()
	st.StartedAt = &start
	st.Status = model.StatusRunning
	if err := e.save(ctx, run); err != nil {
		return false, false, err
	}
	e.logRun(ctx, run.ID, node.ID, "info", "step started", map[string]any{"name": node.Name, "uses": node.Uses})

	sc := &StepContext{Run: run, Node: node, Def: def, Inputs: e.inputs(run), Log: func(level, msg string, f map[string]any) {
		e.logRun(ctx, run.ID, node.ID, level, msg, f)
	}}
	var res Result
	for attempt := 0; attempt <= retries; attempt++ {
		st.Attempts++
		stepCtx, cancel := context.WithTimeout(ctx, e.StepTimeout)
		res, err = safeExecute(stepCtx, h, sc)
		cancel()
		if err == nil {
			break
		}
		e.logRun(ctx, run.ID, node.ID, "warn", "step attempt failed", map[string]any{"attempt": st.Attempts, "error": err.Error()})
		if attempt < retries {
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
		}
	}
	if err != nil {
		st.Status = model.StatusFailed
		st.Error = err.Error()
		return false, false, err
	}
	st.Output = res.Output
	if res.Gate != nil {
		ap := &model.Approval{ID: uuid.NewString(), RunID: run.ID, NodeID: node.ID, Title: res.Gate.Title,
			Summary: res.Gate.Summary, Context: res.Gate.Context, Status: model.ApprovalPending, CreatedAt: e.now().UTC()}
		if err := e.sealApproval(ap); err != nil {
			return false, false, err
		}
		if err := e.store.CreateApproval(ctx, ap); err != nil {
			return false, false, err
		}
		st.Status = model.StatusWaitingApproval
		e.logRun(ctx, run.ID, node.ID, "info", "waiting for manual approval", map[string]any{"approval_id": ap.ID, "title": ap.Title})
		return true, false, nil
	}
	fin := e.now().UTC()
	st.FinishedAt = &fin
	st.Status = model.StatusSucceeded
	e.logRun(ctx, run.ID, node.ID, "info", "step succeeded", nil)
	if res.Halt {
		e.logRun(ctx, run.ID, node.ID, "info", "run halted early", map[string]any{"reason": res.HaltReason})
		return false, true, nil
	}
	return false, false, nil
}

func safeExecute(ctx context.Context, h Handler, sc *StepContext) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("handler panic: %v", r)
		}
	}()
	// Jobs dispatched by this step carry the initiating actor for audit.
	return h.Execute(WithActor(ctx, sc.Run.StartedBy), sc)
}

func (e *Engine) fail(ctx context.Context, run *model.Run, nodeID string, cause error) error {
	run.Status = model.StatusFailed
	run.Error = cause.Error()
	e.logRun(ctx, run.ID, nodeID, "error", "run failed", map[string]any{"error": cause.Error()})
	if err := e.save(ctx, run); err != nil {
		return err
	}
	return nil
}

func (e *Engine) save(ctx context.Context, run *model.Run) error {
	run.UpdatedAt = e.now().UTC()
	if err := e.sealRun(run); err != nil {
		return err
	}
	return e.store.UpdateRun(ctx, run)
}

// Requeue resets an interrupted run (API restart) and resumes it. The seal
// is verified first; tampered runs are not resumed.
func (e *Engine) Requeue(ctx context.Context, runID string) error {
	l := e.runLock(runID)
	l.Lock()
	run, err := e.store.GetRun(ctx, runID)
	if err == nil {
		err = e.checkRun(run)
	}
	if err != nil {
		l.Unlock()
		return err
	}
	for _, s := range run.Steps {
		if s.Status == model.StatusRunning {
			s.Status = model.StatusPending // re-execute the interrupted step
		}
	}
	run.Status = model.StatusPending
	err = e.save(ctx, run)
	l.Unlock()
	if err == nil {
		e.Go(run.ID)
	}
	return err
}

// ErrHumanRequired is returned when an approval is attempted without a human actor.
var ErrHumanRequired = errors.New("approvals require an authenticated human actor")

// Decide resolves a pending approval and resumes (or rejects) the run.
// by must identify an authenticated human; the decision is audit-logged.
// Decide records a human decision. Approvals whose context carries a
// commitSha are bound to it: an approve must name the same SHA (fail closed),
// so a decision cannot be replayed onto a different commit. A decision is
// consumed once (ErrAlreadyDecided).
func (e *Engine) Decide(ctx context.Context, approvalID string, approve bool, by, comment, sha string) (*model.Approval, error) {
	if strings.TrimSpace(by) == "" || strings.HasPrefix(by, "system:") {
		return nil, ErrHumanRequired
	}
	ap, err := e.store.GetApproval(ctx, approvalID)
	if err != nil {
		return nil, err
	}
	l := e.runLock(ap.RunID)
	l.Lock()
	// Re-read under the lock so two reviewers can't both decide.
	ap, err = e.store.GetApproval(ctx, approvalID)
	if err != nil {
		l.Unlock()
		return nil, err
	}
	if err := e.checkApproval(ap); err != nil {
		l.Unlock()
		return nil, err
	}
	if ap.Status != model.ApprovalPending {
		l.Unlock()
		return nil, ErrAlreadyDecided
	}
	if want, _ := ap.Context["commitSha"].(string); want != "" && approve && sha != want {
		l.Unlock()
		return nil, ErrSHAMismatch
	}
	run, err := e.store.GetRun(ctx, ap.RunID)
	if err == nil {
		err = e.checkRun(run)
	}
	if err != nil {
		l.Unlock()
		return nil, err
	}
	now := e.now().UTC().Truncate(time.Microsecond)
	ap.DecidedAt, ap.DecidedBy, ap.Comment = &now, by, comment
	st := run.Steps[ap.NodeID]
	if approve {
		ap.Status = model.ApprovalApproved
		out := maps.Clone(st.Output)
		if out == nil {
			out = map[string]any{}
		}
		out["approved"], out["approvedBy"] = true, by
		st.Output, st.Status, st.FinishedAt = out, model.StatusSucceeded, &now
		run.Status = model.StatusRunning
	} else {
		ap.Status = model.ApprovalRejected
		st.Status, st.FinishedAt = model.StatusRejected, &now
		run.Status = model.StatusRejected
		run.Error = "rejected at manual review"
		for _, s := range run.Steps {
			if s.Status == model.StatusPending {
				s.Status = model.StatusSkipped
			}
		}
	}
	if err := e.sealApproval(ap); err != nil {
		l.Unlock()
		return nil, err
	}
	if err := e.store.UpdateApproval(ctx, ap); err != nil {
		l.Unlock()
		return nil, err
	}
	if err := e.save(ctx, run); err != nil {
		l.Unlock()
		return nil, err
	}
	e.logRun(ctx, run.ID, ap.NodeID, "info", "approval decided", map[string]any{"status": ap.Status, "by": by})
	_ = e.store.AppendAudit(ctx, &model.AuditEntry{Time: now, ActorKind: model.ActorHuman, ActorID: by,
		Action: "approval." + string(ap.Status), Resource: "approval:" + ap.ID, RunID: run.ID,
		Details: map[string]any{"node": ap.NodeID, "title": ap.Title, "comment": comment, "commitSha": sha}})
	l.Unlock()
	if approve {
		e.Go(run.ID)
	}
	return ap, nil
}

// Cancel stops a non-terminal run.
func (e *Engine) Cancel(ctx context.Context, runID string) error {
	l := e.runLock(runID)
	l.Lock()
	defer l.Unlock()
	run, err := e.store.GetRun(ctx, runID)
	if err == nil {
		err = e.checkRun(run)
	}
	if err != nil {
		return err
	}
	if run.Status.Terminal() {
		return nil
	}
	run.Status = model.StatusCancelled
	e.logRun(ctx, runID, "", "warn", "run cancelled", nil)
	return e.save(ctx, run)
}

func intConfig(cfg map[string]any, key string, def int) int {
	switch v := cfg[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case int64:
		return int(v)
	}
	return def
}

// StringConfig reads a string node config value.
func StringConfig(cfg map[string]any, key, def string) string {
	if v, ok := cfg[key].(string); ok && v != "" {
		return v
	}
	return def
}
