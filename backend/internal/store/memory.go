package store

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Memory is a thread-safe in-memory Store for tests and local demos.
// Records are deep-copied on read and write so callers cannot mutate state.
type Memory struct {
	mu        sync.RWMutex
	workflows map[string]model.Workflow
	runs      map[string]model.Run
	logs      map[string][]model.LogEntry
	approvals map[string]model.Approval
	providers map[string]model.Provider
	issues    map[string]string
	cursors   map[string]string
	logSeq    int64
	audit     []model.AuditEntry
	auth      *memAuth
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		workflows: map[string]model.Workflow{}, runs: map[string]model.Run{},
		logs: map[string][]model.LogEntry{}, approvals: map[string]model.Approval{},
		providers: map[string]model.Provider{}, issues: map[string]string{}, cursors: map[string]string{},
	}
}

func clone[T any](v T) T {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func (m *Memory) CreateWorkflow(_ context.Context, w *model.Workflow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.workflows[w.ID]; ok {
		return ErrConflict
	}
	m.workflows[w.ID] = clone(*w)
	return nil
}

func (m *Memory) UpdateWorkflow(_ context.Context, w *model.Workflow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.workflows[w.ID]; !ok {
		return ErrNotFound
	}
	m.workflows[w.ID] = clone(*w)
	return nil
}

func (m *Memory) GetWorkflow(_ context.Context, id string) (*model.Workflow, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.workflows[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(w)
	return &c, nil
}

func (m *Memory) ListWorkflows(_ context.Context) ([]model.Workflow, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.Workflow, 0, len(m.workflows))
	for _, w := range m.workflows {
		out = append(out, clone(w))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) DeleteWorkflow(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.workflows[id]; !ok {
		return ErrNotFound
	}
	delete(m.workflows, id)
	return nil
}

func (m *Memory) CreateRun(_ context.Context, r *model.Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs[r.ID] = clone(*r)
	return nil
}

func (m *Memory) UpdateRun(_ context.Context, r *model.Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.runs[r.ID]; !ok {
		return ErrNotFound
	}
	m.runs[r.ID] = clone(*r)
	return nil
}

func (m *Memory) GetRun(_ context.Context, id string) (*model.Run, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.runs[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(r)
	return &c, nil
}

func (m *Memory) ListRuns(_ context.Context, workflowID string, limit int) ([]model.Run, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.Run{}
	for _, r := range m.runs {
		if workflowID == "" || r.WorkflowID == workflowID {
			out = append(out, clone(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) AppendLog(_ context.Context, e *model.LogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logSeq++
	e.ID = m.logSeq
	m.logs[e.RunID] = append(m.logs[e.RunID], clone(*e))
	return nil
}

func (m *Memory) ListLogs(_ context.Context, runID string, afterID int64, limit int) ([]model.LogEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.LogEntry{}
	for _, e := range m.logs[runID] {
		if e.ID > afterID {
			out = append(out, clone(e))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *Memory) CreateApproval(_ context.Context, a *model.Approval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.approvals[a.ID] = clone(*a)
	return nil
}

// UpdateApproval mirrors Postgres: only pending rows change, and only the
// decision columns (context/identity are immutable).
func (m *Memory) UpdateApproval(_ context.Context, a *model.Approval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.approvals[a.ID]
	if !ok || cur.Status != model.ApprovalPending {
		return ErrNotFound
	}
	n := clone(*a)
	cur.Status, cur.DecidedBy, cur.Comment, cur.DecidedAt, cur.Seal = n.Status, n.DecidedBy, n.Comment, n.DecidedAt, n.Seal
	m.approvals[a.ID] = cur
	return nil
}

// TamperApproval / TamperRun simulate a database writer in tests (they
// bypass every application rule on purpose).
func (m *Memory) TamperApproval(id string, f func(*model.Approval)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.approvals[id]
	f(&a)
	m.approvals[id] = a
}

func (m *Memory) TamperRun(id string, f func(*model.Run)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[id]
	f(&r)
	m.runs[id] = r
}

func (m *Memory) GetApproval(_ context.Context, id string) (*model.Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.approvals[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(a)
	return &c, nil
}

func (m *Memory) ListApprovals(_ context.Context, status model.ApprovalStatus) ([]model.Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.Approval{}
	for _, a := range m.approvals {
		if status == "" || a.Status == status {
			out = append(out, clone(a))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) CreateProvider(_ context.Context, p *model.Provider) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := clone(*p)
	cp.EncryptedKey = p.EncryptedKey // json:"-" so copy explicitly
	m.providers[p.ID] = cp
	return nil
}

func (m *Memory) GetProvider(_ context.Context, id string) (*model.Provider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.providers[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(p)
	c.EncryptedKey = p.EncryptedKey
	return &c, nil
}

func (m *Memory) ListProviders(_ context.Context) ([]model.Provider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.Provider{}
	for _, p := range m.providers {
		out = append(out, clone(p)) // EncryptedKey intentionally dropped
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) SetProviderOption(_ context.Context, id, key string, value any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.providers[id]
	if !ok {
		return ErrNotFound
	}
	opts := map[string]any{}
	for k, v := range p.Options {
		opts[k] = v
	}
	opts[key] = value
	p.Options, p.UpdatedAt = opts, time.Now().UTC()
	m.providers[id] = p
	return nil
}

func (m *Memory) DeleteProvider(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.providers[id]; !ok {
		return ErrNotFound
	}
	delete(m.providers, id)
	return nil
}

func (m *Memory) SwapProviderKey(_ context.Context, id, old, new string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.providers[id]
	if !ok || p.EncryptedKey != old {
		return ErrNotFound
	}
	p.EncryptedKey = new
	m.providers[id] = p
	return nil
}

func (m *Memory) ClaimIssue(_ context.Context, key, runID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.issues[key]; ok {
		return false, nil
	}
	m.issues[key] = runID
	return true, nil
}

func (m *Memory) GetCursor(_ context.Context, name string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cursors[name], nil
}

func (m *Memory) SetCursor(_ context.Context, name, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cursors[name] = value
	return nil
}

func (m *Memory) Stats(_ context.Context) (*model.Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := &model.Stats{Workflows: len(m.workflows), Runs: len(m.runs), RunsByStatus: map[string]int{}, Providers: len(m.providers)}
	for _, r := range m.runs {
		s.RunsByStatus[string(r.Status)]++
	}
	for _, a := range m.approvals {
		if a.Status == model.ApprovalPending {
			s.PendingApprovals++
		}
	}
	return s, nil
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close()                     {}

func (m *Memory) AppendAudit(_ context.Context, a *model.AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.ID = int64(len(m.audit) + 1)
	m.audit = append(m.audit, clone(*a))
	return nil
}

func (m *Memory) ListAudit(_ context.Context, runID string, limit int) ([]model.AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.AuditEntry{}
	for i := len(m.audit) - 1; i >= 0; i-- {
		if runID == "" || m.audit[i].RunID == runID {
			out = append(out, clone(m.audit[i]))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}
