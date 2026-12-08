package engine

import (
	"context"
	"fmt"
	"sync"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Gate asks the engine to pause the run for a human decision.
type Gate struct {
	Title   string
	Summary string
	Context map[string]any
}

// Result is what a handler returns for a node.
type Result struct {
	Output map[string]any
	// Gate pauses the run and raises an approval. The node's output is
	// merged with {"approved": true, "approvedBy": ...} when approved.
	Gate *Gate
	// Halt stops the run successfully; remaining nodes are skipped
	// (e.g. an issue that is a duplicate or not auto-fixable).
	Halt       bool
	HaltReason string
}

// StepContext is passed to handlers.
type StepContext struct {
	Run    *model.Run
	Node   model.Node
	Inputs map[string]map[string]any // outputs of all completed nodes, by node ID
	Log    func(level, msg string, fields map[string]any)
}

// Upstream returns a value from a previous node's output.
func (s *StepContext) Upstream(nodeID, key string) (any, bool) {
	out, ok := s.Inputs[nodeID]
	if !ok {
		return nil, false
	}
	v, ok := out[key]
	return v, ok
}

// Handler executes one node.
type Handler interface {
	Execute(ctx context.Context, sc *StepContext) (Result, error)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, sc *StepContext) (Result, error)

// Execute implements Handler.
func (f HandlerFunc) Execute(ctx context.Context, sc *StepContext) (Result, error) { return f(ctx, sc) }

// Registry maps node "uses" keys (e.g. "sentry.hunt") and bare node types
// (e.g. "approval") to handlers. Stages are pluggable: register a new key
// and reference it from a workflow definition.
type Registry struct {
	mu       sync.RWMutex
	handlers map[string]Handler
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{handlers: map[string]Handler{}} }

// Register adds or replaces a handler.
func (r *Registry) Register(key string, h Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[key] = h
}

// Keys lists registered handler keys.
func (r *Registry) Keys() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.handlers))
	for k := range r.handlers {
		out = append(out, k)
	}
	return out
}

// Resolve finds the handler for a node: Uses first, then Type.
func (r *Registry) Resolve(n model.Node) (Handler, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n.Uses != "" {
		if h, ok := r.handlers[n.Uses]; ok {
			return h, nil
		}
		return nil, fmt.Errorf("no handler registered for uses=%q", n.Uses)
	}
	if h, ok := r.handlers[string(n.Type)]; ok {
		return h, nil
	}
	return nil, fmt.Errorf("no handler registered for type=%q", n.Type)
}
