package queue

import (
	"context"
	"sync"
	"time"
)

// WorkerFunc handles a job in-process (tests and "no-redis" demo mode).
type WorkerFunc func(ctx context.Context, job Job) Result

// Memory is an in-process Queue that runs jobs with a WorkerFunc.
type Memory struct {
	mu      sync.Mutex
	results map[string]chan Result
	worker  WorkerFunc
	Jobs    []Job // recorded for assertions
}

// NewMemory returns a queue that executes jobs with fn.
func NewMemory(fn WorkerFunc) *Memory {
	return &Memory{results: map[string]chan Result{}, worker: fn}
}

func (m *Memory) ch(id string) chan Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.results[id]
	if !ok {
		c = make(chan Result, 1)
		m.results[id] = c
	}
	return c
}

// Enqueue runs the job asynchronously.
func (m *Memory) Enqueue(ctx context.Context, job Job) error {
	if !AllowedJobTypes[job.Type] {
		return ErrJobType
	}
	m.mu.Lock()
	m.Jobs = append(m.Jobs, job)
	m.mu.Unlock()
	c := m.ch(job.ID)
	go func() { c <- m.worker(context.WithoutCancel(ctx), job) }()
	return nil
}

// AwaitResult waits for the job's result.
func (m *Memory) AwaitResult(ctx context.Context, id string, timeout time.Duration) (*Result, error) {
	select {
	case r := <-m.ch(id):
		return &r, nil
	case <-time.After(timeout):
		return nil, ErrTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Ping always succeeds.
func (m *Memory) Ping(context.Context) error { return nil }

// Close is a no-op.
func (m *Memory) Close() error { return nil }
