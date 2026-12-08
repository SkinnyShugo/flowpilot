// Package queue defines the API->worker job queue. The Redis Streams
// implementation is the default; the interface keeps NATS JetStream (or
// any broker with at-least-once delivery) a drop-in addition.
package queue

import (
	"context"
	"errors"
	"time"
)

// ErrTimeout is returned when no result arrives in time.
var ErrTimeout = errors.New("timed out waiting for job result")

// Job types understood by the Python workers.
const (
	JobAIComplete   = "ai.complete"   // generic prompt -> text / JSON
	JobAICodeFix    = "ai.code_fix"   // CodingAgent: produce file edits + regression test
	JobProviderTest = "provider.test" // connectivity check for a provider
	JobMLAnomaly    = "ml.anomaly"    // optional TensorFlow / z-score anomaly detection
)

// ProviderRef tells the worker which provider to use. The key travels only
// as its encrypted envelope; workers decrypt it with the shared keyring.
type ProviderRef struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	BaseURL      string         `json:"base_url,omitempty"`
	Model        string         `json:"model"`
	EncryptedKey string         `json:"encrypted_key,omitempty"`
	Options      map[string]any `json:"options,omitempty"`
}

// Job is a unit of work for a worker.
type Job struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	RunID    string         `json:"run_id,omitempty"`
	NodeID   string         `json:"node_id,omitempty"`
	Provider *ProviderRef   `json:"provider,omitempty"`
	Payload  map[string]any `json:"payload"`
	// Sealed holds the AES-256-GCM-encrypted payload (AAD "job:<id>") for
	// jobs that carry event data; Payload is then empty. Workers decrypt with
	// the shared keyring. Results of sealed jobs come back sealed too.
	Sealed string `json:"sealed,omitempty"`
	// Actor is who initiated the run ("user:<id>" | "system:<component>"), for audit.
	Actor     string    `json:"actor,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Tenant selects the tenant's stream; only that tenant's workers lease it.
	Tenant string `json:"tenant,omitempty"`
}

// WorkerScope is one scoped worker identity: bound to a tenant and a
// job-type allow-list. It can never approve, publish or read the API.
type WorkerScope struct {
	Tenant   string   `json:"tenant"`
	JobTypes []string `json:"jobTypes"`
}

// ErrWorkerScope is returned when a result comes from an unknown worker or one
// outside the job's tenant / job type.
var ErrWorkerScope = errors.New("result from a worker outside its scope")

// ErrJobType is returned for job types outside AllowedJobTypes.
var ErrJobType = errors.New("job type not allowed")

// AllowedJobTypes is the job-type allowlist. Enqueue refuses anything else and
// workers only dispatch these types.
var AllowedJobTypes = map[string]bool{JobAIComplete: true, JobAICodeFix: true, JobProviderTest: true, JobMLAnomaly: true}

// Result is a worker's reply.
type Result struct {
	JobID  string         `json:"job_id"`
	OK     bool           `json:"ok"`
	Output map[string]any `json:"output,omitempty"`
	Sealed string         `json:"sealed_output,omitempty"` // AAD "result:<job_id>"
	Error  string         `json:"error,omitempty"`
	// WorkerID must equal the signing key id when scoped workers are configured.
	WorkerID string `json:"worker_id,omitempty"`
}

// Queue enqueues jobs and waits for results.
type Queue interface {
	Enqueue(ctx context.Context, job Job) error
	AwaitResult(ctx context.Context, jobID string, timeout time.Duration) (*Result, error)
	Ping(ctx context.Context) error
	Close() error
}
