// Package model holds the core domain types shared across FlowPilot's backend.
package model

import (
	"encoding/json"
	"time"
)

// NodeType is the kind of a workflow node. Handlers are looked up by
// NodeType, or by Node.Uses when set (e.g. "sentry.hunt").
type NodeType string

const (
	NodeTrigger   NodeType = "trigger"
	NodeValidate  NodeType = "validate"
	NodeAIProcess NodeType = "ai_process"
	NodeAction    NodeType = "action"
	NodeIfElse    NodeType = "if_else"
	NodeApproval  NodeType = "approval"
	NodeNotify    NodeType = "notify"
	NodeAITask    NodeType = "ai_task"  // a focused AI sub-task (same executor as ai_process)
	NodeIdentify  NodeType = "identify" // extracts/normalises identity fields from the input
)

// ValidNodeTypes lists every node type the engine accepts.
var ValidNodeTypes = map[NodeType]bool{
	NodeAITask: true, NodeIdentify: true,
	NodeTrigger: true, NodeValidate: true, NodeAIProcess: true,
	NodeAction: true, NodeIfElse: true, NodeApproval: true, NodeNotify: true,
}

// Position is the node's location on the visual builder canvas.
type Position struct {
	X float64 `json:"x" yaml:"x"`
	Y float64 `json:"y" yaml:"y"`
}

// Node is one step in a workflow DAG.
type Node struct {
	ID       string         `json:"id" yaml:"id"`
	Type     NodeType       `json:"type" yaml:"type"`
	Name     string         `json:"name" yaml:"name"`
	Uses     string         `json:"uses,omitempty" yaml:"uses,omitempty"`
	Config   map[string]any `json:"config,omitempty" yaml:"config,omitempty"`
	Position Position       `json:"position" yaml:"position"`
}

// Branch values for edges leaving an If/Else node.
const (
	BranchTrue  = "true"
	BranchFalse = "false"
)

// Edge connects two nodes: From must finish before To starts. Edges that
// leave an if_else node carry Branch "true" or "false" (the React Flow
// source handle); the edge is only followed when the condition matches.
type Edge struct {
	From   string `json:"from" yaml:"from"`
	To     string `json:"to" yaml:"to"`
	Branch string `json:"branch,omitempty" yaml:"branch,omitempty"`
	// Optional typed ports (additive; used by graph converters and the UI).
	SourcePort string `json:"sourcePort,omitempty" yaml:"sourcePort,omitempty"`
	TargetPort string `json:"targetPort,omitempty" yaml:"targetPort,omitempty"`
}

// Definition is the serialisable DAG (JSON or YAML).
type Definition struct {
	Nodes []Node `json:"nodes" yaml:"nodes"`
	Edges []Edge `json:"edges" yaml:"edges"`
}

// Workflow is a named, versioned DAG definition.
type Workflow struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Template    string     `json:"template,omitempty"`
	Definition  Definition `json:"definition"`
	// Signature is an Ed25519 signature (base64) over the canonical JSON of
	// Definition, produced by the API on save and verified before every run.
	Signature    string `json:"signature,omitempty"`
	SigningKeyID string `json:"signingKeyId,omitempty"`
	Enabled      bool   `json:"enabled"` // true = published
	// OwnerID is the user that created the workflow (object-level authz).
	OwnerID     string     `json:"ownerId,omitempty"`
	PublishedAt *time.Time `json:"publishedAt,omitempty"`
	PublishedBy string     `json:"publishedBy,omitempty"`
	// Publication freezes the publisher's DELEGABLE permissions at publish
	// time. It is covered by the Ed25519 signature. Runs execute with
	// Publication.Perms ∩ the publisher's CURRENT permissions, never as the
	// person or webhook that started them (confused-deputy protection).
	Publication *Publication `json:"publication,omitempty"`
	CreatedAt   time.Time    `json:"createdAt"`
	UpdatedAt   time.Time    `json:"updatedAt"`
}

// RunStatus is the lifecycle state of a run or step.
type RunStatus string

const (
	StatusPending         RunStatus = "pending"
	StatusRunning         RunStatus = "running"
	StatusWaitingApproval RunStatus = "waiting_approval"
	StatusSucceeded       RunStatus = "succeeded"
	StatusFailed          RunStatus = "failed"
	StatusRejected        RunStatus = "rejected"
	StatusSkipped         RunStatus = "skipped"
	StatusCancelled       RunStatus = "cancelled"
)

// Terminal reports whether no further transitions are possible.
func (s RunStatus) Terminal() bool {
	switch s {
	case StatusSucceeded, StatusFailed, StatusRejected, StatusCancelled:
		return true
	}
	return false
}

// Run is one execution of a workflow.
type Run struct {
	ID         string                `json:"id"`
	WorkflowID string                `json:"workflowId"`
	Status     RunStatus             `json:"status"`
	Input      map[string]any        `json:"input"`
	Steps      map[string]*StepState `json:"steps"`
	Error      string                `json:"error,omitempty"`
	// StartedBy is "user:<id>" or "system:<component>" (carried into jobs for audit).
	StartedBy string                     `json:"startedBy,omitempty"`
	CreatedAt time.Time                  `json:"createdAt"`
	UpdatedAt time.Time                  `json:"updatedAt"`
	Meta      map[string]json.RawMessage `json:"meta,omitempty"`
	// Seal is an HMAC over the run state with a key the database never sees
	// (SB-P1). A DB writer who edits steps/status breaks the seal.
	Seal string `json:"seal,omitempty"`
}

// StepState is the persisted state of one node within a run.
type StepState struct {
	NodeID     string         `json:"nodeId"`
	Status     RunStatus      `json:"status"`
	Output     map[string]any `json:"output,omitempty"`
	Error      string         `json:"error,omitempty"`
	Attempts   int            `json:"attempts"`
	StartedAt  *time.Time     `json:"startedAt,omitempty"`
	FinishedAt *time.Time     `json:"finishedAt,omitempty"`
}

// LogEntry is a structured log line attached to a run.
type LogEntry struct {
	ID      int64          `json:"id"`
	RunID   string         `json:"runId"`
	NodeID  string         `json:"nodeId,omitempty"`
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Fields  map[string]any `json:"fields,omitempty"`
	Time    time.Time      `json:"time"`
}

// ApprovalStatus is the decision state of a manual gate.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalRejected ApprovalStatus = "rejected"
)

// Approval is a manual-review gate raised by a run.
type Approval struct {
	ID        string         `json:"id"`
	RunID     string         `json:"runId"`
	NodeID    string         `json:"nodeId"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary"`
	Context   map[string]any `json:"context,omitempty"`
	Status    ApprovalStatus `json:"status"`
	DecidedBy string         `json:"decidedBy,omitempty"`
	Comment   string         `json:"comment,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
	DecidedAt *time.Time     `json:"decidedAt,omitempty"`
	Seal      string         `json:"seal,omitempty"` // HMAC over the row (SB-P1)
}

// Provider is an AI provider configuration. The API key is only ever
// stored as an encrypted envelope and is never returned by the API.
type Provider struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Kind         string         `json:"kind"` // openai_compatible | anthropic | gemini
	BaseURL      string         `json:"baseUrl,omitempty"`
	DefaultModel string         `json:"defaultModel"`
	KeyHint      string         `json:"keyHint,omitempty"` // e.g. "••••abcd"
	Options      map[string]any `json:"options,omitempty"`
	EncryptedKey string         `json:"-"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
}

// Stats is the dashboard summary.
type Stats struct {
	Workflows        int            `json:"workflows"`
	Runs             int            `json:"runs"`
	RunsByStatus     map[string]int `json:"runsByStatus"`
	PendingApprovals int            `json:"pendingApprovals"`
	Providers        int            `json:"providers"`
}

// ActorKind distinguishes humans from automation in the audit log.
type ActorKind string

// Actor kinds.
const (
	ActorHuman  ActorKind = "human"
	ActorSystem ActorKind = "system"
)

// AuditEntry is an append-only record of a security-relevant action
// (approvals, run start/cancel, provider and workflow changes).
type AuditEntry struct {
	ID        int64          `json:"id"`
	Time      time.Time      `json:"time"`
	ActorKind ActorKind      `json:"actorKind"`
	ActorID   string         `json:"actorId"`
	Action    string         `json:"action"`
	Resource  string         `json:"resource"`
	RunID     string         `json:"runId,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// User is a local account. PasswordHash is an Argon2id PHC string and is
// never serialised.
type User struct {
	ID           string     `json:"id"`
	Email        string     `json:"email"`
	Name         string     `json:"name"`
	PasswordHash string     `json:"-"`
	Roles        []string   `json:"roles"`
	Disabled     bool       `json:"disabled"`
	FailedLogins int        `json:"-"`
	LockedUntil  *time.Time `json:"lockedUntil,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastLoginAt  *time.Time `json:"lastLoginAt,omitempty"`

	// MFA. Secrets are envelope-encrypted (AAD "mfa:"+id / "mfa-pending:"+id);
	// recovery codes are Argon2id hashes. Only MFAEnabled is ever serialised.
	MFAEnabled     bool       `json:"mfaEnabled"`
	MFASecret      string     `json:"-"`
	MFAPending     string     `json:"-"`
	MFARecovery    []string   `json:"-"`
	MFAFailed      int        `json:"-"`
	MFALockedUntil *time.Time `json:"-"`
	MFALastStep    int64      `json:"-"`
	// Federated is true for users that have at least one OIDC identity.
	Federated bool `json:"federated,omitempty"`
}

// RefreshToken is a rotating refresh token. Only the SHA-256 hash of the
// token is stored. Tokens in one login session share a FamilyID; reuse of a
// rotated token revokes the whole family.
type RefreshToken struct {
	ID         string
	UserID     string
	FamilyID   string
	TokenHash  string
	ExpiresAt  time.Time
	CreatedAt  time.Time
	RevokedAt  *time.Time
	ReplacedBy string
	AuthTime   time.Time // last password proof in this family (step-up freshness)
}

// Publication is the signed run identity of a published workflow.
type Publication struct {
	By        string    `json:"by"`    // user id of the publisher
	Perms     []string  `json:"perms"` // sorted delegable permissions
	At        time.Time `json:"at"`
	ExpiresAt time.Time `json:"expiresAt"`
}
