// Package store defines persistence for FlowPilot with Postgres and
// in-memory implementations.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique key already exists.
var ErrConflict = errors.New("conflict")

// Store is the persistence contract used by the engine and the API.
type Store interface {
	CreateWorkflow(ctx context.Context, w *model.Workflow) error
	UpdateWorkflow(ctx context.Context, w *model.Workflow) error
	GetWorkflow(ctx context.Context, id string) (*model.Workflow, error)
	ListWorkflows(ctx context.Context) ([]model.Workflow, error)
	DeleteWorkflow(ctx context.Context, id string) error

	CreateRun(ctx context.Context, r *model.Run) error
	UpdateRun(ctx context.Context, r *model.Run) error
	GetRun(ctx context.Context, id string) (*model.Run, error)
	ListRuns(ctx context.Context, workflowID string, limit int) ([]model.Run, error)

	AppendLog(ctx context.Context, e *model.LogEntry) error
	ListLogs(ctx context.Context, runID string, afterID int64, limit int) ([]model.LogEntry, error)

	CreateApproval(ctx context.Context, a *model.Approval) error
	UpdateApproval(ctx context.Context, a *model.Approval) error
	GetApproval(ctx context.Context, id string) (*model.Approval, error)
	ListApprovals(ctx context.Context, status model.ApprovalStatus) ([]model.Approval, error)

	CreateProvider(ctx context.Context, p *model.Provider) error
	GetProvider(ctx context.Context, id string) (*model.Provider, error)
	ListProviders(ctx context.Context) ([]model.Provider, error)
	DeleteProvider(ctx context.Context, id string) error
	// SwapProviderKey replaces the encrypted key only if it still equals old
	// (compare-and-swap, used by KEK re-wrap). Returns ErrNotFound otherwise.
	SwapProviderKey(ctx context.Context, id, old, new string) error
	// SetProviderOption sets one key of Provider.Options (e.g. "langchain").
	SetProviderOption(ctx context.Context, id, key string, value any) error

	// ClaimIssue records that a Sentry issue fingerprint is being handled.
	// It returns false if the key was already claimed, which is how the
	// autofix pipeline guarantees the same issue is never re-fixed.
	ClaimIssue(ctx context.Context, key, runID string) (bool, error)
	// GetCursor / SetCursor persist polling cursors (e.g. Sentry "since").
	GetCursor(ctx context.Context, name string) (string, error)
	SetCursor(ctx context.Context, name, value string) error

	AppendAudit(ctx context.Context, a *model.AuditEntry) error
	ListAudit(ctx context.Context, runID string, limit int) ([]model.AuditEntry, error)

	// ---- users & RBAC (role -> permission mapping lives in the DB) ----
	CreateUser(ctx context.Context, u *model.User) error
	UpdateUser(ctx context.Context, u *model.User) error // name, password, disabled, lockout fields
	GetUser(ctx context.Context, id string) (*model.User, error)
	GetUserByEmail(ctx context.Context, email string) (*model.User, error)
	ListUsers(ctx context.Context) ([]model.User, error)
	CountUsers(ctx context.Context) (int, error)
	SetUserRoles(ctx context.Context, userID string, roles []string) error
	// UserPermissions resolves the user's permissions through user_roles and role_permissions.
	UserPermissions(ctx context.Context, userID string) ([]string, error)
	// SeedRBAC upserts roles, permissions and the role->permission mapping.
	SeedRBAC(ctx context.Context, mapping map[string][]string) error

	// UpdateUserMFA persists only the MFA columns (enabled, secret, pending,
	// recovery hashes, failure counter and lock). UpdateUser never touches them.
	UpdateUserMFA(ctx context.Context, u *model.User) error
	// ConsumeMFAStep records a used TOTP time step; false if step <= the last
	// used one (replay), atomically.
	ConsumeMFAStep(ctx context.Context, userID string, step int64) (bool, error)
	// ConsumeRecoveryCode removes one recovery-code hash; false if absent.
	ConsumeRecoveryCode(ctx context.Context, userID, hash string) (bool, error)
	// RecordMFAFailure atomically increments the failure counter; at max it
	// resets the counter and sets the lock until lockUntil. It returns the lock
	// (nil if not locked) and the counter. Only the counter columns change, so a
	// stale user object can never restore a consumed recovery code.
	RecordMFAFailure(ctx context.Context, userID string, max int, lockUntil time.Time) (*time.Time, int, error)
	// ResetMFAFailures clears the failure counter and lock.
	ResetMFAFailures(ctx context.Context, userID string) error

	// OIDC identities: (issuer, subject) -> user id.
	GetIdentity(ctx context.Context, issuer, subject string) (string, error)
	CreateIdentity(ctx context.Context, issuer, subject, userID string) error

	CreateRefreshToken(ctx context.Context, t *model.RefreshToken) error
	GetRefreshTokenByHash(ctx context.Context, hash string) (*model.RefreshToken, error)
	// RotateRefreshToken atomically marks old as replaced by next and stores next.
	// It returns ErrConflict if old was already revoked/replaced (reuse).
	RotateRefreshToken(ctx context.Context, oldID string, next *model.RefreshToken) error
	RevokeFamily(ctx context.Context, familyID string) error
	FamilyActive(ctx context.Context, familyID string) (bool, error)
	// FamilyAuthTime returns the auth_time of an active family (ErrNotFound otherwise).
	FamilyAuthTime(ctx context.Context, familyID string) (time.Time, error)
	// TouchFamilyAuthTime records a fresh re-authentication for an active family.
	TouchFamilyAuthTime(ctx context.Context, familyID string, t time.Time) error

	Stats(ctx context.Context) (*model.Stats, error)
	Ping(ctx context.Context) error
	Close()
}
