package auth

import (
	"context"
	"slices"
	"time"
)

// Permission is a fine-grained action. The role -> permission mapping is
// stored in the database (roles, permissions, role_permissions) and seeded
// from DefaultRolePermissions at startup; authorization decisions read the
// DB-resolved permissions, never role names from the token.
type Permission string

// Permissions checked by the API (deny by default: a route without a
// Require(...) wrapper is rejected by the route-coverage test).
const (
	PermWorkflowsRead    Permission = "workflows:read"
	PermWorkflowsCreate  Permission = "workflows:create"
	PermWorkflowsEdit    Permission = "workflows:edit"
	PermWorkflowsPublish Permission = "workflows:publish"
	PermWorkflowsRun     Permission = "workflows:run"
	PermWorkflowsManage  Permission = "workflows:manage_all" // edit/publish/delete workflows owned by others
	PermApprovalsDecide  Permission = "approvals:decide"
	PermProvidersManage  Permission = "providers:manage"
	PermSecretsManage    Permission = "secrets:manage"
	PermIssuesRead       Permission = "issues:read"
	PermUsersManage      Permission = "users:manage"
	PermAuditRead        Permission = "audit:read"
)

// Role names.
const (
	RoleAdmin     = "admin"
	RoleEditor    = "workflow_editor"
	RoleDeveloper = "developer"
	RoleApprover  = "approver"
	RoleViewer    = "viewer"
	// RoleOperator (from the Sentry module's role ladder) can run published
	// workflows and read issues, but cannot edit, publish or approve.
	RoleOperator = "operator"
)

// RoleRank orders roles for approval min_role checks. The module's ladder
// viewer < operator < developer < release_manager < admin maps onto ours with
// release_manager == approver; workflow_editor ranks with developer.
var RoleRank = map[string]int{RoleViewer: 0, RoleOperator: 1, RoleEditor: 2, RoleDeveloper: 2, RoleApprover: 3, "release_manager": 3, RoleAdmin: 4}

// MaxRank returns the highest rank among roles (-1 when none is known).
func MaxRank(roles []string) int {
	best := -1
	for _, r := range roles {
		if v, ok := RoleRank[r]; ok && v > best {
			best = v
		}
	}
	return best
}

// AllPermissions lists every permission.
var AllPermissions = []Permission{PermWorkflowsRead, PermWorkflowsCreate, PermWorkflowsEdit, PermWorkflowsPublish, PermWorkflowsRun,
	PermWorkflowsManage, PermApprovalsDecide, PermProvidersManage, PermSecretsManage, PermIssuesRead, PermUsersManage, PermAuditRead}

// DefaultRolePermissions is the seed for the DB mapping.
func DefaultRolePermissions() map[string][]string {
	str := func(ps ...Permission) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = string(p)
		}
		return out
	}
	return map[string][]string{
		RoleAdmin:     str(AllPermissions...),
		RoleEditor:    str(PermWorkflowsRead, PermWorkflowsCreate, PermWorkflowsEdit, PermWorkflowsPublish, PermWorkflowsRun, PermIssuesRead),
		RoleDeveloper: str(PermWorkflowsRead, PermWorkflowsCreate, PermWorkflowsEdit, PermWorkflowsRun, PermIssuesRead),
		RoleApprover:  str(PermWorkflowsRead, PermApprovalsDecide, PermIssuesRead),
		RoleOperator:  str(PermWorkflowsRead, PermWorkflowsRun, PermIssuesRead),
		RoleViewer:    str(PermWorkflowsRead),
	}
}

// Principal is the authenticated caller with DB-resolved permissions.
type Principal struct {
	Subject     string   `json:"sub"`
	Name        string   `json:"name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
	SessionID   string   `json:"-"`
	Dev         bool     `json:"dev,omitempty"`
	Tenant      string   `json:"tenant,omitempty"`
	// AuthTime is when the user last proved their password in this session
	// (server-side value from the refresh family). Zero means "not fresh".
	AuthTime time.Time `json:"authTime,omitempty"`
	// MFAEnabled: the user has an active second factor.
	MFAEnabled bool `json:"mfaEnabled"`
	// MFASetupRequired: the role requires MFA and none is enrolled; the
	// principal has no permissions until enrollment completes.
	MFASetupRequired bool `json:"mfaSetupRequired,omitempty"`
	// HasPassword is false for SSO-only accounts (step-up then uses MFA only).
	HasPassword bool `json:"hasPassword"`
}

// FreshWithin reports whether the principal re-authenticated within d.
func (p *Principal) FreshWithin(d time.Duration, now time.Time) bool {
	return p != nil && !p.Dev && !p.AuthTime.IsZero() && now.Sub(p.AuthTime) <= d && !p.AuthTime.After(now.Add(time.Minute))
}

// Can reports whether the principal holds a permission.
func (p *Principal) Can(perm Permission) bool {
	return p != nil && slices.Contains(p.Permissions, string(perm))
}

// Actor is the audit identity ("user:<id>").
func (p *Principal) Actor() string { return "user:" + p.Subject }

type ctxKey struct{}

// FromContext returns the principal, if any.
func FromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(*Principal)
	return p, ok
}

// WithPrincipal stores a principal in the context.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}
