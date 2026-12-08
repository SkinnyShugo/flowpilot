package auth

import (
	"context"
	"slices"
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
)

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
