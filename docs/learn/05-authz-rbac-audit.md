# 05 — Authorization (RBAC) and audit

> **Course:** [index](00-index.md) · previous: [04](04-authn.md) · next: [06 — Engine](06-engine-dag.md)

## Learning goals

- Separate *authentication* (who you are) from *authorization* (what you may do).
- Model permissions, roles and role ranks; resolve them from the DB per request.
- Enforce object-level rules (owner, separation of duties) inside handlers.
- Make an audit log append-only at the database level with triggers.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/auth/rbac.go` | permissions, roles, ranks, `Principal` |
| `backend/internal/httpapi/authapi.go` | `ResolvePrincipal`, auth audit |
| `backend/internal/httpapi/server.go` | approval decisions (`decide`) |
| `backend/internal/store/migrations/0004_integrity.sql` | append-only triggers |

## Concepts first

**RBAC.** Users have *roles*; roles grant *permissions*; code checks
*permissions*, never role names. That way "who can publish" is data, not code.

**Deny by default.** A request is refused unless something explicitly allows
it. In FlowPilot, every route is wrapped in `Require(perm)` (lesson 03).

**Function-level vs object-level.** `workflows:edit` says you may edit
workflows *in general*; the handler must still check you may edit *this one*
(owner or `workflows:manage_all`). Forgetting the second check is IDOR
(insecure direct object reference).

**Separation of duties (SoD).** The person who starts a risky change must not
be the one who approves it.

**Go maps and slices.** `map[string]int{"viewer": 0}` is a hash map;
`v, ok := m[k]` tells you if the key exists. `slices.Contains(list, x)` is a
linear search.

**SQL triggers.** A function the database runs automatically `BEFORE UPDATE OR
DELETE` on each row. Raising an exception aborts the statement — even for
the table owner, which a `REVOKE` alone would not stop.

## The code, walked through

### Roles have ranks

<!-- excerpt path="backend/internal/auth/rbac.go" from="var RoleRank = " to="^}" -->
`backend/internal/auth/rbac.go` lines 47–58

```go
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
```
<!-- /excerpt -->

Ranks exist for one purpose: approval nodes say "requires `approver` or
higher". `MaxRank` takes the best of the user's roles; unknown role names
are ignored (rank −1), so a typo never grants anything. The Sentry module's
`release_manager` maps onto `approver` (rank 3).

### The principal

<!-- excerpt path="backend/internal/auth/rbac.go" from="func (p *Principal) FreshWithin(" to="^func \(p \*Principal\) Actor" -->
`backend/internal/auth/rbac.go` lines 106–116

```go
func (p *Principal) FreshWithin(d time.Duration, now time.Time) bool {
	return p != nil && !p.Dev && !p.AuthTime.IsZero() && now.Sub(p.AuthTime) <= d && !p.AuthTime.After(now.Add(time.Minute))
}

// Can reports whether the principal holds a permission.
func (p *Principal) Can(perm Permission) bool {
	return p != nil && slices.Contains(p.Permissions, string(perm))
}

// Actor is the audit identity ("user:<id>").
func (p *Principal) Actor() string { return "user:" + p.Subject }
```
<!-- /excerpt -->

- `Can` checks a permission string in the list loaded from the DB.
- `FreshWithin` is the step-up test from lesson 04. It also refuses an
  `auth_time` more than a minute in the future (clock skew or tampering).
- Methods on a pointer receiver (`p *Principal`) check `p != nil`, so calling
  them on "no user" safely returns false.

### Resolve from the database on every request

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) ResolvePrincipal(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 65–84

```go
func (s *Server) ResolvePrincipal(ctx context.Context, c *auth.Claims) (*auth.Principal, error) {
	u, err := s.Store.GetUser(ctx, c.Sub)
	if err != nil || u.Disabled {
		return nil, auth.ErrToken
	}
	authTime, err := s.Store.FamilyAuthTime(ctx, c.Sid) // also proves the session is active
	if err != nil {
		return nil, auth.ErrToken
	}
	perms, err := s.Store.UserPermissions(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	setup := !u.MFAEnabled && s.mfaRequiredFor(u.Roles)
	if setup {
		perms = []string{} // deny everything until MFA is enrolled
	}
	return &auth.Principal{Subject: u.ID, Name: u.Name, Email: u.Email, Roles: u.Roles, Permissions: perms, SessionID: c.Sid,
		Tenant: c.Tid, AuthTime: authTime, MFAEnabled: u.MFAEnabled, MFASetupRequired: setup, HasPassword: u.PasswordHash != ""}, nil
}
```
<!-- /excerpt -->

The token only says *who* and *which session*. Disabled user? Revoked session
(`FamilyAuthTime` fails)? Role removed a second ago? All take effect on the
next request, because permissions come from `UserPermissions`, not from claims.

### Approvals: permission is necessary, not sufficient

<!-- excerpt path="backend/internal/httpapi/server.go" from="func (s *Server) decide(" to="^	// PR-bound approvals" -->
`backend/internal/httpapi/server.go` lines 605–675

```go
func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Decision  string `json:"decision"`
		Comment   string `json:"comment"`
		CommitSHA string `json:"commitSha,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if req.Decision != "approve" && req.Decision != "reject" {
		errJSON(w, 400, `decision must be "approve" or "reject"`)
		return
	}
	if len(req.Comment) > 2000 {
		errJSON(w, 400, "comment too long")
		return
	}
	p := principal(r)
	ap0, err := s.Store.GetApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if ap0.Status != model.ApprovalPending {
		errJSON(w, 409, engine.ErrAlreadyDecided.Error())
		return
	}
	// Policy (kind, min_role) comes from the SIGNED workflow definition, not
	// from the approval row, so a database edit cannot weaken the gate.
	node, err := s.approvalNode(r.Context(), ap0)
	if err != nil {
		s.Log.Warn("approval policy lookup failed", "approval", ap0.ID, "err", err)
		errJSON(w, 409, "approval policy cannot be verified")
		return
	}
	kind, _ := node.Config["kind"].(string)
	minRole := engine.MinRoleOf(node)
	deny := func(code int, reason, msg string) {
		s.audit(r, "approval.denied", "approval:"+ap0.ID, ap0.RunID, map[string]any{"reason": reason})
		errJSON(w, code, msg)
	}
	// Reviewers are never widened beyond min_role: approvals:decide is
	// necessary but not sufficient.
	if !p.Dev && auth.MaxRank(p.Roles) < auth.RoleRank[minRole] {
		deny(403, "below_min_role", "forbidden: this approval requires role "+minRole+" or higher")
		return
	}
	// Separation of duties: whoever started a run cannot approve its gates.
	if started, _ := ap0.Context["startedBy"].(string); started == p.Actor() && !s.AllowSelfApproval && !p.Dev {
		s.audit(r, "approval.self_approval_denied", "approval:"+ap0.ID, ap0.RunID, nil)
		errJSON(w, 403, "forbidden: you started this run, another approver must decide")
		return
	}
	// Production approvals need MFA (when enforced) and a fresh step-up.
	if kind == engine.ApprovalProduction && req.Decision == "approve" && !s.AllowProdApprovalWithoutMFA && !p.MFAEnabled && !p.Dev {
		deny(403, "mfa_required", "forbidden: production approvals require multi-factor authentication; enroll MFA first")
		return
	}
	if kind == engine.ApprovalProduction && req.Decision == "approve" {
		maxAge := s.FreshSession
		if maxAge <= 0 {
			maxAge = 10 * time.Minute
		}
		if !p.FreshWithin(maxAge, time.Now()) {
			s.audit(r, "approval.reauth_required", "approval:"+ap0.ID, ap0.RunID, nil)
			writeJSON(w, 401, map[string]any{"error": "reauth_required", "maxAgeSeconds": int(maxAge.Seconds())})
			return
		}
	}
	// PR-bound approvals: SoD against the PR author/committers and binding to
```
<!-- /excerpt -->

Walk through:

1. Strict input: only `approve`/`reject`, bounded comment.
2. Already decided → 409 (decisions are one-time).
3. **Policy from the signed workflow**, not the approval row: a DB edit that
   lowers `minRole` on the row changes nothing.
4. `approvals:decide` got you here (the route's `Require`); now the **role
   floor**: `MaxRank(roles) < RoleRank[minRole]` → 403, audited.
5. **SoD**: the run's starter cannot approve.
6. **Step-up** for production: not fresh → 401 `reauth_required`; the UI asks
   for the password (lesson 16).
7. Next (not shown): PR-bound approvals fetch the PR author, committers and
   live head SHA from GitHub — committers cannot approve, a moved head is 409,
   no VCS configured is 503 (fail closed).

### The audit trail

<!-- excerpt path="backend/internal/httpapi/authapi.go" from="func (s *Server) authAudit(" to="^}" -->
`backend/internal/httpapi/authapi.go` lines 121–128

```go
func (s *Server) authAudit(r *http.Request, action, actor string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	details["ip"] = clientIP(r)
	_ = s.Store.AppendAudit(r.Context(), &model.AuditEntry{Time: time.Now().UTC(), ActorKind: model.ActorHuman, ActorID: actor,
		Action: action, Resource: "auth", Details: details})
}
```
<!-- /excerpt -->

Every auth event (login, failure + reason, lockout, refresh reuse, reauth) is
written with the human actor and client IP. Denials in `decide` are audited too.

<!-- excerpt path="backend/internal/store/migrations/0004_integrity.sql" from="CREATE OR REPLACE FUNCTION flowpilot_append_only()" to="run_logs_append_only BEFORE" -->
`backend/internal/store/migrations/0004_integrity.sql` lines 10–19

```sql
CREATE OR REPLACE FUNCTION flowpilot_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'flowpilot: % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION flowpilot_append_only();
DROP TRIGGER IF EXISTS run_logs_append_only ON run_logs;
CREATE TRIGGER run_logs_append_only BEFORE UPDATE OR DELETE ON run_logs
```
<!-- /excerpt -->

`audit_log` and `run_logs` reject every `UPDATE` and `DELETE`. A second
trigger (`flowpilot_approval_guard`, same file) lets an approval move from
`pending` to decided exactly once and freezes its identity and context.

## Why it is designed this way

- Permissions resolved per request cost one or two indexed queries and buy
  instant revocation.
- Putting the approval policy in the signed graph means the only way to weaken
  a gate is to re-publish — which needs `workflows:publish` and is audited.

## Security notes

Tests: `TestSecEveryRouteRequiresPermission`, `TestSecRoleEndpointMatrix`,
`TestSecObjectLevelIDOR`, `TestSecSelfApprovalDenied`,
`TestSecApprovalMinRoleIsEnforced`, `TestSecApprovalPolicyNotTakenFromRow`,
`TestSecPRBoundApprovalUsesLiveVCSFacts`, `TestPostgresAppendOnlyAndSeals`.
The UI hides buttons you cannot use — that is UX only; the server decides.

## Try it

With a throwaway Postgres:

```bash
cd backend
FLOWPILOT_TEST_DATABASE_URL='postgres://user:pass@127.0.0.1:5432/fp_test?sslmode=disable' \
  go test -run TestPostgresAppendOnlyAndSeals -v ./internal/store/
```

Then in `psql` on that database try `DELETE FROM audit_log;` — you get
`flowpilot: audit_log is append-only`.

Break it: in `decide`, change `<` to `<=` in the min-role check and run
`go test -run TestSecApprovalMinRoleIsEnforced ./internal/httpapi/`. Revert.

## Recap

- Check permissions, not role names; ranks only for approval floors.
- Resolve identity and permissions from the DB on every request.
- Object-level checks + SoD + step-up + VCS facts live in the handler.
- Append-only audit enforced by the database itself.
