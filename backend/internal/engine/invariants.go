package engine

import (
	"fmt"
	"strings"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Security invariants for release-relevant nodes (SB-01 / INV-1..5 from the
// hardened Sentry module, adapted to FlowPilot's engine).
//
// FlowPilot activates a node when ANY incoming edge is active. That join rule
// would let a release sink run when a guard on another branch was skipped, so
// the guard topology is enforced on the graph itself (at publish and again
// before every run), the guarded nodes use all-of joins (AllOfUses), and the
// handlers additionally require their typed predecessor (StepContext.FromUses).
const (
	UsesPlan         = "sentry.plan"
	UsesValidatePlan = "sentry.validate_plan"
	UsesFix          = "sentry.fix"
	UsesDiffGuard    = "sentry.diff_guard"
	UsesTest         = "sentry.test"
	UsesPR           = "sentry.pr"
	UsesStagingMerge = "sentry.staging_merge"
)

// AllOfUses are nodes that run only when EVERY incoming edge is active.
var AllOfUses = map[string]bool{
	UsesValidatePlan: true, UsesFix: true, UsesDiffGuard: true, UsesTest: true, UsesPR: true,
}

// soleInput: the node must have exactly one, unlabelled incoming edge whose
// source has the given `uses` (an explicit "pass" edge).
var soleInput = map[string]string{
	UsesValidatePlan: UsesPlan,
	UsesDiffGuard:    UsesFix,
	UsesTest:         UsesDiffGuard,
	UsesPR:           UsesTest,
}

// mustPassThrough: no path from the trigger may reach the sink while avoiding
// every node of a guard type (path-avoidance, not node counting).
var mustPassThrough = map[string][]string{
	UsesFix:          {UsesValidatePlan},
	UsesTest:         {UsesDiffGuard, UsesValidatePlan},
	UsesPR:           {UsesTest, UsesDiffGuard, UsesValidatePlan},
	UsesStagingMerge: {UsesPR, UsesTest, UsesDiffGuard, UsesValidatePlan},
}

// Approval kinds and the role floor per kind (see auth.RoleRank).
const (
	ApprovalStaging    = "staging"
	ApprovalProduction = "production"
)

// ApprovalMinRoleFloor is the weakest min_role an approval of each kind may
// be configured with. Config can raise it, never lower it.
var ApprovalMinRoleFloor = map[string]string{"": "approver", ApprovalStaging: "approver", ApprovalProduction: "approver"}

// RoleRank orders roles for min_role checks (kept in sync with auth.RoleRank).
var RoleRank = map[string]int{"viewer": 0, "operator": 1, "workflow_editor": 2, "developer": 2, "approver": 3, "release_manager": 3, "admin": 4}

// ValidateForRun is the validation repeated before every execution/resume:
// structure (refs, types, DAG) plus every security invariant. Config
// completeness is a publish-time concern and is not re-checked here.
func ValidateForRun(def model.Definition) error {
	if err := Validate(def); err != nil {
		return err
	}
	return ValidateSecurity(def)
}

// ValidateSecurity enforces the invariants above. It assumes Validate passed.
func ValidateSecurity(def model.Definition) error {
	byID := map[string]model.Node{}
	var trigger string
	for _, n := range def.Nodes {
		byID[n.ID] = n
		if n.Type == model.NodeTrigger {
			trigger = n.ID
		}
	}
	in := Incoming(def)
	for _, n := range def.Nodes {
		if want, ok := soleInput[n.Uses]; ok {
			es := in[n.ID]
			if len(es) != 1 || byID[es[0].From].Uses != want || es[0].Branch != "" {
				return fmt.Errorf("node %q (%s) must have exactly one input, an unconditional edge from a %s node", n.ID, n.Uses, want)
			}
		}
		if n.Uses == UsesTest {
			for _, k := range []string{"commands", "command", "script"} {
				if _, ok := n.Config[k]; ok {
					return fmt.Errorf("node %q: test commands are operator config (FLOWPILOT_REPO_POLICIES), not workflow config", n.ID)
				}
			}
		}
		if n.Type == model.NodeApproval {
			if err := checkApprovalConfig(n); err != nil {
				return err
			}
		}
		if strings.HasPrefix(n.Uses, "sentry.") && n.Type == model.NodeApproval {
			return fmt.Errorf("node %q: approval nodes cannot be bound to a handler", n.ID)
		}
	}
	if trigger == "" {
		return nil // ValidateForPublish reports the missing trigger
	}
	for _, n := range def.Nodes {
		for _, guard := range mustPassThrough[n.Uses] {
			if reachableAvoiding(def, byID, trigger, n.ID, guard) {
				return fmt.Errorf("node %q (%s) is reachable without passing a %s node", n.ID, n.Uses, guard)
			}
		}
		if n.Type == model.NodeApproval && approvalKind(n) == ApprovalProduction {
			// A production sign-off must follow the staging merge when the graph has one.
			if hasUses(def, UsesStagingMerge) && reachableAvoiding(def, byID, trigger, n.ID, UsesStagingMerge) {
				return fmt.Errorf("production approval %q must be downstream of the staging merge", n.ID)
			}
		}
	}
	return nil
}

func approvalKind(n model.Node) string {
	k, _ := n.Config["kind"].(string)
	return k
}

func checkApprovalConfig(n model.Node) error {
	kind := approvalKind(n)
	floor, ok := ApprovalMinRoleFloor[kind]
	if !ok {
		return fmt.Errorf("approval %q: unknown kind %q", n.ID, kind)
	}
	if v, present := n.Config["minRole"]; present {
		r, _ := v.(string)
		rank, known := RoleRank[r]
		if !known {
			return fmt.Errorf("approval %q: unknown minRole %q", n.ID, r)
		}
		if rank < RoleRank[floor] {
			return fmt.Errorf("approval %q: minRole %q is weaker than the %q floor for %q approvals", n.ID, r, floor, kindOrDefault(kind))
		}
	}
	if kind == ApprovalProduction {
		if b, present := n.Config["separationOfDuties"]; present && b != true {
			return fmt.Errorf("approval %q: production approvals always require separation of duties", n.ID)
		}
		if b, present := n.Config["requireFreshSession"]; present && b != true {
			return fmt.Errorf("approval %q: production approvals always require a fresh sign-in", n.ID)
		}
	}
	return nil
}

func kindOrDefault(k string) string {
	if k == "" {
		return "default"
	}
	return k
}

func hasUses(def model.Definition, uses string) bool {
	for _, n := range def.Nodes {
		if n.Uses == uses {
			return true
		}
	}
	return false
}

// reachableAvoiding reports whether target is reachable from start without
// visiting any node whose Uses == guard.
func reachableAvoiding(def model.Definition, byID map[string]model.Node, start, target, guard string) bool {
	adj := map[string][]string{}
	for _, e := range def.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	seen := map[string]bool{start: true}
	stack := []string{start}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == target {
			return true
		}
		for _, nx := range adj[cur] {
			if !seen[nx] && byID[nx].Uses != guard {
				seen[nx] = true
				stack = append(stack, nx)
			}
		}
	}
	return false
}

// MinRoleOf returns the effective minimum role for an approval node.
func MinRoleOf(n model.Node) string {
	floor := ApprovalMinRoleFloor[approvalKind(n)]
	if floor == "" {
		floor = "approver"
	}
	if r, _ := n.Config["minRole"].(string); RoleRank[r] > RoleRank[floor] {
		return r
	}
	return floor
}
