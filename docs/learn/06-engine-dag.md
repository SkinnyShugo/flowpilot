# 06 — Engine: DAGs, If/Else, joins and Ed25519 signing

> **Course:** [index](00-index.md) · previous: [05](05-authz-rbac-audit.md) · next: [07 — Queue and workers](07-queue-workers.md)

## Learning goals

- Represent a workflow as a directed acyclic graph and order it with Kahn's algorithm.
- Implement branch-aware activation (If/Else), any-of and all-of joins, and skip propagation.
- Sign and verify a workflow with Ed25519, and explain what the signature binds.
- Enforce *graph* security invariants with path-avoidance search.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/engine/dag.go` | validation, topological sort, edge activation |
| `backend/internal/engine/condition.go` | If/Else operators |
| `backend/internal/engine/engine.go` | `Execute`: the run loop |
| `backend/internal/engine/invariants.go` | security invariants (SB-01) |
| `backend/internal/secrets/signing.go` | Ed25519 workflow signatures |

## Concepts first

**DAG.** Nodes connected by directed edges with no cycles. A *topological
order* lists every node after all of its predecessors.

**Kahn's algorithm.** Count each node's incoming edges (in-degree). Start with
the zero in-degree nodes; repeatedly take one, emit it, and decrement its
successors — any that reach zero become ready. If not every node is emitted,
there is a cycle.

**Joins.** When a node has several inputs: *any-of* runs it if at least one
input was taken (needed after an If/Else merges); *all-of* runs it only if
every input was taken (needed for guards).

**DFS with a stack.** Depth-first search: push the start, pop a node, push its
unseen neighbours. "Is the target reachable *without* passing node type X?" is
DFS that refuses to step onto X.

**Digital signatures (Ed25519).** A private key signs bytes; anyone with the
public key can verify that *these exact bytes* were signed. Unlike an HMAC,
the verifier cannot forge signatures. Ed25519 is fast, has small keys and no
dangerous parameter choices.

**Go type switches.** `switch x := v.(type) { case string: … case []any: … }`
branches on the dynamic type of an `any` value (JSON gives you `string`,
`float64`, `bool`, `[]any`, `map[string]any`).

## The code, walked through

### Topological order

<!-- excerpt path="backend/internal/engine/dag.go" from="func TopoSort(" to="^}" -->
`backend/internal/engine/dag.go` lines 62–97

```go
func TopoSort(def model.Definition) ([]string, error) {
	order := make(map[string]int, len(def.Nodes))
	indeg := make(map[string]int, len(def.Nodes))
	for i, n := range def.Nodes {
		order[n.ID] = i
		indeg[n.ID] = 0
	}
	adj := map[string][]string{}
	for _, e := range def.Edges {
		adj[e.From] = append(adj[e.From], e.To)
		indeg[e.To]++
	}
	var ready []string
	for _, n := range def.Nodes {
		if indeg[n.ID] == 0 {
			ready = append(ready, n.ID)
		}
	}
	out := make([]string, 0, len(def.Nodes))
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return order[ready[i]] < order[ready[j]] })
		id := ready[0]
		ready = ready[1:]
		out = append(out, id)
		for _, nxt := range adj[id] {
			indeg[nxt]--
			if indeg[nxt] == 0 {
				ready = append(ready, nxt)
			}
		}
	}
	if len(out) != len(def.Nodes) {
		return nil, fmt.Errorf("workflow contains a cycle")
	}
	return out, nil
}
```
<!-- /excerpt -->

- `order` remembers each node's position in the definition so ties are broken
  deterministically (the same graph always runs in the same order — important
  for logs and tests).
- `ready` is sorted each round, the first id is taken, successors are
  decremented. `len(out) != len(def.Nodes)` ⇒ cycle.

### When is an edge "taken"?

<!-- excerpt path="backend/internal/engine/dag.go" from="func edgeActive(" to="^}" -->
`backend/internal/engine/dag.go` lines 111–120

```go
func edgeActive(e model.Edge, src *model.StepState) bool {
	if src == nil || src.Status != model.StatusSucceeded {
		return false
	}
	if e.Branch == "" {
		return true
	}
	res, _ := src.Output["result"].(bool)
	return (e.Branch == model.BranchTrue) == res
}
```
<!-- /excerpt -->

A plain edge is taken when its source succeeded. An If/Else edge carries
`branch: "true"|"false"` and is taken only when the source's boolean `result`
matches.

### The run loop

<!-- excerpt path="backend/internal/engine/engine.go" from="func (e *Engine) Execute(" to="^}" -->
`backend/internal/engine/engine.go` lines 147–260

```go
func (e *Engine) Execute(ctx context.Context, runID string) error {
	l := e.runLock(runID)
	l.Lock()
	defer l.Unlock()

	run, err := e.store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if err := e.checkRun(run); err != nil {
		e.log.Error("run seal mismatch; refusing to execute", "run_id", run.ID)
		e.logRun(ctx, run.ID, "", "error", "run state integrity check failed; execution refused", nil)
		return err // do not re-save: never re-seal tampered state
	}
	if run.Status.Terminal() || run.Status == model.StatusWaitingApproval {
		return nil
	}
	wf, err := e.store.GetWorkflow(ctx, run.WorkflowID)
	if err != nil {
		return err
	}
	// Re-verify on every execution/resume: a definition tampered with in
	// the database after the run started must not execute.
	if e.Verifier != nil {
		if err := e.Verifier.VerifyWorkflow(wf); err != nil {
			return e.fail(ctx, run, "", fmt.Errorf("workflow signature: %w", err))
		}
	}
	// Fresh validation (structure + security invariants) after the signature
	// check on every execution/resume, not only at publish: rules may have
	// tightened since, and a validly signed graph must still be safe.
	if err := ValidateForRun(wf.Definition); err != nil {
		return e.fail(ctx, run, "", fmt.Errorf("workflow failed validation: %w", err))
	}
	var identity []string
	if e.EnforceRunIdentity {
		if identity, err = e.runIdentity(ctx, wf); err != nil {
			return e.fail(ctx, run, "", fmt.Errorf("run identity: %w", err))
		}
	}
	order, err := TopoSort(wf.Definition)
	if err != nil {
		return e.fail(ctx, run, "", err)
	}
	nodes := map[string]model.Node{}
	for _, n := range wf.Definition.Nodes {
		nodes[n.ID] = n
		if run.Steps[n.ID] == nil { // definition edited after run started
			run.Steps[n.ID] = &model.StepState{NodeID: n.ID, Status: model.StatusPending}
		}
	}
	incoming := Incoming(wf.Definition)

	run.Status = model.StatusRunning
	if err := e.save(ctx, run); err != nil {
		return err
	}
	if run.Steps != nil && allPending(run) {
		e.logRun(ctx, run.ID, "", "info", "run started", map[string]any{"workflow": wf.Name})
	}

	for _, id := range order {
		st := run.Steps[id]
		if st.Status == model.StatusSucceeded || st.Status == model.StatusSkipped {
			continue
		}
		// Branch-aware activation: a root node always runs; otherwise a
		// node runs when at least one incoming edge is active (its source
		// succeeded and, for if_else sources, the branch matched). Nodes on
		// the untaken branch are skipped, and the skip propagates.
		if in := incoming[id]; len(in) > 0 {
			active, all := false, true
			for _, edge := range in {
				if edgeActive(edge, run.Steps[edge.From]) {
					active = true
				} else {
					all = false
				}
			}
			if AllOfUses[nodes[id].Uses] || nodes[id].Config["join"] == "all" {
				active = all // all-of join: every input must be active
			}
			if !active {
				st.Status = model.StatusSkipped
				continue
			}
		}
		node := nodes[id]
		if e.EnforceRunIdentity {
			if err := checkNodePerms(identity, node); err != nil {
				return e.fail(ctx, run, id, err)
			}
		}
		paused, halted, err := e.runStep(ctx, run, node, wf.Definition)
		if err != nil {
			return e.fail(ctx, run, id, err)
		}
		if paused {
			run.Status = model.StatusWaitingApproval
			return e.save(ctx, run)
		}
		if halted {
			for _, rest := range order {
				if run.Steps[rest].Status == model.StatusPending {
					run.Steps[rest].Status = model.StatusSkipped
				}
			}
			break
		}
	}
	run.Status = model.StatusSucceeded
	e.logRun(ctx, run.ID, "", "info", "run succeeded", nil)
	return e.save(ctx, run)
}
```
<!-- /excerpt -->

Section by section:

1. **Per-run lock** — two goroutines must never execute the same run at once.
2. **Seal check** (`checkRun`) — the run row's HMAC must match (lesson 19);
   tampered state is refused and *not* re-saved.
3. **Signature** — re-verified on every execution and resume, not just at
   publish.
4. **`ValidateForRun`** — structure *and* security invariants, again, after
   the signature check.
5. **Run identity** — effective permissions = the publisher's frozen,
   delegable permissions ∩ their current permissions; each node's
   `RequiredPerms` is checked before it runs.
6. **The loop** over the topological order: skip finished steps; compute
   `active` (any-of) and `all`; guarded node types (`AllOfUses`) or
   `config.join: "all"` use all-of; inactive nodes are marked *skipped*, which
   makes their outgoing edges inactive — that is how skips propagate.
7. `paused` (an approval) saves the run as `waiting_approval`; `halted` skips
   everything still pending.

### If/Else operators

<!-- excerpt path="backend/internal/engine/condition.go" from="func Evaluate(" to="^}" -->
`backend/internal/engine/condition.go` lines 75–127

```go
func Evaluate(left any, found bool, op string, right any) (bool, error) {
	switch op {
	case "exists":
		return found, nil
	case "truthy", "":
		return truthy(left), nil
	case "falsy":
		return !truthy(left), nil
	case "eq":
		return looseEqual(left, right), nil
	case "neq":
		return !looseEqual(left, right), nil
	case "gt", "gte", "lt", "lte":
		l, ok1 := toFloat(left)
		r, ok2 := toFloat(right)
		if !ok1 || !ok2 {
			return false, fmt.Errorf("operator %s needs numbers, got %v and %v", op, left, right)
		}
		switch op {
		case "gt":
			return l > r, nil
		case "gte":
			return l >= r, nil
		case "lt":
			return l < r, nil
		default:
			return l <= r, nil
		}
	case "contains":
		switch x := left.(type) {
		case string:
			return strings.Contains(x, fmt.Sprint(right)), nil
		case []any:
			for _, it := range x {
				if looseEqual(it, right) {
					return true, nil
				}
			}
			return false, nil
		}
		return false, nil
	case "in":
		if arr, ok := right.([]any); ok {
			for _, it := range arr {
				if looseEqual(left, it) {
					return true, nil
				}
			}
		}
		return false, nil
	}
	return false, fmt.Errorf("unknown operator %q", op)
}
```
<!-- /excerpt -->

Numeric comparisons refuse non-numbers with an error instead of guessing;
unknown operators are errors (validated at publish too).

### Security invariants on the graph

<!-- excerpt path="backend/internal/engine/invariants.go" from="var soleInput = " to="^}" -->
`backend/internal/engine/invariants.go` lines 36–41

```go
var soleInput = map[string]string{
	UsesValidatePlan: UsesPlan,
	UsesDiffGuard:    UsesFix,
	UsesTest:         UsesDiffGuard,
	UsesPR:           UsesTest,
}
```
<!-- /excerpt -->

This is the fix for **SB-01**: with any-of joins, a graph could give *Create PR*
a second edge that bypasses *Run Tests*. So:

- `soleInput` — Create PR has exactly one, unconditional input, from Run Tests
  (and likewise Tests←Diff Guard, Diff Guard←Fix, Validate Plan←Plan).
- `mustPassThrough` — no path from the trigger to Create PR may avoid Run
  Tests, Diff Guard or Validate Plan.

<!-- excerpt path="backend/internal/engine/invariants.go" from="func ValidateSecurity(" to="^}" -->
`backend/internal/engine/invariants.go` lines 76–126

```go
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
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/engine/invariants.go" from="func reachableAvoiding(" to="^}" -->
`backend/internal/engine/invariants.go` lines 178–199

```go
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
```
<!-- /excerpt -->

`reachableAvoiding` is a DFS that never steps onto a node of the guard type.
If the target is still reachable, there is a bypass. Path-avoidance is stronger
than "the graph contains a test node somewhere".

### Signing what matters

<!-- excerpt path="backend/internal/secrets/signing.go" from="func message(wf *model.Workflow)" to="^}" -->
`backend/internal/secrets/signing.go` lines 58–74

```go
func message(wf *model.Workflow) ([]byte, error) {
	c, err := Canonical(wf.Definition)
	if err != nil {
		return nil, err
	}
	// v2 binds the workflow ID (definitions can't be swapped) AND the
	// publication (publisher + frozen delegable permissions + expiry), so a
	// database writer cannot re-attribute a workflow to a more privileged user.
	pub, err := json.Marshal(wf.Publication)
	if err != nil {
		return nil, err
	}
	msg := []byte("flowpilot-workflow:v2:" + wf.ID + ":")
	msg = append(msg, pub...)
	msg = append(msg, ':')
	return append(msg, c...), nil
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/secrets/signing.go" from="func (s *WorkflowSigner) VerifyWorkflow(" to="^}" -->
`backend/internal/secrets/signing.go` lines 105–126

```go
func (s *WorkflowSigner) VerifyWorkflow(wf *model.Workflow) error {
	pub, ok := s.s.Trusted()[wf.SigningKeyID]
	if !ok || wf.Signature == "" {
		return ErrBadSignature
	}
	raw, v3 := strings.CutPrefix(wf.Signature, sigV3)
	sig, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return ErrBadSignature
	}
	msg, err := message(wf)
	if err != nil {
		return err
	}
	if v3 {
		msg = digestMessage(msg)
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
```
<!-- /excerpt -->

The signed message is a domain-separated string:
`flowpilot-workflow:v2:<id>:<publication JSON>:<definition JSON>`.

- The **prefix** stops a signature made for something else being replayed here.
- The **id** stops swapping one workflow's definition into another row.
- The **publication** (publisher, frozen permissions, expiry) stops a DB writer
  re-attributing a workflow to a more privileged user.
- Unknown key ids or empty signatures fail; `trusted` can hold old public keys
  during rotation.
- **v3** (current) signs `flowpilot-workflow:v3:` + hex(SHA-512(v2 message))
  and stores `v3:<base64>`: a short, fixed-size input that a KMS can sign
  (AWS KMS limits raw messages to 4096 bytes; lesson 21). v2 signatures still verify.

## Why it is designed this way

- Re-checking signature + invariants at run time means a DB compromise, or a
  rule tightened after publish, can't run an unsafe graph.
- Handlers *also* check their typed predecessor (`FromUses`, lesson 09):
  defence in depth in case a graph check is ever wrong.

## Security notes

Tests: `TestTamperedWorkflowDoesNotRun`, `TestSB01CreatePROnlyFromTestPass`,
`TestUnsafeStoredGraphNeverExecutes`, `TestAllOfJoinSkipsWhenAnyInputSkipped`,
`TestRunIdentityIsPublisherSnapshotIntersectCurrent`. The signing key can live in
Vault Transit or AWS KMS (lesson 21); the local seed is a development provider.

## Try it

```bash
cd backend
go test -run 'TestSB01|TestUnsafeStoredGraph|TestTamperedWorkflow' -v ./internal/engine/
```

Break it (1): in `invariants.go`, remove the `UsesPR: UsesTest` line from
`soleInput` and `UsesTest` from the `UsesPR` entry of `mustPassThrough`. Run
`go test -run TestSB01 ./internal/engine/` — it **still passes**, because the
staging-merge rule (`UsesStagingMerge` must pass through Run Tests) catches
the same bypasses. Overlapping rules are deliberate. Revert.

Break it (2): make `ValidateSecurity` return `nil` immediately. Now
`TestSB01CreatePROnlyFromTestPass` fails. Revert.

## Recap

- Kahn's algorithm gives a deterministic order and detects cycles.
- Edge activation + any-of/all-of joins + skip propagation implement If/Else.
- Graph invariants (sole input, path-avoidance) close topology bypasses.
- Ed25519 over a domain-separated message binding id, publication and definition.
