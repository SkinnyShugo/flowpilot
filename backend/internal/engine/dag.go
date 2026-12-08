// Package engine validates workflow DAGs and executes runs.
package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// MaxNodes bounds workflow size to keep execution and the UI predictable.
const MaxNodes = 200

// Validate checks a definition: unique non-empty IDs, known node types,
// edges referencing existing nodes, branch labels only on if_else edges,
// no self-loops, and no cycles.
func Validate(def model.Definition) error {
	if len(def.Nodes) == 0 {
		return fmt.Errorf("workflow has no nodes")
	}
	if len(def.Nodes) > MaxNodes {
		return fmt.Errorf("workflow exceeds %d nodes", MaxNodes)
	}
	types := make(map[string]model.NodeType, len(def.Nodes))
	for _, n := range def.Nodes {
		if n.ID == "" {
			return fmt.Errorf("node with empty id")
		}
		if _, dup := types[n.ID]; dup {
			return fmt.Errorf("duplicate node id %q", n.ID)
		}
		if !model.ValidNodeTypes[n.Type] {
			return fmt.Errorf("node %q has unknown type %q", n.ID, n.Type)
		}
		types[n.ID] = n.Type
	}
	for _, e := range def.Edges {
		ft, okF := types[e.From]
		_, okT := types[e.To]
		if !okF || !okT {
			return fmt.Errorf("edge %s->%s references unknown node", e.From, e.To)
		}
		if e.From == e.To {
			return fmt.Errorf("self-loop on node %q", e.From)
		}
		switch {
		case ft == model.NodeIfElse && e.Branch != model.BranchTrue && e.Branch != model.BranchFalse:
			return fmt.Errorf("edge %s->%s leaves an if_else node and needs branch \"true\" or \"false\"", e.From, e.To)
		case ft != model.NodeIfElse && e.Branch != "":
			return fmt.Errorf("edge %s->%s has a branch but %q is not an if_else node", e.From, e.To, e.From)
		}
	}
	if _, err := TopoSort(def); err != nil {
		return err
	}
	return nil
}

// TopoSort returns node IDs in a deterministic topological order (Kahn's
// algorithm, ties broken by node declaration order). It errors on cycles.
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

// Incoming returns the incoming edges of each node.
func Incoming(def model.Definition) map[string][]model.Edge {
	p := map[string][]model.Edge{}
	for _, e := range def.Edges {
		p[e.To] = append(p[e.To], e)
	}
	return p
}

// edgeActive reports whether an edge is "taken" given its source's state.
// A plain edge is active when the source succeeded. An if_else edge is
// active only when the source succeeded AND its boolean result matches.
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

// ValidateForPublish runs Validate plus the stricter checks required before a
// workflow may run: exactly one trigger, required config present per node
// type, If/Else nodes have both branch edges labelled, and every node is
// reachable from the trigger. Drafts may be saved without these.
func ValidateForPublish(def model.Definition) error {
	if err := Validate(def); err != nil {
		return err
	}
	var triggers []string
	for _, n := range def.Nodes {
		if n.Type == model.NodeTrigger {
			triggers = append(triggers, n.ID)
		}
	}
	if len(triggers) != 1 {
		return fmt.Errorf("workflow needs exactly one trigger node (found %d)", len(triggers))
	}
	str := func(n model.Node, k string) string {
		v, _ := n.Config[k].(string)
		return strings.TrimSpace(v)
	}
	branches := map[string]map[string]bool{}
	adj := map[string][]string{}
	for _, e := range def.Edges {
		adj[e.From] = append(adj[e.From], e.To)
		if branches[e.From] == nil {
			branches[e.From] = map[string]bool{}
		}
		branches[e.From][e.Branch] = true
	}
	for _, n := range def.Nodes {
		switch n.Type {
		case model.NodeIfElse:
			if str(n, "path") == "" {
				return fmt.Errorf("node %q (If/Else) needs config.path", n.ID)
			}
			if !branches[n.ID]["true"] || !branches[n.ID]["false"] {
				return fmt.Errorf("node %q (If/Else) needs both a true and a false branch", n.ID)
			}
		case model.NodeAIProcess, model.NodeAITask:
			if n.Uses == "" && str(n, "prompt") == "" {
				return fmt.Errorf("node %q (%s) needs config.prompt", n.ID, n.Type)
			}
			if _, _, err := AIEngineConfig(n.Config); err != nil {
				return fmt.Errorf("node %q (%s): %w", n.ID, n.Type, err)
			}
		case model.NodeValidate:
			if n.Uses == "" {
				if req, _ := n.Config["required"].([]any); len(req) == 0 {
					return fmt.Errorf("node %q (Validate) needs config.required", n.ID)
				}
			}
		case model.NodeNotify:
			if n.Uses == "" && str(n, "title") == "" && str(n, "message") == "" {
				return fmt.Errorf("node %q (Notify) needs a title or message", n.ID)
			}
		case model.NodeApproval:
			if str(n, "title") == "" && strings.TrimSpace(n.Name) == "" {
				return fmt.Errorf("node %q (Approval) needs a title", n.ID)
			}
		}
	}
	seen := map[string]bool{triggers[0]: true}
	stack := []string{triggers[0]}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, nx := range adj[cur] {
			if !seen[nx] {
				seen[nx] = true
				stack = append(stack, nx)
			}
		}
	}
	for _, n := range def.Nodes {
		if !seen[n.ID] {
			return fmt.Errorf("node %q is not reachable from the trigger", n.ID)
		}
	}
	return ValidateSecurity(def)
}
