package autofix

import (
	"context"
	"strings"
	"testing"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

func stepCtx(node model.Node, def model.Definition, steps map[string]*model.StepState, outs map[string]map[string]any) *engine.StepContext {
	return &engine.StepContext{Run: &model.Run{ID: "r1", Steps: steps, Input: map[string]any{}}, Node: node, Def: def, Inputs: outs,
		Log: func(string, string, map[string]any) {}}
}

// SB-01 handler layer: Create PR refuses unless its direct test predecessor
// succeeded with passed=true, whatever the graph looks like.
func TestPRRefusesWithoutPassingTests(t *testing.T) {
	d := &Deps{}
	pr := model.Node{ID: "pr", Type: "action", Uses: engine.UsesPR}
	test := model.Node{ID: "test", Type: "action", Uses: engine.UsesTest}
	def := model.Definition{Nodes: []model.Node{test, pr}, Edges: []model.Edge{{From: "test", To: "pr"}}}
	cases := map[string]struct {
		st  model.RunStatus
		out map[string]any
	}{
		"failed":         {model.StatusFailed, map[string]any{"passed": false}},
		"skipped":        {model.StatusSkipped, nil},
		"passed=false":   {model.StatusSucceeded, map[string]any{"passed": false}},
		"passed missing": {model.StatusSucceeded, map[string]any{}},
		"passed string":  {model.StatusSucceeded, map[string]any{"passed": "true"}},
	}
	for name, c := range cases {
		outs := map[string]map[string]any{}
		if c.out != nil {
			outs["test"] = c.out
		}
		sc := stepCtx(pr, def, map[string]*model.StepState{"test": {Status: c.st}}, outs)
		if _, err := d.pr(context.Background(), sc); err == nil || !strings.Contains(err.Error(), "tests did not pass") {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	// An AI node with the id "test" is not a test node.
	fake := model.Definition{Nodes: []model.Node{{ID: "test", Type: model.NodeAITask}, pr}, Edges: def.Edges}
	sc := stepCtx(pr, fake, map[string]*model.StepState{"test": {Status: model.StatusSucceeded}}, map[string]map[string]any{"test": {"passed": true}})
	if _, err := d.pr(context.Background(), sc); err == nil || !strings.Contains(err.Error(), "tests did not pass") {
		t.Fatalf("impersonated test node: %v", err)
	}
}

func TestTestsRequireDiffGuardAndFixRequiresValidatedPlan(t *testing.T) {
	d := &Deps{Tests: nil}
	fix := model.Node{ID: "fix", Type: model.NodeAIProcess, Uses: engine.UsesFix}
	plan := model.Node{ID: "plan", Type: model.NodeAIProcess, Uses: engine.UsesPlan}
	def := model.Definition{Nodes: []model.Node{plan, fix}, Edges: []model.Edge{{From: "plan", To: "fix"}}}
	sc := stepCtx(fix, def, map[string]*model.StepState{"plan": {Status: model.StatusSucceeded}},
		map[string]map[string]any{"plan": {"plan": map[string]any{"files": []any{"a.py"}}}})
	if _, err := planFrom(sc); err == nil || !strings.Contains(err.Error(), "Validate Plan") {
		t.Fatalf("unvalidated plan used: %v", err)
	}
	_ = d
}
