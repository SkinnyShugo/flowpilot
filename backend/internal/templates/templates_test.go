package templates

import "testing"

func TestBuiltinsValid(t *testing.T) {
	ts, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) < 3 {
		t.Fatalf("templates = %d", len(ts))
	}
	for _, tp := range ts {
		if tp.ID == "sentry-autofix" {
			found := false
			for _, n := range tp.Definition.Nodes {
				if n.ID == "production_gate" && n.Type == "approval" {
					found = true
				}
			}
			if !found {
				t.Fatal("sentry template must end with a human production gate")
			}
		}
	}
}
