package templates

import (
	"testing"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
)

func TestBuiltinTemplatesPassPublishValidation(t *testing.T) {
	ts, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	for _, tp := range ts {
		if err := engine.ValidateForPublish(tp.Definition); err != nil {
			t.Errorf("%s: %v", tp.ID, err)
		}
	}
}
