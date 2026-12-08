// Package templates ships built-in workflow templates (YAML, embedded).
package templates

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

// Template is a named, ready-to-instantiate definition.
type Template struct {
	ID          string           `json:"id" yaml:"id"`
	Name        string           `json:"name" yaml:"name"`
	Description string           `json:"description" yaml:"description"`
	Nodes       []model.Node     `json:"-" yaml:"nodes"`
	Edges       []model.Edge     `json:"-" yaml:"edges"`
	Definition  model.Definition `json:"definition" yaml:"-"`
}

// Parse decodes a JSON or YAML workflow template (JSON is valid YAML).
func Parse(b []byte) (*Template, error) {
	var t Template
	if err := yaml.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	t.Definition = model.Definition{Nodes: t.Nodes, Edges: t.Edges}
	for i := range t.Definition.Nodes {
		t.Definition.Nodes[i].Config = normalize(t.Definition.Nodes[i].Config).(map[string]any)
	}
	if err := engine.Validate(t.Definition); err != nil {
		return nil, fmt.Errorf("template %s: %w", t.ID, err)
	}
	return &t, nil
}

// normalize converts YAML ints to float64 so values behave like JSON.
func normalize(v any) any {
	switch x := v.(type) {
	case nil:
		return map[string]any{}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if val == nil {
				out[k] = nil
				continue
			}
			out[k] = normalize(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalize(val)
		}
		return out
	case int:
		return float64(x)
	}
	return v
}

// Builtins returns all embedded templates sorted by name.
func Builtins() ([]Template, error) {
	files, err := fs.Glob(builtinFS, "builtin/*.yaml")
	if err != nil {
		return nil, err
	}
	var out []Template
	for _, f := range files {
		b, err := builtinFS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		t, err := Parse(b)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
