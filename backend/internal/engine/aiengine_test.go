package engine

import (
	"strings"
	"testing"
)

func TestAIEngineConfig(t *testing.T) {
	obj := map[string]any{"type": "object", "properties": map[string]any{}}
	tool := func(name string) map[string]any {
		return map[string]any{"name": name, "description": "d", "parameters": obj}
	}
	ok := map[string]map[string]any{
		"default native":      {},
		"explicit native":     {"engine": "native"},
		"langchain no tools":  {"engine": "langchain"},
		"langchain + tools":   {"engine": "langchain", "tools": []any{tool("lookup_order")}},
		"tools: empty native": {"tools": []any{}},
	}
	for name, cfg := range ok {
		if _, _, err := AIEngineConfig(cfg); err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
	many := []any{}
	for i := 0; i <= maxTools; i++ {
		many = append(many, tool("t"+strings.Repeat("x", i)))
	}
	bad := map[string]map[string]any{
		"unknown engine":     {"engine": "agent"},
		"tools on native":    {"tools": []any{tool("a")}},
		"tools not a list":   {"engine": "langchain", "tools": "python_repl"},
		"too many tools":     {"engine": "langchain", "tools": many},
		"bad name":           {"engine": "langchain", "tools": []any{tool("rm -rf")}},
		"extra field (code)": {"engine": "langchain", "tools": []any{map[string]any{"name": "a", "code": "import os"}}},
		"params not object":  {"engine": "langchain", "tools": []any{map[string]any{"name": "a", "parameters": map[string]any{"type": "string"}}}},
		"tool not an object": {"engine": "langchain", "tools": []any{"a"}},
	}
	for name, cfg := range bad {
		if _, _, err := AIEngineConfig(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
