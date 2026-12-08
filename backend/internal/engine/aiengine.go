package engine

import (
	"errors"
	"fmt"
	"regexp"
)

// AI engines for ai_process / ai_task. The LangChain engine is optional and
// runs in the Python worker (pip install .[langchain]).
const (
	AIEngineNative    = "native"
	AIEngineLangChain = "langchain"
	maxTools          = 16
)

var toolNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// AIEngineConfig validates config.engine and config.tools. Tools are declarative
// JSON-schema definitions; nothing executes them — the model's tool calls are
// returned as untrusted output for downstream nodes.
func AIEngineConfig(cfg map[string]any) (string, []any, error) {
	eng := StringConfig(cfg, "engine", AIEngineNative)
	if eng != AIEngineNative && eng != AIEngineLangChain {
		return "", nil, errors.New("config.engine must be native or langchain")
	}
	raw, ok := cfg["tools"]
	if !ok || raw == nil {
		return eng, nil, nil
	}
	tools, ok := raw.([]any)
	if !ok || len(tools) > maxTools {
		return "", nil, fmt.Errorf("config.tools must be a list of at most %d tool definitions", maxTools)
	}
	if len(tools) > 0 && eng != AIEngineLangChain {
		return "", nil, errors.New("config.tools requires engine langchain")
	}
	for _, t := range tools {
		m, ok := t.(map[string]any)
		if !ok {
			return "", nil, errors.New("each tool must be an object {name, description, parameters}")
		}
		for k := range m {
			if k != "name" && k != "description" && k != "parameters" {
				return "", nil, fmt.Errorf("tool field %q is not allowed", k)
			}
		}
		name, _ := m["name"].(string)
		if !toolNameRe.MatchString(name) {
			return "", nil, errors.New("tool name must be an identifier (letters, digits, _ -; max 64)")
		}
		if p, ok := m["parameters"]; ok {
			pm, ok := p.(map[string]any)
			if !ok || pm["type"] != "object" {
				return "", nil, fmt.Errorf("tool %s: parameters must be a JSON schema with type object", name)
			}
		}
	}
	return eng, tools, nil
}
