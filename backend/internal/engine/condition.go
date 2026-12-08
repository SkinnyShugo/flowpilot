package engine

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// Resolve looks up a dotted path in the step inputs, e.g.
// "$input.repo", "scope.autoFixable" or "plan.plan.risk".
func Resolve(inputs map[string]map[string]any, path string) (any, bool) {
	parts := strings.Split(strings.TrimSpace(path), ".")
	if len(parts) < 2 {
		return nil, false
	}
	var cur any = inputs[parts[0]]
	if inputs[parts[0]] == nil {
		return nil, false
	}
	for _, p := range parts[1:] {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != "" && x != "false" && x != "0"
	}
	if f, ok := toFloat(v); ok {
		return f != 0
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map:
		return rv.Len() > 0
	}
	return true
}

// Evaluate applies a comparison. Supported operators: eq, neq, gt, gte,
// lt, lte, contains, in, truthy, falsy, exists. No code is ever evaluated:
// conditions are data, which keeps workflow definitions safe to share.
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

func looseEqual(a, b any) bool {
	if fa, ok := toFloat(a); ok {
		if fb, ok := toFloat(b); ok {
			return fa == fb
		}
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// IfElseHandler evaluates config {path, operator, value} and outputs
// {"result": bool}. The engine then follows only the matching branch.
var IfElseHandler = HandlerFunc(func(_ context.Context, sc *StepContext) (Result, error) {
	path := StringConfig(sc.Node.Config, "path", "")
	if path == "" {
		return Result{}, fmt.Errorf("if_else node %q needs config.path", sc.Node.ID)
	}
	op := StringConfig(sc.Node.Config, "operator", "truthy")
	left, found := Resolve(sc.Inputs, path)
	res, err := Evaluate(left, found, op, sc.Node.Config["value"])
	if err != nil {
		return Result{}, err
	}
	sc.Log("info", "condition evaluated", map[string]any{"path": path, "operator": op, "result": res})
	return Result{Output: map[string]any{"result": res}}, nil
})
