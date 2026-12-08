package autofix

import (
	"os"
	"path/filepath"

	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	git "github.com/go-git/go-git/v5"
	"strings"
	"testing"
)

func TestParseInputValidation(t *testing.T) {
	if _, err := ParseInput(map[string]any{}); err == nil || !strings.Contains(err.Error(), "repo") {
		t.Fatalf("missing input err = %v", err)
	}
	base := map[string]any{"sentryOrg": "acme", "sentryProject": "web", "repo": "acme/web"}
	in, err := ParseInput(base)
	if err != nil || in.BaseBranch != "staging" || in.MinConfidence != 0.7 {
		t.Fatalf("defaults: %+v %v", in, err)
	}
	for _, bad := range []map[string]any{
		{"sentryOrg": "a", "sentryProject": "b", "repo": "../../etc"},
		{"sentryOrg": "a", "sentryProject": "b", "repo": "a/b", "issueId": "1; rm -rf /"},
	} {
		if _, err := ParseInput(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// LLM output is untrusted: plans may not widen scope; unknown risk => high.
func TestParsePlanScopeLock(t *testing.T) {
	if _, err := ParsePlan(map[string]any{"json": map[string]any{
		"rootCause": "nil deref", "files": []any{"app/a.php", "/etc/passwd", "app/other.php"},
		"risk": "low", "confidence": 0.9,
	}}, []string{"app/a.php"}); err == nil {
		t.Fatal("plan widening scope must be rejected (trust boundary)")
	}
	p, err := ParsePlan(map[string]any{"json": map[string]any{
		"rootCause": "nil deref", "files": []any{"app/a.php"}, "risk": "whatever", "confidence": 0.9,
	}}, []string{"app/a.php", "app/b.php"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Files) != 1 || p.Files[0] != "app/a.php" {
		t.Fatalf("files = %v", p.Files)
	}
	if p.Risk != "high" {
		t.Fatalf("risk = %s, want high", p.Risk)
	}
	if _, err := ParsePlan(map[string]any{"text": "no json"}, nil); err == nil {
		t.Fatal("missing JSON must fail")
	}
}

// LLM edits: path traversal, out-of-scope files and missing tests are rejected.
func TestParseEditsValidation(t *testing.T) {
	plan := []string{"app/Service.php"}
	cases := []struct {
		name  string
		edits []any
		ok    bool
	}{
		{"valid", []any{map[string]any{"path": "app/Service.php", "content": "x"}, map[string]any{"path": "tests/ServiceTest.php", "content": "t"}}, true},
		{"traversal", []any{map[string]any{"path": "../../.ssh/authorized_keys", "content": "x"}, map[string]any{"path": "tests/a_test.go", "content": "t"}}, false},
		{"absolute", []any{map[string]any{"path": "/etc/passwd", "content": "x"}}, false},
		{"out of scope", []any{map[string]any{"path": "config/app.php", "content": "x"}, map[string]any{"path": "tests/x_test.go", "content": "t"}}, false},
		{"no test", []any{map[string]any{"path": "app/Service.php", "content": "x"}}, false},
		{"empty", []any{}, false},
	}
	dir := t.TempDir()
	if _, err := git.PlainInit(dir, false); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "app/Service.php"), []byte("<?php"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "config_app.php"), []byte("<?php"), 0o644)
	repo, err := gitops.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		edits, _, err := ParseEdits(map[string]any{"json": map[string]any{"edits": c.edits}}, plan)
		if err == nil {
			err = validateEdits(repo, edits, plan)
		}
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

func TestNaming(t *testing.T) {
	if BranchName("42") != "fix/sentry-42" {
		t.Fatal("branch")
	}
	got := PRTitle("TypeError:   cannot read properties of undefined (reading 'id') in UserController", "WEB-1A")
	if !strings.HasPrefix(got, "fix(sentry): TypeError: cannot read") || !strings.HasSuffix(got, "[SENTRY-WEB-1A]") {
		t.Fatalf("title = %q", got)
	}
}

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{"tests/Unit/FooTest.php": true, "src/foo_test.go": true, "web/a.test.ts": true,
		"pkg/test_utils.py": true, "src/foo.go": false, "app/Http/Kernel.php": false} {
		if IsTestPath(p) != want {
			t.Errorf("IsTestPath(%q) != %v", p, want)
		}
	}
}
