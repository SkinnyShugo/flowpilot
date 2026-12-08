package gitops

// Security regression tests for the hardened git layer (ported from the
// Sentry Autofix module's Python test_security.py git-agent tests).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
}

const legitDiff = "diff --git a/main.go b/main.go\nindex 1111111..2222222 100644\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() { println(1) }\n" +
	"diff --git a/main_test.go b/main_test.go\nnew file mode 100644\nindex 0000000..3333333\n--- /dev/null\n+++ b/main_test.go\n@@ -0,0 +1 @@\n+package main\n"

func TestSecApplyAndCommitLegitPatchWithoutHooks(t *testing.T) {
	needGit(t)
	r := initRepo(t)
	// A malicious pre-commit hook planted in the workspace must never run.
	marker := filepath.Join(t.TempDir(), "pwned")
	hook := filepath.Join(r.Dir, ".git", "hooks", "pre-commit")
	_ = os.MkdirAll(filepath.Dir(hook), 0o755)
	_ = os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	// A stray untracked file must not be committed (no `git add -A`).
	_ = os.WriteFile(filepath.Join(r.Dir, "stray.txt"), []byte("secret"), 0o644)
	if err := r.CreateBranch("fix/sentry-1"); err != nil {
		t.Fatal(err)
	}
	paths, err := r.ApplyPatch(t.Context(), legitDiff, []string{"main.go"})
	if err != nil {
		t.Fatalf("legit patch rejected: %v", err)
	}
	sha, err := r.CommitPaths(t.Context(), paths, "fix(sentry): x", "FlowPilot", "bot@example.com")
	if err != nil || len(sha) < 40 {
		t.Fatalf("commit: %v %q", err, sha)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("repository hook was executed")
	}
	out, _ := r.git(t.Context(), "", "show", "--name-only", "--format=", "HEAD")
	if strings.Contains(out, "stray.txt") || !strings.Contains(out, "main_test.go") {
		t.Fatalf("unexpected commit contents: %q", out)
	}
}

func TestSecAttackPatchesLeaveRepoUntouched(t *testing.T) {
	needGit(t)
	attacks := map[string]string{
		"rename CI":      "diff --git a/.github/workflows/ci.yml b/main.go\nsimilarity index 100%\nrename from .github/workflows/ci.yml\nrename to main.go\n",
		"mode change":    "diff --git a/main.go b/main.go\nold mode 100644\nnew mode 100755\n",
		"symlink":        "diff --git a/tests/test_l.py b/tests/test_l.py\nnew file mode 120000\nindex 0000000..3333333\n--- /dev/null\n+++ b/tests/test_l.py\n@@ -0,0 +1 @@\n+/etc/passwd\n",
		"binary":         "diff --git a/tests/test_a.py b/tests/test_a.py\nnew file mode 100644\nindex 0000000..3333333\nGIT binary patch\nliteral 4\nLcmZQz00000\n",
		"git hook":       "diff --git a/.git/hooks/pre-commit b/.git/hooks/pre-commit\nnew file mode 100755\nindex 0000000..3333333\n--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+x\n",
		"unplanned file": strings.ReplaceAll(legitDiff, "main.go b/main.go", "other.go b/other.go"),
	}
	for name, d := range attacks {
		r := initRepo(t)
		if _, err := r.ApplyPatch(t.Context(), d, []string{"main.go"}); !errors.Is(err, ErrUntrustedChange) {
			t.Errorf("%s: want ErrUntrustedChange, got %v", name, err)
		}
		st, _ := r.git(t.Context(), "", "status", "--porcelain")
		if st != "" {
			t.Errorf("%s: repo modified: %q", name, st)
		}
	}
}

func TestSecNumstatParserAndDifferential(t *testing.T) {
	got := NumstatPaths("1\t1\tsrc/a.py\x002\t0\t\x00old.py\x00new.py\x00")
	for _, p := range []string{"src/a.py", "old.py", "new.py"} {
		if !got[p] {
			t.Fatalf("numstat parser missed %s: %v", p, got)
		}
	}
	if sameSet(map[string]bool{"a": true, "b": true}, []string{"a"}) {
		t.Fatal("differential not detected")
	}
}

func TestSecCommitVerificationRejectsExtraPaths(t *testing.T) {
	needGit(t)
	r := initRepo(t)
	_ = r.WriteFile("main.go", "package main\n// changed\n")
	_ = r.WriteFile("tests/test_x.py", "x\n")
	// Stage an extra path behind our back, then claim only main.go.
	_, _ = r.git(t.Context(), "", "add", "--", "tests/test_x.py")
	if _, err := r.CommitPaths(t.Context(), []string{"main.go"}, "m", "n", "e@example.com"); !errors.Is(err, ErrUntrustedChange) {
		t.Fatalf("extra staged path not detected: %v", err)
	}
	head, _ := r.git(t.Context(), "", "log", "--oneline")
	if strings.Count(strings.TrimSpace(head), "\n") != 0 {
		t.Fatalf("rejected commit was not rolled back: %q", head)
	}
}

func TestSecSymlinksAreNeverFollowed(t *testing.T) {
	r := initRepo(t)
	outside := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(outside, []byte("TOKEN"), 0o600)
	if err := os.Symlink(outside, filepath.Join(r.Dir, "link.py")); err != nil {
		t.Skip("symlinks unsupported")
	}
	if s, err := r.ReadFile("link.py", 100); err == nil {
		t.Fatalf("read through symlink: %q", s)
	}
	if err := r.WriteFile("link.py", "overwrite"); err == nil {
		t.Fatal("write through symlink")
	}
	if b, _ := os.ReadFile(outside); string(b) != "TOKEN" {
		t.Fatal("outside file modified")
	}
	for _, p := range []string{".github/ci.yml", "Makefile", ".env", "tests/.env", "Dockerfile", "a b.go"} {
		if err := r.WriteFile(p, "x"); err == nil {
			t.Errorf("protected write accepted: %s", p)
		}
	}
}
