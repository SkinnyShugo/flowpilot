package gitops

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func initRepo(t *testing.T) *Repo {
	t.Helper()
	dir := t.TempDir()
	r, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	wt, _ := r.Worktree()
	_, _ = wt.Add("main.go")
	if _, err := wt.Commit("initial", &git.CommitOptions{Author: &object.Signature{Name: "Dev", Email: "dev@example.com", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	return &Repo{Dir: dir, repo: r}
}

func TestBranchCommitBlame(t *testing.T) {
	r := initRepo(t)
	if err := r.CreateBranch("fix/sentry-123"); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteFile("main_test.go", "package main\n"); err != nil {
		t.Fatal(err)
	}
	h, err := r.CommitPaths(t.Context(), []string{"main_test.go"}, "fix(sentry): test", "FlowPilot", "bot@example.com")
	if err != nil || h == "" {
		t.Fatal(err)
	}
	stat, _ := r.DiffStat()
	if len(stat) != 1 {
		t.Fatalf("diffstat = %v", stat)
	}
	sc, err := r.Blame("main.go", 3)
	if err != nil || sc.Summary != "initial" || sc.Author != "Dev" {
		t.Fatalf("blame = %+v %v", sc, err)
	}
}

func TestSafePath(t *testing.T) {
	r := initRepo(t)
	for _, bad := range []string{"/etc/passwd", "../x", "a/../../x", ".git/config", ".github/workflows/ci.yml", ""} {
		if _, err := r.SafePath(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if _, err := r.SafePath("src/app.go"); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateBranch("bad..name"); err == nil {
		t.Fatal("invalid branch accepted")
	}
}

func TestPushRefusesProtected(t *testing.T) {
	r := initRepo(t)
	for _, b := range []string{"main", "staging", "production", "feature/x", "fix/../main"} {
		if err := r.Push(t.Context(), b, nil); err != ErrProtectedBranch {
			t.Fatalf("%s: err = %v", b, err)
		}
	}
}

func TestMergePolicy(t *testing.T) {
	p := MergePolicy{StagingBranch: "staging"}
	if err := p.CheckMergeTarget("staging"); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckMergeTarget("main"); err == nil {
		t.Fatal("main must be forbidden")
	}
	if err := (MergePolicy{StagingBranch: "main"}).CheckMergeTarget("main"); err == nil {
		t.Fatal("staging=main must be forbidden")
	}
}
