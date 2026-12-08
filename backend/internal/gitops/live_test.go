package gitops

// Live GitHub suite. Skipped unless FLOWPILOT_LIVE_GITHUB_REPO is set.
// Use a DEDICATED, throwaway test repository: the test pushes a fix/live-*
// branch, opens a PR, reads it and its checks, then closes the PR and deletes
// the branch. It never merges and never touches the default branch.
//
//   FLOWPILOT_LIVE_GITHUB_REPO=owner/flowpilot-live-test
//   FLOWPILOT_LIVE_GITHUB_BASE=main                    (optional)
//   Preferred: a GitHub App installed on that repo only
//     FLOWPILOT_LIVE_GITHUB_APP_ID, FLOWPILOT_LIVE_GITHUB_INSTALLATION_ID,
//     FLOWPILOT_LIVE_GITHUB_PRIVATE_KEY_FILE
//   Or: a fine-grained PAT limited to that repo, in a file
//     FLOWPILOT_LIVE_GITHUB_TOKEN_FILE
//   Permissions: Contents RW, Pull requests RW, Metadata R, Checks R (Commit statuses R).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func liveGitHub(t *testing.T) (*GitHub, string, string) {
	t.Helper()
	repo := os.Getenv("FLOWPILOT_LIVE_GITHUB_REPO")
	if repo == "" {
		t.Skip("FLOWPILOT_LIVE_GITHUB_REPO not set")
	}
	if strings.Count(repo, "/") != 1 {
		t.Fatal("FLOWPILOT_LIVE_GITHUB_REPO must be owner/repo")
	}
	base := os.Getenv("FLOWPILOT_LIVE_GITHUB_BASE")
	if base == "" {
		base = "main"
	}
	var ts TokenSource
	if id := os.Getenv("FLOWPILOT_LIVE_GITHUB_APP_ID"); id != "" {
		pem, err := os.ReadFile(os.Getenv("FLOWPILOT_LIVE_GITHUB_PRIVATE_KEY_FILE"))
		if err != nil {
			t.Fatal("read app private key file") // path only; never the content
		}
		ts = &GitHubApp{AppID: id, InstallationID: os.Getenv("FLOWPILOT_LIVE_GITHUB_INSTALLATION_ID"), PrivateKeyPEM: pem}
	} else if f := os.Getenv("FLOWPILOT_LIVE_GITHUB_TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal("read token file")
		}
		ts = StaticToken(strings.TrimSpace(string(b)))
	} else {
		t.Skip("no GitHub App or token file configured")
	}
	return NewGitHub(os.Getenv("FLOWPILOT_LIVE_GITHUB_API"), ts), repo, base
}

func TestLiveGitHubBranchAndPR(t *testing.T) {
	g, repo, base := liveGitHub(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	tok, err := g.RepoToken(ctx)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	r, err := Clone(ctx, "https://github.com/"+repo+".git", base, t.TempDir(), tok, 1)
	if err != nil {
		t.Fatalf("clone: %v", err)
	}
	rb := make([]byte, 4)
	_, _ = rand.Read(rb)
	branch := "fix/live-" + hex.EncodeToString(rb)
	if err := r.CreateBranch(branch); err != nil {
		t.Fatal(err)
	}
	path := "flowpilot-live/" + hex.EncodeToString(rb) + ".md"
	if err := r.WriteFile(path, "FlowPilot live test "+time.Now().UTC().Format(time.RFC3339)+"\n"); err != nil {
		t.Fatal(err)
	}
	sha, err := r.CommitPaths(ctx, []string{path}, "test: FlowPilot live suite (safe to delete)", "FlowPilot live test", "flowpilot-live@example.com")
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := r.Push(ctx, "main", nil); err != ErrProtectedBranch {
		t.Fatalf("push to main must be refused locally, got %v", err)
	}
	if err := r.Push(ctx, branch, nil); err != nil {
		t.Fatalf("push: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := g.call(c, "DELETE", fmt.Sprintf("/repos/%s/git/refs/heads/%s", repo, branch), nil, nil); err != nil {
			t.Logf("cleanup branch %s: %v", branch, err)
		}
	})
	pr, err := g.CreatePR(ctx, repo, branch, base, "FlowPilot live test (auto-closed)", "Opened and closed by the gated live suite. Safe to ignore.")
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := g.call(c, "PATCH", fmt.Sprintf("/repos/%s/pulls/%d", repo, pr.Number), map[string]string{"state": "closed"}, nil); err != nil {
			t.Logf("cleanup PR #%d: %v", pr.Number, err)
		}
	})
	got, err := g.GetPR(ctx, repo, pr.Number)
	if err != nil || got.Head.SHA != sha || got.Base.Ref != base || got.Merged {
		t.Fatalf("get PR: %+v %v (want head %s)", got, err, sha)
	}
	if _, err := g.Checks(ctx, repo, sha); err != nil {
		t.Fatalf("checks: %v", err)
	}
	if _, err := g.PRFacts(ctx, repo, pr.Number); err != nil {
		t.Fatalf("PR facts: %v", err)
	}
}
