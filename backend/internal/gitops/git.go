// Package gitops wraps go-git (clone, branch, commit, push, blame) and the
// GitHub REST API (pull requests, checks, squash merge) for the autofix
// pipeline. Merging to staging is always done through a PR, never a push.
package gitops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/trust"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// ErrProtectedBranch is returned when pushing to a protected branch.
var ErrProtectedBranch = errors.New("refusing to push to a protected branch")

// DefaultProtected branches are never pushed to directly.
var DefaultProtected = []string{"main", "master", "production", "prod", "release", "staging", "develop"}

var branchRe = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)

// Repo is a local working copy.
type Repo struct {
	Dir  string
	repo *git.Repository
	auth *githttp.BasicAuth
}

func auth(token string) *githttp.BasicAuth {
	if token == "" {
		return nil
	}
	// GitHub accepts installation tokens and PATs as the password with any username.
	return &githttp.BasicAuth{Username: "x-access-token", Password: token}
}

// Clone clones url@branch into dir. History depth is kept so blame works.
func Clone(ctx context.Context, url, branch, dir, token string, depth int) (*Repo, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, errors.New("only https clone URLs are allowed")
	}
	if depth <= 0 {
		depth = 200
	}
	r, err := git.PlainCloneContext(ctx, dir, false, &git.CloneOptions{
		URL: url, Auth: auth(token), ReferenceName: plumbing.NewBranchReferenceName(branch),
		SingleBranch: true, Depth: depth, Tags: git.NoTags,
	})
	if err != nil {
		return nil, fmt.Errorf("clone: %w", err)
	}
	return &Repo{Dir: dir, repo: r, auth: auth(token)}, nil
}

// Open opens an existing working copy.
func Open(dir, token string) (*Repo, error) {
	r, err := git.PlainOpen(dir)
	if err != nil {
		return nil, err
	}
	return &Repo{Dir: dir, repo: r, auth: auth(token)}, nil
}

// CreateBranch creates and checks out a new branch from HEAD.
func (r *Repo) CreateBranch(name string) error {
	if !branchRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid branch name %q", name)
	}
	wt, err := r.repo.Worktree()
	if err != nil {
		return err
	}
	return wt.Checkout(&git.CheckoutOptions{Branch: plumbing.NewBranchReferenceName(name), Create: true})
}

// SafePath validates a repo-relative path and returns its absolute form.
// It blocks absolute paths, traversal, and writes into .git.
func (r *Repo) SafePath(rel string) (string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("invalid path %q", rel)
	}
	clean := path.Clean(rel)
	if clean != rel || strings.HasPrefix(clean, "../") || clean == ".." || clean == ".git" || strings.HasPrefix(clean, ".git/") || strings.HasPrefix(clean, ".github/workflows/") {
		return "", fmt.Errorf("path %q is not allowed", rel)
	}
	full := filepath.Join(r.Dir, filepath.FromSlash(clean))
	// Resolve symlinks of the parent so a committed symlink can't escape the repo.
	parent, err := filepath.EvalSymlinks(filepath.Dir(full))
	if err == nil {
		root, _ := filepath.EvalSymlinks(r.Dir)
		if parent != root && !strings.HasPrefix(parent, root+string(os.PathSeparator)) {
			return "", fmt.Errorf("path %q escapes the repository", rel)
		}
	}
	return full, nil
}

// ReadFile reads a repo-relative regular file (capped at max bytes). It never
// follows a symlink at the final component: a committed symlink pointing at
// /etc/passwd or a secrets mount must not be read and sent to a model.
func (r *Repo) ReadFile(rel string, max int64) (string, error) {
	full, err := r.SafePath(rel)
	if err != nil {
		return "", err
	}
	if fi, err := os.Lstat(full); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("path %q is not a regular file", rel)
	}
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- validated by SafePath + Lstat
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, max)
	n, _ := io.ReadFull(f, buf)
	return string(buf[:n]), nil
}

// WriteFile writes a repo-relative file proposed by an UNTRUSTED source.
// The path must pass trust.CheckPath (stricter than SafePath); existing
// symlinks or non-regular files are refused and the final component is opened
// with O_NOFOLLOW. Files are always written 0644 (no mode changes).
func (r *Repo) WriteFile(rel, content string) error {
	if err := trust.CheckPath(rel); err != nil {
		return fmt.Errorf("path %q: %w", rel, err)
	}
	full, err := r.SafePath(rel)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(full); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("path %q is not a regular file", rel)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return err
	}
	if _, err := r.SafePath(rel); err != nil { // re-check after MkdirAll
		return err
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644) // #nosec G302,G304 -- repo files must be 0644; path validated
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// DiffStat returns "path (+a/-d)" lines for HEAD vs its parent.
func (r *Repo) DiffStat() ([]string, error) {
	head, err := r.repo.Head()
	if err != nil {
		return nil, err
	}
	c, err := r.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, err
	}
	stats, err := c.Stats()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(stats))
	for _, s := range stats {
		out = append(out, fmt.Sprintf("%s (+%d/-%d)", s.Name, s.Addition, s.Deletion))
	}
	return out, nil
}

// Push pushes a branch to origin, refusing protected branches.
func (r *Repo) Push(ctx context.Context, branch string, protected []string) error {
	// Defence in depth with the GitHub App/ruleset: automation may only push
	// fix/* branches (autofix uses fix/sentry-<id>). Force push is never used.
	if !strings.HasPrefix(branch, "fix/") || !branchRe.MatchString(branch) || strings.Contains(branch, "..") {
		return ErrProtectedBranch
	}
	if len(protected) == 0 {
		protected = DefaultProtected
	}
	for _, p := range protected {
		if strings.EqualFold(branch, p) {
			return ErrProtectedBranch
		}
	}
	ref := config.RefSpec(fmt.Sprintf("refs/heads/%s:refs/heads/%s", branch, branch))
	err := r.repo.PushContext(ctx, &git.PushOptions{RemoteName: "origin", RefSpecs: []config.RefSpec{ref}, Auth: r.auth})
	if errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil
	}
	return err
}

// SuspectCommit is the last commit that touched a line.
type SuspectCommit struct {
	Path    string    `json:"path"`
	Line    int       `json:"line"`
	Hash    string    `json:"hash"`
	Author  string    `json:"author"`
	Date    time.Time `json:"date"`
	Summary string    `json:"summary"`
}

// Blame returns the commit that last changed path:line at HEAD.
func (r *Repo) Blame(rel string, line int) (*SuspectCommit, error) {
	head, err := r.repo.Head()
	if err != nil {
		return nil, err
	}
	c, err := r.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, err
	}
	res, err := git.Blame(c, rel)
	if err != nil {
		return nil, err
	}
	if line < 1 || line > len(res.Lines) {
		return nil, fmt.Errorf("line %d out of range", line)
	}
	l := res.Lines[line-1]
	sc := &SuspectCommit{Path: rel, Line: line, Hash: l.Hash.String(), Author: l.AuthorName, Date: l.Date}
	if cm, err := r.repo.CommitObject(l.Hash); err == nil {
		sc.Summary = strings.SplitN(cm.Message, "\n", 2)[0]
	}
	return sc, nil
}
