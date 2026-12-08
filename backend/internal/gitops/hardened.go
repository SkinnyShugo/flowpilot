package gitops

// Hardened git operations for applying and committing UNTRUSTED (model or
// worker authored) changes. Ported from the Sentry Autofix module's Python
// agent (providers.py _git/_numstat_paths/_verify_commit, hardened 2026-12-08)
// so that Go, which owns repositories and credentials in FlowPilot, is the
// single place that writes to a repo.
//
// Rules:
//   - trust.ValidateDiff / trust.ValidateEdits run first (path policy, scope);
//   - `git apply --numstat -z` must report exactly the same path set as our
//     parser (no parser differential), then `git apply --check`, then apply;
//   - only validated paths are staged (never `git add -A`);
//   - git runs with hooks disabled, no system/global config, HOME=/dev/null,
//     no credential prompts, protocol.allow=never and a minimal environment;
//   - after commit, `git diff-tree` must list exactly the validated paths with
//     regular-file modes, otherwise the commit is rolled back.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/trust"
)

// ErrUntrustedChange is returned when a change fails post-apply/commit checks.
var ErrUntrustedChange = errors.New("untrusted change rejected")

var gitEnvKeep = []string{"PATH", "LANG", "LC_ALL"}

func (r *Repo) git(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	full := append([]string{
		"-c", "core.hooksPath=" + os.DevNull, "-c", "protocol.allow=never", "-c", "core.fsmonitor=false",
		"-c", "core.symlinks=false", "-c", "commit.gpgsign=false", "-c", "credential.helper=",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) // #nosec G204 -- fixed binary, argument list (no shell); args are validated paths
	cmd.Dir = r.Dir
	env := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "HOME=" + os.DevNull, "GIT_ATTR_NOSYSTEM=1"}
	for _, k := range gitEnvKeep {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", fmt.Errorf("git %s failed: %v: %s", args[0], err, msg)
	}
	return out.String(), nil
}

// NumstatPaths parses `git apply --numstat -z` output into the set of paths.
func NumstatPaths(out string) map[string]bool {
	toks := strings.Split(out, "\x00")
	paths := map[string]bool{}
	for i := 0; i < len(toks) && toks[i] != ""; {
		parts := strings.SplitN(toks[i], "\t", 3)
		if len(parts) == 3 && parts[2] != "" {
			paths[parts[2]] = true
			i++
			continue
		}
		// rename form: "<a>\t<d>\t" NUL old NUL new
		for _, t := range toks[i+1 : min(i+3, len(toks))] {
			if t != "" {
				paths[t] = true
			}
		}
		i += 3
	}
	return paths
}

func sameSet(a map[string]bool, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, p := range b {
		if !a[p] {
			return false
		}
	}
	return true
}

// ApplyPatch validates and applies a unified diff. It returns the touched paths.
func (r *Repo) ApplyPatch(ctx context.Context, diff string, planFiles []string) ([]string, error) {
	paths, err := trust.ValidateDiff(diff, planFiles)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedChange, err)
	}
	numstat, err := r.git(ctx, diff, "apply", "--numstat", "-z", "-")
	if err != nil {
		return nil, err
	}
	if !sameSet(NumstatPaths(numstat), paths) {
		return nil, fmt.Errorf("%w: diff path set differs between validator and git", ErrUntrustedChange)
	}
	if _, err := r.git(ctx, diff, "apply", "--check", "-"); err != nil {
		return nil, err
	}
	if _, err := r.git(ctx, diff, "apply", "-"); err != nil {
		return nil, err
	}
	for _, p := range paths {
		if fi, err := os.Lstat(filepath.Join(r.Dir, filepath.FromSlash(p))); err == nil && !fi.Mode().IsRegular() {
			_, _ = r.git(ctx, "", "checkout", "--", ".")
			return nil, fmt.Errorf("%w: patch produced a non-regular file %s", ErrUntrustedChange, p)
		}
	}
	return paths, nil
}

// CommitPaths stages exactly the given (validated) paths, commits, and then
// re-verifies the commit with `git diff-tree`. On mismatch it rolls back.
func (r *Repo) CommitPaths(ctx context.Context, paths []string, msg, name, email string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("nothing to commit")
	}
	for _, p := range paths {
		if err := trust.CheckPath(p); err != nil {
			return "", fmt.Errorf("%w: %s: %v", ErrUntrustedChange, p, err)
		}
	}
	if _, err := r.git(ctx, "", append([]string{"add", "--"}, paths...)...); err != nil {
		return "", err
	}
	msg = strings.ReplaceAll(msg, "\x00", "")
	if _, err := r.git(ctx, "", "-c", "user.name="+name, "-c", "user.email="+email, "commit", "--no-verify", "-m", msg); err != nil {
		return "", err
	}
	if err := r.VerifyHeadCommit(ctx, paths); err != nil {
		_, _ = r.git(ctx, "", "reset", "--hard", "HEAD~1")
		return "", err
	}
	sha, err := r.git(ctx, "", "rev-parse", "HEAD")
	return strings.TrimSpace(sha), err
}

// VerifyHeadCommit checks that HEAD changes exactly `expected` with regular
// file modes (100644/100755, or 000000 for deletions).
func (r *Repo) VerifyHeadCommit(ctx context.Context, expected []string) error {
	raw, err := r.git(ctx, "", "diff-tree", "--no-commit-id", "-r", "--raw", "--no-renames", "-z", "HEAD")
	if err != nil {
		return err
	}
	toks := strings.Split(strings.TrimSuffix(raw, "\x00"), "\x00")
	got := map[string]bool{}
	for i := 0; i+1 < len(toks); i += 2 {
		parts := strings.Fields(strings.TrimPrefix(toks[i], ":"))
		if len(parts) < 5 || (parts[1] != "100644" && parts[1] != "100755" && parts[1] != "000000") ||
			(parts[0] != "000000" && parts[1] != "000000" && parts[0] != parts[1]) {
			return fmt.Errorf("%w: commit contains a non-regular file or mode change for %s", ErrUntrustedChange, toks[i+1])
		}
		got[toks[i+1]] = true
	}
	if !sameSet(got, expected) {
		g := make([]string, 0, len(got))
		for p := range got {
			g = append(g, p)
		}
		sort.Strings(g)
		return fmt.Errorf("%w: commit contents %v differ from the validated paths", ErrUntrustedChange, g)
	}
	return nil
}
