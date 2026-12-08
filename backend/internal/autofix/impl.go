package autofix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/aijobs"
	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/queue"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/trust"
)

// ---------------------------------------------------------------- VCS

// GitHubVCS implements VCS with the GitHub REST API.
type GitHubVCS struct{ GH *gitops.GitHub }

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$`)

// ValidRepo checks "owner/name".
func ValidRepo(r string) bool { return repoRe.MatchString(r) && !strings.Contains(r, "..") }

func (g GitHubVCS) Token(ctx context.Context) (string, error) { return g.GH.RepoToken(ctx) }
func (g GitHubVCS) CloneURL(repo string) string               { return "https://github.com/" + repo + ".git" }
func (g GitHubVCS) OpenPR(ctx context.Context, repo, head, base, title, body string) (*gitops.PullRequest, error) {
	return g.GH.CreatePR(ctx, repo, head, base, title, body)
}
func (g GitHubVCS) GetPR(ctx context.Context, repo string, n int) (*gitops.PullRequest, error) {
	return g.GH.GetPR(ctx, repo, n)
}
func (g GitHubVCS) Checks(ctx context.Context, repo, sha string) (gitops.CheckState, error) {
	return g.GH.Checks(ctx, repo, sha)
}
func (g GitHubVCS) SquashMerge(ctx context.Context, repo string, n int, sha, title string) error {
	return g.GH.SquashMerge(ctx, repo, n, sha, title)
}

// ---------------------------------------------------------- Workspace

// GitWorkspace clones into Root/<runID>/<branch-slug> using go-git.
type GitWorkspace struct {
	Root string
	VCS  VCS
}

func (w GitWorkspace) dir(runID, branch string) string {
	slug := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(branch, "_")
	return filepath.Join(w.Root, filepath.Base(runID), slug)
}

// Checkout returns a fresh clone of repo@branch for the run.
func (w GitWorkspace) Checkout(ctx context.Context, runID, repo, branch string) (*gitops.Repo, error) {
	if !ValidRepo(repo) {
		return nil, fmt.Errorf("invalid repo %q (want owner/name)", repo)
	}
	tok, err := w.VCS.Token(ctx)
	if err != nil {
		return nil, err
	}
	dir := w.dir(runID, branch)
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	return gitops.Clone(ctx, w.VCS.CloneURL(repo), branch, dir, tok, 200)
}

// Cleanup removes all checkouts of a run.
func (w GitWorkspace) Cleanup(runID string) error {
	return os.RemoveAll(filepath.Join(w.Root, filepath.Base(runID)))
}

// ----------------------------------------------------- StagingWatcher

// SentryStagingWatcher checks the latest event in an environment.
type SentryStagingWatcher struct{ Source IssueSource }

// Recurred reports whether the issue has an event in env newer than since.
func (s SentryStagingWatcher) Recurred(ctx context.Context, org, issueID, env string, since time.Time) (bool, error) {
	ev, err := s.Source.LatestEvent(ctx, org, issueID, env)
	var apiErr *sentry.APIError
	if errors.As(err, &apiErr) && apiErr.Status == 404 {
		return false, nil // no events in that environment
	}
	if err != nil {
		return false, err
	}
	return ev.DateCreated.After(since), nil
}

// -------------------------------------------------------- CodingAgent

// WorkerAgent implements CodingAgent by dispatching to the Python workers.
type WorkerAgent struct {
	D *aijobs.Dispatcher
	// AllowRemote permits non-local providers for Sentry data. Default
	// false: stack traces and code only go to local models (Ollama, LM
	// Studio, llama.cpp) unless an operator opts in after a data-processing
	// review (POPIA s72 / GDPR Chapter V cross-border transfer rules).
	AllowRemote bool
}

// LocalKinds are provider kinds that run on infrastructure you control.
var LocalKinds = map[string]bool{"local": true, "ollama": true}

func (w WorkerAgent) provider(ctx context.Context, sel string) (*queue.ProviderRef, error) {
	p, err := w.D.ResolveProvider(ctx, sel)
	if err != nil {
		return nil, err
	}
	if !w.AllowRemote && !LocalKinds[p.Kind] {
		return nil, fmt.Errorf("provider kind %q is remote; Sentry data may only go to local models unless FLOWPILOT_ALLOW_REMOTE_LLM_FOR_SENTRY=true", p.Kind)
	}
	return p, nil
}

const planSystem = `You are a senior engineer fixing a production error. The error report is redacted.
Reply ONLY with JSON: {"rootCause": str, "files": [str], "changeSummary": str, "risk": "low"|"med"|"high",
"regressionTest": str, "confidence": number 0..1}. Only list files from "allowedFiles". Prefer the smallest safe change.`

// Plan asks the model for a structured plan; files are scope-locked.
func (w WorkerAgent) Plan(ctx context.Context, runID, sel string, issueCtx map[string]any, files map[string]string) (*Plan, error) {
	prov, err := w.provider(ctx, sel)
	if err != nil {
		return nil, err
	}
	allowed := make([]string, 0, len(files))
	for f := range files {
		allowed = append(allowed, f)
	}
	user, _ := json.Marshal(map[string]any{"issue": issueCtx, "allowedFiles": allowed, "files": files})
	out, err := w.D.Do(ctx, queue.JobAIComplete, prov, runID, "plan", map[string]any{"system": planSystem, "prompt": string(user), "json_output": true, "temperature": 0.1, "redact": true})
	if err != nil {
		return nil, err
	}
	return ParsePlan(out, allowed)
}

// ParsePlan normalises a model's plan and intersects files with the allowed scope.
func ParsePlan(out map[string]any, allowed []string) (*Plan, error) {
	raw, ok := out["json"]
	if !ok {
		return nil, errors.New("model did not return a JSON plan")
	}
	b, _ := json.Marshal(raw)
	var p Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("invalid plan JSON: %w", err)
	}
	// Trust boundary: the model may narrow the scoped files, never widen them.
	files, err := trust.ValidatePlanFiles(p.Files, allowed)
	if err != nil {
		return nil, err
	}
	p.Files = files
	if err := errors.Join(trust.BoundedText("plan.rootCause", p.RootCause, trust.MaxRootCauseRunes),
		trust.BoundedText("plan.changeSummary", p.ChangeSummary, trust.MaxSummaryRunes),
		trust.BoundedText("plan.regressionTest", p.RegressionTest, trust.MaxTestIdeaRunes)); err != nil {
		return nil, err
	}
	switch strings.ToLower(p.Risk) {
	case "low", "med", "high":
		p.Risk = strings.ToLower(p.Risk)
	case "medium":
		p.Risk = "med"
	default:
		p.Risk = "high" // unknown risk is treated as high -> human gate
	}
	if !(p.Confidence >= 0 && p.Confidence <= 1) { // also catches NaN
		p.Confidence = 0 // low confidence -> human gate
	}
	return &p, nil
}

const fixSystem = `You implement a planned fix. Reply ONLY with JSON:
{"edits": [{"path": str, "content": str}], "summary": str}. Each edit is the COMPLETE new file content.
Only edit files listed in plan.files, plus test files. You MUST add or update a regression test.`

// IsTestPath reports whether a path looks like a test file (anchored rules from trust).
func IsTestPath(p string) bool { return trust.IsTestPath(p) }

// Implement asks the model for edits and enforces the scope lock.
func (w WorkerAgent) Implement(ctx context.Context, runID, sel string, plan *Plan, files map[string]string, feedback string) ([]FileEdit, string, error) {
	prov, err := w.provider(ctx, sel)
	if err != nil {
		return nil, "", err
	}
	user, _ := json.Marshal(map[string]any{"plan": plan, "files": files, "previousFailure": feedback})
	out, err := w.D.Do(ctx, queue.JobAICodeFix, prov, runID, "fix", map[string]any{"system": fixSystem, "prompt": string(user), "json_output": true, "temperature": 0.1, "redact": true, "plan_files": plan.Files})
	if err != nil {
		return nil, "", err
	}
	return ParseEdits(out, plan.Files)
}

// ParseEdits validates the worker's edits: scope lock + mandatory test.
func ParseEdits(out map[string]any, planFiles []string) ([]FileEdit, string, error) {
	raw, ok := out["json"]
	if !ok {
		return nil, "", errors.New("model did not return JSON edits")
	}
	b, _ := json.Marshal(raw)
	var r struct {
		Edits   []FileEdit `json:"edits"`
		Summary string     `json:"summary"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, "", fmt.Errorf("invalid edits JSON: %w", err)
	}
	if len(r.Edits) == 0 {
		return nil, "", errors.New("model proposed no edits")
	}
	if err := trust.BoundedText("summary", r.Summary, trust.MaxSummaryRunes); err != nil {
		return nil, "", err
	}
	// Scope/path/test rules are enforced by trust.ValidateEdits against the
	// base checkout in the fix stage (it needs to know which files exist).
	for _, e := range r.Edits {
		if err := trust.CheckPath(e.Path); err != nil {
			return nil, "", fmt.Errorf("unsafe edit path %q: %w", e.Path, err)
		}
	}
	return r.Edits, r.Summary, nil
}
