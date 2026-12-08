// Package autofix implements the Sentry Autofix pipeline as pluggable
// engine stages ("sentry.detect" … "sentry.notify").
//
// The role interfaces below are adopted from the Sentry Autofix Pipeline
// module (IssueSource, CodingAgent, VCS, TestRunner, Notifier) plus the
// pieces it left to the platform (Workspace, StagingWatcher). Each has a
// concrete implementation in this repo; swap any of them without touching
// the stages.
package autofix

import (
	"context"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sandbox"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
)

// IssueSource reads issues and events (implemented by *sentry.Client).
type IssueSource interface {
	ListProjectIssues(ctx context.Context, org, project string, o sentry.ListOptions) ([]sentry.Issue, error)
	GetIssue(ctx context.Context, org, issueID string) (*sentry.Issue, error)
	LatestEvent(ctx context.Context, org, issueID string, environment ...string) (*sentry.Event, error)
}

// Plan is the structured output of the plan stage.
type Plan struct {
	RootCause      string   `json:"rootCause"`
	Files          []string `json:"files"`
	ChangeSummary  string   `json:"changeSummary"`
	Risk           string   `json:"risk"` // low | med | high
	RegressionTest string   `json:"regressionTest"`
	Confidence     float64  `json:"confidence"`
}

// FileEdit is a full-file replacement proposed by the coding agent.
type FileEdit struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// CodingAgent plans and implements fixes (implemented by WorkerAgent, which
// dispatches to the Python workers' provider plugins).
type CodingAgent interface {
	Plan(ctx context.Context, runID string, providerSel string, issueCtx map[string]any, files map[string]string) (*Plan, error)
	Implement(ctx context.Context, runID string, providerSel string, plan *Plan, files map[string]string, feedback string) ([]FileEdit, string, error)
}

// VCS opens PRs, reads CI and merges (implemented by GitHubVCS).
type VCS interface {
	Token(ctx context.Context) (string, error)
	CloneURL(repo string) string
	OpenPR(ctx context.Context, repo, head, base, title, body string) (*gitops.PullRequest, error)
	GetPR(ctx context.Context, repo string, number int) (*gitops.PullRequest, error)
	Checks(ctx context.Context, repo, sha string) (gitops.CheckState, error)
	SquashMerge(ctx context.Context, repo string, number int, sha, title string) error
}

// TestRunner runs a repository's test commands (implemented by sandbox.Runner).
type TestRunner interface {
	Run(ctx context.Context, dir string, cmds []string) ([]sandbox.Result, bool, error)
}

// Workspace prepares a clean checkout per run (implemented by GitWorkspace).
type Workspace interface {
	Checkout(ctx context.Context, runID, repo, branch string) (*gitops.Repo, error)
	Cleanup(runID string) error
}

// StagingWatcher reports whether an issue recurred in staging after a time.
type StagingWatcher interface {
	Recurred(ctx context.Context, org, issueID, environment string, since time.Time) (bool, error)
}

// Notifier is re-exported for clarity.
type Notifier = notify.Notifier
