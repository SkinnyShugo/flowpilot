package autofix

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// MaxIssuesPerTick caps how many new runs one poll may start.
const MaxIssuesPerTick = 3

// Starter starts a workflow run with input (implemented by the API server).
type Starter func(ctx context.Context, workflowID string, input map[string]any) error

// Poller is the webhook fallback: it lists unresolved issues and starts runs
// for issues first seen after a persisted "since" cursor. Dedupe still
// happens in sentry.detect, so overlap with webhooks is harmless.
type Poller struct {
	Source     IssueSource
	Store      store.Store
	Start      Starter
	WorkflowID string
	Org        string
	Project    string
	Interval   time.Duration
	Log        *slog.Logger
}

func (p *Poller) cursorName() string {
	return "sentry-poll:" + p.Org + "/" + p.Project + ":" + p.WorkflowID
}

// Tick runs one poll and returns how many runs were started.
func (p *Poller) Tick(ctx context.Context) (int, error) {
	since := time.Time{}
	if v, _ := p.Store.GetCursor(ctx, p.cursorName()); v != "" {
		since, _ = time.Parse(time.RFC3339Nano, v)
	}
	issues, err := p.Source.ListProjectIssues(ctx, p.Org, p.Project, sentry.ListOptions{Query: "is:unresolved", Sort: "new", Limit: 25, MaxPages: 2})
	if err != nil {
		return 0, err
	}
	type cand struct {
		id   string
		seen time.Time
	}
	var cands []cand
	for _, is := range issues {
		seen := is.FirstSeen
		if is.Substatus == "regressed" && is.LastSeen.After(seen) {
			seen = is.LastSeen
		}
		if seen.After(since) {
			cands = append(cands, cand{is.ID, seen})
		}
	}
	// Oldest first, so the cursor can advance past exactly what was started
	// and deferred issues are picked up on the next tick.
	sort.Slice(cands, func(i, j int) bool { return cands[i].seen.Before(cands[j].seen) })
	started := 0
	for _, c := range cands {
		if started >= MaxIssuesPerTick {
			break
		}
		if err := p.Start(ctx, p.WorkflowID, map[string]any{"issueId": c.id}); err != nil {
			p.Log.Warn("poller: start run failed", "issue", c.id, "err", err)
			break // retry from here next tick
		}
		started++
		_ = p.Store.SetCursor(ctx, p.cursorName(), c.seen.Format(time.RFC3339Nano))
	}
	return started, nil
}

// Run polls until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.Interval)
	defer t.Stop()
	for {
		if n, err := p.Tick(ctx); err != nil {
			p.Log.Warn("sentry poll failed", "err", err)
		} else if n > 0 {
			p.Log.Info("sentry poll started runs", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
