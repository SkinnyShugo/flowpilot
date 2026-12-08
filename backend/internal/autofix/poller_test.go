package autofix

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

type fakeSource struct{ issues []sentry.Issue }

func (f fakeSource) ListProjectIssues(context.Context, string, string, sentry.ListOptions) ([]sentry.Issue, error) {
	return f.issues, nil
}
func (f fakeSource) GetIssue(context.Context, string, string) (*sentry.Issue, error) { return nil, nil }
func (f fakeSource) LatestEvent(context.Context, string, string, ...string) (*sentry.Event, error) {
	return nil, nil
}

func TestPollerCapsAndCursor(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var issues []sentry.Issue
	for i := 5; i >= 1; i-- { // newest first, like Sentry sort=new
		issues = append(issues, sentry.Issue{ID: string(rune('0' + i)), FirstSeen: base.Add(time.Duration(i) * time.Hour)})
	}
	var started []string
	p := &Poller{Source: fakeSource{issues}, Store: store.NewMemory(), WorkflowID: "wf", Org: "o", Project: "p",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Start: func(_ context.Context, _ string, in map[string]any) error {
			started = append(started, in["issueId"].(string))
			return nil
		}}
	n, _ := p.Tick(context.Background())
	if n != 3 || started[0] != "1" || started[2] != "3" {
		t.Fatalf("tick1 n=%d started=%v", n, started)
	}
	n, _ = p.Tick(context.Background())
	if n != 2 || started[3] != "4" || started[4] != "5" {
		t.Fatalf("tick2 n=%d started=%v", n, started)
	}
	if n, _ = p.Tick(context.Background()); n != 0 {
		t.Fatalf("tick3 should start nothing, got %d", n)
	}
}
