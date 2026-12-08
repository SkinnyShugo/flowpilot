package autofix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/engine"
	"github.com/SkinnyShugo/flowpilot/backend/internal/gitops"
	"github.com/SkinnyShugo/flowpilot/backend/internal/notify"
	"github.com/SkinnyShugo/flowpilot/backend/internal/sentry"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
	"github.com/SkinnyShugo/flowpilot/backend/internal/trust"
)

// Deps are the role implementations used by the stages. Any nil role makes
// the stages that need it fail with a clear "not configured" error.
type Deps struct {
	Store    store.Store
	Issues   IssueSource
	Agent    CodingAgent
	VCS      VCS
	Tests    TestRunner
	Work     Workspace
	Watcher  StagingWatcher
	Notifier Notifier
	Policies map[string]gitops.MergePolicy // per repo "owner/name"
	// MaxFileBytes caps each source file sent to the model.
	MaxFileBytes int64
	// PollInterval for CI and staging watch loops.
	PollInterval time.Duration
	// SentryBaseURL is used to build human links in PR bodies.
	SentryBaseURL string
}

// Input is the per-run configuration (nothing here is a secret).
type Input struct {
	SentryOrg      string
	SentryProject  string
	IssueID        string
	Repo           string
	BaseBranch     string // branch the fix is based on and PR'd into (staging)
	PathPrefixes   []string
	ProviderID     string
	MinConfidence  float64
	WatchMinutes   int
	MinEvents      int
	IgnoreTitles   []string
	IgnoreLevels   []string
	StagingEnvName string
}

func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	if ss, ok := v.([]string); ok {
		return ss
	}
	return out
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string, def float64) float64 {
	switch v := m[k].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	}
	return def
}

// ParseInput reads and validates run input.
func ParseInput(in map[string]any) (*Input, error) {
	i := &Input{
		SentryOrg: str(in, "sentryOrg"), SentryProject: str(in, "sentryProject"), IssueID: str(in, "issueId"),
		Repo: str(in, "repo"), BaseBranch: str(in, "baseBranch"),
		PathPrefixes: strs(in["pathPrefixes"]), ProviderID: str(in, "providerId"),
		MinConfidence: num(in, "minConfidence", 0.7), WatchMinutes: int(num(in, "watchMinutes", 10)),
		MinEvents: int(num(in, "minEvents", 1)), IgnoreTitles: strs(in["ignoreTitles"]), IgnoreLevels: strs(in["ignoreLevels"]),
		StagingEnvName: str(in, "stagingEnvironment"),
	}
	if i.BaseBranch == "" {
		i.BaseBranch = "staging"
	}
	if i.StagingEnvName == "" {
		i.StagingEnvName = "staging"
	}
	var missing []string
	for k, v := range map[string]string{"sentryOrg": i.SentryOrg, "sentryProject": i.SentryProject, "repo": i.Repo} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("missing run input: %s", strings.Join(missing, ", "))
	}
	if !ValidRepo(i.Repo) {
		return nil, fmt.Errorf("repo must be owner/name, got %q", i.Repo)
	}
	if i.IssueID != "" && !regexp.MustCompile(`^[0-9]{1,20}$`).MatchString(i.IssueID) {
		return nil, errors.New("issueId must be numeric")
	}
	if i.WatchMinutes > 60 {
		i.WatchMinutes = 60
	}
	return i, nil
}

func (d *Deps) policy(repo string) gitops.MergePolicy {
	p := d.Policies[repo] // zero value = require approval
	if p.StagingBranch == "" {
		p.StagingBranch = "staging"
	}
	return p
}

// testCommands returns the operator-configured commands for a repo. Run input
// and model output can never supply commands (sandbox rule).
func (d *Deps) testCommands(repo string) []string { return d.Policies[repo].TestCommands }

func need(name string, ok bool) error {
	if !ok {
		return fmt.Errorf("%s is not configured", name)
	}
	return nil
}

// BranchName is deterministic per issue: fix/sentry-<issue-id>.
func BranchName(issueID string) string { return "fix/sentry-" + issueID }

// PRTitle: fix(sentry): <short title> [SENTRY-<shortId>]
func PRTitle(title, shortID string) string {
	t := strings.Join(strings.Fields(title), " ")
	if len(t) > 60 {
		t = t[:57] + "..."
	}
	return fmt.Sprintf("fix(sentry): %s [SENTRY-%s]", t, shortID)
}

// Register installs every Sentry stage on the registry.
func Register(r *engine.Registry, d *Deps) {
	r.Register("sentry.detect", engine.HandlerFunc(d.detect))
	r.Register("sentry.hunt", engine.HandlerFunc(d.hunt))
	r.Register("sentry.scope", engine.HandlerFunc(d.scope))
	r.Register("sentry.plan", engine.HandlerFunc(d.plan))
	r.Register("sentry.validate_plan", engine.HandlerFunc(d.validatePlan))
	r.Register("sentry.fix", engine.HandlerFunc(d.fix))
	r.Register("sentry.diff_guard", engine.HandlerFunc(d.diffGuard))
	r.Register("sentry.test", engine.HandlerFunc(d.test))
	r.Register("sentry.pr", engine.HandlerFunc(d.pr))
	r.Register("sentry.staging_merge", engine.HandlerFunc(d.stagingMerge))
	r.Register("sentry.retest", engine.HandlerFunc(d.retest))
	r.Register("sentry.notify", engine.HandlerFunc(d.notify))
}

// ---- 1. detect: pick one issue (webhook-provided or polled) and claim it.
func (d *Deps) detect(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	if err := need("Sentry (SENTRY_AUTH_TOKEN)", d.Issues != nil); err != nil {
		return engine.Result{}, err
	}
	issueID := in.IssueID
	if issueID == "" {
		list, err := d.Issues.ListProjectIssues(ctx, in.SentryOrg, in.SentryProject, sentry.ListOptions{Query: "is:unresolved", Sort: "new", Limit: 25, MaxPages: 1})
		if err != nil {
			return engine.Result{}, err
		}
		if len(list) == 0 {
			return engine.Result{Halt: true, HaltReason: "no unresolved issues"}, nil
		}
		issueID = list[0].ID
	}
	ev, err := d.Issues.LatestEvent(ctx, in.SentryOrg, issueID)
	if err != nil {
		return engine.Result{}, err
	}
	key := "run:sentry:" + sentry.DedupeKey(issueID, ev.Fingerprints, ev.Title)
	fresh, err := d.Store.ClaimIssue(ctx, key, sc.Run.ID)
	if err != nil {
		return engine.Result{}, err
	}
	if !fresh {
		sc.Log("info", "issue already handled; skipping", map[string]any{"issueId": issueID})
		return engine.Result{Output: map[string]any{"issueId": issueID, "duplicate": true}, Halt: true, HaltReason: "duplicate issue"}, nil
	}
	return engine.Result{Output: map[string]any{"issueId": issueID, "eventId": ev.EventID, "dedupeKey": key}}, nil
}

func issueIDFrom(sc *engine.StepContext) string {
	if v, ok := engine.Resolve(sc.Inputs, "detect.issueId"); ok {
		return fmt.Sprint(v)
	}
	return fmt.Sprint(sc.Run.Input["issueId"])
}

// ---- 2. hunt: gather redacted context.
func (d *Deps) hunt(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	id := issueIDFrom(sc)
	is, err := d.Issues.GetIssue(ctx, in.SentryOrg, id)
	if err != nil {
		return engine.Result{}, err
	}
	ev, err := d.Issues.LatestEvent(ctx, in.SentryOrg, id)
	if err != nil {
		return engine.Result{}, err
	}
	exs := ev.Exceptions()
	var frames []sentry.Frame
	var exType, exValue string
	if len(exs) > 0 {
		// Sentry orders chained exceptions oldest-first; the last value is
		// the one that was raised. Frames are caller->callee (last raised).
		last := exs[len(exs)-1]
		exType, exValue, frames = last.Type, sentry.RedactString(last.Value), sentry.RedactFrames(last.Frames)
	}
	tags := map[string]any{}
	for _, t := range ev.Tags {
		if t.Key == "user" || strings.HasPrefix(t.Key, "user.") || t.Key == "client_ip" {
			continue // PII: never forwarded
		}
		tags[t.Key] = sentry.RedactString(t.Value)
	}
	release := ""
	if ev.Release != nil {
		release = ev.Release.Version
	}
	out := map[string]any{
		"issueId": is.ID, "shortId": is.ShortID, "title": sentry.RedactString(is.Title), "permalink": is.Permalink,
		"level": is.Level, "substatus": is.Substatus, "events": sentry.Atoi(is.Count), "users": is.UserCount,
		"exceptionType": exType, "exceptionValue": exValue, "frames": frames,
		"breadcrumbs": sentry.RedactBreadcrumbs(ev.Breadcrumbs(30)), "tags": tags, "release": release,
		"environment": ev.Tag("environment"), "platform": ev.Platform,
	}
	sc.Log("info", "issue context collected (redacted)", map[string]any{"shortId": is.ShortID, "frames": len(frames)})
	return engine.Result{Output: out}, nil
}

// ---- 3. scope: noise filter, frame mapping, suspect commits, impact.
func (d *Deps) scope(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	h := sc.Inputs["hunt"]
	if h == nil {
		return engine.Result{}, errors.New("scope needs hunt output")
	}
	level, title := str(h, "level"), str(h, "title")
	skip := func(reason string) (engine.Result, error) {
		return engine.Result{Output: map[string]any{"autoFixable": false, "skipReason": reason}}, nil
	}
	for _, l := range in.IgnoreLevels {
		if strings.EqualFold(l, level) {
			return skip("level " + l + " ignored")
		}
	}
	for _, t := range in.IgnoreTitles {
		if t != "" && strings.Contains(strings.ToLower(title+" "+str(h, "exceptionValue")), strings.ToLower(t)) {
			return skip("matches noise rule: " + t)
		}
	}
	if int(num(h, "events", 0)) < in.MinEvents {
		return skip("below minimum event count")
	}
	if err := need("workspace/VCS (GitHub credentials)", d.Work != nil); err != nil {
		return engine.Result{}, err
	}
	repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
	if err != nil {
		return engine.Result{}, err
	}
	frames, _ := h["frames"].([]sentry.Frame)
	if frames == nil { // after a DB round-trip frames are []any
		frames = decodeFrames(h["frames"])
	}
	mapped := sentry.MapFrames(frames, repo.Dir, in.PathPrefixes)
	var files []string
	var suspects []*gitops.SuspectCommit
	seen := map[string]bool{}
	for i := len(mapped) - 1; i >= 0; i-- { // innermost (raising) frame first
		m := mapped[i]
		if m.Skipped || seen[m.RepoPath] {
			continue
		}
		seen[m.RepoPath] = true
		files = append(files, m.RepoPath)
		if s, err := repo.Blame(m.RepoPath, m.LineNo); err == nil {
			suspects = append(suspects, s)
		}
		if len(files) >= 5 {
			break
		}
	}
	impact := sentry.ImpactScore(sentry.ImpactInput{Users: int(num(h, "users", 0)), Events: int(num(h, "events", 0)),
		Level: level, Regression: str(h, "substatus") == "regressed", Environment: str(h, "environment")})
	out := map[string]any{"autoFixable": len(files) > 0, "files": files, "frames": mapped, "suspectCommits": suspects, "impact": impact}
	if len(files) == 0 {
		out["skipReason"] = "no in-app frame maps to a repository file (third-party or unmapped)"
	}
	sc.Log("info", "scope computed", map[string]any{"files": files, "impact": impact})
	return engine.Result{Output: out}, nil
}

func decodeFrames(v any) []sentry.Frame {
	arr, _ := v.([]any)
	out := make([]sentry.Frame, 0, len(arr))
	for _, x := range arr {
		m, _ := x.(map[string]any)
		if m == nil {
			continue
		}
		out = append(out, sentry.Frame{Filename: str(m, "filename"), AbsPath: str(m, "absPath"), Module: str(m, "module"),
			Function: str(m, "function"), LineNo: int(num(m, "lineNo", 0)), InApp: m["inApp"] == true})
	}
	return out
}

func (d *Deps) readFiles(ctx context.Context, sc *engine.StepContext, in *Input, files []string) (*gitops.Repo, map[string]string, error) {
	repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
	if err != nil {
		return nil, nil, err
	}
	max := d.MaxFileBytes
	if max == 0 {
		max = 64 << 10
	}
	contents := map[string]string{}
	for _, f := range files {
		if c, err := repo.ReadFile(f, max); err == nil {
			contents[f] = sentry.RedactString(c) // secrets committed in source never reach a model
		}
	}
	return repo, contents, nil
}

// ---- 4. plan: structured plan; high risk or low confidence -> human gate.
func (d *Deps) plan(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	if err := need("coding agent", d.Agent != nil); err != nil {
		return engine.Result{}, err
	}
	files := strs(sc.Inputs["scope"]["files"])
	_, contents, err := d.readFiles(ctx, sc, in, files)
	if err != nil {
		return engine.Result{}, err
	}
	p, err := d.Agent.Plan(ctx, sc.Run.ID, in.ProviderID, sc.Inputs["hunt"], contents)
	if err != nil {
		return engine.Result{}, err
	}
	out := map[string]any{"plan": p, "risk": p.Risk, "confidence": p.Confidence}
	if p.Risk == "high" || p.Confidence < in.MinConfidence {
		sc.Log("warn", "plan needs human review", map[string]any{"risk": p.Risk, "confidence": p.Confidence})
		return engine.Result{Output: out, Gate: &engine.Gate{
			Title:   "Review autofix plan: " + str(sc.Inputs["hunt"], "shortId"),
			Summary: fmt.Sprintf("Risk %s, confidence %.2f (threshold %.2f). Root cause: %s", p.Risk, p.Confidence, in.MinConfidence, p.RootCause),
			Context: map[string]any{"plan": p, "kind": "plan_review"},
		}}, nil
	}
	return engine.Result{Output: out}, nil
}

// planFrom returns the plan that passed Validate Plan upstream. A plan that
// did not pass the sanitizer is never used (typed trust, not node ids).
func planFrom(sc *engine.StepContext) (*Plan, error) {
	out, ok := sc.AncestorFromUses(engine.UsesValidatePlan)
	if !ok || out["validated"] != true {
		return nil, errors.New("plan has not passed Validate Plan")
	}
	return planValue(out["plan"])
}

func planValue(raw any) (*Plan, error) {
	if p, ok := raw.(*Plan); ok {
		return p, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("no plan available")
	}
	return ParsePlan(map[string]any{"json": m}, strs(m["files"]))
}

// ---- 4b. validate_plan: trust boundary between model text and a usable plan.
// Re-parses the plan against the files the scope stage selected.
func (d *Deps) validatePlan(_ context.Context, sc *engine.StepContext) (engine.Result, error) {
	planOut, ok := sc.FromUses(engine.UsesPlan)
	if !ok {
		return engine.Result{}, errors.New("validate_plan needs a plan node as its input")
	}
	scope, ok := sc.AncestorFromUses("sentry.scope")
	if !ok {
		return engine.Result{}, errors.New("validate_plan needs a scope stage upstream")
	}
	raw := planOut["plan"]
	if p, ok := raw.(*Plan); ok {
		b, _ := json.Marshal(p)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		raw = m
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return engine.Result{}, errors.New("plan output is not an object")
	}
	p, err := ParsePlan(map[string]any{"json": m}, strs(scope["files"]))
	if err != nil {
		return engine.Result{}, fmt.Errorf("plan rejected: %w", err)
	}
	return engine.Result{Output: map[string]any{"plan": p, "validated": true, "files": p.Files}}, nil
}

// ---- 5b. diff_guard: re-validate the model's edits against a clean checkout.
func (d *Deps) diffGuard(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	fixOut, ok := sc.FromUses(engine.UsesFix)
	if !ok {
		return engine.Result{}, errors.New("diff_guard needs a fix node as its input")
	}
	p, err := planFrom(sc)
	if err != nil {
		return engine.Result{}, err
	}
	edits := editsFrom(fixOut["edits"])
	repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
	if err != nil {
		return engine.Result{}, err
	}
	if err := validateEdits(repo, edits, p.Files); err != nil {
		return engine.Result{}, fmt.Errorf("diff guard: %w", err)
	}
	return engine.Result{Output: map[string]any{"edits": edits, "guarded": true}}, nil
}

// ---- 5. fix: AI edits (untrusted) -> validated, scope-locked, test required.
func (d *Deps) fix(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	p, err := planFrom(sc)
	if err != nil {
		return engine.Result{}, err
	}
	repo, contents, err := d.readFiles(ctx, sc, in, p.Files)
	if err != nil {
		return engine.Result{}, err
	}
	edits, summary, err := d.Agent.Implement(ctx, sc.Run.ID, in.ProviderID, p, contents, "")
	if err != nil {
		return engine.Result{}, err
	}
	if err := validateEdits(repo, edits, p.Files); err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Output: map[string]any{"edits": edits, "summary": summary}}, nil
}

func editsFrom(v any) []FileEdit {
	if e, ok := v.([]FileEdit); ok {
		return e
	}
	arr, _ := v.([]any)
	out := []FileEdit{}
	for _, x := range arr {
		m, _ := x.(map[string]any)
		out = append(out, FileEdit{Path: str(m, "path"), Content: str(m, "content")})
	}
	return out
}

// validateEdits runs the trust boundary against a clean base checkout.
func validateEdits(repo *gitops.Repo, edits []FileEdit, planFiles []string) error {
	te := make([]trust.Edit, len(edits))
	for i, e := range edits {
		te[i] = trust.Edit{Path: e.Path, Content: e.Content}
	}
	return trust.ValidateEdits(te, planFiles, func(p string) bool {
		full, err := repo.SafePath(p)
		if err != nil {
			return false
		}
		fi, err := os.Lstat(full)
		return err == nil && fi.Mode().IsRegular()
	})
}

// apply re-validates (every use crosses the trust boundary again: step
// outputs are persisted and could be tampered with) and writes the edits.
func apply(repo *gitops.Repo, edits []FileEdit, planFiles []string) ([]string, error) {
	if err := validateEdits(repo, edits, planFiles); err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(edits))
	for _, e := range edits {
		if err := repo.WriteFile(e.Path, e.Content); err != nil {
			return nil, err
		}
		paths = append(paths, e.Path)
	}
	return paths, nil
}

// ---- 6. test: run configured commands; one retry with logs fed back.
func (d *Deps) test(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	if err := need("test runner", d.Tests != nil); err != nil {
		return engine.Result{}, err
	}
	if len(d.testCommands(in.Repo)) == 0 {
		return engine.Result{}, fmt.Errorf("no test commands configured for %s in FLOWPILOT_REPO_POLICIES (operator config only)", in.Repo)
	}
	guarded, ok := sc.FromUses(engine.UsesDiffGuard)
	if !ok || guarded["guarded"] != true {
		return engine.Result{}, errors.New("tests only run on edits that passed Diff Guard")
	}
	edits := editsFrom(guarded["edits"])
	for attempt := 1; attempt <= 2; attempt++ {
		repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
		if err != nil {
			return engine.Result{}, err
		}
		p, err := planFrom(sc)
		if err != nil {
			return engine.Result{}, err
		}
		if _, err := apply(repo, edits, p.Files); err != nil {
			return engine.Result{}, err
		}
		results, ok, err := d.Tests.Run(ctx, repo.Dir, d.testCommands(in.Repo))
		if err != nil {
			return engine.Result{}, err
		}
		if ok {
			return engine.Result{Output: map[string]any{"passed": true, "attempts": attempt, "results": results, "edits": edits}}, nil
		}
		if attempt == 2 {
			_ = d.Notifier.Notify(ctx, notify.Message{Title: "Autofix tests failed twice: " + str(sc.Inputs["hunt"], "shortId"),
				Body: "The pipeline stopped. Review run " + sc.Run.ID + " in FlowPilot."})
			return engine.Result{}, errors.New("tests failed after one retry")
		}
		// Feed redacted, truncated failure output back to the agent once.
		last := results[len(results)-1]
		feedback := sentry.RedactString(last.Command + "\n" + last.Output)
		sc.Log("warn", "tests failed; retrying fix with logs", map[string]any{"command": last.Command, "exit": last.ExitCode})
		p, err = planFrom(sc)
		if err != nil {
			return engine.Result{}, err
		}
		_, contents, err := d.readFiles(ctx, sc, in, p.Files)
		if err != nil {
			return engine.Result{}, err
		}
		edits, _, err = d.Agent.Implement(ctx, sc.Run.ID, in.ProviderID, p, contents, feedback)
		if err != nil {
			return engine.Result{}, err
		}
		// attempt is bounded to 2 (one retry): no unbounded fix loops.
	}
	return engine.Result{}, errors.New("unreachable")
}

// ---- 7. pr: branch fix/sentry-<id>, commit, push, PR into staging.
func (d *Deps) pr(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	// Explicit pass edge: the PR is opened only from a succeeded test node
	// that reports passed=true (never from a skipped or failed test).
	tested, ok := sc.FromUses(engine.UsesTest)
	if !ok || tested["passed"] != true {
		return engine.Result{}, errors.New("refusing to open a PR: tests did not pass")
	}
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	pol := d.policy(in.Repo)
	if err := pol.CheckMergeTarget(in.BaseBranch); err != nil {
		return engine.Result{}, err
	}
	h := sc.Inputs["hunt"]
	id, shortID := str(h, "issueId"), str(h, "shortId")
	branch, err := trust.SafeBranch(id)
	if err != nil {
		return engine.Result{}, err
	}
	repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
	if err != nil {
		return engine.Result{}, err
	}
	if err := repo.CreateBranch(branch); err != nil {
		return engine.Result{}, err
	}
	p, err := planFrom(sc)
	if err != nil {
		return engine.Result{}, err
	}
	paths, err := apply(repo, editsFrom(tested["edits"]), p.Files)
	if err != nil {
		return engine.Result{}, err
	}
	title := PRTitle(str(h, "title"), shortID)
	// Explicit paths only (never add -A); hooks disabled; diff-tree re-verified.
	sha, err := repo.CommitPaths(ctx, paths, title, "FlowPilot Autofix", "flowpilot-autofix@users.noreply.github.com")
	if err != nil {
		return engine.Result{}, err
	}
	stat, _ := repo.DiffStat()
	if err := repo.Push(ctx, branch, nil); err != nil {
		return engine.Result{}, err
	}
	body := prBody(h, p, sc.Inputs["test"], stat)
	pr, err := d.VCS.OpenPR(ctx, in.Repo, branch, in.BaseBranch, title, body)
	if err != nil {
		return engine.Result{}, err
	}
	sc.Log("info", "pull request opened", map[string]any{"url": pr.HTMLURL})
	return engine.Result{Output: map[string]any{"number": pr.Number, "url": pr.HTMLURL, "branch": branch, "headSha": pr.Head.SHA, "title": title,
		"diffStat": stat, "autoMergeAllowed": pol.AutoMergeStaging, "commitSha": sha}}, nil
}

func prBody(h map[string]any, p *Plan, test map[string]any, stat []string) string {
	var b strings.Builder
	link := trust.SafeLink(str(h, "permalink"))
	short := str(h, "shortId")
	if !trust.ValidShortID(short) {
		short = "unknown"
	}
	fmt.Fprintf(&b, "## Sentry\n%s (%s)\n\n", link, short)
	b.WriteString("> AI-generated change: review the diff as untrusted code. Text below marked *model output* is fenced.\n\n")
	if p != nil {
		fmt.Fprintf(&b, "## Plan\n**Root cause (model output)**\n%s\n\n**Change (model output)**\n%s\n\n**Risk:** %s · **Confidence:** %.2f\n\n**Regression test (model output)**\n%s\n\n",
			trust.Fence(p.RootCause), trust.Fence(p.ChangeSummary), p.Risk, p.Confidence, trust.Fence(p.RegressionTest))
	}
	fmt.Fprintf(&b, "## Tests\nPassed: %v (attempts: %v)\n\n", test["passed"], test["attempts"])
	if len(stat) > 0 {
		b.WriteString("## Files\n" + trust.Fence(strings.Join(stat, "\n")) + "\n\n")
	}
	b.WriteString("---\nGenerated by FlowPilot. This PR targets **staging** only; production promotion is always a human decision.\n")
	return b.String()
}

// ---- 8. staging merge: only if policy allows (or a human approved) and CI is green.
func (d *Deps) stagingMerge(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	pol := d.policy(in.Repo)
	prOut, ok := sc.AncestorFromUses(engine.UsesPR)
	if !ok {
		return engine.Result{}, errors.New("staging merge needs a PR stage upstream")
	}
	n := int(num(prOut, "number", 0))
	// Only a real approval node (by type, upstream of this node) counts; a
	// node merely named like one, or an AI node emitting approved=true, does not.
	approved := false
	for _, out := range sc.Ancestors(func(nd model.Node) bool { return nd.Type == model.NodeApproval }) {
		if out["approved"] == true {
			approved = true
		}
	}
	if !pol.AutoMergeStaging && !approved {
		return engine.Result{}, errors.New("policy requires human approval before staging merge")
	}
	pr, err := d.VCS.GetPR(ctx, in.Repo, n)
	if err != nil {
		return engine.Result{}, err
	}
	if err := pol.CheckMergeTarget(pr.Base.Ref); err != nil {
		return engine.Result{}, err
	}
	if pr.Merged {
		return engine.Result{Output: map[string]any{"merged": true, "mergedAt": time.Now().UTC().Format(time.RFC3339)}}, nil
	}
	interval := d.PollInterval
	if interval == 0 {
		interval = 30 * time.Second
	}
	for {
		cs, err := d.VCS.Checks(ctx, in.Repo, pr.Head.SHA)
		if err != nil {
			return engine.Result{}, err
		}
		if cs.Failed > 0 {
			return engine.Result{}, fmt.Errorf("CI failed on %s (%d failed checks)", pr.Head.SHA[:min(7, len(pr.Head.SHA))], cs.Failed)
		}
		if cs.Green() {
			break
		}
		select {
		case <-ctx.Done():
			return engine.Result{}, errors.New("timed out waiting for CI")
		case <-time.After(interval):
		}
	}
	if err := d.VCS.SquashMerge(ctx, in.Repo, n, pr.Head.SHA, str(prOut, "title")); err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Output: map[string]any{"merged": true, "mergedAt": time.Now().UTC().Format(time.RFC3339)}}, nil
}

// ---- 9. retest: tests on merged staging + recurrence watch window.
func (d *Deps) retest(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	in, err := ParseInput(sc.Run.Input)
	if err != nil {
		return engine.Result{}, err
	}
	repo, err := d.Work.Checkout(ctx, sc.Run.ID, in.Repo, in.BaseBranch)
	if err != nil {
		return engine.Result{}, err
	}
	results, ok, err := d.Tests.Run(ctx, repo.Dir, d.testCommands(in.Repo))
	if err != nil {
		return engine.Result{}, err
	}
	mergedAt, _ := time.Parse(time.RFC3339, str(sc.Inputs["staging_merge"], "mergedAt"))
	recurred := false
	deadline := time.Now().Add(time.Duration(in.WatchMinutes) * time.Minute)
	interval := d.PollInterval
	if interval == 0 {
		interval = time.Minute
	}
	for d.Watcher != nil && !recurred {
		recurred, err = d.Watcher.Recurred(ctx, in.SentryOrg, str(sc.Inputs["hunt"], "issueId"), in.StagingEnvName, mergedAt)
		if err != nil {
			sc.Log("warn", "staging watch error", map[string]any{"error": err.Error()})
		}
		if recurred || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			deadline = time.Now()
		case <-time.After(interval):
		}
	}
	return engine.Result{Output: map[string]any{"passed": ok, "results": results, "recurred": recurred}}, nil
}

// ---- 10. notify: PR link, diff summary, manual test steps.
func (d *Deps) notify(ctx context.Context, sc *engine.StepContext) (engine.Result, error) {
	h, pr := sc.Inputs["hunt"], sc.Inputs["pr"]
	var b strings.Builder
	fmt.Fprintf(&b, "Issue: %s %s\n", str(h, "shortId"), str(h, "permalink"))
	if pr != nil {
		fmt.Fprintf(&b, "PR: %s\nFiles: %v\n", str(pr, "url"), pr["diffStat"])
	}
	if rt := sc.Inputs["retest"]; rt != nil {
		fmt.Fprintf(&b, "Staging retest passed: %v · recurred: %v\n", rt["passed"], rt["recurred"])
	}
	if s := sc.Inputs["scope"]; s != nil && s["autoFixable"] == false {
		fmt.Fprintf(&b, "Not auto-fixable: %s\n", str(s, "skipReason"))
	}
	b.WriteString("Manual test steps: 1) open the PR and review the diff and test; 2) reproduce the original error path on staging; ")
	b.WriteString("3) confirm no new Sentry events in staging. Production promotion is a human decision and is never automated.\n")
	msg := notify.Message{Title: "FlowPilot autofix: " + str(h, "shortId"), Body: b.String(), URL: str(pr, "url")}
	if d.Notifier != nil {
		if err := d.Notifier.Notify(ctx, msg); err != nil {
			sc.Log("warn", "notify failed", map[string]any{"error": err.Error()})
		}
	}
	sc.Log("info", "notification sent", map[string]any{"title": msg.Title})
	return engine.Result{Output: map[string]any{"sent": true, "body": msg.Body}}, nil
}
