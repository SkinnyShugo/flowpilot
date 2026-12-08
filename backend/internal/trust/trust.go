// Package trust is FlowPilot's single trust boundary for AI / worker output.
//
// Ported from the Sentry Autofix Pipeline module (validate.go, hardened
// 2026-12-08) and merged with gitops.SafePath / policy.go, taking the stricter
// rule per path. Everything a Python worker or an LLM returns (plans, file
// edits, unified diffs, branch names, PR text) is UNTRUSTED: a compromised
// worker, a prompt-injected model or a poisoned queue entry can all produce
// it. These functions fail closed: anything not positively recognised is
// rejected. diffguard.py in ai-workers mirrors the path/diff rules (defence in
// depth); keep the two in sync (shared corpus: testdata/diffs.json).
package trust

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits for model-authored text, edits and diffs.
const (
	MaxSummaryRunes   = 500
	MaxRootCauseRunes = 2000
	MaxTestIdeaRunes  = 1000
	MaxPlanFiles      = 10
	MaxDiffBytes      = 128 << 10
	MaxDiffFiles      = 20
	MaxEditBytes      = 256 << 10
	MaxEditTotalBytes = 1 << 20
)

var (
	issueIDRe = regexp.MustCompile(`^[0-9]{1,20}$`)
	shortIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	slugRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	commitRe  = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	// Conservative repo path alphabet. Spaces, quotes, backslashes, control and
	// non-ASCII characters are refused outright (git would C-quote them, which
	// is exactly where validator/git parsing differentials hide).
	pathRe = regexp.MustCompile(`^[A-Za-z0-9._@+/-]{1,255}$`)
)

// ValidIssueID reports whether s is a plausible Sentry numeric issue id.
func ValidIssueID(s string) bool { return issueIDRe.MatchString(s) }

// ValidShortID checks Sentry short ids such as "WEB-1A".
func ValidShortID(s string) bool { return shortIDRe.MatchString(s) }

// ValidSlug checks org / project slugs.
func ValidSlug(s string) bool { return slugRe.MatchString(s) && !strings.Contains(s, "..") }

// ValidCommit checks a hex commit id.
func ValidCommit(s string) bool { return commitRe.MatchString(s) }

func hasControl(s string, allowNewlineTab bool) bool {
	for _, r := range s {
		if r == '\n' || r == '\t' {
			if allowNewlineTab {
				continue
			}
			return true
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// BoundedText validates model-authored free text.
func BoundedText(name, s string, maxRunes int) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	if utf8.RuneCountInString(s) > maxRunes {
		return fmt.Errorf("%s exceeds %d characters", name, maxRunes)
	}
	if hasControl(s, true) {
		return fmt.Errorf("%s contains control characters", name)
	}
	return nil
}

// ---- path policy ----

var deniedDirs = map[string]bool{
	".git": true, ".github": true, ".gitlab": true, ".circleci": true, ".husky": true, ".buildkite": true,
	".azure-pipelines": true, ".devcontainer": true, ".vscode": true, ".idea": true,
	"node_modules": true, "vendor": true, "__pycache__": true,
}

var deniedNames = map[string]bool{
	".gitlab-ci.yml": true, ".travis.yml": true, "azure-pipelines.yml": true, "bitbucket-pipelines.yml": true,
	".drone.yml": true, "cloudbuild.yaml": true, "cloudbuild.yml": true, "jenkinsfile": true, "makefile": true,
	"package.json": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"composer.json": true, "composer.lock": true, "go.mod": true, "go.sum": true, "pyproject.toml": true,
	"setup.py": true, "setup.cfg": true, "tox.ini": true, "pipfile": true, "pipfile.lock": true,
	".npmrc": true, ".pypirc": true, ".netrc": true, ".dockerignore": true, "id_rsa": true, "id_ed25519": true,
	"authorized_keys": true, "known_hosts": true,
}

// CheckPath enforces the repo-relative path policy shared by plans and diffs.
func CheckPath(p string) error {
	if !pathRe.MatchString(p) {
		return errors.New("path contains characters outside the allowed alphabet")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || path.Clean(p) != p {
		return errors.New("path must be a clean repo-relative path")
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		l := strings.ToLower(s)
		if s == "." || s == ".." || s == "" {
			return errors.New("path traversal")
		}
		if i < len(segs)-1 && deniedDirs[l] {
			return fmt.Errorf("directory %q is protected", s)
		}
		if strings.HasPrefix(l, ".git") { // .git, .gitignore, .gitattributes, .gitmodules, .github ...
			return fmt.Errorf("%q is protected", s)
		}
	}
	base := strings.ToLower(segs[len(segs)-1])
	switch {
	case deniedNames[base]:
		return fmt.Errorf("%q is a protected build/CI/credential file", base)
	case strings.HasPrefix(base, ".env"), strings.HasPrefix(base, "dockerfile"), strings.HasPrefix(base, "docker-compose"),
		strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"),
		strings.HasSuffix(base, ".pem"), strings.HasSuffix(base, ".key"), strings.HasSuffix(base, ".p12"),
		strings.HasSuffix(base, ".pfx"), strings.HasSuffix(base, ".tfvars"), strings.HasSuffix(base, ".kdbx"),
		strings.HasPrefix(base, "secrets."), strings.HasPrefix(base, "credentials"):
		return fmt.Errorf("%q is a protected build/CI/credential file", base)
	}
	return nil
}

var (
	testDirs    = map[string]bool{"tests": true, "test": true, "__tests__": true, "spec": true}
	testNameRes = []*regexp.Regexp{
		regexp.MustCompile(`^test_[A-Za-z0-9_.-]*\.py$`),
		regexp.MustCompile(`^[A-Za-z0-9_.-]*_test\.(py|go)$`),
		regexp.MustCompile(`^[A-Za-z0-9_.-]*\.(test|spec)\.(js|jsx|ts|tsx|mjs)$`),
		regexp.MustCompile(`^[A-Za-z0-9_.-]*Test\.php$`),
	}
)

// IsTestPath reports whether p looks like a test file. Only NEW test files are
// allowed outside the plan's file list.
func IsTestPath(p string) bool {
	segs := strings.Split(p, "/")
	for _, s := range segs[:len(segs)-1] {
		if testDirs[s] {
			return true
		}
	}
	base := segs[len(segs)-1]
	for _, re := range testNameRes {
		if re.MatchString(base) {
			return true
		}
	}
	return false
}

// ---- diff validation ----

type diffFile struct {
	path    string
	created bool
	deleted bool
}

var (
	diffGitRe = regexp.MustCompile(`^diff --git a/(\S+) b/(\S+)$`)
	hunkRe    = regexp.MustCompile(`^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@`)
	indexRe   = regexp.MustCompile(`^index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}(?: (100644|100755))?$`)
	fileModeR = regexp.MustCompile(`^(new|deleted) file mode (100644|100755)$`)
)

// ValidateDiff strictly parses a git-format unified diff and returns the paths
// it touches. Rules (all fail closed):
//   - only `diff --git a/X b/X` file sections with identical paths (no renames,
//     copies, mode changes, symlinks, submodules, binary patches);
//   - size and file-count limits, no NUL or other control characters in headers;
//   - every path passes the protected-path policy (no .git*, CI, build manifests,
//     credentials, vendored code, traversal, odd characters);
//   - a path must be in `allowed` (the validated plan files), or be a NEW file
//     that looks like a test.
//
// Hunk bodies are consumed by their declared line counts exactly like git does,
// so a body line that merely looks like a header cannot confuse the parser.
func ValidateDiff(diff string, allowed []string) ([]string, error) {
	if diff == "" {
		return nil, errors.New("empty diff")
	}
	if len(diff) > MaxDiffBytes {
		return nil, fmt.Errorf("diff exceeds %d bytes", MaxDiffBytes)
	}
	if strings.ContainsRune(diff, 0) || !utf8.ValidString(diff) {
		return nil, errors.New("diff contains NUL or invalid UTF-8")
	}
	allow := map[string]bool{}
	for _, f := range allowed {
		allow[f] = true
	}
	lines := strings.Split(strings.TrimSuffix(diff, "\n"), "\n")
	var files []diffFile
	var cur *diffFile
	sawMinus, sawPlus := false, false
	closeFile := func() error {
		if cur == nil {
			return nil
		}
		if !sawMinus || !sawPlus {
			return fmt.Errorf("file section %q lacks ---/+++ headers", cur.path)
		}
		files = append(files, *cur)
		cur = nil
		return nil
	}
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSuffix(lines[i], "\r")
		switch {
		case strings.HasPrefix(l, "diff --git "):
			if err := closeFile(); err != nil {
				return nil, err
			}
			m := diffGitRe.FindStringSubmatch(l)
			if m == nil || m[1] != m[2] {
				return nil, fmt.Errorf("line %d: unsupported diff header (renames, copies and quoted paths are refused)", i+1)
			}
			cur = &diffFile{path: m[1]}
			sawMinus, sawPlus = false, false
		case cur == nil:
			return nil, fmt.Errorf("line %d: content before first `diff --git` header", i+1)
		case fileModeR.MatchString(l):
			if strings.HasPrefix(l, "new") {
				cur.created = true
			} else {
				cur.deleted = true
			}
		case indexRe.MatchString(l):
		case strings.HasPrefix(l, "--- "):
			want := "--- a/" + cur.path
			if cur.created {
				want = "--- /dev/null"
			}
			if l != want {
				return nil, fmt.Errorf("line %d: unexpected %q", i+1, l)
			}
			sawMinus = true
		case strings.HasPrefix(l, "+++ "):
			want := "+++ b/" + cur.path
			if cur.deleted {
				want = "+++ /dev/null"
			}
			if l != want {
				return nil, fmt.Errorf("line %d: unexpected %q", i+1, l)
			}
			sawPlus = true
		case strings.HasPrefix(l, "@@ "):
			if !sawMinus || !sawPlus {
				return nil, fmt.Errorf("line %d: hunk before ---/+++ headers", i+1)
			}
			m := hunkRe.FindStringSubmatch(l)
			if m == nil {
				return nil, fmt.Errorf("line %d: malformed hunk header", i+1)
			}
			oldN, newN := 1, 1
			var e1, e2 error
			if m[1] != "" {
				oldN, e1 = strconv.Atoi(m[1])
			}
			if m[2] != "" {
				newN, e2 = strconv.Atoi(m[2])
			}
			if e1 != nil || e2 != nil || oldN > MaxDiffBytes || newN > MaxDiffBytes {
				return nil, fmt.Errorf("line %d: unreasonable hunk size", i+1)
			}
			for (oldN > 0 || newN > 0) && i+1 < len(lines) {
				i++
				b := lines[i]
				switch {
				case strings.HasPrefix(b, `\`):
				case strings.HasPrefix(b, "+"):
					newN--
				case strings.HasPrefix(b, "-"):
					oldN--
				case strings.HasPrefix(b, " "), b == "":
					oldN--
					newN--
				default:
					return nil, fmt.Errorf("line %d: invalid hunk line", i+1)
				}
			}
			if oldN != 0 || newN != 0 {
				return nil, fmt.Errorf("line %d: truncated hunk", i+1)
			}
		default:
			// similarity/rename/copy/mode/GIT binary patch/Binary files/anything else.
			return nil, fmt.Errorf("line %d: unsupported diff directive %q", i+1, truncateForError(l))
		}
	}
	if err := closeFile(); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("diff touches no files")
	}
	if len(files) > MaxDiffFiles {
		return nil, fmt.Errorf("diff touches more than %d files", MaxDiffFiles)
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		if seen[f.path] {
			return nil, fmt.Errorf("file %q appears twice in the diff", f.path)
		}
		seen[f.path] = true
		if err := CheckPath(f.path); err != nil {
			return nil, fmt.Errorf("path %q: %w", f.path, err)
		}
		switch {
		case allow[f.path]:
			if f.created {
				return nil, fmt.Errorf("path %q: planned files must already exist", f.path)
			}
		case f.created && IsTestPath(f.path):
		default:
			return nil, fmt.Errorf("path %q is outside the plan (only new test files may be added)", f.path)
		}
		out = append(out, f.path)
	}
	return out, nil
}

func truncateForError(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// SafeBranch builds fix/sentry-<id> after validating the id.
func SafeBranch(issueID string) (string, error) {
	if !ValidIssueID(issueID) {
		return "", fmt.Errorf("invalid issue id %q", truncateForError(issueID))
	}
	return "fix/sentry-" + issueID, nil
}
