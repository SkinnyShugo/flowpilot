package trust

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Edit is one complete-file replacement proposed by a model.
type Edit struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ValidatePlanFiles checks a model's plan file list against the files the
// deterministic scope step selected. The model can narrow the list, never
// widen it; every path must also pass CheckPath.
func ValidatePlanFiles(files, scope []string) ([]string, error) {
	if len(files) == 0 || len(files) > MaxPlanFiles {
		return nil, fmt.Errorf("plan.files must list 1..%d files", MaxPlanFiles)
	}
	allowed := map[string]bool{}
	for _, f := range scope {
		allowed[f] = true
	}
	seen := map[string]bool{}
	for _, f := range files {
		if !allowed[f] {
			return nil, fmt.Errorf("plan file %q is outside the scoped files", truncateForError(f))
		}
		if err := CheckPath(f); err != nil {
			return nil, fmt.Errorf("plan file %q: %w", f, err)
		}
		if seen[f] {
			return nil, fmt.Errorf("plan file %q listed twice", f)
		}
		seen[f] = true
	}
	return files, nil
}

// ValidateEdits is the trust boundary for complete-file edits. Rules (fail closed):
//   - 1..MaxDiffFiles edits, each <= MaxEditBytes, total <= MaxEditTotalBytes;
//   - content is valid UTF-8 without NUL (no binary payloads);
//   - every path passes CheckPath (no .git*, CI, build manifests, credentials,
//     traversal, odd characters) and is unique;
//   - a path must be a planned file that already exists, or a NEW test file;
//   - at least one test file must be added or changed (regression test).
//
// exists reports whether a path is already present in the base checkout.
// Writing never follows symlinks (see gitops.Repo.WriteFile); file modes are
// always 0644, so renames, mode changes, symlinks and binary hunks cannot be
// expressed in this format at all.
func ValidateEdits(edits []Edit, planFiles []string, exists func(string) bool) error {
	if len(edits) == 0 {
		return errors.New("model proposed no edits")
	}
	if len(edits) > MaxDiffFiles {
		return fmt.Errorf("edits touch more than %d files", MaxDiffFiles)
	}
	allow := map[string]bool{}
	for _, f := range planFiles {
		allow[f] = true
	}
	seen := map[string]bool{}
	total, hasTest := 0, false
	for _, e := range edits {
		if err := CheckPath(e.Path); err != nil {
			return fmt.Errorf("edit path %q: %w", truncateForError(e.Path), err)
		}
		if seen[e.Path] {
			return fmt.Errorf("edit path %q appears twice", e.Path)
		}
		seen[e.Path] = true
		if len(e.Content) > MaxEditBytes {
			return fmt.Errorf("edit %q exceeds %d bytes", e.Path, MaxEditBytes)
		}
		total += len(e.Content)
		if strings.ContainsRune(e.Content, 0) || !utf8.ValidString(e.Content) {
			return fmt.Errorf("edit %q is binary or not UTF-8", e.Path)
		}
		ex := exists(e.Path)
		switch {
		case allow[e.Path]:
			if !ex {
				return fmt.Errorf("planned file %q must already exist", e.Path)
			}
		case !ex && IsTestPath(e.Path):
		default:
			return fmt.Errorf("edit %q is outside the plan (only new test files may be added)", e.Path)
		}
		if IsTestPath(e.Path) {
			hasTest = true
		}
	}
	if total > MaxEditTotalBytes {
		return fmt.Errorf("edits exceed %d bytes in total", MaxEditTotalBytes)
	}
	if !hasTest {
		return errors.New("fix rejected: no regression test was added")
	}
	return nil
}

// Fence puts model-authored text in a plain-text Markdown code block that it
// cannot close early, so PR bodies cannot carry live links, mentions, images
// or HTML from the model.
func Fence(s string) string {
	const tick = "\x60\x60\x60"
	s = strings.ToValidUTF8(s, "\uFFFD")
	return tick + "text\n" + strings.ReplaceAll(s, tick, "\x27\x27\x27") + "\n" + tick
}

// SafeLink returns u only if it is a plain https URL without characters that
// could break out of Markdown; otherwise "".
func SafeLink(u string) string {
	if strings.HasPrefix(u, "https://") && !hasControl(u, false) && !strings.ContainsAny(u, " <>\"`()[]") {
		return u
	}
	return ""
}
