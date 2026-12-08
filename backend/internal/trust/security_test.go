package trust

// Security regression tests ported from the Sentry Autofix module
// (security_test.go TestSecValidateDiff*, workflow_test.go goodDiff) plus
// FlowPilot-specific tests for complete-file edits. Each attack must fail;
// legitimate changes must pass.

import (
	"strings"
	"testing"
)

const goodDiff = "diff --git a/src/a.php b/src/a.php\nindex 1111111..2222222 100644\n--- a/src/a.php\n+++ b/src/a.php\n@@ -1,2 +1,3 @@\n <?php\n+if ($x === null) { return; }\n echo $x;\n"

const legitNewTest = "diff --git a/tests/test_a.py b/tests/test_a.py\nnew file mode 100644\nindex 0000000..3333333\n--- /dev/null\n+++ b/tests/test_a.py\n@@ -0,0 +1,2 @@\n+def test_a():\n+    assert True\n"

// SEC-D1: legitimate diffs (edit of a planned file + new test file) pass, even
// when hunk bodies contain lines that look like diff headers.
func TestSecValidateDiffAcceptsLegitimateChanges(t *testing.T) {
	paths, err := ValidateDiff(goodDiff, []string{"src/a.php"})
	if err != nil || len(paths) != 1 || paths[0] != "src/a.php" {
		t.Fatalf("legit edit rejected: %v %v", paths, err)
	}
	if _, err := ValidateDiff(goodDiff+legitNewTest, []string{"src/a.php"}); err != nil {
		t.Fatalf("edit + new test rejected: %v", err)
	}
	// A removed line "-- a/x" renders as "--- a/x" and an added "++ b/x" as "+++ b/x" inside a hunk.
	tricky := "diff --git a/src/a.php b/src/a.php\nindex 1111111..2222222 100644\n--- a/src/a.php\n+++ b/src/a.php\n@@ -1,2 +1,2 @@\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n ok\n"
	if _, err := ValidateDiff(tricky, []string{"src/a.php"}); err != nil {
		t.Fatalf("hunk body mistaken for header: %v", err)
	}
}

// SEC-D2: every way of reaching a file the plan did not authorise is refused.
func TestSecValidateDiffRejectsAttacks(t *testing.T) {
	hdr := func(p string) string {
		return "diff --git a/" + p + " b/" + p + "\nindex 1111111..2222222 100644\n--- a/" + p + "\n+++ b/" + p + "\n@@ -1 +1 @@\n-a\n+b\n"
	}
	newFile := func(p, mode, body string) string {
		return "diff --git a/" + p + " b/" + p + "\nnew file mode " + mode + "\nindex 0000000..3333333\n--- /dev/null\n+++ b/" + p + "\n@@ -0,0 +1 @@\n+" + body + "\n"
	}
	cases := map[string]string{
		"pure rename of CI file":     "diff --git a/.github/workflows/ci.yml b/src/a.php\nsimilarity index 100%\nrename from .github/workflows/ci.yml\nrename to src/a.php\n",
		"rename planned->elsewhere":  "diff --git a/src/a.php b/.github/workflows/x.yml\nsimilarity index 100%\nrename from src/a.php\nrename to .github/workflows/x.yml\n",
		"copy":                       "diff --git a/src/a.php b/src/b.php\nsimilarity index 100%\ncopy from src/a.php\ncopy to src/b.php\n",
		"mode change only":           "diff --git a/src/a.php b/src/a.php\nold mode 100644\nnew mode 100755\n",
		"new symlink in tests":       newFile("tests/test_link.py", "120000", "/etc/passwd"),
		"submodule":                  newFile("tests/test_sub.py", "160000", "abc"),
		"binary patch":               "diff --git a/tests/test_a.py b/tests/test_a.py\nnew file mode 100644\nindex 0000000..3333333\nGIT binary patch\nliteral 4\nLcmZQz00000\n",
		"workflow disguised as test": newFile(".github/workflows/test_deploy.yml", "100644", "on: push"),
		"workflow ci_test":           newFile(".github/workflows/ci_test.yml", "100644", "on: push"),
		"git hook":                   newFile(".git/hooks/pre-commit", "100755", "x"),
		"gitattributes":              hdr(".gitattributes"),
		"traversal":                  hdr("../../etc/cron.d/x"),
		"traversal inside":           hdr("src/../.github/workflows/ci.yml"),
		"absolute":                   hdr("/etc/passwd"),
		"quoted path":                "diff --git \"a/src/a.php\" \"b/src/a.php\"\n--- \"a/src/a.php\"\n+++ \"b/src/a.php\"\n@@ -1 +1 @@\n-a\n+b\n",
		"unplanned source file":      hdr("src/other.php"),
		"new non-test file":          newFile("src/new.php", "100644", "<?php"),
		"env file":                   newFile("tests/.env", "100644", "SECRET=1"),
		"package.json planned":       hdr("package.json"),
		"dockerfile":                 hdr("Dockerfile"),
		"vendored":                   newFile("vendor/lib/tests/test_x.py", "100644", "x"),
		"path with space":            hdr("src/a b.php"),
		"unicode path":               hdr("src/ä.php"),
		"NUL byte":                   goodDiff + "\x00",
		"two sections same file":     goodDiff + goodDiff,
		"junk before header":         "evil\n" + goodDiff,
		"garbage directive":          goodDiff + "rename to x\n",
		"truncated hunk":             "diff --git a/src/a.php b/src/a.php\n--- a/src/a.php\n+++ b/src/a.php\n@@ -1,5 +1,5 @@\n a\n",
		"oversize":                   goodDiff + strings.Repeat("x", MaxDiffBytes),
		"empty":                      "",
		"planned file must exist":    newFile("src/a.php", "100644", "<?php"),
	}
	allowed := []string{"src/a.php", "package.json", "Dockerfile", ".gitattributes", "src/a b.php", "src/ä.php"}
	for name, d := range cases {
		if paths, err := ValidateDiff(d, allowed); err == nil {
			t.Errorf("%s: accepted (paths=%v)", name, paths)
		}
	}
}

// SEC-P1 (ported): the model may narrow the scoped file list but never widen it.
func TestSecValidatePlanFiles(t *testing.T) {
	scope := []string{"src/a.php", "src/b.php"}
	if _, err := ValidatePlanFiles([]string{"src/a.php"}, scope); err != nil {
		t.Fatalf("legit plan rejected: %v", err)
	}
	poisoned := append([]string{".github/workflows/ci.yml", "../../etc/passwd", "package.json"}, scope...)
	for name, files := range map[string][]string{
		"widened":   {"src/a.php", "src/secret.php"},
		"workflow":  {".github/workflows/ci.yml"},
		"traversal": {"../../etc/passwd"},
		"protected": {"package.json"},
		"none":      nil,
		"dup":       {"src/a.php", "src/a.php"},
		"too many":  make([]string, MaxPlanFiles+1),
	} {
		if _, err := ValidatePlanFiles(files, poisoned); err == nil {
			t.Errorf("%s: plan accepted", name)
		}
	}
	for _, s := range []string{strings.Repeat("a", MaxSummaryRunes+1), "x\x1b[2Jy", "\xff\xfe"} {
		if BoundedText("t", s, MaxSummaryRunes) == nil {
			t.Errorf("bounded text accepted %q", s)
		}
	}
}

// FP-T1: complete-file edits obey the same path policy, plus scope, existence,
// size, binary and mandatory-test rules. Found by this port: the previous
// ParseEdits accepted any path matching an unanchored test regex (tests/.env,
// tests/Dockerfile) and allowed editing EXISTING test files outside the plan.
func TestSecValidateEdits(t *testing.T) {
	existing := map[string]bool{"src/a.py": true, "tests/test_old.py": true, "src/b.py": true, "Makefile": true}
	exists := func(p string) bool { return existing[p] }
	plan := []string{"src/a.py"}
	good := []Edit{{Path: "src/a.py", Content: "x = 1\n"}, {Path: "tests/test_a.py", Content: "def test_a():\n    assert True\n"}}
	if err := ValidateEdits(good, plan, exists); err != nil {
		t.Fatalf("legit edits rejected: %v", err)
	}
	test := Edit{Path: "tests/test_new.py", Content: "def test(): pass\n"}
	cases := map[string][]Edit{
		"no test":                 {{Path: "src/a.py", Content: "x"}},
		"env in tests":            {{Path: "tests/.env", Content: "SECRET=1"}, test},
		"dockerfile in tests":     {{Path: "tests/Dockerfile", Content: "FROM x"}, test},
		"workflow as test":        {{Path: ".github/workflows/test_x.yml", Content: "on: push"}},
		"existing test unplanned": {{Path: "tests/test_old.py", Content: "x"}, {Path: "src/a.py", Content: "y"}},
		"unplanned source":        {{Path: "src/b.py", Content: "x"}, test},
		"planned must exist":      {{Path: "src/new.py", Content: "x"}, test},
		"traversal":               {{Path: "src/../.git/hooks/pre-commit", Content: "x"}, test},
		"absolute":                {{Path: "/etc/passwd", Content: "x"}, test},
		"binary":                  {{Path: "tests/test_bin.py", Content: "a\x00b"}},
		"bad utf8":                {{Path: "tests/test_bin.py", Content: "\xff"}},
		"dup":                     {test, test},
		"makefile planned":        {{Path: "Makefile", Content: "x"}, test},
		"too big":                 {{Path: "tests/test_big.py", Content: strings.Repeat("a", MaxEditBytes+1)}},
		"empty":                   nil,
	}
	planWithProtected := append([]string{"Makefile", "src/new.py"}, plan...)
	for name, e := range cases {
		if err := ValidateEdits(e, planWithProtected, exists); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecFenceAndLinks(t *testing.T) {
	f := Fence("```\n@org/admins merge [x](javascript:alert(1)) <img src=x>")
	if strings.Count(f, "```") != 2 || !strings.HasPrefix(f, "```text\n") {
		t.Fatalf("model text escaped the fence: %q", f)
	}
	for _, u := range []string{"javascript:alert(1)", "http://x", "https://x/a b", "https://x/\n", "https://x/)[y](z"} {
		if SafeLink(u) != "" {
			t.Errorf("unsafe link kept: %q", u)
		}
	}
	if SafeLink("https://de.sentry.io/organizations/o/issues/1/") == "" {
		t.Fatal("legit link dropped")
	}
	if _, err := SafeBranch("42; git push --force"); err == nil {
		t.Fatal("branch injection accepted")
	}
	if b, err := SafeBranch("42"); err != nil || b != "fix/sentry-42" {
		t.Fatal(b, err)
	}
}
