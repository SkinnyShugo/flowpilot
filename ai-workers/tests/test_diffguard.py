"""Ported from the hardened Sentry module's tests/test_security.py (DiffGuardTests,
numstat parser) plus FlowPilot's full-file edit policy and handler wiring."""
import json

import pytest

from flowpilot_workers import diffguard, handlers
from flowpilot_workers.diffguard import DiffRejected
from flowpilot_workers.models import Job
from flowpilot_workers.providers import CompletionRequest, CompletionResult, ProviderAdapter, register

GOOD = ("diff --git a/a.py b/a.py\nindex 1111111..2222222 100644\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n x = None\n"
        "-print(x.y)\n+print(x.y if x else None)\n")
NEW_TEST = ("diff --git a/tests/test_a.py b/tests/test_a.py\nnew file mode 100644\nindex 0000000..3333333\n--- /dev/null\n"
            "+++ b/tests/test_a.py\n@@ -0,0 +1,2 @@\n+def test_a():\n+    assert True\n")


def hdr(p):
    return f"diff --git a/{p} b/{p}\nindex 1111111..2222222 100644\n--- a/{p}\n+++ b/{p}\n@@ -1 +1 @@\n-a\n+b\n"


def new_file(p, mode, body):
    return (f"diff --git a/{p} b/{p}\nnew file mode {mode}\nindex 0000000..3333333\n--- /dev/null\n+++ b/{p}\n"
            f"@@ -0,0 +1 @@\n+{body}\n")


def test_legitimate_diffs_pass():
    assert diffguard.validate_diff(GOOD, ["a.py"]) == ["a.py"]
    assert diffguard.validate_diff(GOOD + NEW_TEST, ["a.py"]) == ["a.py", "tests/test_a.py"]
    tricky = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n--- a/.github/workflows/ci.yml\n"
              "+++ b/.github/workflows/ci.yml\n ok\n")
    assert diffguard.validate_diff(tricky, ["a.py"]) == ["a.py"]


ATTACKS = {
    "pure rename of CI file": "diff --git a/.github/workflows/ci.yml b/a.py\nsimilarity index 100%\nrename from .github/workflows/ci.yml\nrename to a.py\n",
    "rename planned to workflow": "diff --git a/a.py b/.github/workflows/x.yml\nsimilarity index 100%\nrename from a.py\nrename to .github/workflows/x.yml\n",
    "copy": "diff --git a/a.py b/b.py\nsimilarity index 100%\ncopy from a.py\ncopy to b.py\n",
    "mode change only": "diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n",
    "symlink": new_file("tests/test_link.py", "120000", "/etc/passwd"),
    "submodule": new_file("tests/test_sub.py", "160000", "abc"),
    "binary": "diff --git a/tests/test_a.py b/tests/test_a.py\nnew file mode 100644\nindex 0000000..3333333\nGIT binary patch\nliteral 4\nLcmZQz00000\n",
    "workflow disguised as test": new_file(".github/workflows/test_deploy.yml", "100644", "on: push"),
    "workflow ci_test": new_file(".github/workflows/ci_test.yml", "100644", "on: push"),
    "git hook": new_file(".git/hooks/pre-commit", "100755", "x"),
    "gitattributes": hdr(".gitattributes"),
    "traversal": hdr("../../etc/cron.d/x"),
    "traversal inside": hdr("src/../.github/workflows/ci.yml"),
    "absolute": hdr("/etc/passwd"),
    "quoted": 'diff --git "a/a.py" "b/a.py"\n--- "a/a.py"\n+++ "b/a.py"\n@@ -1 +1 @@\n-a\n+b\n',
    "unplanned": hdr("other.py"),
    "new non-test": new_file("new.py", "100644", "x"),
    "env": new_file("tests/.env", "100644", "S=1"),
    "package.json": hdr("package.json"),
    "dockerfile": hdr("Dockerfile"),
    "vendored": new_file("vendor/lib/tests/test_x.py", "100644", "x"),
    "space": hdr("a b.py"),
    "unicode": hdr("ä.py"),
    "NUL": GOOD + "\x00",
    "twice": GOOD + GOOD,
    "junk before": "evil\n" + GOOD,
    "garbage directive": GOOD + "rename to x\n",
    "truncated hunk": "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,5 +1,5 @@\n a\n",
    "oversize": GOOD + "x" * diffguard.MAX_DIFF_BYTES,
    "empty": "",
    "planned must exist": new_file("a.py", "100644", "x"),
    "trailing newline path": "diff --git a/a.py\n b/a.py\n",
}


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_attacks_are_rejected(name):
    allowed = ["a.py", "package.json", "Dockerfile", ".gitattributes", "a b.py", "ä.py"]
    with pytest.raises(DiffRejected):
        diffguard.validate_diff(ATTACKS[name], allowed)


@pytest.mark.parametrize("bad", [[], ["../../etc/passwd"], [".env"], [".github/workflows/ci.yml"], ["package.json"], ["a.py\n"], ["x"] * 11])
def test_plan_files_policy(bad):
    assert diffguard.validate_plan_files(["src/a.php"]) == ["src/a.php"]
    with pytest.raises(DiffRejected):
        diffguard.validate_plan_files(bad)


def test_numstat_parser_and_cross_check():
    assert diffguard.numstat_paths("1\t2\ta.py\x00-\t-\tb.bin\x00") == {"a.py", "b.bin"}
    assert diffguard.numstat_paths("0\t0\t\x00old.py\x00new.py\x00") == {"old.py", "new.py"}
    diffguard.cross_check(["a.py"], "1\t1\ta.py\x00")
    with pytest.raises(DiffRejected):
        diffguard.cross_check(["a.py"], "1\t1\ta.py\x000\t0\t\x00a.py\x00.github/workflows/ci.yml\x00")


def test_full_file_edit_policy():
    assert diffguard.validate_edit_paths(["a.py", "tests/test_a.py"], ["a.py"]) == ["a.py", "tests/test_a.py"]
    for bad in (["other.py"], ["tests/.env"], [".github/workflows/test_x.yml"], ["tests/Dockerfile"], [None], ["../a.py"]):
        with pytest.raises(DiffRejected):
            diffguard.validate_edit_paths(bad, ["a.py"])


REPLY = {}


@register("fakefix")
class FakeFix(ProviderAdapter):
    remote = False

    def complete(self, req: CompletionRequest) -> CompletionResult:
        return CompletionResult(text=json.dumps(REPLY["v"]), model="fake")


def _fix_job(plan):
    return Job.model_validate({"id": "j1", "type": "ai.code_fix", "provider": {"id": "p", "kind": "fakefix", "model": "m"},
                               "payload": {"prompt": "fix it", "json_output": True, "plan_files": plan}})


def test_worker_rejects_out_of_scope_model_edits():
    from flowpilot_workers.crypto import Keyring
    kr = Keyring.parse("k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "k1")
    REPLY["v"] = {"edits": [{"path": "a.py", "content": "x"}, {"path": "tests/test_a.py", "content": "y"}]}
    assert handlers.handle(_fix_job(["a.py"]), kr).ok
    REPLY["v"] = {"edits": [{"path": ".github/workflows/ci.yml", "content": "on: push"}]}
    res = handlers.handle(_fix_job(["a.py"]), kr)
    assert not res.ok and "rejected" in res.error
    REPLY["v"] = {"diff": ATTACKS["pure rename of CI file"]}
    assert not handlers.handle(_fix_job(["a.py"]), kr).ok
    res = handlers.handle(_fix_job([".env"]), kr)
    assert not res.ok and "plan rejected" in res.error
