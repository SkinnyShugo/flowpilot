"""Strict validation of LLM-authored patches (stdlib only).

Ported from the hardened Sentry autofix module (sentry_autofix/diffguard.py).
The model's output is UNTRUSTED. This is the Python-side twin of
backend/internal/trust (keep the two in sync). The worker runs it as an early,
defence-in-depth check; the Go orchestrator re-validates everything, applies
patches with a `git apply --numstat -z` cross-check and verifies the commit,
because the worker itself is not trusted.

Rules, all fail-closed:
  * only `diff --git a/X b/X` sections with identical paths: renames, copies,
    mode changes, symlinks (120000), submodules (160000), binary patches and any
    unknown directive are refused;
  * hunk bodies are consumed by their declared line counts (like git does), so a
    body line that merely looks like a header cannot confuse the parser;
  * every path must pass the protected-path policy (.git*, CI config, build
    manifests, credentials, vendored code, traversal, unusual characters);
  * a path must be in the plan's file list, or be a NEW test file;
  * size / file-count limits, no NUL bytes.

validate_diff() is a *pre-check*; the caller must also cross-check the paths git
itself reports (`git apply --numstat -z`) so a parser differential cannot hide a
file from us.
"""
from __future__ import annotations

import posixpath
import re
from typing import Iterable, List, Set



class DiffRejected(ValueError):
    """Raised for any model-authored change that violates the policy."""


PermanentError = DiffRejected  # name used by the original module

MAX_DIFF_BYTES = 128 * 1024
MAX_DIFF_FILES = 20
MAX_PLAN_FILES = 10

_PATH_RE = re.compile(r"^[A-Za-z0-9._@+/-]{1,255}$")
_DIFF_GIT = re.compile(r"^diff --git a/(\S+) b/(\S+)$")
_HUNK = re.compile(r"^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@")
_INDEX = re.compile(r"^index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}(?: (?:100644|100755))?$")
_FILE_MODE = re.compile(r"^(new|deleted) file mode (?:100644|100755)$")

_DENIED_DIRS = {
    ".git", ".github", ".gitlab", ".circleci", ".husky", ".buildkite", ".azure-pipelines", ".devcontainer",
    ".vscode", ".idea", "node_modules", "vendor", "__pycache__",
}
_DENIED_NAMES = {
    ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml",
    "cloudbuild.yaml", "cloudbuild.yml", "jenkinsfile", "makefile", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "composer.json", "composer.lock", "go.mod", "go.sum", "pyproject.toml",
    "setup.py", "setup.cfg", "tox.ini", "pipfile", "pipfile.lock", ".npmrc", ".pypirc", ".netrc",
    ".dockerignore", "id_rsa", "id_ed25519", "authorized_keys", "known_hosts",
}
_DENIED_PREFIXES = (".env", "dockerfile", "docker-compose", "secrets.", "credentials")
_DENIED_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".tfvars", ".kdbx")

_TEST_DIRS = {"tests", "test", "__tests__", "spec"}
_TEST_NAMES = [
    re.compile(r"^test_[A-Za-z0-9_.-]*\.py$"),
    re.compile(r"^[A-Za-z0-9_.-]*_test\.(py|go)$"),
    re.compile(r"^[A-Za-z0-9_.-]*\.(test|spec)\.(js|jsx|ts|tsx|mjs)$"),
    re.compile(r"^[A-Za-z0-9_.-]*Test\.php$"),
]


def check_path(p: str) -> None:
    """Raise PermanentError unless p is an acceptable repo-relative path."""
    if not _PATH_RE.fullmatch(p):
        raise PermanentError("path contains characters outside the allowed alphabet")
    if p.startswith("/") or p.endswith("/") or posixpath.normpath(p) != p:
        raise PermanentError("path must be a clean repo-relative path")
    segs = p.split("/")
    for i, s in enumerate(segs):
        low = s.lower()
        if s in ("", ".", ".."):
            raise PermanentError("path traversal")
        if i < len(segs) - 1 and low in _DENIED_DIRS:
            raise PermanentError(f"directory {s!r} is protected")
        if low.startswith(".git"):
            raise PermanentError(f"{s!r} is protected")
    base = segs[-1].lower()
    if base in _DENIED_NAMES or base.startswith(_DENIED_PREFIXES) or base.endswith(_DENIED_SUFFIXES) or (
            base.startswith("requirements") and base.endswith(".txt")):
        raise PermanentError(f"{base!r} is a protected build/CI/credential file")


def is_test_path(p: str) -> bool:
    segs = p.split("/")
    if any(s in _TEST_DIRS for s in segs[:-1]):
        return True
    return any(r.fullmatch(segs[-1]) for r in _TEST_NAMES)


def validate_plan_files(files: Iterable[str]) -> List[str]:
    out = list(files)
    if not out or len(out) > MAX_PLAN_FILES:
        raise PermanentError(f"plan must list 1..{MAX_PLAN_FILES} files")
    for f in out:
        try:
            check_path(f)
        except PermanentError as e:
            raise PermanentError(f"plan file {f!r}: {e}") from None
    return out


def validate_diff(diff: str, allowed: Iterable[str]) -> List[str]:
    """Return the paths the diff touches or raise PermanentError."""
    if not diff:
        raise PermanentError("empty diff")
    if len(diff.encode("utf-8", "surrogatepass")) > MAX_DIFF_BYTES:
        raise PermanentError(f"diff exceeds {MAX_DIFF_BYTES} bytes")
    if "\x00" in diff:
        raise PermanentError("diff contains NUL")
    allow = set(allowed)
    lines = diff[:-1].split("\n") if diff.endswith("\n") else diff.split("\n")
    files: List[dict] = []
    cur = None
    saw_minus = saw_plus = False

    def close() -> None:
        nonlocal cur
        if cur is None:
            return
        if not (saw_minus and saw_plus):
            raise PermanentError(f"file section {cur['path']!r} lacks ---/+++ headers")
        files.append(cur)
        cur = None

    i = 0
    while i < len(lines):
        ln = lines[i].rstrip("\r")
        if ln.startswith("diff --git "):
            close()
            m = _DIFF_GIT.match(ln)
            if not m or m.group(1) != m.group(2):
                raise PermanentError(f"line {i + 1}: unsupported diff header (renames, copies and quoted paths are refused)")
            cur = {"path": m.group(1), "created": False, "deleted": False}
            saw_minus = saw_plus = False
        elif cur is None:
            raise PermanentError(f"line {i + 1}: content before first `diff --git` header")
        elif _FILE_MODE.match(ln):
            cur["created" if ln.startswith("new") else "deleted"] = True
        elif _INDEX.match(ln):
            pass
        elif ln.startswith("--- "):
            want = "--- /dev/null" if cur["created"] else f"--- a/{cur['path']}"
            if ln != want:
                raise PermanentError(f"line {i + 1}: unexpected {ln[:60]!r}")
            saw_minus = True
        elif ln.startswith("+++ "):
            want = "+++ /dev/null" if cur["deleted"] else f"+++ b/{cur['path']}"
            if ln != want:
                raise PermanentError(f"line {i + 1}: unexpected {ln[:60]!r}")
            saw_plus = True
        elif ln.startswith("@@ "):
            if not (saw_minus and saw_plus):
                raise PermanentError(f"line {i + 1}: hunk before ---/+++ headers")
            m = _HUNK.match(ln)
            if not m:
                raise PermanentError(f"line {i + 1}: malformed hunk header")
            old_n = int(m.group(1)) if m.group(1) is not None else 1
            new_n = int(m.group(2)) if m.group(2) is not None else 1
            if old_n > MAX_DIFF_BYTES or new_n > MAX_DIFF_BYTES:
                raise PermanentError(f"line {i + 1}: unreasonable hunk size")
            while (old_n > 0 or new_n > 0) and i + 1 < len(lines):
                i += 1
                b = lines[i]
                if b.startswith("\\"):
                    continue
                if b.startswith("+"):
                    new_n -= 1
                elif b.startswith("-"):
                    old_n -= 1
                elif b.startswith(" ") or b == "":
                    old_n -= 1
                    new_n -= 1
                else:
                    raise PermanentError(f"line {i + 1}: invalid hunk line")
            if old_n != 0 or new_n != 0:
                raise PermanentError(f"line {i + 1}: truncated hunk")
        else:
            raise PermanentError(f"line {i + 1}: unsupported diff directive {ln[:60]!r}")
        i += 1
    close()
    if not files:
        raise PermanentError("diff touches no files")
    if len(files) > MAX_DIFF_FILES:
        raise PermanentError(f"diff touches more than {MAX_DIFF_FILES} files")
    seen: Set[str] = set()
    out: List[str] = []
    for f in files:
        p = f["path"]
        if p in seen:
            raise PermanentError(f"file {p!r} appears twice in the diff")
        seen.add(p)
        try:
            check_path(p)
        except PermanentError as e:
            raise PermanentError(f"path {p!r}: {e}") from None
        if p in allow:
            if f["created"]:
                raise PermanentError(f"path {p!r}: planned files must already exist")
        elif not (f["created"] and is_test_path(p)):
            raise PermanentError(f"path {p!r} is outside the plan (only new test files may be added)")
        out.append(p)
    return out


def numstat_paths(out: str) -> Set[str]:
    """Parse `git apply --numstat -z` output into the set of affected paths.

    Handles the rename form ("<a>\t<d>\t" NUL old NUL new) so a rename cannot
    hide a path from the caller's cross-check.
    """
    toks = out.split("\0")
    paths: Set[str] = set()
    i = 0
    while i < len(toks) and toks[i] != "":
        parts = toks[i].split("\t", 2)
        if len(parts) == 3 and parts[2]:
            paths.add(parts[2])
            i += 1
        else:
            paths.update(t for t in toks[i + 1:i + 3] if t)
            i += 3
    return paths


def cross_check(diff_paths: Iterable[str], git_numstat: str) -> None:
    """Refuse when git and our parser disagree about the touched paths."""
    if set(diff_paths) != numstat_paths(git_numstat):
        raise DiffRejected("git reports a different set of paths than the validated diff")


def validate_edit_paths(paths: Iterable[str], plan_files: Iterable[str]) -> List[str]:
    """Full-file edits: each path must pass check_path and be planned or a test file."""
    plan = set(plan_files)
    out: List[str] = []
    for p in paths:
        if not isinstance(p, str):
            raise DiffRejected("edit path must be a string")
        try:
            check_path(p)
        except DiffRejected as e:
            raise DiffRejected(f"edit {p!r}: {e}") from None
        if p not in plan and not is_test_path(p):
            raise DiffRejected(f"edit {p!r} is outside the plan (only test files may be added)")
        out.append(p)
    if len(out) > MAX_DIFF_FILES:
        raise DiffRejected(f"more than {MAX_DIFF_FILES} edited files")
    return out
