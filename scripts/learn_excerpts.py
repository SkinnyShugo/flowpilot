#!/usr/bin/env python3
"""Keep code excerpts in docs/learn/*.md identical to the committed code.

A lesson marks an excerpt like this (the block between the markers is
generated; never edit it by hand):

    <!-- excerpt path="backend/internal/auth/password.go" from="func HashPassword(" to="^}" -->
    ...generated: a "path:Lstart-Lend" caption + a fenced code block...
    <!-- /excerpt -->

from = literal text contained in the first line of the excerpt.
to   = regex (Python `re`) matched against each following line; the first
       match ends the excerpt (inclusive). Default "^}" (end of a Go func).
lines= alternative to `to`: number of lines to include.

Usage:  scripts/learn_excerpts.py --write   # regenerate all excerpts
        scripts/learn_excerpts.py --check   # exit 1 if any excerpt is stale/broken
"""
from __future__ import annotations

import pathlib
import re
import shlex
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEARN = ROOT / "docs" / "learn"
OPEN = re.compile(r"^<!-- excerpt (?P<attrs>.*?) -->$")
CLOSE = "<!-- /excerpt -->"
LANG = {".go": "go", ".py": "python", ".ts": "ts", ".tsx": "tsx", ".sql": "sql", ".yml": "yaml",
        ".yaml": "yaml", ".toml": "toml", ".json": "json", "Dockerfile": "dockerfile", ".sh": "bash", "Makefile": "makefile"}


class ExcerptError(Exception):
    pass


def attrs(s: str) -> dict:
    out = {}
    for tok in shlex.split(s):
        k, _, v = tok.partition("=")
        out[k] = v
    return out


def render(a: dict) -> list[str]:
    path = a.get("path", "")
    f = ROOT / path
    if not path or not f.is_file() or ROOT not in f.resolve().parents:
        raise ExcerptError(f"missing file {path!r}")
    src = f.read_text().splitlines()
    start = next((i for i, l in enumerate(src) if a["from"] in l), None)
    if start is None:
        raise ExcerptError(f"{path}: anchor not found: {a['from']!r}")
    if "lines" in a:
        end = start + int(a["lines"]) - 1
    else:
        rx = re.compile(a.get("to", r"^}"))
        end = next((i for i in range(start, len(src)) if rx.search(src[i]) and (i > start or "to" in a)), None)
        if end is None:
            raise ExcerptError(f"{path}: end not found after {a['from']!r}")
    end = min(end, len(src) - 1)
    lang = LANG.get(f.name) or LANG.get(f.suffix, "")
    return [f"`{path}` lines {start + 1}–{end + 1}", "", f"```{lang}", *src[start:end + 1], "```"]


def process(text: str) -> str:
    lines, out, i = text.splitlines(), [], 0
    while i < len(lines):
        m = OPEN.match(lines[i])
        out.append(lines[i])
        if not m:
            i += 1
            continue
        j = next((k for k in range(i + 1, len(lines)) if lines[k] == CLOSE), None)
        if j is None:
            raise ExcerptError(f"unclosed excerpt at line {i + 1}")
        out.extend(render(attrs(m.group("attrs"))))
        out.append(CLOSE)
        i = j + 1
    return "\n".join(out) + "\n"


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    bad = 0
    for md in sorted(LEARN.glob("*.md")):
        old = md.read_text()
        try:
            new = process(old)
        except ExcerptError as e:
            print(f"{md.relative_to(ROOT)}: {e}")
            bad += 1
            continue
        if new != old:
            if mode == "--write":
                md.write_text(new)
                print(f"updated {md.relative_to(ROOT)}")
            else:
                print(f"{md.relative_to(ROOT)}: excerpts are stale; run scripts/learn_excerpts.py --write")
                bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
