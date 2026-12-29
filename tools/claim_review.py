#!/usr/bin/env python3
"""Point out claims added in a pull request that have no source link nearby. Advisory; never fails."""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path
import re
import subprocess

import audit_common as ac

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
LINK = re.compile(r"https?://|\]\[[^\]]+\]|\[\d{1,3}\](?!\()")
HEADING = re.compile(r"^#{1,6} ")
REVIEWED = re.compile(r"(?i)last reviewed:?\D{0,5}(20\d\d-\d\d-\d\d)")
MONTH = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
SIGNALS = [
    ("a statistic", re.compile(r"(?<![\w.])\d[\d,.]*\s?(?:%|percent\b|million\b|billion\b|trillion\b)|[$€£]\d", re.I)),
    ("a CVE", re.compile(r"\bCVE-\d{4}-\d{4,7}\b")),
    ("a dated event", re.compile(rf"\b{MONTH} \d{{1,2}}, (?:1[5-9]|20)\d\d\b|\b{MONTH} (?:1[5-9]|20)\d\d\b")),
    ("a claim that will go out of date",
     re.compile(r"(?i)\b(?:latest|newest|currently|most recent|as of|now supports?|current (?:version|release))\b")),
]
SKIP_LINE = re.compile(r"(?i)last reviewed|last verified|^\s*(?:<!--|\||:?-{3,})\s*$")


def changed_lines(diff: str) -> dict[str, set[int]]:
    """Added line numbers per file from `git diff -U0`."""
    found: dict[str, set[int]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif path and (match := HUNK.match(line)):
            start, count = int(match.group(1)), int(match.group(2) or 1)
            found.setdefault(path, set()).update(range(start, start + count))
    return found


def sourced_lines(text: str) -> set[int]:
    """Lines in a section (up to the next heading) that contains at least one source link."""
    lines = text.splitlines()
    ok: set[int] = set()
    start = 0
    for end in range(1, len(lines) + 1):
        if end == len(lines) or HEADING.match(lines[end]):
            if any(LINK.search(x) for x in lines[start:end]):
                ok.update(range(start + 1, end + 1))
            start = end
    return ok


def review(text: str, added: set[int], today: dt.date) -> list[tuple[int, str]]:
    ok = sourced_lines(text)
    notes = []
    for number, line in ac.prose_lines(text):
        if number not in added or number in ok or SKIP_LINE.search(line) or HEADING.match(line):
            continue
        reasons = [name for name, rx in SIGNALS if rx.search(re.sub(r"`[^`]*`", "", line))]
        if reasons:
            notes.append((number, f"This adds {' and '.join(reasons)} with no source link in its section."))
    marker = REVIEWED.search("\n".join(text.splitlines()[:15]))
    if marker and len(added) >= 20:
        try:
            old = (today - dt.date.fromisoformat(marker.group(1))).days > 14
        except ValueError:
            old = True
        if old:
            line = next(i for i, x in enumerate(text.splitlines(), 1) if REVIEWED.search(x))
            notes.append((line, f"{len(added)} lines changed, but the review date is {marker.group(1)}. "
                                "Update it if you re-checked the page."))
    return notes


def escape(value: str, prop: bool = False) -> str:
    """Escape text for a GitHub workflow command, so a file name cannot start a new command."""
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="commit to compare with")
    parser.add_argument("--root", type=Path, default=ac.ROOT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    diff = subprocess.run(["git", "-c", "core.quotepath=off", "diff", "-U0", "--no-ext-diff", "--diff-filter=d",
                           f"{args.base}...HEAD", "--", "*.md"],
                          cwd=args.root, capture_output=True, text=True, check=True).stdout
    allowed = set(ac.pages(args.root))
    rows = []
    for rel, added in sorted(changed_lines(diff).items()):
        if rel in allowed:
            text = (args.root / rel).read_text(encoding="utf-8", errors="replace")
            rows += [(rel, n, note) for n, note in review(text, added, dt.date.today())]
    for rel, number, note in rows[:10]:  # GitHub shows at most ten warnings per step
        print(f"::warning file={escape(rel, True)},line={number},title=Check the source::{escape(note)}")
    out = ["### Claims to check", ""]
    if rows:
        out += ["Advisory only. Add a source, or leave it if the claim is common knowledge or your own test result.", "",
                "| Where | Why |", "|---|---|"] + [f"| `{ac.safe_md(r)}:{n}` | {ac.safe_md(t)} |" for r, n, t in rows[:100]]
    else:
        out += ["No unsourced dates, statistics, CVEs or time-sensitive wording found in the changed lines."]
    ac.write(args.output, "\n".join(out) + "\n")
    print(f"{len(rows)} note(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
