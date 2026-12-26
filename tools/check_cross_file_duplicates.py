#!/usr/bin/env python3
"""Fail when two guides share more long text than the allow-list permits.

check_duplicate_sections.py covers repetition inside one page. This covers
repetition between pages: exact long paragraphs, lists, tables and code blocks,
after Markdown links and punctuation are normalized. Paraphrased overlap is not
detected. One shared legal notice is normal, so a pair is reported only when it
shares MIN_BLOCKS blocks or MIN_CHARS characters.

Intentional sharing is recorded in metadata/duplicates-allowlist.json with a
reason and a ceiling, so an allowed pair still fails if it keeps growing. Standard
notices that many pages carry are listed there once, by their opening words.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from fnmatch import fnmatchcase
from itertools import combinations
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_duplicate_sections import FENCE, normalize  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = "metadata/duplicates-allowlist.json"
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}
SKIP_PREFIXES = (".github/", "Repo-Reports/")
GENERATED = {"CHANGELOG.md", "DOCUMENTATION_INDEX.md", "Programming/script-index.md"}
MIN_BLOCK_CHARS, MIN_BLOCK_WORDS = 150, 18
MIN_BLOCKS, MIN_CHARS = 3, 1500


def blocks(text: str) -> dict[str, int]:
    """Map each long normalized block to its first line number."""
    found: dict[str, int] = {}
    current: list[str] = []
    start, fence = 0, ""

    def finish(code: bool) -> None:
        body = " ".join(current)
        body = " ".join(body.split()) if code else normalize(body)
        if len(body) >= MIN_BLOCK_CHARS and len(body.split()) >= MIN_BLOCK_WORDS:
            found.setdefault(body, start)
        current.clear()

    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if match and not fence:
            finish(False)
            fence, start = match[1], number
        elif match and match[1][0] == fence[0] and len(match[1]) >= len(fence):
            finish(True)
            fence = ""
        elif fence or line.strip():
            if not current and not fence:
                start = number
            current.append(line)
        else:
            finish(False)
    finish(bool(fence))
    return found


def shared(root: Path, notices: tuple[str, ...] = ()) -> dict[tuple[str, str], list[tuple[str, int, int]]]:
    where: dict[str, dict[str, int]] = defaultdict(dict)
    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root)
        name = rel.as_posix()
        if SKIP_DIRS.intersection(rel.parts) or name.startswith(SKIP_PREFIXES) or name in GENERATED:
            continue
        for body, line in blocks(path.read_text(encoding="utf-8-sig")).items():
            if not (notices and body.startswith(notices)):
                where[body][name] = line
    pairs = defaultdict(list)
    for body, pages in where.items():
        for a, b in combinations(sorted(pages), 2):
            pairs[a, b].append((body, pages[a], pages[b]))
    return pairs


def allowance(pair: tuple[str, str], entries: list[dict]) -> dict | None:
    for entry in entries:
        if all(any(fnmatchcase(page, glob) for glob in entry["pages"]) for page in pair):
            return entry
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path, nargs="?", default=ROOT)
    parser.add_argument("--report-only", action="store_true", help="Show findings without failing")
    args = parser.parse_args()
    allow_path = args.root / ALLOWLIST
    config = json.loads(allow_path.read_text(encoding="utf-8")) if allow_path.is_file() else {}
    entries = config.get("allowed", [])
    notices = tuple(normalize(notice) for notice in config.get("standard_notices", []))
    if "" in notices:
        print(f"{ALLOWLIST}: a standard notice needs some words to match on")
        return 1
    for entry in entries:
        if not entry.get("reason") or not entry.get("pages") or not isinstance(entry.get("max_blocks"), int):
            print(f"{ALLOWLIST}: every entry needs pages, reason and an integer max_blocks: {entry}")
            return 1
    problems = allowed = 0
    used = set()
    for pair, hits in sorted(shared(args.root, notices).items(), key=lambda item: -len(item[1])):
        chars = sum(len(body) for body, _, _ in hits)
        if len(hits) < MIN_BLOCKS and chars < MIN_CHARS:
            continue
        entry = allowance(pair, entries)
        if entry:
            used.add(id(entry))
            if len(hits) <= entry["max_blocks"]:
                allowed += 1
                continue
        problems += 1
        limit = f" (allow-list ceiling is {entry['max_blocks']})" if entry else ""
        print(f"{pair[0]} and {pair[1]} share {len(hits)} long blocks, {chars} characters{limit}:")
        for body, line_a, line_b in hits[:5]:
            print(f"  lines {line_a} and {line_b}: {body[:90]}...")
    for entry in entries:
        if id(entry) not in used:
            print(f"note: allow-list entry no longer needed: {', '.join(entry['pages'])}")
    print(f"Cross-file duplicates: {problems} page pairs over the limit, {allowed} allow-listed.")
    if problems:
        print("Keep one canonical copy and link to it, or record the reason in " + ALLOWLIST + ".")
    return 0 if args.report_only or not problems else 1


if __name__ == "__main__":
    sys.exit(main())
