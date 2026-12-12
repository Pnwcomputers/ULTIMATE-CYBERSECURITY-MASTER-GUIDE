#!/usr/bin/env python3
"""Build an offline editorial review inventory, not a technical accuracy verdict."""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MONTHS = ("January February March April May June July August September "
          "October November December").split()
ISO = r"(20\d\d)-(\d\d)-(\d\d)"
LONG = r"(" + "|".join(MONTHS) + r") (\d{1,2}), (20\d\d)"
ANY_DATE = re.compile(ISO + "|" + LONG, re.I)
# Explicit page-level markers only, near the top and outside fenced examples.
REVIEW = re.compile(
    r"^\s*(?:>\s*)?[*_ ]*(?:last (?:reviewed|verified|checked)|"
    r"source review|reviewed|editorial review)\b[^0-9\n]{0,30}?"
    r"(?:" + ISO + "|" + LONG + ")", re.I)
CLAIM = re.compile(r"\b(?:latest|current|newest)(?: stable)? (?:release|version)\b", re.I)
FENCE = re.compile(r"^ {0,3}(" + chr(96) + r"{3,}|~{3,})(.*)$")
H1 = re.compile(r"^ {0,3}#\s+\S")
HISTORICAL = re.compile(r"(?i)(?:audit|review|recheck)[_-].*20\d\d")
GENERATED = {"CHANGELOG.md", "DOCUMENTATION_INDEX.md", "Programming/script-index.md"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "fixtures", "evidence"}
LARGE_INDEX_BYTES = 48 * 1024


@dataclass
class Page:
    path: str
    size: int
    reviewed: dt.date | None
    claims: list[tuple[int, dt.date, str]]
    undated: list[int] = field(default_factory=list)
    future_reviews: list[tuple[int, dt.date]] = field(default_factory=list)
    h1_count: int = 0
    sha256: str = ""


def to_date(m: re.Match) -> dt.date | None:
    g = m.groups()
    try:
        if g[0]:
            return dt.date(int(g[0]), int(g[1]), int(g[2]))
        month = [name.lower() for name in MONTHS].index(g[3].lower()) + 1
        return dt.date(int(g[5]), month, int(g[4]))
    except (ValueError, TypeError, IndexError):
        return None


def markdown_inventory(root: Path) -> list[str]:
    """Use the tracked tree; fall back to a fixture directory outside Git."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "*.md"], cwd=root, check=True,
            capture_output=True,
        ).stdout.decode("utf-8")
        files = [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        files = [p.relative_to(root).as_posix() for p in root.rglob("*.md")]
    return sorted(files)


def exclusion(rel: str) -> str | None:
    p = Path(rel)
    if rel in GENERATED:
        return "generated catalog or history"
    if SKIP_DIRS.intersection(p.parts):
        return "fixture, evidence or local tooling"
    if p.parts[0] == "Repo-Reports" and not (
        rel in {"Repo-Reports/README.md", "Repo-Reports/audits/README.md"}
        or len(p.parts) > 2 and p.parts[1] == "maintenance"
    ):
        return "historical audit/report record"
    if HISTORICAL.search(p.name):
        return "dated review record"
    return None


def tracked_markdown(root: Path) -> list[str]:
    return [p for p in markdown_inventory(root) if exclusion(p) is None]


def prose_lines(text: str):
    """Yield physical line numbers outside ordinary Markdown fenced blocks."""
    fence = ""
    for number, line in enumerate(text.splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            token, rest = marker.groups()
            if not fence:
                fence = token
                continue
            if token[0] == fence[0] and len(token) >= len(fence) and not rest.strip():
                fence = ""
                continue
        if not fence:
            yield number, line


def scan(root: Path, rel: str, today: dt.date) -> Page:
    raw = (root / rel).read_bytes()
    text = raw.decode("utf-8-sig")
    dates, claims, undated, future = [], [], [], []
    h1 = 0
    for number, line in prose_lines(text):
        if H1.match(line):
            h1 += 1
        # A review mention elsewhere in a guide or a code example is not page metadata.
        if number <= 60 and (match := REVIEW.match(line)):
            if date := to_date(match):
                if date <= today:
                    dates.append(date)
                else:
                    future.append((number, date))
        if CLAIM.search(line):
            found = [d for m in ANY_DATE.finditer(line) if (d := to_date(m)) and d <= today]
            if found:
                # Store only a line reference, not arbitrary prose in public issue reports.
                claims.append((number, max(found), ""))
            else:
                undated.append(number)
    return Page(rel, len(raw), max(dates) if dates else None, claims, undated,
                future, h1, hashlib.sha256(raw).hexdigest())


def signals(page: Page, today: dt.date, review_days: int, claim_days: int) -> dict:
    return {
        "missing_review_marker": page.reviewed is None,
        "stale_review_marker": bool(page.reviewed and (today - page.reviewed).days > review_days),
        "aged_claim_lines": [n for n, d, _ in page.claims if (today - d).days > claim_days],
        "undated_claim_lines": page.undated,
        "future_review_lines": [n for n, _ in page.future_reviews],
    }


def section(path: str) -> str:
    return path.split("/", 1)[0] if "/" in path else "Root"


def layout_candidates(page: Page) -> list[str]:
    result = []
    if page.h1_count != 1:
        result.append("H1 count differs from one (heuristic)")
    if Path(page.path).name.lower() == "readme.md" and page.size >= LARGE_INDEX_BYTES:
        result.append("large landing page")
    return result


def quoted(path: str) -> str:
    return chr(96) + path.replace(chr(96), "'") + chr(96)


def build_report(pages: list[Page], today: dt.date, review_days: int,
                 claim_days: int, max_items: int) -> tuple[str, int]:
    stale = sorted((p for p in pages if p.reviewed
                    and (today - p.reviewed).days > review_days), key=lambda p: p.reviewed)
    aged = sorted(((p.path, n, d) for p in pages for n, d, _ in p.claims
                   if (today - d).days > claim_days), key=lambda c: c[2])
    unreviewed = sorted((p for p in pages if not p.reviewed), key=lambda p: (-p.size, p.path))
    undated = [(p.path, n) for p in pages for n in p.undated]
    future = [(p.path, n, date) for p in pages for n, date in p.future_reviews]
    groups = defaultdict(lambda: [0, 0, 0, 0])
    due = 0
    for p in pages:
        flags = signals(p, today, review_days, claim_days)
        needs_review = any(flags.values())
        due += int(needs_review)
        row = groups[section(p.path)]
        row[0] += 1
        row[1] += int(p.reviewed is None)
        row[2] += int(needs_review)
        row[3] += len(layout_candidates(p))
    reviewed = len(pages) - len(unreviewed)
    out = [
        "## Content Freshness Queue", "",
        f"Generated {today.isoformat()} · review window {review_days} days · "
        f"version-claim window {claim_days} days.", "",
        "| Signal | Count |", "|---|---|",
        f"| Pages scanned | {len(pages)} |",
        f"| Pages with a review marker | {reviewed} |",
        f"| Review marker older than {review_days} days | {len(stale)} |",
        f"| Dated version claims older than {claim_days} days | {len(aged)} |",
        f"| Undated version/release claim candidates | {len(undated)} |",
        f"| Future-dated review markers | {len(future)} |",
        f"| Pages with no review marker | {len(unreviewed)} |",
        f"| Distinct pages queued for review | {due} |", "",
        "A marker records an assertion of review, not proof that a review happened. "
        "Heuristics may flag instructions or historical comparisons. Check each item in "
        "context against primary sources; do not change dates without evidence. "
        "Historical records and generated catalogs are excluded from the freshness queue "
        "and enumerated separately in the JSON inventory. No code or external URLs are executed.", "",
        "### Section Coverage", "",
        "| Section | Pages | No marker | Review queue | Layout signals |",
        "|---|---:|---:|---:|---:|",
    ]
    out += [f"| {quoted(name)} | {a} | {b} | {c} | {d} |"
            for name, (a, b, c, d) in sorted(groups.items())]
    out.append("")

    def add_group(title, rows):
        if rows:
            out.extend([f"### {title}", ""])
            out.extend(rows[:max_items])
            if len(rows) > max_items:
                out.append(f"- {len(rows) - max_items} additional entries in the full inventory.")
            out.append("")

    add_group("Version and release claims to re-verify", [
        f"- [ ] {quoted(f'{path}:{n}')} (dated {d.isoformat()})" for path, n, d in aged])
    add_group("Undated version and release claim candidates", [
        f"- [ ] {quoted(f'{path}:{n}')}" for path, n in undated])
    add_group("Future-dated review markers", [
        f"- [ ] {quoted(f'{path}:{n}')} ({d.isoformat()})" for path, n, d in future])
    add_group("Oldest review dates", [
        f"- [ ] {quoted(p.path)} last reviewed {p.reviewed.isoformat()} "
        f"({(today - p.reviewed).days} days)" for p in stale])
    add_group("Largest pages without a review date", [
        f"- [ ] {quoted(p.path)} ({p.size // 1024} KiB)" for p in unreviewed])
    add_group("Layout candidates (informational, not defects)", [
        f"- {quoted(p.path)} — {', '.join(layout_candidates(p))} ({p.size // 1024} KiB)"
        for p in sorted(pages, key=lambda p: (-p.size, p.path)) if layout_candidates(p)])
    return "\n".join(out), due


def inventory(pages, excluded, today, review_days, claim_days):
    groups = defaultdict(lambda: {"pages": 0, "no_marker": 0, "queued_pages": 0,
                                  "layout_signals": 0})
    for p in pages:
        row = groups[section(p.path)]
        row["pages"] += 1
        row["no_marker"] += int(p.reviewed is None)
        row["queued_pages"] += int(any(signals(p, today, review_days, claim_days).values()))
        row["layout_signals"] += len(layout_candidates(p))
    return {
        "schema_version": 1,
        "as_of": today.isoformat(),
        "review_days": review_days,
        "claim_days": claim_days,
        "scope": "offline editorial indicators; not verified facts or deployment results",
        "tracked_markdown_count": len(pages) + len(excluded),
        "sections": dict(sorted(groups.items())),
        "excluded": excluded,
        "pages": [
            {"path": p.path, "section": section(p.path), "bytes": p.size,
             "sha256": p.sha256, "review_marker": p.reviewed.isoformat() if p.reviewed else None,
             "dated_claims": [{"line": n, "date": d.isoformat()} for n, d, _ in p.claims],
             "future_review_markers": [{"line": n, "date": d.isoformat()} for n, d in p.future_reviews],
             "signals": signals(p, today, review_days, claim_days),
             "layout_candidates": layout_candidates(p)}
            for p in pages],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    parser.add_argument("--review-days", type=int, default=180)
    parser.add_argument("--claim-days", type=int, default=120)
    parser.add_argument("--max-items", type=int, default=25)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--due-count-file", type=Path,
                        help="write the distinct number of pages requiring review")
    args = parser.parse_args(argv)
    if min(args.review_days, args.claim_days, args.max_items) < 1:
        parser.error("review-days, claim-days and max-items must be positive")
    all_paths = markdown_inventory(args.root)
    excluded = [{"path": p, "reason": reason} for p in all_paths if (reason := exclusion(p))]
    pages = [scan(args.root, p, args.today) for p in all_paths if exclusion(p) is None]
    report, due = build_report(pages, args.today, args.review_days, args.claim_days, args.max_items)
    report += f"\nTracked Markdown inventory: {len(all_paths)}; excluded from queue: {len(excluded)}.\n"
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report)
    if args.json_output:
        args.json_output.write_text(
            json.dumps(inventory(pages, excluded, args.today, args.review_days, args.claim_days),
                       indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.due_count_file:
        args.due_count_file.write_text(f"{due}\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
