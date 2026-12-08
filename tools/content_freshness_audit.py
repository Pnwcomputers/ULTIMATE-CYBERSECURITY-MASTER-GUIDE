#!/usr/bin/env python3
"""Queue documentation whose accuracy is most likely to have drifted.

Offline and read-only: it inspects tracked Markdown files and reports

1. pages whose newest review date is older than --review-days,
2. dated "latest/current release" claims older than --claim-days, and
3. the largest pages that carry no review date at all.

The output is a review queue for a human fact-check, never a verdict that a
page is wrong. Historical records (Reports/, dated audit files, CHANGELOG)
are skipped because their dates are deliberately frozen.
"""
from __future__ import annotations

import argparse
import datetime as dt
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONTHS = ("January February March April May June July August September "
          "October November December").split()
ISO = r"(20\d\d)-(\d\d)-(\d\d)"
LONG = r"(" + "|".join(MONTHS) + r") (\d{1,2}), (20\d\d)"
REVIEW = re.compile(
    r"(?i)(?:last (?:reviewed|verified|checked)|reviewed|verified|editorial review)"
    r"[^0-9\n]{0,30}?(?:" + ISO + "|" + LONG + ")")
CLAIM = re.compile(
    r"(?i)\b(?:latest|current|newest)(?: stable)? (?:release|version)\b")
ANY_DATE = re.compile(ISO + "|" + LONG)
SKIP_PARTS = {"Reports", "fixtures", "evidence"}
SKIP_NAME = re.compile(r"(?i)(changelog|audit|review-20\d\d|recheck|dispositions)")


@dataclass
class Page:
    path: str
    size: int
    reviewed: dt.date | None
    claims: list[tuple[int, dt.date, str]]


def to_date(m: re.Match) -> dt.date | None:
    g = m.groups()
    try:
        if g[0]:
            return dt.date(int(g[0]), int(g[1]), int(g[2]))
        return dt.date(int(g[5]), MONTHS.index(g[3]) + 1, int(g[4]))
    except (ValueError, TypeError, IndexError):
        return None


def tracked_markdown(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=root, check=True,
                             capture_output=True).stdout.decode("utf-8")
        files = [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        files = [p.relative_to(root).as_posix() for p in root.rglob("*.md")]
    return sorted(f for f in files
                  if not SKIP_PARTS.intersection(Path(f).parts)
                  and not SKIP_NAME.search(Path(f).name))


def scan(root: Path, rel: str, today: dt.date) -> Page:
    text = (root / rel).read_text(encoding="utf-8", errors="replace")
    dates = [d for m in REVIEW.finditer(text) if (d := to_date(m)) and d <= today]
    claims = []
    for number, line in enumerate(text.splitlines(), 1):
        if CLAIM.search(line):
            found = [d for m in ANY_DATE.finditer(line) if (d := to_date(m)) and d <= today]
            if found:
                claims.append((number, max(found), line.strip()[:160]))
    return Page(rel, len(text.encode("utf-8")), max(dates) if dates else None, claims)


def build_report(pages: list[Page], today: dt.date, review_days: int,
                 claim_days: int, max_items: int) -> tuple[str, int]:
    stale = sorted((p for p in pages if p.reviewed
                    and (today - p.reviewed).days > review_days),
                   key=lambda p: p.reviewed)
    aged_claims = sorted(((p.path, n, d, line) for p in pages for n, d, line in p.claims
                          if (today - d).days > claim_days), key=lambda c: c[2])
    unreviewed = sorted((p for p in pages if not p.reviewed),
                        key=lambda p: p.size, reverse=True)
    reviewed = len(pages) - len(unreviewed)
    out = [
        "## Content Freshness Queue",
        "",
        f"Generated {today.isoformat()} · review window {review_days} days · "
        f"version-claim window {claim_days} days.",
        "",
        "| Signal | Count |",
        "|---|---|",
        f"| Pages scanned | {len(pages)} |",
        f"| Pages with a review date | {reviewed} ({reviewed * 100 // max(len(pages), 1)}%) |",
        f"| Review date older than {review_days} days | {len(stale)} |",
        f"| Dated version claims older than {claim_days} days | {len(aged_claims)} |",
        f"| Pages with no review date | {len(unreviewed)} |",
        "",
        "This is a review queue, not a finding that any page is wrong. Re-check each item "
        "against its primary source, fix or confirm it, then update the page's "
        "`_Last reviewed: YYYY-MM-DD_` line.",
        "",
    ]
    if aged_claims:
        out += ["### Version and release claims to re-verify", ""]
        out += [f"- [ ] `{path}:{n}` (dated {d.isoformat()}): {line.replace('|', '/')}"
                for path, n, d, line in aged_claims[:max_items]]
        out.append("")
    if stale:
        out += ["### Oldest review dates", ""]
        out += [f"- [ ] `{p.path}` last reviewed {p.reviewed.isoformat()} "
                f"({(today - p.reviewed).days} days)" for p in stale[:max_items]]
        out.append("")
    if unreviewed:
        out += ["### Largest pages without a review date", ""]
        out += [f"- [ ] `{p.path}` ({p.size // 1024} KiB)" for p in unreviewed[:max_items]]
        out.append("")
    return "\n".join(out), len(stale) + len(aged_claims)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    parser.add_argument("--review-days", type=int, default=180)
    parser.add_argument("--claim-days", type=int, default=120)
    parser.add_argument("--max-items", type=int, default=25)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--due-count-file", type=Path,
                        help="write the number of overdue items here (for workflows)")
    args = parser.parse_args(argv)
    pages = [scan(args.root, rel, args.today) for rel in tracked_markdown(args.root)]
    report, due = build_report(pages, args.today, args.review_days,
                               args.claim_days, args.max_items)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    if args.due_count_file:
        args.due_count_file.write_text(f"{due}\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
