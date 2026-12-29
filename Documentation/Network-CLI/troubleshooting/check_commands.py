#!/usr/bin/env python3
"""Check that playbook commands are backed by the platform pages they cite.

Each playbook has "Commands by Platform" tables. The first cell of a row
links to one or more platform pages; the remaining cells quote commands in
backticks. This script confirms that every quoted command appears, as a
code span, on at least one of the pages that row links to. A command that
is not there has no reviewed source and must be removed, replaced by "See
the platform page", or added to the platform page with its citation.

Rows that link to a host operating-system page are skipped: the playbooks
state that Linux and Windows host commands are standard tools outside the
vendor-documentation review.

    python check_commands.py          check every playbook next to this script

Standard library only. Reads Markdown and changes nothing.
Exit 0 when every command is backed, 1 otherwise.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SECTION = re.compile(r"## \W*Commands By Platform\s*$", re.I)  # an emoji may come first
HOST_PAGES = {"linux-networking.md", "windows-networking.md"}
LINK = re.compile(r"\]\((\.\./[A-Za-z0-9_.-]+\.md)\)")
CODE = re.compile(r"`([^`]+)`")


def normalize(command: str) -> str:
    return " ".join(command.replace("\\|", "|").split())


def code_spans(path: Path) -> set[str]:
    """Every inline code span and fenced-block line in a Markdown file."""
    spans: set[str] = set()
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            spans.add(normalize(line))
        else:
            spans.update(normalize(span) for span in CODE.findall(line))
    return spans


def split_row(line: str) -> list[str]:
    cells = re.split(r"(?<!\\)\|", line.strip())
    return [cell.strip() for cell in cells[1:-1]]


def section_rows(path: Path):
    """Yield (line number, cells) for table rows in the commands section."""
    lines = path.read_text(encoding="utf-8").splitlines()
    inside = False
    for number, line in enumerate(lines, 1):
        if line.startswith("## "):
            inside = bool(SECTION.match(line))
            continue
        if not inside or not line.startswith("|"):
            continue
        cells = split_row(line)
        if not cells or set("".join(cells)) <= set("-: "):
            continue
        yield number, cells


def check_playbook(path: Path, cache: dict[Path, set[str]]) -> list[str]:
    problems: list[str] = []
    if not any(SECTION.match(line) for line in path.read_text(encoding="utf-8").splitlines()):
        problems.append(f"{path.name}: no Commands By Platform section to check")
    for number, cells in section_rows(path):
        pages = LINK.findall(cells[0])
        if not pages:
            continue  # header rows and host-tool tables without page links
        names = {Path(page).name for page in pages}
        if names & HOST_PAGES:
            continue
        backed: set[str] = set()
        for page in pages:
            target = (path.parent / page).resolve()
            if not target.is_file():
                problems.append(f"{path.name}:{number}: linked page {page} does not exist")
                continue
            if target not in cache:
                cache[target] = code_spans(target)
            backed |= cache[target]
        for cell in cells[1:]:
            for command in CODE.findall(cell):
                if normalize(command) not in backed:
                    problems.append(
                        f"{path.name}:{number}: `{command}` is not on {', '.join(sorted(names))}")
    return problems


def check_all(directory: Path = HERE) -> tuple[int, list[str]]:
    cache: dict[Path, set[str]] = {}
    problems: list[str] = []
    playbooks = [p for p in sorted(directory.glob("*.md")) if p.name != "README.md"]
    for playbook in playbooks:
        problems.extend(check_playbook(playbook, cache))
    return len(playbooks), problems


def main() -> int:
    count, problems = check_all()
    for problem in problems:
        print(f"UNBACKED  {problem}")
    print(f"{count} playbooks checked, {len(problems)} command(s) without a platform-page source.")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
