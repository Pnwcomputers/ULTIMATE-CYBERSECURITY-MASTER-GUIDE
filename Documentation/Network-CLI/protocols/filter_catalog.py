#!/usr/bin/env python3
"""Build or check the Network CLI library's Wireshark display-filter catalog.

Every protocol page has a "Wireshark Display Filters" table and every
troubleshooting playbook has an "In a Capture" table. This script collects
those rows into wireshark-filters.tsv, in the same four-column
format as Documentation/wireshark-filter-catalog.tsv, so that
tools/check_wireshark_filters.py can compile each expression with TShark.

    python filter_catalog.py            check that the TSV matches the pages
    python filter_catalog.py --write    regenerate the TSV

Standard library only. Reads Markdown, writes one TSV, touches nothing else.
Exit 0 when current, 1 when stale or when a page is malformed.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE / "wireshark-filters.tsv"
HEADER = ["category", "name", "display_filter", "notes"]
# (directory, section heading, table header prefix, section required)
SOURCES = (
    (HERE, "Wireshark Display Filters", "| Filter", True),
    (HERE.parent / "troubleshooting", "In A Capture", "| Filter", False),
)
ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*(.+?)\s*\|\s*$")
FORBIDDEN = ("#", ";", "\t", "|")


class PageError(Exception):
    """A protocol page does not follow the expected table layout."""


def plain(heading: str) -> str:
    """Heading text without its # marks and leading emoji."""
    return re.sub(r"^[^\w`(]+", "", heading).strip()


def page_title(lines: list[str], path: Path) -> str:
    for line in lines:
        if line.startswith("# "):
            return plain(line)
    raise PageError(f"{path.name}: no H1 heading")


def page_rows(path: Path, section: str, header: str, required: bool) -> list[list[str]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    title = page_title(lines, path)
    try:
        start = next(i for i, line in enumerate(lines)
                     if line.startswith("## ") and plain(line).lower() == section.lower())
    except StopIteration:
        if not required:
            return []
        raise PageError(f"{path.name}: missing section {section!r}") from None
    rows: list[list[str]] = []
    in_table = False
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        if not line.startswith("|"):
            if in_table:
                break
            continue
        in_table = True
        if line.startswith(header) or set(line) <= set("|-: "):
            continue
        match = ROW.match(line)
        if not match:
            raise PageError(f"{path.name}: unreadable filter row: {line}")
        expression, shows = match.group(1).strip(), match.group(2).strip()
        for token in FORBIDDEN:
            if token in expression:
                raise PageError(
                    f"{path.name}: {token!r} is not allowed in a filter "
                    f"(write 'and'/'or' instead of symbols): {expression}"
                )
        shows = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", shows).replace("`", "")
        rows.append([title, shows, expression, f"{path.parent.name}/{path.name}"])
    if not rows:
        raise PageError(f"{path.name}: filter table is empty")
    return rows


def build() -> str:
    rows: list[list[str]] = []
    seen: set[tuple[str, str]] = set()
    for directory, section, header, required in SOURCES:
        for path in sorted(directory.glob("*.md")):
            if path.name == "README.md":
                continue
            for row in page_rows(path, section, header, required):
                identity = (row[0].casefold(), row[1].casefold())
                if identity in seen:
                    raise PageError(f"{path.name}: duplicate description: {row[1]}")
                seen.add(identity)
                rows.append(row)
    if not rows:
        raise PageError("no filter tables found")
    return "".join("\t".join(row) + "\n" for row in [HEADER] + rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the TSV")
    args = parser.parse_args()
    try:
        expected = build()
    except PageError as error:
        print(f"Page error: {error}", file=sys.stderr)
        return 1
    count = expected.count("\n") - 1
    if args.write:
        CATALOG.write_bytes(expected.encode("utf-8"))
        print(f"Wrote {CATALOG.name}: {count} display filters")
        return 0
    current = CATALOG.read_bytes().decode("utf-8").replace("\r\n", "\n") if CATALOG.exists() else ""
    if current != expected:
        print(f"{CATALOG.name} is stale; run: python filter_catalog.py --write", file=sys.stderr)
        return 1
    print(f"{CATALOG.name} is current: {count} display filters")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
