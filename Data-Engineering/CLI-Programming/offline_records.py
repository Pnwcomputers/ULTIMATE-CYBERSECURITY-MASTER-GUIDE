#!/usr/bin/env python3
"""Produce schema-versioned JSON Lines from a small, local inventory or HTML file."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

MAX_BYTES = 1024 * 1024
ASSET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
REQUIRED = ("asset_id", "owner", "backup_status")


def read_source(path: Path) -> tuple[str, str]:
    """Read at most MAX_BYTES + 1 and hash the exact source bytes."""
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("input exceeds the 1 MiB lab limit")
    return data.decode("utf-8-sig"), hashlib.sha256(data).hexdigest()


def inventory(text: str) -> list[dict[str, str]]:
    """Validate every row before releasing any output."""
    source = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    if tuple(source.fieldnames or ()) != REQUIRED:
        raise ValueError("expected columns: " + ",".join(REQUIRED))
    records = []
    seen = set()
    for row in source:
        line = source.line_num
        if None in row or any(row.get(key) is None for key in REQUIRED):
            raise ValueError(f"line {line}: wrong number of fields")
        asset_id, owner, status = (row[key].strip() for key in REQUIRED)
        if not ASSET_ID.fullmatch(asset_id) or asset_id in seen:
            raise ValueError(f"line {line}: invalid or duplicate asset_id")
        if not owner or status not in {"current", "stale", "unknown"}:
            raise ValueError(f"line {line}: empty owner or invalid backup_status")
        seen.add(asset_id)
        records.append({"asset_id": asset_id, "owner": owner, "backup_status": status})
    return sorted(records, key=lambda row: row["asset_id"])


class TitleParser(HTMLParser):
    """Extract the first explicit title; do not render the page or follow URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.active = False
        self.complete = False
        self.pieces: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title" and not self.complete:
            self.active = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self.active:
            self.active = False
            self.complete = True

    def handle_data(self, data: str) -> None:
        if self.active:
            self.pieces.append(data)


def page_metadata(text: str) -> list[dict[str, str]]:
    parser = TitleParser()
    parser.feed(text)
    parser.close()
    title = " ".join(" ".join(parser.pieces).split())
    if not parser.complete or not title:
        raise ValueError("expected a non-empty, explicit HTML title")
    return [{"title": title}]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("inventory", "html"))
    parser.add_argument("path", type=Path, help="local UTF-8 file, not a URL")
    args = parser.parse_args(argv)
    try:
        text, digest = read_source(args.path)
        rows = inventory(text) if args.kind == "inventory" else page_metadata(text)
        for row in rows:
            print(json.dumps({
                "schema_version": 1, "kind": args.kind, "source_sha256": digest, **row,
            }, sort_keys=True))
    except (OSError, ValueError, csv.Error) as exc:
        print(f"offline_records: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
