#!/usr/bin/env python3
"""Starter CLI: turn a task label into a reviewable, read-only plan."""
from __future__ import annotations

import argparse
import json


def build_plan(label: str, dry_run: bool) -> dict[str, object]:
    """Return the same structured plan for the same validated arguments."""
    return {
        "schema_version": 1,
        "label": label,
        "dry_run": dry_run,
        "state_changes": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("label", help="short, non-sensitive task label")
    parser.add_argument("--dry-run", action="store_true", help="mark this plan as a rehearsal")
    args = parser.parse_args()
    label = args.label.strip()
    if not 1 <= len(label) <= 80 or not label.isprintable():
        parser.error("label must contain 1–80 printable characters")
    print(json.dumps(build_plan(label, args.dry_run), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
