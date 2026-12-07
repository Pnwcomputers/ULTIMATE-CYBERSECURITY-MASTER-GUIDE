#!/usr/bin/env python3
"""TEMPLATE: <one-line purpose>.

Copy, rename, and replace every TODO. The shape is deliberate:

    parse args -> configure logging -> validate input -> do work (pure functions)
    -> emit results on stdout -> diagnostics on stderr -> return an exit code

Standard library only, so it runs anywhere Python 3.10+ is installed.

Exit status: 0 = success, 1 = runtime/input failure, 2 = usage error (argparse).
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

__version__ = "0.1.0"
LOG = logging.getLogger("template")       # TODO: rename
MAX_INPUT_BYTES = 50 * 1024 * 1024        # refuse surprises instead of exhausting memory


@dataclass(frozen=True)
class Record:
    """One unit of output. TODO: replace fields with your own."""
    source: str
    lines: int
    non_empty: int


# ---- pure logic: no printing, no sys.exit, easy to unit test ----------------------

def analyze(name: str, lines: Iterable[str]) -> Record:
    """TODO: replace with real work. Keep it free of I/O so tests can call it directly."""
    total = non_empty = 0
    for line in lines:
        total += 1
        if line.strip():
            non_empty += 1
    return Record(source=name, lines=total, non_empty=non_empty)


# ---- I/O boundary ---------------------------------------------------------------

def read_lines(path: Path) -> Iterator[str]:
    """Stream a text file after a size check; '-' means stdin."""
    if str(path) == "-":
        yield from sys.stdin
        return
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"{path} is {size} bytes; limit is {MAX_INPUT_BYTES}")
    with path.open(encoding="utf-8", errors="replace") as fh:
        yield from fh


def emit(records: list[Record], fmt: str) -> None:
    """Machine-readable output goes to stdout only."""
    rows = [asdict(r) for r in records]
    if fmt == "json":
        json.dump({"schema_version": 1, "records": rows}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif fmt == "jsonl":
        for row in rows:
            sys.stdout.write(json.dumps(row) + "\n")
    else:  # csv
        writer = csv.DictWriter(sys.stdout, fieldnames=list(Record.__annotations__), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("inputs", nargs="+", type=Path, help="files to read, or - for stdin")
    parser.add_argument("--format", choices=("json", "jsonl", "csv"), default="json")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING - 10 * min(args.verbose, 2),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    records: list[Record] = []
    failures = 0
    for path in args.inputs:
        try:
            LOG.info("reading %s", path)
            records.append(analyze(str(path), read_lines(path)))
        except (OSError, ValueError) as exc:
            failures += 1
            LOG.error("%s: %s", path, exc)   # keep going; report every bad input
    emit(records, args.format)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
