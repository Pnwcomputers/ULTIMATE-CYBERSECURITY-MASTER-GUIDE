#!/usr/bin/env python3
"""Sort a cluttered folder into dated or typed subfolders, with a dry run and an undo journal.

The classic "automate the boring stuff" job (Downloads, scanner output, client
photo dumps, exported reports), written the way you would want it on a
customer machine:

  * Dry run by default. Nothing moves until you add --apply.
  * Never overwrites. A name clash gets " (2)", " (3)" ... appended.
  * Every move is written to a CSV journal first, so ``undo`` can put files back.
  * Only the top level of the source folder is touched; subfolders are left alone.

Examples:
    python3 tidy_folder.py plan ~/Downloads --by type
    python3 tidy_folder.py plan ~/Scans --by month --dest ~/Scans/sorted
    python3 tidy_folder.py plan ~/Downloads --by type --apply --journal tidy-2026-12-06.csv
    python3 tidy_folder.py undo tidy-2026-12-06.csv --apply

Exit status: 0 = success (or nothing to do), 1 = some moves failed, 2 = usage error.
"""
from __future__ import annotations

import argparse
import csv
import shutil
import sys
from datetime import datetime
from pathlib import Path

CATEGORIES = {
    "Documents": {".pdf", ".doc", ".docx", ".odt", ".rtf", ".txt", ".md", ".pages"},
    "Spreadsheets": {".xls", ".xlsx", ".ods", ".csv", ".tsv", ".numbers"},
    "Images": {".jpg", ".jpeg", ".png", ".gif", ".heic", ".webp", ".bmp", ".tif", ".tiff", ".svg"},
    "Archives": {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".bz2"},
    "Installers": {".exe", ".msi", ".msix", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".iso"},
    "Audio-Video": {".mp3", ".wav", ".flac", ".m4a", ".mp4", ".mov", ".mkv", ".avi"},
    "Code-Config": {".py", ".ps1", ".sh", ".js", ".json", ".yaml", ".yml", ".xml", ".ini", ".conf"},
}
JOURNAL_FIELDS = ["timestamp", "source", "destination"]


def category_for(path: Path) -> str:
    """Map a file extension to a folder name; unknown types go to 'Other'."""
    suffix = path.suffix.casefold()
    for name, extensions in CATEGORIES.items():
        if suffix in extensions:
            return name
    return "Other"


def folder_for(path: Path, by: str) -> str:
    """Choose the destination subfolder for one file."""
    if by == "type":
        return category_for(path)
    # Modification time is what most file managers show; creation time is not portable.
    stamp = datetime.fromtimestamp(path.stat().st_mtime)
    return stamp.strftime("%Y") if by == "year" else stamp.strftime("%Y/%Y-%m")


def unique_destination(target: Path, reserved: set[Path]) -> Path:
    """Return target, or 'name (2).ext' etc. if it exists or is already planned."""
    candidate, n = target, 2
    while candidate.exists() or candidate in reserved:
        candidate = target.with_name(f"{target.stem} ({n}){target.suffix}")
        n += 1
    return candidate


def plan_moves(source: Path, dest_root: Path, by: str, include_hidden: bool) -> list[tuple[Path, Path]]:
    """Build the full list of (from, to) pairs without touching the disk."""
    moves: list[tuple[Path, Path]] = []
    reserved: set[Path] = set()
    for entry in sorted(source.iterdir()):
        if not entry.is_file() or entry.is_symlink():
            continue                     # leave folders, links and special files alone
        if entry.name.startswith(".") and not include_hidden:
            continue
        target = unique_destination(dest_root / folder_for(entry, by) / entry.name, reserved)
        reserved.add(target)
        moves.append((entry, target))
    return moves


def apply_moves(moves: list[tuple[Path, Path]], journal: Path) -> int:
    """Record each move in the journal, then perform it. Returns the failure count."""
    failures = 0
    new_file = not journal.exists()
    with journal.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=JOURNAL_FIELDS)
        if new_file:
            writer.writeheader()
        for src, dst in moves:
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                if dst.exists():         # re-check: the disk may have changed since planning
                    raise FileExistsError(dst)
                writer.writerow({"timestamp": datetime.now().isoformat(timespec="seconds"),
                                 "source": str(src), "destination": str(dst)})
                fh.flush()               # journal hits disk before the file moves
                shutil.move(str(src), str(dst))
            except OSError as exc:
                failures += 1
                print(f"error: {src} -> {dst}: {exc}", file=sys.stderr)
    return failures


def undo_moves(journal: Path, apply: bool) -> int:
    """Reverse a journal, newest move first, refusing to overwrite anything."""
    with journal.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    failures = 0
    for row in reversed(rows):
        src, dst = Path(row["destination"]), Path(row["source"])
        if not src.exists() or dst.exists():
            print(f"skip: cannot restore {src} -> {dst} (missing source or occupied target)",
                  file=sys.stderr)
            failures += 1
            continue
        print(f"{'RESTORE' if apply else 'WOULD RESTORE'} {src} -> {dst}")
        if apply:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_plan = sub.add_parser("plan", help="show (or with --apply, perform) the sort")
    p_plan.add_argument("source", type=Path)
    p_plan.add_argument("--by", choices=("type", "month", "year"), default="type")
    p_plan.add_argument("--dest", type=Path, help="destination root (default: inside source)")
    p_plan.add_argument("--include-hidden", action="store_true")
    p_plan.add_argument("--journal", type=Path, help="CSV journal path (default: tidy-<timestamp>.csv)")
    p_undo = sub.add_parser("undo", help="reverse the moves recorded in a journal")
    p_undo.add_argument("journal", type=Path)
    for p in (p_plan, p_undo):
        p.add_argument("--apply", action="store_true", help="actually move files")
    args = parser.parse_args(argv)

    if args.command == "undo":
        if not args.journal.is_file():
            parser.error(f"journal {args.journal} not found")
        return 1 if undo_moves(args.journal, args.apply) else 0

    if not args.source.is_dir():
        parser.error(f"{args.source} is not a directory")
    # Absolute paths in the journal let `undo` run from any working directory.
    source = args.source.resolve()
    moves = plan_moves(source, (args.dest or source).resolve(), args.by, args.include_hidden)
    for src, dst in moves:
        print(f"{'MOVE' if args.apply else 'WOULD MOVE'} {src.name} -> {dst}")
    if not moves:
        print("nothing to do", file=sys.stderr)
        return 0
    if not args.apply:
        print(f"\n{len(moves)} file(s) planned. Re-run with --apply to move them.", file=sys.stderr)
        return 0
    journal = args.journal or Path(f"tidy-{datetime.now():%Y%m%d-%H%M%S}.csv")
    failed = apply_moves(moves, journal)
    print(f"journal: {journal.resolve()}  (undo with: tidy_folder.py undo {journal} --apply)",
          file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
