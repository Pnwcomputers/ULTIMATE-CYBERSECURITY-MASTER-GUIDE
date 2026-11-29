#!/usr/bin/env python3
"""Benign lab simulation of a destructive event. This is NOT ransomware.

It overwrites the synthetic files of the PNWC recovery lab with random bytes
and renames each one with a ``.pnwc-damaged`` suffix, so a restore test has
something to recover from. It does no encryption, keeps no key, opens no
network connection, does not persist and does not spread.

Guard rails (all checked before any file is touched; a refusal exits 2 and
changes nothing):

* ``--sandbox`` must be a directory that holds the marker file
  ``.pnwc-recovery-sandbox`` written by the lab runner;
* ``--data`` must resolve to a directory inside that sandbox;
* the tree under ``--data`` may hold only regular files and directories (no
  symlinks, devices or other special files), at most ``--max-files`` files.

Exit status: 0 when every file was overwritten and renamed, 2 on a refusal or
usage error. A JSON summary is printed on stdout. An OS error while damaging
files (after the checks pass) is not caught: the script exits with a traceback
(status 1) and the files it already processed stay damaged. That only ever
affects the sandbox copy the checks above accepted.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

MARKER = ".pnwc-recovery-sandbox"
SUFFIX = ".pnwc-damaged"
NOTE = "README-SIMULATED-EVENT.txt"
NOTE_TEXT = (
    "PNWC recovery lab: simulated destructive event (not ransomware).\n"
    "The synthetic files in this folder were overwritten with random bytes and\n"
    "renamed with the .pnwc-damaged suffix. Restore them from the pre-event\n"
    "snapshot. No key exists and nothing can or should be paid.\n"
)


class Refused(Exception):
    pass


def plan(sandbox: Path, data: Path, max_files: int) -> list[Path]:
    """Return the files to damage, or raise Refused. Changes nothing."""
    try:
        sandbox_real = sandbox.resolve(strict=True)
        data_real = data.resolve(strict=True)
    except OSError as exc:
        raise Refused(f"path does not exist: {exc}") from exc
    if not sandbox_real.is_dir() or not (sandbox_real / MARKER).is_file():
        raise Refused(f"{sandbox} is not a lab sandbox (no {MARKER} marker)")
    if data_real == sandbox_real or sandbox_real not in data_real.parents:
        raise Refused(f"{data} is not inside the sandbox {sandbox}")
    if not data_real.is_dir():
        raise Refused(f"{data} is not a directory")
    files: list[Path] = []
    for root, dirs, names in os.walk(data_real, followlinks=False):
        for name in sorted(dirs + names):
            path = Path(root) / name
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                raise Refused(f"refusing symlink {path}")
            if stat.S_ISREG(mode):
                files.append(path)
            elif not stat.S_ISDIR(mode):
                raise Refused(f"refusing special file {path}")
    files.sort()
    if not files:
        raise Refused(f"no files under {data}")
    if len(files) > max_files:
        raise Refused(f"{len(files)} files exceeds --max-files {max_files}")
    if any(f.name.endswith(SUFFIX) for f in files):
        raise Refused("data already shows a simulated event")
    return files


def damage(files: list[Path], data: Path) -> list[dict]:
    rows = []
    base = data.resolve()
    for path in files:
        size = path.stat().st_size
        with path.open("r+b") as handle:
            handle.write(os.urandom(max(size, 16)))
            handle.truncate()
        target = path.with_name(path.name + SUFFIX)
        path.rename(target)
        rows.append({"from": path.relative_to(base).as_posix(), "to": target.relative_to(base).as_posix(),
                     "size_before": size})
    (base / NOTE).write_text(NOTE_TEXT, encoding="utf-8")
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sandbox", type=Path, required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--max-files", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        files = plan(args.sandbox, args.data, args.max_files)
    except Refused as exc:
        print(json.dumps({"refused": str(exc), "damaged": []}))
        return 2
    rows = damage(files, args.data)
    print(json.dumps({"refused": None, "damaged": rows, "note": NOTE}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
