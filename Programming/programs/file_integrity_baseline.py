#!/usr/bin/env python3
"""Record a SHA-256 baseline of a directory tree, then report drift against it.

Use it for configuration folders, web roots, script libraries or evidence
staging areas you administer. ``baseline`` writes a JSON manifest; ``verify``
re-hashes the tree and lists files that were added, removed, modified or had
their permission bits changed.

What it proves and what it does not:
  * A matching hash shows the bytes equal the bytes recorded at baseline time.
  * It does not show the baseline itself was trustworthy. Store the manifest
    somewhere the monitored system cannot overwrite (read-only share, another
    host, signed commit), or an intruder can simply re-baseline.
  * Symlinks are recorded by target text and never followed.

Examples:
    python3 file_integrity_baseline.py baseline /etc/nginx -o nginx.manifest.json
    python3 file_integrity_baseline.py verify /etc/nginx nginx.manifest.json
    python3 file_integrity_baseline.py verify --format json --exclude '*.log' ./site site.json

Exit status: 0 = no drift, 1 = drift found, 2 = usage or input error.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA_VERSION = 1
CHUNK = 1024 * 1024            # read files in 1 MiB pieces; memory stays flat
MAX_FILES = 500_000            # refuse accidental scans of a whole disk


def sha256_file(path: Path) -> str:
    """Stream a file through SHA-256 without loading it whole."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def walk(root: Path, excludes: list[str]) -> Iterator[Path]:
    """Yield every non-directory entry under root, sorted, without following symlinks."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        # Prune excluded directories in place so os.walk never descends into them.
        dirnames[:] = sorted(d for d in dirnames
                             if not any(fnmatch.fnmatch((rel_dir / d).as_posix(), p) for p in excludes))
        for name in sorted(filenames):
            rel = (rel_dir / name).as_posix()
            if any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in excludes):
                continue
            count += 1
            if count > MAX_FILES:
                raise ValueError(f"more than {MAX_FILES} files; narrow the root or add --exclude")
            yield Path(dirpath) / name
        # Symlinks to directories appear in dirnames, not filenames; record them too.
        for d in list(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                dirnames.remove(d)
                yield full


def describe(path: Path, root: Path) -> tuple[str, dict]:
    """Return (relative path, metadata record) for one entry."""
    rel = path.relative_to(root).as_posix()
    info = path.lstat()
    record: dict = {"mode": oct(stat.S_IMODE(info.st_mode))}
    if stat.S_ISLNK(info.st_mode):
        record.update(type="symlink", target=os.readlink(path))
    elif stat.S_ISREG(info.st_mode):
        record.update(type="file", size=info.st_size, sha256=sha256_file(path))
    else:
        record.update(type="special")      # sockets, FIFOs, devices: never opened
    return rel, record


def build_manifest(root: Path, excludes: list[str]) -> dict:
    """Hash every entry and wrap the result with provenance fields."""
    entries = {}
    errors = []
    for path in walk(root, excludes):
        try:
            rel, record = describe(path, root)
            entries[rel] = record
        except OSError as exc:              # unreadable file: report, do not hide
            errors.append({"path": path.relative_to(root).as_posix(), "error": exc.strerror})
    return {
        "schema_version": SCHEMA_VERSION,
        "root": str(root.resolve()),
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "excludes": excludes,
        "entries": entries,
        "unreadable": errors,
    }


def compare(old: dict, new: dict) -> dict:
    """Diff two manifests' entries into added / removed / modified / mode_changed."""
    a, b = old["entries"], new["entries"]
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    modified, mode_changed = [], []
    for rel in sorted(set(a) & set(b)):
        before, after = a[rel], b[rel]
        content_keys = ("type", "sha256", "target")
        if any(before.get(k) != after.get(k) for k in content_keys):
            modified.append(rel)
        elif before.get("mode") != after.get("mode"):
            mode_changed.append(f"{rel} ({before.get('mode')} -> {after.get('mode')})")
    return {"added": added, "removed": removed, "modified": modified,
            "mode_changed": mode_changed, "unreadable_now": new["unreadable"]}


def write_atomic(path: Path, data: dict) -> None:
    """Write JSON to a temp file in the same folder, then rename it into place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".manifest-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)               # atomic on the same filesystem
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_base = sub.add_parser("baseline", help="hash a tree and write a manifest")
    p_base.add_argument("root", type=Path)
    p_base.add_argument("-o", "--output", type=Path, required=True)
    p_ver = sub.add_parser("verify", help="compare a tree with a saved manifest")
    p_ver.add_argument("root", type=Path)
    p_ver.add_argument("manifest", type=Path)
    p_ver.add_argument("--format", choices=("text", "json"), default="text")
    for p in (p_base, p_ver):
        p.add_argument("--exclude", action="append", default=[],
                       help="glob to skip (repeatable), matched on relative path or name")
    args = parser.parse_args(argv)

    if not args.root.is_dir():
        print(f"error: {args.root} is not a directory", file=sys.stderr)
        return 2
    try:
        if args.command == "baseline":
            out = args.output.resolve()
            if out.is_relative_to(args.root.resolve()):
                print("error: write the manifest outside the monitored tree", file=sys.stderr)
                return 2
            manifest = build_manifest(args.root, args.exclude)
            write_atomic(out, manifest)
            print(f"recorded {len(manifest['entries'])} entries -> {out}", file=sys.stderr)
            if manifest["unreadable"]:
                print(f"warning: {len(manifest['unreadable'])} unreadable entries listed in manifest",
                      file=sys.stderr)
            return 0

        saved = json.loads(args.manifest.read_text(encoding="utf-8"))
        if saved.get("schema_version") != SCHEMA_VERSION:
            print("error: unsupported manifest schema_version", file=sys.stderr)
            return 2
        excludes = args.exclude or saved.get("excludes", [])
        drift = compare(saved, build_manifest(args.root, excludes))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    changed = any(drift[k] for k in ("added", "removed", "modified", "mode_changed"))
    if args.format == "json":
        json.dump({"schema_version": SCHEMA_VERSION, "drift": changed, **drift}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for key in ("added", "removed", "modified", "mode_changed", "unreadable_now"):
            for item in drift[key]:
                print(f"{key.upper():<13} {item if isinstance(item, str) else item['path']}")
        print("no drift" if not changed else "drift detected", file=sys.stderr)
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
