#!/usr/bin/env python3
"""Download the lab's pinned release assets and refuse any SHA-256 mismatch.

Reads ``manifest.json`` ``tools`` (URL, expected SHA-256, archive member),
downloads each asset over HTTPS (or copies it from ``--from-dir``), checks the
hash before anything is unpacked, and installs the binary into ``--dest``.
zizmor is not handled here: it comes from PyPI through the hash-pinned
``requirements-supply-chain.txt``. Exit status is 1 on any hash mismatch or
download failure, 2 on a usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def fetch(url: str, from_dir: Path | None) -> bytes:
    if from_dir is not None:
        return (from_dir / url.rsplit("/", 1)[-1]).read_bytes()
    if not url.startswith("https://github.com/"):
        raise ValueError(f"refusing non-GitHub URL {url}")
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 - pinned https URL
        return resp.read()


def extract(data: bytes, member: str | None) -> bytes:
    if member is None:
        return data
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        info = tf.getmember(member)
        if not info.isfile():
            raise ValueError(f"{member} is not a regular file")
        handle = tf.extractfile(info)
        assert handle is not None
        return handle.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--from-dir", type=Path, help="use already-downloaded assets from this directory")
    args = parser.parse_args(argv)
    try:
        tools = json.loads(args.manifest.read_text(encoding="utf-8"))["tools"]
    except (OSError, ValueError, KeyError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    args.dest.mkdir(parents=True, exist_ok=True)
    failed = 0
    for name, spec in tools.items():
        try:
            data = fetch(spec["url"], args.from_dir)
        except (OSError, ValueError) as exc:
            print(f"FAIL {name}: download {spec['url']}: {exc}", file=sys.stderr)
            failed += 1
            continue
        digest = hashlib.sha256(data).hexdigest()
        if digest != spec["sha256"]:
            print(f"FAIL {name}: sha256 {digest} != pinned {spec['sha256']}", file=sys.stderr)
            failed += 1
            continue
        target = args.dest / name
        tmp = target.with_suffix(".part")
        tmp.write_bytes(extract(data, spec.get("member")))
        tmp.chmod(0o755)
        shutil.move(tmp, target)
        print(f"OK   {name} {spec['version']} sha256:{digest} -> {target}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
