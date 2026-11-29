#!/usr/bin/env python3
"""Download the lab's pinned release assets and refuse any SHA-256 mismatch.

Reads ``manifest.json`` ``tools`` (URL, expected SHA-256, packaging),
downloads each asset over HTTPS (or copies it from ``--from-dir``), checks the
hash before anything is unpacked, and installs the binary into ``--dest`` with
mode 0755. restic ships a bzip2-compressed binary (``"packaging": "bz2"``);
rest-server ships a tar.gz whose binary sits in a top-level directory
(``"packaging": "tar.gz"`` with ``member``). Exit status is 1 on any hash
mismatch, download or unpack failure, 2 on a usage error.
"""
from __future__ import annotations

import argparse
import bz2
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


def extract(data: bytes, spec: dict) -> bytes:
    packaging = spec.get("packaging", "raw")
    if packaging == "raw":
        return data
    if packaging == "bz2":
        return bz2.decompress(data)
    if packaging == "tar.gz":
        member = spec["member"]
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            try:
                info = tf.getmember(member)
            except KeyError:
                raise ValueError(f"{member} not in archive; members: {tf.getnames()}") from None
            if not info.isfile():
                raise ValueError(f"{member} is not a regular file")
            handle = tf.extractfile(info)
            assert handle is not None
            return handle.read()
    raise ValueError(f"unknown packaging {packaging!r}")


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
        try:
            binary = extract(data, spec)
        except (OSError, ValueError, EOFError, tarfile.TarError) as exc:
            print(f"FAIL {name}: unpack: {exc}", file=sys.stderr)
            failed += 1
            continue
        tmp.write_bytes(binary)
        tmp.chmod(0o755)
        shutil.move(tmp, target)
        print(f"OK   {name} {spec['version']} sha256:{digest} -> {target}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
