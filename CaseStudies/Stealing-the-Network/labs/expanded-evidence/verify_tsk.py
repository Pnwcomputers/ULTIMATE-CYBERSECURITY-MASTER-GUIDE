"""Independently verify the synthetic FAT12 image using installed Sleuth Kit."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

import forensic_fixtures as fixture


def run(*args):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True,
                          timeout=60).stdout


def inode(listing, name, deleted):
    rows = []
    for line in listing.decode("utf-8").splitlines():
        match = re.fullmatch(r"r/r\s+(\*\s+)?(\d+)(?:\(realloc\))?:\s+(.+)", line.strip())
        if match and bool(match[1]) == deleted and re.fullmatch(name, match[3], re.I):
            rows.append(match[2])
    if len(rows) != 1:
        raise ValueError(f"expected one entry for {name}: {rows}")
    return rows[0]


def verify():
    original = fixture.disk_image()
    with tempfile.TemporaryDirectory(prefix="stn-tsk-") as directory:
        path = Path(directory) / "disk.img"
        path.write_bytes(original)
        path.chmod(0o444)
        listing = run("fls", "-f", "fat12", path)
        active = inode(listing, r"ACTIVE\.TXT", False)
        deleted = inode(listing, r".ELETED\.TXT", True)
        a = run("icat", "-f", "fat12", path, active)
        d = run("icat", "-r", "-f", "fat12", path, deleted)
        if a != fixture.ACTIVE or d != fixture.DELETED:
            raise ValueError("native recovery bytes differ")
        if path.read_bytes() != original:
            raise ValueError("original image changed")
        return {"version": run("fls", "-V").decode().strip(), "listing": listing.decode(),
                "active_inode": active, "deleted_inode": deleted,
                "active_sha256": fixture.sha(a), "deleted_sha256": fixture.sha(d),
                "image_sha256": hashlib.sha256(original).hexdigest(), "status": "pass"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    with args.evidence.open("x", encoding="utf-8") as handle:
        try:
            record = verify()
        except Exception as exc:
            json.dump({"status": "error", "error": str(exc)}, handle)
            raise
        json.dump(record, handle, indent=2)
        handle.write("\n")
