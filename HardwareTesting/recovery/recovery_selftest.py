#!/usr/bin/env python3
"""
recovery_selftest.py — proves the recovery steps work on this PC.

Builds a small practice drive in a temporary file (NTFS, FAT32, ext4 and a
LUKS volume with known files, one of them deleted), then runs the console's
own engine on it. No real drive is touched.

  sudo python3 recovery_selftest.py     # everything
  python3 recovery_selftest.py          # skips the parts that need root
"""

from __future__ import annotations

import hashlib
import os
import random
import shutil
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import recovery_core as rc  # noqa: E402

MIB = 1024 * 1024
KEY = "pnwc-practice-key"
# name, start MiB, size MiB, sfdisk type
LAYOUT = [("ntfs", 1, 40, "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"), ("fat", 41, 40, "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"),
          ("ext4", 81, 40, "0FC63DAF-8483-4772-8E79-3D69D8477DE4"), ("luks", 121, 40, "0FC63DAF-8483-4772-8E79-3D69D8477DE4")]
TOTAL = 170


def must(cmd: list[str], stdin: str | None = None) -> str:
    code, text, err = rc.out(cmd, timeout=120, stdin=stdin)
    if code != 0:
        raise rc.RecoveryError(f"{' '.join(cmd[:3])}...: {err.strip() or code}")
    return text


def png(seed: int) -> bytes:
    """A small valid PNG with random pixels."""
    rnd, w, h = random.Random(seed), 120, 120

    def chunk(tag: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + tag + data + zlib.crc32(tag + data).to_bytes(4, "big")
    raw = b"".join(b"\0" + rnd.randbytes(w * 3) for _ in range(h))
    ihdr = w.to_bytes(4, "big") + h.to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def digests(folder: str) -> set[str]:
    found = set()
    for root, _d, files in os.walk(folder):
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                found.add(hashlib.sha256(fh.read()).hexdigest())
    return found


class Run:
    def __init__(self):
        self.failed = self.skipped = 0

    def step(self, name: str, fn, root: bool = False):
        if root and os.geteuid() != 0:
            self.skipped += 1
            print(f"  SKIP  {name} (needs sudo)")
            return None
        try:
            detail = fn()
            print(f"  PASS  {name}{': ' + str(detail) if isinstance(detail, str) else ''}")
            return detail
        except Exception as exc:  # noqa: BLE001 - a self-test reports every kind of failure
            self.failed += 1
            print(f"  FAIL  {name}: {type(exc).__name__}: {exc}")
            return None


def build(work: str, keep: bytes, gone: bytes) -> str:
    """Create the practice drive without needing root, except for filling the LUKS volume."""
    tree = os.path.join(work, "tree", "home", "jane")
    os.makedirs(tree)
    pic, lost = os.path.join(tree, "keep.png"), os.path.join(work, "lost.png")
    for path, data in ((pic, keep), (lost, gone)):
        with open(path, "wb") as fh:
            fh.write(data)
    disk = os.path.join(work, "drive.img")
    with open(disk, "wb") as fh:
        fh.truncate(TOTAL * MIB)
    must(["sfdisk", "-q", disk], stdin="label: gpt\n" + "".join(f"start={s * 2048}, size={n * 2048}, type={t}\n"
                                                              for _k, s, n, t in LAYOUT))
    for kind, start, size, _t in LAYOUT:
        part = os.path.join(work, f"{kind}.part")
        with open(part, "wb") as fh:
            fh.truncate(size * MIB)
        if kind == "ntfs":
            must(["mkntfs", "-F", "-Q", "-q", "-L", "WINDATA", part])
            must(["ntfscp", "-q", part, pic, "keep.png"])
        elif kind == "fat":
            must(["mkfs.vfat", "-F", "32", "-n", "CARD", part])
            must(["mcopy", "-i", part, pic, "::keep.png"])
            must(["mcopy", "-i", part, lost, "::lost.png"])
            must(["mdel", "-i", part, "::lost.png"])
        elif kind == "ext4":
            must(["mkfs.ext4", "-q", "-L", "LINUX", "-d", os.path.join(work, "tree"), part])
        else:
            must(["cryptsetup", "luksFormat", "-q", "--type", "luks2", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations",
                  "1000", "--luks2-metadata-size", "16k", "--luks2-keyslots-size", "4m", "--key-file", "-", part],
                 stdin=KEY)
        with open(part, "rb") as src, open(disk, "r+b") as dst:
            dst.seek(start * MIB)
            shutil.copyfileobj(src, dst, MIB)
        os.remove(part)
    return disk


def fill_luks(disk: str, tree: str) -> str:
    """Put a filesystem in the practice LUKS volume (the only write-enabled open in this project)."""
    _k, start, size, _t = LAYOUT[3]
    loop = must(["losetup", "-f", "--show", "-o", str(start * MIB), "--sizelimit", str(size * MIB), disk]).strip()
    try:
        must(["cryptsetup", "open", "--key-file", "-", loop, "pnwc_selftest"], stdin=KEY)
        try:
            must(["mkfs.ext4", "-q", "-d", tree, "/dev/mapper/pnwc_selftest"])
        finally:
            must(["cryptsetup", "close", "pnwc_selftest"])
    finally:
        must(["losetup", "-d", loop])
    return "ready"


def write_block(disk: str) -> str:
    loop = must(["losetup", "-f", "-P", "--show", disk]).strip()
    try:
        parts = [f"{loop}p{i}" for i in range(1, 5) if os.path.exists(f"{loop}p{i}")]
        rc.protect({"path": loop, "mounts": [], "parts": parts, "system": False, "storage": False})
        for dev in [loop, *parts]:
            try:
                fd = os.open(dev, os.O_RDWR)
            except OSError:
                continue
            try:
                os.pwrite(fd, b"X" * 512, 4096)
                os.fsync(fd)
            except OSError:
                continue
            finally:
                os.close(fd)
            raise rc.RecoveryError(f"a write to the protected {dev} went through")
        return f"writes refused on the drive and {len(parts)} partitions"
    finally:
        rc.out(["losetup", "-d", loop])


def main() -> int:
    print("\nPNWC Recovery Console self-test (practice drive in a file, no real drive is used)\n")
    r = Run()
    tools = ["ddrescue", "ddrescuelog", "testdisk", "photorec", "tsk_recover", "pstat", "mkntfs", "ntfscp", "mcopy",
             "rsync", "cryptsetup", "sfdisk", "blkid", "losetup", "smartctl"]
    r.step("Tools installed", lambda: rc.need(*tools))
    if r.failed:
        print("\nInstall the missing tools first: bash install_recovery_tools.sh\n")
        return 1
    work = tempfile.mkdtemp(prefix="pnwc-recovery-test-", dir="/var/tmp")
    try:
        keep, gone = png(1), png(2)
        want, lost = hashlib.sha256(keep).hexdigest(), hashlib.sha256(gone).hexdigest()
        disk = r.step("Build the practice drive", lambda: build(work, keep, gone)) and os.path.join(work, "drive.img")
        if not disk:
            return 1
        r.step("Fill the encrypted volume", lambda: fill_luks(disk, os.path.join(work, "tree")), root=True)
        before = hashlib.sha256(open(disk, "rb").read()).hexdigest()
        r.step("Write protection", lambda: write_block(disk), root=True)
        case = rc.make_case(work, "case")
        img, mapfile = os.path.join(case, "image.img"), os.path.join(case, "image.map")

        def imaging():
            # Pretend 64 KiB is unreadable, then let a second pass read it.
            fake = os.path.join(work, "bad.map")
            size, bad = TOTAL * MIB, 165 * MIB
            with open(fake, "w") as fh:
                fh.write(f"0x0 + 1\n0x0 {bad:#x} +\n{bad:#x} 0x10000 -\n"
                         f"{bad + 0x10000:#x} {size - bad - 0x10000:#x} +\n")
            rc.run_tty([*rc.image_cmd(disk, 512, img, mapfile, "quick"), f"--test-mode={fake}"], quiet=True)
            st = rc.map_stats(mapfile, size)
            if not 0 < st["missing"] <= 2 * MIB:
                raise rc.RecoveryError(f"expected a small gap, got {st}")
            gap = st["missing"]
            for which in ("full", "retry"):
                rc.run_tty(rc.image_cmd(disk, 512, img, mapfile, which, 1), quiet=True)
            st = rc.map_stats(mapfile, size)
            if st["missing"] or hashlib.sha256(open(img, "rb").read()).hexdigest() != before:
                raise rc.RecoveryError(f"image does not match the drive: {st}")
            return f"skipped a bad area ({rc.fmt_size(gap)}), resumed, and the image matches the drive"
        r.step("Image, skip bad area, resume", imaging)
        rc.give_to_user(img, mapfile)

        vols: list[dict] = []

        def scan():
            vols.extend(rc.scan_volumes(img, 512, TOTAL * MIB)[1])
            types = [v["type"] for v in vols]
            if types != ["ntfs", "vfat", "ext4", "crypto_LUKS"]:
                raise rc.RecoveryError(f"found {types}")
            return ", ".join(types)
        r.step("Find volumes", scan)

        def copy(i: int):
            dest = rc.subfolder(case, "copied", f"volume{i + 1}")
            with rc.Attached(img) as at:
                dev, fstype = at.open_volume(vols[i], KEY if vols[i]["encrypted"] else None)[0]
                mnt = at.mount(dev, fstype)
                code, _ = rc.run_tty(rc.rsync_cmd(mnt, dest, rc.guess_os(os.listdir(mnt)), True), quiet=True)
            if code != 0 or want not in digests(dest):
                raise rc.RecoveryError(f"file missing or different after the copy (rsync {code})")
            return "file matches"
        if len(vols) == 4:
            for i, label in enumerate(("NTFS", "FAT32", "ext4", "LUKS-encrypted")):
                r.step(f"Copy files from {label}", lambda i=i: copy(i), root=True)

            def sleuth(i: int, allocated: bool, digest: str, folder: str):
                dest = rc.subfolder(case, folder, f"volume{i + 1}")
                rc.run_tty(rc.tsk_cmd(img, dest, vols[i]["offset"], 512, allocated), quiet=True)
                if digest not in digests(dest):
                    raise rc.RecoveryError("expected file not found")
                return "file matches"
            r.step("Read NTFS without mounting", lambda: sleuth(0, True, want, "copied"))
            r.step("Recover a deleted file (FAT32)", lambda: sleuth(1, False, lost, "deleted"))

        def carving():
            root = rc.subfolder(case, "carved")
            rc.run_tty(rc.photorec_cmd(img, os.path.join(root, "run"), os.path.join(root, "photorec.log"),
                                       ["photos"]), quiet=True)
            if not {want, lost} <= digests(root):
                raise rc.RecoveryError("photos not found by content")
            return "existing and deleted photo both found"
        r.step("Carve by file type", carving)

        def checking():
            res = rc.check_files(case, ["copied", "deleted", "carved"])
            if not res["files"] or res["damaged"] or res["blank"]:
                raise rc.RecoveryError(str(res))
            return f"{res['files']} files checked"
        r.step("Check recovered files", checking)

        def untouched():
            if hashlib.sha256(open(disk, "rb").read()).hexdigest() != before:
                raise rc.RecoveryError("the practice drive changed")
            return "practice drive is byte-for-byte unchanged"
        r.step("Source untouched", untouched)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{'ALL PASSED' if not r.failed else str(r.failed) + ' FAILED'}"
          f"{f', {r.skipped} skipped (run with sudo to include them)' if r.skipped else ''}\n")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
