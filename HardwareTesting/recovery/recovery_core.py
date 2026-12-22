#!/usr/bin/env python3
"""
recovery_core.py — engine for the PNWC Recovery Console.

Drive safety (system-drive guard, software write protection, no automount),
ddrescue imaging, volume detection, read-only mounting, file recovery and
the check of recovered files. recovery_menu.py is the front end.

Rules this module keeps:

  * nothing here writes to a customer drive: every open is read-only, and the
    drive is set read-only in the kernel before anything reads it;
  * the system drive and the storage drive can never be picked as a source;
  * customer data goes to the storage folder only, never to the session
    folder that gets emailed.

Kernel read-only mode stops normal writes from this PC. It is not a hardware
write blocker and is not a forensic guarantee.

Uses only the Python standard library plus the wrapped command line tools.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "py"))
import bench_common as bc  # noqa: E402
import bench_run as br  # noqa: E402

GUARD_RULE = "/run/udev/rules.d/01-pnwc-recovery.rules"
CASE_MARKER = ".pnwc-recovery-case"
MOUNT_ROOT = "/run/pnwc-recovery"
GIB = 1024 ** 3

USER = br.desktop_user()


class RecoveryError(Exception):
    """A step cannot go ahead; the message is shown to the technician."""


# ── Running commands ───────────────────────────────────────────────────────────

def out(cmd: list[str], timeout: int = 60, stdin: str | None = None) -> tuple[int, str, str]:
    """Run a short command. Returns (returncode, stdout, stderr); 127 = could not run."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                           input=stdin, stdin=subprocess.DEVNULL if stdin is None else None)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", f"{type(exc).__name__}: {exc}"


def run_tty(cmd: list[str], quiet: bool = False) -> tuple[int, bool]:
    """
    Run a long command on this terminal, keeping the PC awake.
    Ctrl+C reaches the command (which saves its state); returns (rc, interrupted).
    """
    hit = []
    old = signal.signal(signal.SIGINT, lambda *_: hit.append(1))
    awake = None
    try:
        if bc.tool_exists("systemd-inhibit"):
            awake = subprocess.Popen(["systemd-inhibit", "--what=sleep:idle", "--who=recovery_menu",
                                      "--why=data recovery in progress", "sleep", "infinity"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        sink = subprocess.DEVNULL if quiet else None
        proc = subprocess.Popen(cmd, stdout=sink, stderr=sink)
        rc = proc.wait()
    except OSError as exc:
        print(f"[!] Could not start {cmd[0]}: {exc}")
        return 127, False
    finally:
        if awake is not None:
            try:
                os.killpg(awake.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            awake.wait()
        signal.signal(signal.SIGINT, old)
    return rc, bool(hit)


def need(*tools: str) -> None:
    missing = [t for t in tools if not bc.tool_exists(t)]
    if missing:
        raise RecoveryError(f"missing tool(s): {', '.join(missing)}. Run install_recovery_tools.sh.")


def need_root() -> None:
    if os.geteuid() != 0:
        raise RecoveryError("this step needs sudo.")


def give_to_user(*paths: str) -> None:
    if USER is None:
        return
    for p in paths:
        try:
            shutil.chown(p, USER.pw_name, USER.pw_gid)
        except OSError:
            pass          # FAT/exFAT/NTFS storage has no owners


def fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return ""


# ── Drives ─────────────────────────────────────────────────────────────────────

def _walk(node: dict):
    yield node
    for child in node.get("children") or []:
        yield from _walk(child)


def _mounts(node: dict) -> list[str]:
    return [m for n in _walk(node) for m in (n.get("mountpoints") or []) if m]


def _removable_mount(path: str) -> bool:
    return path.startswith(("/run/media/", "/media/", "/mnt/", MOUNT_ROOT + "/")) or path == "/mnt"


def source_of(path: str) -> str:
    """Block device that holds a folder (btrfs subvolume suffix removed)."""
    while path and not os.path.exists(path):
        path = os.path.dirname(path)
    _rc, text, _err = out(["findmnt", "-no", "SOURCE", "-T", path or "/"])
    return text.strip().split("[")[0]


def parse_disks(data: dict, storage_dev: str = "") -> list[dict]:
    disks = []
    for d in data.get("blockdevices") or []:
        if d.get("type") != "disk" or not d.get("size") or d["name"].startswith(("loop", "zram", "ram", "nbd")):
            continue
        mounts = _mounts(d)
        disks.append({
            "path": d["path"], "name": d["name"], "size": int(d["size"]), "tran": d.get("tran") or "",
            "model": (d.get("model") or "").strip(), "serial": (d.get("serial") or "").strip(),
            "ptuuid": d.get("ptuuid") or "", "sector": int(d.get("log-sec") or 512),
            "ssd": not d.get("rota"), "ro": bool(d.get("ro")), "mounts": mounts,
            "parts": [n["path"] for n in _walk(d) if n is not d and n.get("type") == "part"],
            "system": any(not _removable_mount(m) for m in mounts),
            "storage": bool(storage_dev) and any(n.get("path") == storage_dev for n in _walk(d)),
            "fs": [f"{n.get('fstype')}{' ' + n['label'] if n.get('label') else ''}"
                   for n in _walk(d) if n.get("fstype")],
        })
    return disks


def list_disks(storage: str = "") -> list[dict]:
    rc, text, err = out(["lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,TYPE,TRAN,MODEL,SERIAL,PTUUID,RO,ROTA,LOG-SEC,"
                                                    "FSTYPE,LABEL,MOUNTPOINTS"])
    if rc != 0:
        raise RecoveryError(f"lsblk failed: {err.strip()}")
    return parse_disks(json.loads(text), source_of(storage) if storage else "")


def why_not_source(disk: dict) -> str:
    """Reason a drive must not be used as the customer drive, or ''."""
    if disk["system"]:
        return "this PC runs from it"
    if disk["storage"]:
        return "recovered data is stored on it"
    return ""


ID_KEYS = ("model", "serial", "size", "ptuuid")


def identity(disk: dict) -> dict:
    return {k: disk[k] for k in ("path", "sector", "ssd", "tran", *ID_KEYS)}


def same_drive(a: dict, b: dict) -> bool:
    """Same physical drive? USB docks can report one serial for every drive, so compare it all."""
    return all(a.get(k) == b.get(k) for k in ID_KEYS)


def find_drive(ident: dict, storage: str = "") -> dict | None:
    hits = [d for d in list_disks(storage) if same_drive(ident, d)]
    return hits[0] if len(hits) == 1 else None


def is_readonly(dev: str) -> bool:
    return out(["blockdev", "--getro", dev])[1].strip() == "1"


def protect(disk: dict) -> None:
    """Unmount a customer drive and set it (and its partitions) read-only in the kernel."""
    need_root()
    reason = why_not_source(disk)
    if reason:
        raise RecoveryError(f"{disk['path']} cannot be used: {reason}.")
    for m in sorted(disk["mounts"], key=len, reverse=True):
        rc, _o, err = out(["umount", m])
        if rc != 0:
            raise RecoveryError(f"could not unmount {m}: {err.strip()}. Close anything using it and retry.")
    for dev in [disk["path"], *disk["parts"]]:
        out(["blockdev", "--setro", dev])
        if not is_readonly(dev):
            raise RecoveryError(f"could not write-protect {dev}; not touching this drive.")


def guard_rule_text() -> str:
    # PROGRAM runs while the rule is read, so the drive is read-only before any
    # later rule can start an array. ANACONDA=1 is the documented switch in
    # 64-md-raid-assembly.rules that skips automatic RAID assembly.
    return ("# PNWC Recovery Console: new drives come up read-only and are not mounted.\n"
            "# Removed when the console closes, and by a reboot.\n"
            'SUBSYSTEM!="block", GOTO="pnwc_end"\n'
            'KERNEL=="loop*|dm-*|md*|zram*|ram*|nbd*|sr*", GOTO="pnwc_end"\n'
            'ACTION=="remove", GOTO="pnwc_end"\n'
            'ENV{UDISKS_AUTO}="0", ENV{ANACONDA}="1"\n'
            'ACTION=="add", PROGRAM="/usr/bin/blockdev --setro $devnode"\n'
            'LABEL="pnwc_end"\n')


def guard_on() -> bool:
    if os.geteuid() != 0:
        return False
    try:
        os.makedirs(os.path.dirname(GUARD_RULE), exist_ok=True)
        with open(GUARD_RULE, "w") as fh:
            fh.write(guard_rule_text())
    except OSError:
        return False
    return out(["udevadm", "control", "--reload"])[0] == 0


def guard_off() -> None:
    if os.geteuid() == 0 and os.path.exists(GUARD_RULE):
        os.remove(GUARD_RULE)
        out(["udevadm", "control", "--reload"])


def allow_writes(disk: dict) -> str:
    """Make one of OUR drives (storage or return drive) writable and mount it. Returns the mount point."""
    need_root()
    if disk["system"]:
        raise RecoveryError("that is the system drive; it is already usable.")
    for dev in [disk["path"], *disk["parts"]]:
        out(["blockdev", "--setrw", dev])
        out(["udevadm", "trigger", "--action=change", dev])      # tell udisks it is writable now
    out(["udevadm", "settle", "--timeout=10"])
    for m in disk["mounts"]:
        if out(["findmnt", "-no", "OPTIONS", m])[1].startswith("rw"):
            return m
        out(["umount", m])
    for dev in [*disk["parts"], disk["path"]]:
        cmd = br.as_desktop_user(["udisksctl", "mount", "--no-user-interaction", "-b", dev], USER)
        rc, text, _err = out(cmd)
        if rc != 0:                                   # polkit said no: mount as root, for the user
            rc, text, _err = out(["udisksctl", "mount", "--no-user-interaction", "-b", dev])
        m = re.search(r" at (/.+?)\.?\s*$", text)
        if rc == 0 and m:
            if not out(["findmnt", "-no", "OPTIONS", m.group(1)])[1].startswith("rw"):
                raise RecoveryError(f"{dev} only mounts read-only (full, dirty or damaged filesystem).")
            return m.group(1)
    raise RecoveryError(f"no mountable partition on {disk['path']}. Format it on another PC first.")


# ── Storage ────────────────────────────────────────────────────────────────────

def make_case(storage: str, session_name: str) -> str:
    """Create <storage>/<session>/, private to the desktop user."""
    case = os.path.join(storage, session_name)
    for path in (storage, case):
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
            give_to_user(path)
    try:
        os.chmod(case, 0o700)
    except OSError:
        pass
    marker = os.path.join(case, CASE_MARKER)
    if not os.path.exists(marker):
        with open(marker, "w") as fh:
            fh.write(session_name + "\n")
        give_to_user(marker)
    return case


def subfolder(case: str, *names: str) -> str:
    path = case
    for n in names:
        path = os.path.join(path, n)
        if not os.path.isdir(path):
            os.mkdir(path)
            give_to_user(path)
    return path


def delete_case(case: str, session_name: str) -> None:
    """Delete one case folder, only when its marker proves it is that case."""
    if os.path.islink(case) or os.path.basename(case) != session_name:
        raise RecoveryError("folder does not match this job; nothing deleted.")
    if (bc.read_text(os.path.join(case, CASE_MARKER)) or "") != session_name:
        raise RecoveryError(f"no matching {CASE_MARKER} in {case}; nothing deleted.")
    shutil.rmtree(case)


def storage_problem(path: str, size: int) -> str:
    """Why an image of this size cannot go there, or ''."""
    fstype = out(["findmnt", "-no", "FSTYPE", "-T", path])[1].strip()
    if fstype in ("vfat", "msdos") and size >= 4 * GIB:
        return "the storage drive is FAT32, which cannot hold files over 4 GB"
    if fstype in ("tmpfs", "ramfs"):
        return "that folder is in memory and is lost at reboot"
    free = shutil.disk_usage(path).free
    if free < size * 1.02:
        return f"needs {fmt_size(size)} but only {fmt_size(free)} is free"
    return ""


# ── Health ─────────────────────────────────────────────────────────────────────

def smart_check(disk: dict) -> tuple[dict, str]:
    """Return (check, raw smartctl text). Reads stored health data only; starts no self-test."""
    text = ""
    for extra in ([], ["-d", "sat"]):
        _rc, text, err = out(["smartctl", "-j", "-a", *extra, disk["path"]], timeout=60)
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        if data.get("ata_smart_attributes") or data.get("nvme_smart_health_information_log") or \
                (data.get("smart_status") or {}).get("passed") is not None:
            status, detail = br.evaluate_smart(disk["path"], data, False)
            raw = out(["smartctl", "-a", *extra, disk["path"]], timeout=60)[1]
            return bc.check("Drive health (SMART)", status, detail), raw
    return bc.check("Drive health (SMART)", "REVIEW",
                    "no health data through this connection; try a direct SATA/NVMe port"), text


def kernel_io_errors(name: str) -> dict:
    rc, text, _err = out(["journalctl", "-k", "-b", "--no-pager", "-o", "cat"], timeout=60)
    if rc != 0:
        return bc.check("Read errors in the system log", "REVIEW", "system log not readable")
    rx = re.compile(rf"(I/O error|critical (medium|target) error|Buffer I/O).*\b{re.escape(name)}(p?\d+)?\b")
    hits = [ln for ln in text.splitlines() if rx.search(ln)]
    if hits:
        return bc.check("Read errors in the system log", "REVIEW",
                        f"{len(hits)} since boot for {name} (may include a drive that used this name earlier)")
    return bc.check("Read errors in the system log", "PASS", "none since boot")


# ── Imaging ────────────────────────────────────────────────────────────────────

def parse_mapfile(text: str) -> dict:
    """Totals from a ddrescue mapfile: bytes per state, number of bad areas, finished flag."""
    totals = {"?": 0, "*": 0, "/": 0, "-": 0, "+": 0}
    current, areas = None, 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split()
        if current is None:
            current = f[1] if len(f) > 1 else "?"
            continue
        if len(f) < 3 or f[2] not in totals:
            raise ValueError(f"unexpected mapfile line: {line}")
        totals[f[2]] += int(f[1], 0)
        areas += f[2] in "*/-"
    return {"rescued": totals["+"], "untried": totals["?"], "bad": totals["*"] + totals["/"] + totals["-"],
            "bad_areas": areas, "finished": current == "+"}


def map_stats(path: str, size: int) -> dict:
    try:
        with open(path) as fh:
            st = parse_mapfile(fh.read())
    except (OSError, ValueError):
        st = {"rescued": 0, "untried": size, "bad": 0, "bad_areas": 0, "finished": False}
    st["size"] = size
    st["missing"] = max(0, size - st["rescued"])
    st["percent"] = 100.0 * st["rescued"] / size if size else 0.0
    return st


def pct(st: dict) -> str:
    """Percent that never rounds an incomplete image up to 100."""
    if st["missing"] == 0:
        return "100%"
    return f"{min(st['percent'], 99.9999):.4f}%"


IMAGE_PASSES = {
    "quick": ("Fast copy (skips hard areas)", ["--no-scrape", "--no-trim"]),
    "full": ("Read the hard areas", []),
    "retry": ("Retry bad sectors", None),
}


def image_cmd(src: str, sector: int, img: str, mapfile: str, which: str, retries: int = 3) -> list[str]:
    flags = ["-r", str(retries)] if which == "retry" else IMAGE_PASSES[which][1]
    return ["ddrescue", "-d", "-S", "-b", str(sector), *flags, src, img, mapfile]


# ── Volumes ────────────────────────────────────────────────────────────────────

ENCRYPTED = {"BitLocker": ("bitlk", "BitLocker", "the 48-digit recovery key (with dashes) or the password"),
             "crypto_LUKS": ("luks", "LUKS", "the LUKS passphrase"),
             "fvault2": ("fvault2", "FileVault 2", "the Mac password or recovery key")}
CONTAINERS = {
    "LVM2_member": "Linux LVM",
    "linux_raid_member": "Linux software RAID member: image every member, then assemble the copies by hand",
    "zfs_member": "ZFS pool member: import it read-only by hand",
    "isw_raid_member": "Intel RAID member: needs all drives of the set",
    "ddf_raid_member": "hardware RAID member: needs all drives of the set",
}
EXTENDED = {"5", "f", "85"}
# Filesystem -> (mount type, options) to try, in order. None of these replay a journal.
SAFE = "nodev,nosuid,noexec"
MOUNTS = {
    "ntfs": [("ntfs-3g", "ro"), ("ntfs3", "ro")],
    "vfat": [("vfat", "ro,iocharset=utf8")], "exfat": [("exfat", "ro")],
    "ext2": [("ext4", "ro,noload"), ("ext2", "ro")], "ext3": [("ext4", "ro,noload")], "ext4": [("ext4", "ro,noload")],
    "xfs": [("xfs", "ro,norecovery,nouuid")],
    "btrfs": [("btrfs", "ro,subvolid=5,rescue=nologreplay"), ("btrfs", "ro,subvolid=5,rescue=all")],
    "hfsplus": [("hfsplus", "ro")], "hfs": [("hfs", "ro")], "f2fs": [("f2fs", "ro,norecovery")],
    "jfs": [("jfs", "ro")], "udf": [("udf", "ro")], "iso9660": [("iso9660", "ro")],
    "ufs": [("ufs", "ro,ufstype=ufs2")],
}
# Filesystems The Sleuth Kit can search for deleted files.
SLEUTHKIT = {"ntfs", "vfat", "exfat", "ext2", "ext3", "ext4", "hfsplus", "hfs", "ufs"}


def probe(source: str, offset: int = 0, size: int = 0) -> dict:
    cmd = ["blkid", "-p", "-o", "export", "-O", str(offset)]
    if size:
        cmd += ["-S", str(size)]
    _rc, text, _err = out([*cmd, source], timeout=120)
    return dict(ln.split("=", 1) for ln in text.splitlines() if "=" in ln)


def _volume(n: int, offset: int, size: int, info: dict) -> dict:
    t = info.get("TYPE", "")
    return {"n": n, "offset": offset, "size": size, "type": t, "label": info.get("LABEL", ""),
            "encrypted": t in ENCRYPTED, "container": t in CONTAINERS}


def scan_volumes(source: str, sector: int = 512, size: int = 0) -> tuple[str, list[dict]]:
    """Return (partition table type or '', volumes) for an image or a drive."""
    whole = probe(source)
    if whole.get("TYPE"):                             # filesystem on the bare drive (common on USB sticks)
        return "", [_volume(1, 0, size or os.path.getsize(source), whole)]
    cmd = ["sfdisk", "-J"] + (["--sector-size", str(sector)] if sector != 512 else [])
    _rc, text, _err = out([*cmd, source], timeout=120)
    try:
        table = json.loads(text)["partitiontable"]
    except (json.JSONDecodeError, KeyError):
        return "", []
    vols = []
    unit = int(table.get("sectorsize") or sector)
    for n, p in enumerate(table.get("partitions") or [], 1):
        if table.get("label") == "dos" and str(p.get("type", "")).lower() in EXTENDED:
            continue
        off, length = p["start"] * unit, p["size"] * unit
        vols.append(_volume(n, off, length, probe(source, off, length)))
    return table.get("label", ""), vols


def describe(vol: dict) -> str:
    kind = vol["type"] or "not recognised (damaged, wiped or unsupported)"
    if vol["encrypted"]:
        kind = f"{ENCRYPTED[vol['type']][1]} - ENCRYPTED"
    elif vol["container"]:
        kind = CONTAINERS[vol["type"]]
    label = f' "{vol["label"]}"' if vol["label"] else ""
    return f"{fmt_size(vol['size']):>9}  {kind}{label}"


class Attached:
    """Context manager: attaches volumes read-only and always detaches them again."""

    def __init__(self, source: str, sector: int = 512):
        self.source, self.sector, self.undo, self.count = source, sector, [], 0

    def __enter__(self):
        need_root()
        os.makedirs(MOUNT_ROOT, mode=0o755, exist_ok=True)
        return self

    def __exit__(self, *_exc):
        for cmd in reversed(self.undo):
            rc, _o, err = out(cmd)
            if rc != 0:
                print(f"[!] Cleanup: {' '.join(cmd)}: {err.strip()}")
        self.undo = []
        return False

    def loop(self, vol: dict) -> str:
        cmd = ["losetup", "-f", "-r", "--show", "-o", str(vol["offset"]), "--sizelimit", str(vol["size"])]
        if self.sector != 512:
            cmd += ["-b", str(self.sector)]
        rc, text, err = out([*cmd, self.source])
        if rc != 0:
            raise RecoveryError(f"could not attach the volume: {err.strip()}")
        dev = text.strip()
        self.undo.append(["losetup", "-d", dev])
        return dev

    def unlock(self, dev: str, vol: dict, secret: str | None = None) -> str:
        """Open an encrypted volume read-only. cryptsetup asks for the key itself; it is never stored."""
        kind, title, _hint = ENCRYPTED[vol["type"]]
        name = f"pnwc_rec_{os.getpid()}_{len(self.undo)}"
        cmd = ["cryptsetup", "open", "--readonly", "--type", kind, dev, name]
        if secret is None:
            rc = subprocess.run([*cmd, "--tries", "3"], check=False).returncode
        else:
            rc = out([*cmd, "--key-file", "-"], stdin=secret, timeout=120)[0]
        if rc != 0:
            raise RecoveryError(f"{title} volume was not unlocked (wrong key, or its key data is damaged).")
        self.undo.append(["cryptsetup", "close", name])
        return f"/dev/mapper/{name}"

    def lvm(self, dev: str) -> list[str]:
        """Activate the volume group on dev read-only and return its logical volumes."""
        only = ["--devices", dev]
        rc, text, err = out(["pvs", *only, "--noheadings", "-o", "vg_name", dev])
        vg = text.strip()
        if rc != 0 or not vg:
            raise RecoveryError(f"no LVM volume group found: {err.strip()}")
        cfg = f'activation{{read_only_volume_list=["{vg}"]}}'
        out(["vgchange", *only, "-ay", "--config", cfg, vg], timeout=120)
        self.undo.append(["vgchange", *only, "-an", vg])
        _rc, text, _err = out(["lvs", *only, "--noheadings", "-o", "lv_path", vg])
        return [p.strip() for p in text.splitlines() if p.strip() and os.path.exists(p.strip())]

    def open_volume(self, vol: dict, secret: str | None = None) -> list[tuple[str, str]]:
        """Return [(device, filesystem)] for a volume, unlocking and activating as needed."""
        dev, fstype = self.loop(vol), vol["type"]
        if fstype in ENCRYPTED:
            dev = self.unlock(dev, vol, secret)
            fstype = probe(dev).get("TYPE", "")
        if fstype == "LVM2_member":
            return [(lv, probe(lv).get("TYPE", "")) for lv in self.lvm(dev)]
        return [(dev, fstype)]

    def mount(self, dev: str, fstype: str) -> str:
        self.count += 1
        point = os.path.join(MOUNT_ROOT, f"{os.getpid()}_{self.count}")
        os.makedirs(point, exist_ok=True)
        errors = []
        for kind, opts in MOUNTS.get(fstype, []):
            rc, _o, err = out(["mount", "-t", kind, "-o", f"{opts},{SAFE}", dev, point], timeout=300)
            if rc == 0:
                self.undo += [["rmdir", point], ["umount", point]]
                return point
            errors.append(f"{kind}: {err.strip().splitlines()[0] if err.strip() else rc}")
        os.rmdir(point)
        raise RecoveryError(f"could not open the {fstype or 'unknown'} filesystem ({'; '.join(errors) or 'unsupported'})")


# ── Recovering files ───────────────────────────────────────────────────────────

OS_EXCLUDES = {
    "Windows": ["/Windows", "/Program Files", "/Program Files (x86)", "/ProgramData", "/PerfLogs", "/Recovery",
                "/$WinREAgent", "/$Windows.~BT", "/$Windows.~WS"],
    "macOS": ["/System", "/Library", "/Applications", "/private", "/usr", "/bin", "/sbin", "/opt", "/cores",
              "/.Spotlight-V100", "/.fseventsd", "/.DocumentRevisions-V100"],
    "Linux": ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var/cache", "/var/log", "/var/lib/pacman",
              "/var/lib/flatpak", "/var/lib/snapd", "/snap"],
}
ALWAYS_EXCLUDE = ["/pagefile.sys", "/hiberfil.sys", "/swapfile.sys", "/swapfile", "/System Volume Information",
                  "/proc", "/sys", "/dev", "/run"]


def guess_os(names: list[str]) -> str:
    """OS or device kind from the names in a volume's top folder."""
    low = {n.lower() for n in names}
    if "windows" in low and low & {"users", "program files", "documents and settings"}:
        return "Windows"
    if {"system", "library"} <= low:
        return "macOS"
    if {"etc", "usr"} <= low or {"@", "@home"} <= low:
        return "Linux"
    if "dcim" in low:
        return "Camera / phone card"
    if "users" in low:
        return "Windows or macOS data"
    if low & {"lost+found", "home"}:
        return "Linux data"
    return "Data drive"


def rsync_cmd(src: str, dest: str, os_name: str, user_files_only: bool) -> list[str]:
    ex = list(ALWAYS_EXCLUDE)
    if user_files_only:
        ex += OS_EXCLUDES.get(os_name, [])
    if os_name == "Linux":                            # btrfs roots live in /@
        ex += ["/@" + e for e in ex]
    cmd = ["rsync", "-rlt", "--safe-links", "--partial", "--info=progress2,stats1", "--no-inc-recursive",
           "--chmod=Du=rwx,Dgo=,Fu=rw,Fgo="]
    if USER is not None:
        cmd.append(f"--chown={USER.pw_uid}:{USER.pw_gid}")
    return [*cmd, *[f"--exclude={e}" for e in ex], src.rstrip("/") + "/", dest.rstrip("/") + "/"]


def tsk_cmd(source: str, dest: str, offset: int = 0, sector: int = 512, allocated: bool = False,
            pool_block: str = "") -> list[str]:
    """tsk_recover: deleted files by default, existing files with allocated=True."""
    cmd = ["tsk_recover"]
    if allocated:
        cmd.append("-a")
    if sector != 512:
        cmd += ["-b", str(sector)]
    if offset:
        cmd += ["-o", str(offset // sector)]
    if pool_block:
        cmd += ["-P", "apfs", "-B", pool_block]
    return [*cmd, source, dest]


def parse_pstat(text: str) -> list[dict]:
    """APFS volumes from Sleuth Kit `pstat` output."""
    vols: list[dict] = []
    for line in text.splitlines():
        line = line.strip("|+-> \t")
        if m := re.match(r"APSB Block Number:\s*(\d+)", line):
            vols.append({"block": m.group(1), "name": "", "encrypted": False})
        elif vols and (m := re.match(r"Name(?: \(Role\))?:\s*(.+)", line)):
            vols[-1]["name"] = m.group(1)
        elif vols and (m := re.match(r"Encrypted:\s*(\w+)", line)):
            vols[-1]["encrypted"] = m.group(1).lower() == "yes"
    return vols


def apfs_volumes(source: str, offset: int, sector: int) -> list[dict]:
    cmd = ["pstat"] + (["-b", str(sector)] if sector != 512 else [])
    _rc, text, _err = out([*cmd, "-o", str(offset // sector), source], timeout=300)
    return parse_pstat(text)


# PhotoRec family names (7.2). "mov" covers mp4/heic, "riff" avi/wav/webp, "zip" docx/xlsx/pptx,
# "doc" the old Office formats, "tif" most camera raw files.
CARVE_SETS = {
    "photos": "jpg png gif bmp tif psd raf orf rw2 crw x3f mrw mov riff".split(),
    "documents": "pdf doc zip mdb sqlite pst one wpd indd dwg qbb tax".split(),
    "video_audio": "mov riff mkv mpg asf m2ts flv mp3 flac ogg aif amr".split(),
    "archives": "7z rar gz zip tib kdbx".split(),
    "text": ["txt"],
}
CARVE_DEFAULT = ["photos", "documents", "video_audio"]


def photorec_cmd(source: str, dest: str, log: str, sets: list[str]) -> list[str]:
    fams = list(dict.fromkeys(f for s in sets for f in CARVE_SETS[s]))
    fileopt = "everything,disable," + ",".join(f"{f},enable" for f in fams)
    return ["photorec", "/log", "/logname", log, "/d", dest, "/cmd", source,
            f"partition_none,options,fileopt,{fileopt},wholespace,search"]


# ── Checking recovered files ───────────────────────────────────────────────────

CATEGORIES = {
    "Photos": "jpg jpeg png gif bmp tif tiff heic heif webp psd raw cr2 cr3 nef arw dng orf raf rw2 crw x3f mrw",
    "Documents": "pdf doc docx xls xlsx ppt pptx odt ods odp rtf txt csv md pages numbers key wpd one",
    "Video": "mp4 mov avi mkv wmv mpg mpeg m2ts mts m4v flv 3gp webm asf",
    "Audio": "mp3 wav flac m4a ogg wma aac aif aiff amr",
    "Email & databases": "pst ost eml msg mbox dbx mdb accdb sqlite db qbw qbb tax",
    "Archives": "zip 7z rar gz tar bz2 xz iso",
}
_CAT = {e: c for c, exts in CATEGORIES.items() for e in exts.split()}
_OLE, _PK = b"\xd0\xcf\x11\xe0", b"PK"
MAGIC = {
    "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"], "png": [b"\x89PNG"], "gif": [b"GIF8"], "bmp": [b"BM"],
    "psd": [b"8BPS"], "tif": [b"II", b"MM"], "tiff": [b"II", b"MM"], "zip": [_PK], "docx": [_PK, _OLE],
    "xlsx": [_PK, _OLE], "pptx": [_PK, _OLE], "odt": [_PK], "ods": [_PK], "odp": [_PK], "doc": [_OLE, b"{\\rtf", _PK],
    "xls": [_OLE, _PK, b"<", b"\x09\x08"], "ppt": [_OLE, _PK], "7z": [b"7z\xbc\xaf"], "rar": [b"Rar!"],
    "gz": [b"\x1f\x8b"], "pst": [b"!BDN"], "ost": [b"!BDN"], "mkv": [b"\x1a\x45\xdf\xa3"], "flac": [b"fLaC", b"ID3"],
}


def judge(ext: str, size: int, head: bytes, all_zero: bool) -> str:
    """'ok', 'empty', 'blank' (only zero bytes) or 'damaged' (start does not match its type)."""
    if size == 0:
        return "empty"
    if all_zero:
        return "blank"
    if ext == "pdf":
        return "ok" if b"%PDF" in head else "damaged"
    sigs = MAGIC.get(ext)
    return "ok" if not sigs or head.startswith(tuple(sigs)) else "damaged"


def check_files(case: str, folders: list[str], progress=None) -> dict:
    """Read every recovered file once: SHA-256 manifest, counts by type, damage signs."""
    res = {"files": 0, "bytes": 0, "categories": {}, "ok": 0, "empty": 0, "blank": 0, "damaged": 0,
           "unreadable": 0, "folders": {}}
    manifest = os.path.join(case, "manifest.csv")
    with open(manifest, "w", newline="", encoding="utf-8", errors="surrogateescape") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "bytes", "sha256", "state"])
        for folder in folders:
            count = 0
            for root, _dirs, files in os.walk(os.path.join(case, folder)):
                for name in sorted(files):
                    path = os.path.join(root, name)
                    if os.path.islink(path) or not os.path.isfile(path) or \
                            (folder == "carved" and name in ("report.xml", "photorec.log")):
                        continue
                    ext = os.path.splitext(name)[1].lower().lstrip(".")
                    sha, size, head, zero = hashlib.sha256(), 0, b"", True
                    try:
                        with open(path, "rb") as f:
                            while chunk := f.read(1 << 20):
                                head = head or chunk[:1024]
                                zero = zero and chunk.count(0) == len(chunk)
                                sha.update(chunk)
                                size += len(chunk)
                        state = judge(ext, size, head, zero)
                    except OSError:
                        state = "unreadable"
                    w.writerow([os.path.relpath(path, case), size, sha.hexdigest(), state])
                    res[state] += 1
                    res["files"] += 1
                    res["bytes"] += size
                    cat = _CAT.get(ext, "Other")
                    res["categories"][cat] = res["categories"].get(cat, 0) + 1
                    count += 1
                    if progress and res["files"] % 500 == 0:
                        progress(res)
            res["folders"][folder] = count
    give_to_user(manifest)
    return res


def count_files(path: str) -> tuple[int, int]:
    n = size = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                size += os.lstat(os.path.join(root, f)).st_size
                n += 1
            except OSError:
                pass
    return n, size
