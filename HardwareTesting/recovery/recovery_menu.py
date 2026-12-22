#!/usr/bin/env python3
"""
recovery_menu.py — PNWC Recovery Console v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Menu-driven data recovery for customer drives from Windows, macOS, Linux
and cameras. It works like the PNWC Bench Console (job, session, reports,
email) but only does recovery:

  assess the drive -> image it -> find its volumes -> copy the files ->
  search for deleted files -> carve by file type -> check -> report

The customer drive is write-protected as soon as it is picked, and every
step after imaging works from the image.

  sudo python3 recovery_menu.py
  sudo python3 recovery_menu.py --client "Jane Doe"
  sudo python3 recovery_menu.py --session ~/Documents/recovery_sessions/<folder>
  sudo python3 recovery_menu.py --self-test     # practice drive, checks this PC

Reports and logs go to ~/Documents/recovery_sessions. Images and customer
files go to the storage folder and are never emailed.

Uses only the Python standard library and the scripts beside it.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.join(os.path.dirname(HERE), "py"))
import recovery_core as rc  # noqa: E402
import bench_common as bc  # noqa: E402
import bench_mail as bm  # noqa: E402
import bench_menu as ui  # noqa: E402
import bench_run as br  # noqa: E402
from bench_menu import ask, pause, yes  # noqa: E402

SCRIPT = "recovery_menu.py v1.0"
STAGES = {
    "assess": "Drive assessment",
    "image": "Drive image",
    "analyze": "Volumes found",
    "copy": "Copy existing files",
    "deleted": "Deleted file search",
    "carve": "Carve by file type",
    "check": "Recovered file check",
}
FOLDERS = {"copy": "copied", "deleted": "deleted", "carve": "carved"}
DEFAULTS = {"storage": "", "retries": 3, "user_files_only": True, "carve": rc.CARVE_DEFAULT}

S: dict = {}
STATE: dict = {}
SESSION = ""


# ── Settings and session ───────────────────────────────────────────────────────

def config_path() -> str:
    return os.path.join(bm.desktop_home(), ".config", "pnwc-bench", "recovery.json")


def load_settings() -> None:
    S.clear()
    S.update(DEFAULTS, storage=os.path.join(bm.desktop_home(), "Recovery"))
    try:
        with open(config_path()) as fh:
            S.update({k: v for k, v in json.load(fh).items() if k in DEFAULTS})
    except (OSError, json.JSONDecodeError):
        pass


def save_settings() -> None:
    path = config_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as fh:
        json.dump(S, fh, indent=2)
    rc.give_to_user(os.path.dirname(path), path)


def sessions_parent() -> str:
    return os.path.join(bm.desktop_home(), "Documents", "recovery_sessions")


def new_state(client: str = "") -> dict:
    return {"schema": "pnwc-recovery-session/1", "tool": SCRIPT, "verdict": "IN PROGRESS",
            "job": {"client": client, "ticket": "", "device": "", "technician": "", "notes": "", "wanted": ""},
            "drive": None, "image": None, "case": "", "volumes": [], "stages": {}, "planned": [], "runs": []}


def save() -> None:
    if not SESSION:
        return
    STATE["client"] = STATE["job"].get("client", "")
    STATE["planned"] = [k for k in STAGES if k in STATE["stages"]]
    STATE["verdict"] = outcome()
    br.save_state(SESSION, STATE)
    ui.chown_tree(SESSION)


def ensure_session() -> None:
    global SESSION
    if SESSION:
        return
    parent = sessions_parent()
    name = f"{bc.now_stamp()}_{br.slug(STATE['job'].get('client') or 'recovery')}"
    os.makedirs(os.path.join(parent, name), exist_ok=True)
    rc.give_to_user(os.path.dirname(parent), parent)
    SESSION = os.path.join(parent, name)
    STATE["started"] = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
    save()


def load_session(path: str) -> bool:
    global SESSION, STATE
    try:
        with open(os.path.join(path, "session.json")) as fh:
            data = json.load(fh)
        if data.get("schema") != "pnwc-recovery-session/1":
            raise ValueError("not a recovery session")
    except (OSError, ValueError) as exc:
        print(f"[!] Cannot open {path}: {exc}")
        return False
    STATE, SESSION = {**new_state(), **data}, os.path.abspath(path)
    return True


def case_dir() -> str:
    """Storage folder for this job's image and files."""
    ensure_session()
    if not STATE["case"]:
        STATE["case"] = os.path.join(S["storage"], os.path.basename(SESSION))
    if STATE["stages"].get("image") and not os.path.isdir(STATE["case"]):
        raise rc.RecoveryError(f"{STATE['case']} is not available. Plug in and mount the storage drive first.")
    rc.make_case(os.path.dirname(STATE["case"]), os.path.basename(STATE["case"]))
    save()
    return STATE["case"]


def record(key: str, checks: list[dict], t0: float, interrupted: bool = False, **extra) -> None:
    verdict = bc.overall_verdict(checks, interrupted)
    entry = {"verdict": verdict, "checks": checks, "duration_s": round(time.time() - t0),
             "started": f"{datetime.datetime.fromtimestamp(t0):%Y-%m-%d %H:%M:%S}", **extra}
    STATE["stages"][key] = entry
    STATE["runs"].append({"test": key, "verdict": verdict, "started": entry["started"],
                          "duration_s": entry["duration_s"]})
    save()
    print(f"\n  {bc.ICONS.get(verdict, '')}  {STAGES[key]}: {verdict}  ({bc.fmt_duration(entry['duration_s'])})")
    for c in checks:
        print(f"      {c['status']:<6} {c['name']}: {c['detail']}")


def outcome() -> str:
    """Overall result for the customer. Drive health does not count against the recovery."""
    st = STATE["stages"]
    if "check" not in st:
        if not any(k in st for k in FOLDERS):
            return "IN PROGRESS"
        got = sum(st[k].get("files", 0) for k in FOLDERS if k in st)
        return "FILES RECOVERED, NOT CHECKED" if got else "NOTHING RECOVERED YET"
    if not st["check"].get("files"):
        return "NOTHING RECOVERED"
    clean = all(st[k]["verdict"] == "PASS" for k in ("image", "copy", "check") if k in st) and "copy" in st
    return "RECOVERED" if clean else "PARTLY RECOVERED"


# ── Screen ─────────────────────────────────────────────────────────────────────

def drive_line(d: dict) -> str:
    kind = "SSD" if d["ssd"] else "HDD/flash"
    return f"{d['model'] or 'unknown model'}  S/N {d['serial'] or '-'}  {rc.fmt_size(d['size'])}  {kind}"


def header(title: str) -> None:
    print("\033[2J\033[H", end="")
    print("=" * 74)
    print(f"  PNWC Recovery Console  |  {title}")
    job = STATE["job"]
    ticket = f"  ticket {job['ticket']}" if job.get("ticket") else ""
    print(f"  Job: {job.get('client') or '(no client set)'}{ticket}   Root: {'yes' if os.geteuid() == 0 else 'NO'}")
    print(f"  Drive: {drive_line(STATE['drive']) if STATE['drive'] else '(none picked)'}")
    img = STATE["image"]
    if img:
        done = f"{img['percent_text']} read" if img.get("percent_text") else "added from a file"
        print(f"  Image: {img['path']}  ({done})")
    if SESSION:
        print(f"  Session: {SESSION}")
    print("=" * 74)


def guarded(step, *args) -> None:
    """Run one menu step; problems are explained, never a crash."""
    try:
        step(*args)
    except rc.RecoveryError as exc:
        print(f"\n[!] {exc}")
    except (OSError, ValueError) as exc:
        print(f"\n[!] {type(exc).__name__}: {exc}")
    finally:
        save()
    pause()


# ── Step: pick the drive ───────────────────────────────────────────────────────

def show_disks(disks: list[dict]) -> None:
    for n, d in enumerate(disks, 1):
        reason = rc.why_not_source(d)
        flag = f"  << NOT SELECTABLE: {reason}" if reason else ("  [read-only]" if d["ro"] else "")
        print(f"   {n}) {d['path']:<14} {drive_line(d)}  {d['tran']}{flag}")
        if d["fs"]:
            print(f"        contains: {', '.join(d['fs'])}")


def pick_drive() -> None:
    header("Pick the customer drive")
    rc.need_root()
    disks = rc.list_disks(S["storage"])
    show_disks(disks)
    c = ask("\nNumber of the CUSTOMER drive (Enter to cancel)")
    if not c.isdigit() or not 1 <= int(c) <= len(disks):
        return
    d = disks[int(c) - 1]
    if rc.why_not_source(d):
        raise rc.RecoveryError(f"{d['path']} cannot be used: {rc.why_not_source(d)}.")
    if STATE["image"] and STATE["drive"] and not rc.same_drive(STATE["drive"], d):
        if any(STATE["drive"][k] != d[k] for k in ("model", "serial", "size")):
            raise rc.RecoveryError("this job already has an image of a different drive. Start a new job for this one.")
        print("\n[!] Same model, serial and size, but the partition table ID differs. A failing drive can do that,"
              "\n    and so can a different drive in the same USB dock. Mixing two drives ruins the image.")
        if not yes("Are you certain this is the same physical drive?"):
            return
    print(f"\n  {drive_line(d)}\n  Check the model and serial against the label on the drive.")
    if not yes("Is this the customer drive?"):
        return
    rc.protect(d)
    STATE["drive"] = rc.identity(d)
    ensure_session()
    print(f"  {d['path']} is write-protected. Next: assess it.")


def live_drive() -> dict:
    """The picked drive, confirmed still attached and write-protected."""
    if not STATE["drive"]:
        raise rc.RecoveryError("pick the customer drive first.")
    d = rc.find_drive(STATE["drive"], S["storage"])
    if d is None:
        raise rc.RecoveryError("the customer drive is not attached (or cannot be told apart from another one). "
                               "Reconnect it the same way as before and pick it again.")
    rc.protect(d)
    STATE["drive"]["path"] = d["path"]
    return d


# ── Step: assess ───────────────────────────────────────────────────────────────

def assess() -> None:
    header("Assess the drive")
    d = live_drive()
    t0 = time.time()
    print("  Questions first: they decide whether the drive should be read at all.\n")
    noise = yes("Clicking, grinding, beeping, burnt smell or liquid damage?")
    drops = yes("Does it disconnect, or take several tries to be detected?")
    checks = [bc.check("Physical condition", "FAIL" if noise else "PASS",
                       "signs of physical damage" if noise else "no signs of physical damage reported"),
              bc.check("Connection", "REVIEW" if drops else "PASS",
                       "drops out or is slow to appear" if drops else "stable")]
    if noise:
        print("\n  STOP: power the drive off now. Every spin-up can destroy more data. A drive with these"
              "\n  signs belongs with a clean-room recovery lab. SMART was not read, to spare the drive.")
    else:
        rc.need("smartctl")
        smart, raw = rc.smart_check(d)
        checks += [smart, rc.kernel_io_errors(d["name"])]
        with open(os.path.join(SESSION, "smart.txt"), "w") as fh:
            fh.write(raw)
    if d["ssd"]:
        checks.append(bc.check("Deleted files", "INFO", "SSD: the drive normally erases deleted files by itself "
                                                        "(TRIM), so deleted files are often gone for good"))
    record("assess", checks, t0)


# ── Step: image ────────────────────────────────────────────────────────────────

def image_drive() -> None:
    header("Image the drive")
    rc.need("ddrescue")
    d = live_drive()
    if STATE["image"] and STATE["image"].get("external"):
        raise rc.RecoveryError("this job uses an image added from a file. Start a new job to image a drive.")
    assessed = STATE["stages"].get("assess")
    if not assessed and not yes("The drive has not been assessed yet. Image it anyway?"):
        return
    if assessed and any(c["name"] == "Physical condition" and c["status"] == "FAIL" for c in assessed["checks"]):
        print("  This drive shows physical damage. Reading it can destroy what a lab could still save.")
        if ask("  Type RISK to image it anyway") != "RISK":
            return
    case = case_dir()
    img, mapfile = os.path.join(case, "image.img"), os.path.join(case, "image.map")
    if os.path.exists(img) != os.path.exists(mapfile):
        raise rc.RecoveryError(f"image and mapfile do not match up in {case}; move the leftover file away first.")
    st = rc.map_stats(mapfile, d["size"])
    if os.path.exists(img):
        print(f"  Continuing the image: {rc.pct(st)} read, {rc.fmt_size(st['missing'])} missing.")
    problem = rc.storage_problem(case, st["missing"])
    if problem:
        print(f"\n[!] Storage: {problem}.")
        if "free" not in problem or not yes("Empty areas take no space, so it may still fit. Try anyway?"):
            return
    weak = assessed and assessed["verdict"] != "PASS"
    print(f"""
   1) Fast copy only: easy areas first, skips hard spots {'<- suggested, drive looks weak' if weak else ''}
   2) Full: fast copy, then the hard areas {'' if weak else '<- suggested'}
   3) Full + {S['retries']} retries of bad sectors (hard on a dying drive)
   Ctrl+C pauses. Choosing this step again continues where it stopped.
""")
    choice = ask("Choose", "1" if weak else "2")
    plan = {"1": ["quick"], "2": ["quick", "full"], "3": ["quick", "full", "retry"]}.get(choice)
    if not plan:
        return
    t0, stopped, code = time.time(), False, 0
    for which in plan:
        before = rc.map_stats(mapfile, d["size"])
        if before["missing"] == 0:
            break
        print(f"\n{'━' * 70}\n{rc.IMAGE_PASSES[which][0]}\n{'━' * 70}")
        code, stopped = rc.run_tty(rc.image_cmd(d["path"], d["sector"], img, mapfile, which, S["retries"]))
        rc.give_to_user(img, mapfile)
        if stopped or code != 0:
            break
    if not os.path.exists(img):
        raise rc.RecoveryError(f"ddrescue wrote no image (exit code {code}).")
    st = rc.map_stats(mapfile, d["size"])
    STATE["image"] = {"path": img, "map": mapfile, "sector": d["sector"], "size": d["size"], "external": False,
                      "percent_text": rc.pct(st), "missing": st["missing"]}
    detail = (f"{rc.pct(st)} of {rc.fmt_size(st['size'])} read; {rc.fmt_size(st['missing'])} missing "
              f"in {st['bad_areas']} bad area(s)")
    checks = [bc.check("Sectors read", "PASS" if st["missing"] == 0 else "REVIEW" if st["rescued"] else "FAIL", detail)]
    if code != 0 and not stopped:
        checks.append(bc.check("ddrescue", "REVIEW", f"stopped early with exit code {code}"))
    if rc.find_drive(STATE["drive"], S["storage"]) is None:
        checks.append(bc.check("Drive still attached", "REVIEW", "the drive dropped off; power-cycle it, pick it "
                                                                 "again and continue the image"))
    record("image", checks, t0, stopped)
    if st["missing"] and not stopped:
        print("\n  Gaps are left as zeros. Files that sat on them will be damaged.")


def use_image_file() -> None:
    header("Use an existing image file")
    if STATE["image"]:
        raise rc.RecoveryError("this job already has an image. Start a new job for another one.")
    path = os.path.abspath(os.path.expanduser(ask("Path to a raw image (.img, .dd, .raw)")))
    if not os.path.isfile(path):
        raise rc.RecoveryError(f"no file at {path}")
    with open(path, "rb") as fh:
        head = fh.read(8)
    if head.startswith((b"EVF\x09", b"QFI\xfb", b"KDMV", b"vhdxfile")):
        raise rc.RecoveryError("that is an E01 or virtual disk file, not a raw image. Convert it first with "
                               "ewfexport or qemu-img convert -O raw.")
    sector = ask("Sector size (512, or 4096 for some large drives)", "512")
    STATE["image"] = {"path": path, "map": "", "sector": 4096 if sector == "4096" else 512,
                      "size": os.path.getsize(path), "external": True}
    ensure_session()
    print("  Added. It is only ever opened read-only.")


def source() -> tuple[str, int, int]:
    """(path, sector size, size) to recover from: the image, or a healthy drive if the tech insists."""
    img = STATE["image"]
    if img:
        if not os.path.exists(img["path"]):
            raise rc.RecoveryError(f"image not found: {img['path']}. Is the storage drive plugged in?")
        return img["path"], img["sector"], img["size"]
    d = live_drive()
    if STATE["stages"].get("assess", {}).get("verdict") != "PASS":
        raise rc.RecoveryError("image the drive first. Working straight from a drive is only offered when its "
                               "assessment passed.")
    print("  There is no image yet. The safe way is to image first and work from the copy.")
    if not yes("Work straight from the (write-protected) drive anyway?"):
        raise rc.RecoveryError("choose Image the drive first.")
    return d["path"], d["sector"], d["size"]


# ── Step: find volumes ─────────────────────────────────────────────────────────

def analyze(src: tuple | None = None) -> None:
    header("Find volumes")
    path, sector, size = src or source()
    t0 = time.time()
    table, vols = rc.scan_volumes(path, sector, size)
    STATE["volumes"] = vols
    print(f"  Partition table: {table or 'none'}\n")
    checks = []
    for v in vols:
        print(f"   {v['n']}) {rc.describe(v)}")
        status = "PASS" if v["type"] in rc.MOUNTS or v["type"] == "apfs" else "REVIEW"
        if v["size"] < 64 * 1024 ** 2 and not v["type"]:
            status = "INFO"                           # small reserved partitions hold no files
        if v["type"] == "swap":
            status = "INFO"
        checks.append(bc.check(f"Volume {v['n']}", status, rc.describe(v).strip()))
    if not vols:
        checks.append(bc.check("Volumes", "REVIEW", "no partitions or filesystem found; try TestDisk for lost "
                                                    "partitions, then carving"))
    record("analyze", checks, t0)


def pick_volumes(kinds, what: str) -> list[dict]:
    if not STATE["volumes"]:
        analyze()
    vols = [v for v in STATE["volumes"] if kinds(v)]
    if not vols:
        raise rc.RecoveryError(f"no volume here can be used for: {what}. See TestDisk or carving in the menu.")
    print()
    for n, v in enumerate(vols, 1):
        print(f"   {n}) {rc.describe(v)}")
    raw = ask("\nVolumes (numbers separated by spaces, or 'all')", "all")
    if raw.lower() == "all":
        return vols
    return [vols[int(t) - 1] for t in dict.fromkeys(re.split(r"[ ,]+", raw)) if t.isdigit() and 1 <= int(t) <= len(vols)]


def openable(v: dict) -> bool:
    return v["type"] in rc.MOUNTS or v["type"] in rc.ENCRYPTED or v["type"] in ("apfs", "LVM2_member")


def announce_key(v: dict) -> None:
    if v["encrypted"]:
        _k, title, hint = rc.ENCRYPTED[v["type"]]
        print(f"\n  Volume {v['n']} is encrypted with {title}. The customer must supply {hint}.\n"
              "  It is typed straight into cryptsetup and is not saved.")


# ── Step: copy existing files ──────────────────────────────────────────────────

def copy_files(src: tuple | None = None, vols: list[dict] | None = None) -> None:
    header("Copy existing files")
    rc.need_root()
    rc.need("rsync", "losetup")
    path, sector, size = src or source()
    vols = vols or pick_volumes(openable, "copying files")
    t0, checks, stopped = time.time(), [], False
    dest_root = rc.subfolder(case_dir(), "copied")
    for v in vols:
        if stopped:
            break
        name = f"Volume {v['n']}"
        dest = rc.subfolder(dest_root, f"volume{v['n']}")
        print(f"\n{'━' * 70}\n{name}: {rc.describe(v).strip()}\n{'━' * 70}")
        try:
            if v["type"] == "apfs":
                stopped = copy_apfs(path, sector, v, dest, checks)
                continue
            announce_key(v)
            with rc.Attached(path, sector) as at:
                opened = at.open_volume(v)
                for i, (dev, fstype) in enumerate(opened, 1):
                    target = dest if len(opened) == 1 else rc.subfolder(dest, f"part{i}")
                    if fstype == "swap":
                        continue
                    stopped = copy_mounted(at, dev, fstype, name, target, checks) or stopped
        except rc.RecoveryError as exc:
            checks.append(bc.check(name, "FAIL", str(exc)))
    files, nbytes = rc.count_files(dest_root)
    record("copy", checks, t0, stopped, files=files, bytes=nbytes)


def copy_mounted(at, dev: str, fstype: str, name: str, target: str, checks: list) -> bool:
    try:
        mnt = at.mount(dev, fstype)
    except rc.RecoveryError as exc:
        if fstype != "btrfs":
            raise
        print(f"  {exc}\n  Trying btrfs restore, which reads damaged btrfs volumes without mounting.")
        code, stopped = rc.run_tty(["btrfs", "restore", "-i", dev, target])
        ui.chown_tree(target)
        n = rc.count_files(target)[0]
        checks.append(bc.check(name, "REVIEW" if n else "FAIL", f"btrfs restore got {n} files (exit code {code})"))
        return stopped
    os_name = rc.guess_os(os.listdir(mnt))
    only = S["user_files_only"]
    print(f"  Looks like: {os_name}. Copying {'customer files (system folders skipped)' if only else 'everything'}.")
    code, stopped = rc.run_tty(rc.rsync_cmd(mnt, target, os_name, only))
    n, nbytes = rc.count_files(target)
    detail = f"{os_name}, {fstype}: {n} files, {rc.fmt_size(nbytes)}"
    if code != 0 and not stopped:
        why = "some files could not be read" if code in (23, 24) else f"rsync stopped with exit code {code}"
        if shutil.disk_usage(target).free < 64 * 1024 ** 2:
            why = "the storage drive is full"
        checks.append(bc.check(name, "REVIEW" if n else "FAIL", f"{detail}; {why}"))
    else:
        checks.append(bc.check(name, "PASS" if n else "REVIEW", detail))
    return stopped


def copy_apfs(path: str, sector: int, v: dict, dest: str, checks: list) -> bool:
    """Linux has no APFS driver, so The Sleuth Kit reads it. File dates are not kept."""
    rc.need("tsk_recover", "pstat")
    stopped = False
    found = rc.apfs_volumes(path, v["offset"], sector)
    if not found:
        raise rc.RecoveryError("APFS container could not be read.")
    for i, a in enumerate(found, 1):
        name = f"Volume {v['n']} APFS {i} ({a['name'] or 'unnamed'})"
        if a["encrypted"]:
            checks.append(bc.check(name, "REVIEW", "FileVault-encrypted APFS: not supported here; unlock it on a Mac"))
            continue
        target = rc.subfolder(dest, f"apfs{i}")
        cmd = rc.tsk_cmd(path, target, v["offset"], sector, allocated=True, pool_block=a["block"])
        _code, stopped = rc.run_tty(as_owner(cmd, path))
        ui.chown_tree(target)
        n, nbytes = rc.count_files(target)
        checks.append(bc.check(name, "PASS" if n else "REVIEW", f"{n} files, {rc.fmt_size(nbytes)}"))
        if stopped:
            break
    return stopped


def as_owner(cmd: list[str], path: str) -> list[str]:
    """Parse untrusted disk data without root when the source is an image file the desktop user can read."""
    if rc.USER is not None and os.path.isfile(path) and \
            rc.out(["runuser", "-u", rc.USER.pw_name, "--", "test", "-r", path])[0] == 0:
        return ["runuser", "-u", rc.USER.pw_name, "--", *cmd]
    return cmd


# ── Step: deleted files ────────────────────────────────────────────────────────

def deleted_files(src: tuple | None = None, vols: list[dict] | None = None) -> None:
    header("Search for deleted files")
    rc.need("tsk_recover")
    path, sector, _size = src or source()
    vols = vols or pick_volumes(lambda v: v["type"] in rc.SLEUTHKIT or v["encrypted"], "a deleted file search")
    t0, checks, stopped = time.time(), [], False
    root = rc.subfolder(case_dir(), "deleted")
    print("\n  Reads the filesystem records for files marked as deleted. Names usually survive;\n"
          "  contents may be partly overwritten. This can take a long time.")
    for v in vols:
        if stopped:
            break
        name, dest = f"Volume {v['n']}", rc.subfolder(root, f"volume{v['n']}")
        before = rc.count_files(dest)[0]
        try:
            if v["encrypted"]:
                rc.need_root()
                announce_key(v)
                with rc.Attached(path, sector) as at:
                    dev, fstype = at.open_volume(v)[0]
                    if fstype not in rc.SLEUTHKIT:
                        raise rc.RecoveryError(f"deleted file search does not support {fstype or 'this filesystem'}")
                    code, stopped = rc.run_tty(rc.tsk_cmd(dev, dest, 0, sector))
            else:
                code, stopped = rc.run_tty(as_owner(rc.tsk_cmd(path, dest, v["offset"], sector), path))
        except rc.RecoveryError as exc:
            checks.append(bc.check(name, "FAIL", str(exc)))
            continue
        ui.chown_tree(dest)
        n = rc.count_files(dest)[0]
        found = f"{n} deleted file(s) found" + (f" ({n - before} new)" if before else "")
        checks.append(bc.check(name, "PASS" if code == 0 else "REVIEW",
                               found + ("" if code == 0 else f"; search ended early (exit code {code})")))
    files, nbytes = rc.count_files(root)
    record("deleted", checks, t0, stopped, files=files, bytes=nbytes)


# ── Step: carving ──────────────────────────────────────────────────────────────

def carve(src: tuple | None = None, sets: list[str] | None = None) -> None:
    header("Carve by file type")
    rc.need("photorec")
    path, _sector, _size = src or source()
    print("  Last resort for wiped, formatted or badly damaged drives. PhotoRec finds files by their\n"
          "  content, so original names, folders and dates are lost. Encrypted data cannot be carved.\n")
    if sets is None:
        names = list(rc.CARVE_SETS)
        for n, k in enumerate(names, 1):
            print(f"   {n}) {k.replace('_', ' + ')}{'  (many false hits)' if k == 'text' else ''}")
        dflt = " ".join(str(names.index(k) + 1) for k in S["carve"])
        sets = [names[int(t) - 1] for t in re.split(r"[ ,]+", ask("\nWhat to look for", dflt))
                if t.isdigit() and 1 <= int(t) <= len(names)]
    if not sets:
        return
    t0 = time.time()
    root = rc.subfolder(case_dir(), "carved")
    log = os.path.join(root, "photorec.log")
    code, stopped = rc.run_tty(as_owner(rc.photorec_cmd(path, os.path.join(root, f"run_{bc.now_stamp()}"), log, sets),
                                        path))
    ui.chown_tree(root)
    files, nbytes = carved_count(root)
    text = bc.read_text(log) or ""
    ok = code == 0 and "exited normally" in text and "yntax error" not in text
    checks = [bc.check("PhotoRec", "PASS" if ok else "REVIEW",
                       f"{files} files, {rc.fmt_size(nbytes)} ({', '.join(sets).replace('_', '/')})"
                       + ("" if ok else f"; ended early (exit code {code}), see photorec.log in the carved folder"))]
    record("carve", checks, t0, stopped, files=files, bytes=nbytes)


def carved_count(root: str) -> tuple[int, int]:
    n = size = 0
    for d in os.listdir(root):
        sub = os.path.join(root, d)
        if os.path.isdir(sub):
            a, b = rc.count_files(sub)
            report = os.path.join(sub, "report.xml")
            if os.path.exists(report):
                a, b = a - 1, b - os.path.getsize(report)
            n, size = n + a, size + b
    return n, size


def testdisk() -> None:
    header("TestDisk (lost partitions)")
    rc.need("testdisk")
    if not STATE["image"]:
        raise rc.RecoveryError("TestDisk can write partition tables, so it is only offered on an image.")
    path = STATE["image"]["path"]
    print("""  TestDisk opens on the image as read-only. To find lost partitions and save files:
    Proceed > table type (it suggests one) > Analyse > Quick Search
    highlight a partition, press P to list its files
    press : to mark files, then C to copy them, and pick the 'copied' folder
  "Write" will not work here, on purpose.
""")
    if not yes("Open it?", True):
        return
    dest = rc.subfolder(case_dir(), "copied")
    mode = os.stat(path).st_mode & 0o777
    os.chmod(path, 0o440)                            # the user it runs as cannot write to it
    try:
        subprocess.run(as_owner(["testdisk", path], path), cwd=dest, check=False)
    finally:
        os.chmod(path, mode)
    ui.chown_tree(dest)


# ── Step: check ────────────────────────────────────────────────────────────────

def check_recovered() -> None:
    header("Check recovered files")
    case = case_dir()
    folders = [f for f in FOLDERS.values() if os.path.isdir(os.path.join(case, f))]
    if not folders:
        raise rc.RecoveryError("nothing has been recovered yet.")
    t0 = time.time()
    print("  Reading every recovered file: SHA-256 list, counts by type, damage signs...")
    res = rc.check_files(case, folders, lambda r: print(f"\r  {r['files']} files, {rc.fmt_size(r['bytes'])}", end=""))
    print()
    bad = res["blank"] + res["damaged"] + res["unreadable"]
    checks = [bc.check("Files recovered", "PASS" if res["files"] else "FAIL",
                       f"{res['files']} files, {rc.fmt_size(res['bytes'])}")]
    if res["files"]:
        checks.append(bc.check("Damage signs", "REVIEW" if bad else "PASS",
                               f"{res['damaged']} with the wrong contents for their type, {res['blank']} blank, "
                               f"{res['unreadable']} unreadable" if bad else "none found by the basic check"))
        if res["empty"]:
            checks.append(bc.check("Empty files", "INFO", f"{res['empty']} zero-length files"))
        checks += [bc.check(k, "INFO", f"{v} files") for k, v in sorted(res["categories"].items())]
    record("check", checks, t0, files=res["files"], bytes=res["bytes"])
    print(f"\n  Full list (local only): {os.path.join(case, 'manifest.csv')}")
    print("  Open a few of the files the customer cares about most before calling it done.")


# ── Guided recovery ────────────────────────────────────────────────────────────

def guided() -> None:
    header("Guided recovery")
    print("  Order: pick drive > assess > image > find volumes > copy files > deleted files > check\n"
          "  It stops if a step needs your decision. Carving is separate because it can take hours.\n")
    if not yes("Start?", True):
        return
    if not STATE["image"]:
        if not STATE["drive"]:
            pick_drive()
        if not STATE["drive"]:
            return
        if "assess" not in STATE["stages"]:
            assess()
            if STATE["stages"]["assess"]["verdict"] == "FAIL" and not yes(
                    "\n  The assessment failed. Continue to imaging?"):
                return
        image_drive()
        if not STATE["image"] or STATE["stages"]["image"]["verdict"] in ("FAIL", "INCOMPLETE"):
            return
    analyze()
    copy = [v for v in STATE["volumes"] if openable(v)]
    if copy:
        copy_files(vols=copy)
        if STATE["stages"]["copy"]["verdict"] == "INCOMPLETE":
            return
    search = [v for v in STATE["volumes"] if v["type"] in rc.SLEUTHKIT]
    if search and yes("\nSearch for deleted files too?", True):
        deleted_files(vols=search)
    if not copy and yes("\nNo volume could be opened. Carve by file type now?"):
        carve()
    if any(k in STATE["stages"] for k in FOLDERS):
        check_recovered()
    print("\n  Next: look at the files, then export the report.")


# ── Hand-over ──────────────────────────────────────────────────────────────────

def writable_drive(why: str) -> str:
    """Pick one of our own drives and mount it writable."""
    rc.need_root()
    disks = [d for d in rc.list_disks(S["storage"])
             if not d["system"] and not (STATE["drive"] and rc.same_drive(STATE["drive"], d))]
    if not disks:
        raise rc.RecoveryError("no other drive is attached.")
    show_disks(disks)
    c = ask(f"\nNumber of the drive {why} (Enter to cancel)")
    if not c.isdigit() or not 1 <= int(c) <= len(disks):
        raise rc.RecoveryError("cancelled.")
    d = disks[int(c) - 1]
    print(f"\n  {drive_line(d)}\n  This allows WRITING to it. It must not be a customer's original drive.")
    if ask(f"  Type the last 4 characters of its serial ({d['serial'] or d['name']}) to confirm") != \
            (d["serial"] or d["name"])[-4:]:
        raise rc.RecoveryError("not confirmed.")
    return rc.allow_writes(d)


def deliver() -> None:
    header("Copy recovered files to a return drive")
    case = case_dir()
    folders = [f for f in FOLDERS.values() if os.path.isdir(os.path.join(case, f))]
    if not folders:
        raise rc.RecoveryError("nothing has been recovered yet.")
    mnt = writable_drive("to give back to the customer")
    dest = os.path.join(mnt, f"Recovered_{br.slug(STATE['job'].get('client') or 'files')}")
    size = sum(rc.count_files(os.path.join(case, f))[1] for f in folders)
    if shutil.disk_usage(mnt).free < size:
        raise rc.RecoveryError(f"needs {rc.fmt_size(size)}, only {rc.fmt_size(shutil.disk_usage(mnt).free)} free.")
    os.makedirs(dest, exist_ok=True)
    rc.give_to_user(dest)
    base = ["rsync", "-rt", "--modify-window=2", "--exclude=photorec.log", "--exclude=report.xml"]
    srcs = [os.path.join(case, f) for f in folders]
    code, stopped = rc.run_tty([*base, "--info=progress2", *srcs, dest + "/"])
    if code != 0 or stopped:
        raise rc.RecoveryError(f"the copy did not finish (rsync exit code {code}). "
                               "FAT32 drives cannot hold files over 4 GB.")
    rc.out(["sync", "-f", dest], timeout=1800)
    print("\n  Comparing the copy with the original, byte for byte...")
    n, text, err = rc.out([*base, "--checksum", "--dry-run", "--itemize-changes", *srcs, dest + "/"], timeout=24 * 3600)
    diff = [ln for ln in text.splitlines() if ln.startswith(">f")]
    if n != 0 or diff:
        raise rc.RecoveryError(f"{len(diff)} file(s) differ after copying. Do not hand this drive over. {err.strip()}")
    STATE["delivered"] = f"{datetime.datetime.now():%Y-%m-%d %H:%M}"
    print(f"  Verified. Files are in {dest}")
    if yes("Unmount the drive now so it can be unplugged?", True):
        code, _o, err = rc.out(["umount", mnt], timeout=600)
        print("  Safe to unplug." if code == 0 else f"  [!] {err.strip()}")


def delete_customer_data() -> None:
    header("Delete this job's customer data")
    case = STATE["case"]
    if not case or not os.path.isdir(case):
        raise rc.RecoveryError("this job has no stored data.")
    n, size = rc.count_files(case)
    print(f"  {case}\n  {n} files, {rc.fmt_size(size)}: every recovered file, and the image if it was made here.\n"
          f"  Copied to a return drive: {STATE.get('delivered') or 'NO'}\n"
          "  The report stays. This cannot be undone.")
    if ask("\n  Type DELETE to remove it") != "DELETE":
        print("  Nothing deleted.")
        return
    rc.delete_case(case, os.path.basename(SESSION))
    STATE["data_deleted"] = f"{datetime.datetime.now():%Y-%m-%d %H:%M}"
    if STATE["image"] and not STATE["image"].get("external"):
        STATE["image"] = None
    print("  Deleted.")


# ── Report ─────────────────────────────────────────────────────────────────────

ADVICE = {
    ("assess", "Physical condition"): "Do not power the drive on again. Offer the customer a clean-room recovery lab.",
    ("assess", "Drive health (SMART)"): "Replace this drive; do not put it back into use after the recovery.",
    ("image", "Sectors read"): "Some areas could not be read. Files stored there are damaged or missing. More retries "
                               "may help; a recovery lab is the next option for irreplaceable data.",
    ("check", "Damage signs"): "Open these files to see what is usable. They are marked in manifest.csv on the bench.",
}


def build_report() -> list:
    job, d = STATE["job"], STATE["drive"]
    st = {k: STATE["stages"][k] for k in STAGES if k in STATE["stages"]}
    blocks: list = [("h1", "Data Recovery Report"), ("kv", [
        ("Client", job.get("client") or "-"), ("Job / ticket", job.get("ticket") or "-"),
        ("Device", job.get("device") or "-"), ("Technician", job.get("technician") or "-"),
        ("Data the customer asked for", job.get("wanted") or "-"), ("Started", STATE.get("started", "-")),
        ("Report date", f"{datetime.datetime.now():%Y-%m-%d %H:%M}")]), ("verdict", outcome())]
    blocks.append(("h2", "What was recovered"))
    rows = [[STAGES[k], str(st[k].get("files", 0)), rc.fmt_size(st[k].get("bytes", 0))] for k in FOLDERS if k in st]
    if rows:
        blocks.append(("table", ["Method", "Files", "Size"], rows))
        blocks.append(("p", "The same file can turn up under more than one method."))
    else:
        blocks.append(("p", "No recovery step has been run yet."))
    cats = [[c["name"], c["detail"]] for c in st.get("check", {}).get("checks", [])
            if c["status"] == "INFO" and c["name"] != "Empty files"]
    if cats:
        blocks.append(("table", ["Type", "Count"], cats))
    blocks.append(("h2", "Customer drive"))
    if d:
        blocks.append(("kv", [("Model", d["model"] or "-"), ("Serial", d["serial"] or "-"),
                              ("Size", rc.fmt_size(d["size"])), ("Type", "SSD" if d["ssd"] else "HDD / flash")]))
    else:
        blocks.append(("p", "Worked from a supplied image file."))
    items = [(k, c) for k in st for c in st[k]["checks"] if c["status"] in ("FAIL", "REVIEW")]
    if items:
        blocks.append(("h2", "Points to note"))
        for n, (k, c) in enumerate(items, 1):
            advice = ADVICE.get((k, c["name"]), "See the step details below.")
            blocks.append(("finding", n, c["status"], f"{STAGES[k]}: {c['name']}", c["detail"], advice))
    if job.get("notes"):
        blocks += [("h2", "Technician notes"), ("pre", job["notes"])]
    blocks.append(("h2", "Steps"))
    for k, s in st.items():
        blocks.append(("h3", f"{STAGES[k]} - {s['verdict']}"))
        blocks.append(("table", ["Check", "Result", "Detail"], [[c["name"], c["status"], c["detail"]]
                                                                for c in s["checks"]]))
    blocks.append(("h2", "Handling of the data"))
    blocks.append(("ul", [
        "The drive was set read-only on the bench PC before it was read." if d else "The image was opened read-only.",
        f"Copied to a return drive and verified: {STATE.get('delivered') or 'not yet'}.",
        f"Customer data deleted from the bench: {STATE.get('data_deleted') or 'not yet'}.",
        "The file check looks at how each file starts and whether it is blank. It cannot prove that every file "
        "opens correctly."]))
    blocks.append(("small", f"Generated by PNWC {SCRIPT}. This report lists no customer file names."))
    return blocks


def export_report() -> None:
    header("Export the report")
    if not STATE["stages"]:
        raise rc.RecoveryError("run at least one step first.")
    if not STATE["job"].get("client") or not STATE["job"].get("technician"):
        edit_job()
    if yes("Add technician notes?", not STATE["job"].get("notes")):
        edit_notes()
    save()
    blocks = build_report()
    title = f"Data recovery - {STATE['job'].get('client') or 'job'}"
    page = os.path.join(SESSION, "FINDINGS_REPORT.html")
    with open(os.path.join(SESSION, "FINDINGS_REPORT.md"), "w") as fh:
        fh.write(ui.render_md(blocks))
    with open(page, "w") as fh:
        fh.write(ui.render_html(blocks, title))
    ui.chown_tree(SESSION)
    print(f"\n  Result: {outcome()}\n  Report: {page}   (Print > Save as PDF for a PDF)")
    mail = bm.load_config()
    if bm.configured(mail) and yes(f"\nEmail the report to {mail['to']} now?", True):
        send_email(mail)
    if bc.tool_exists("xdg-open") and yes("Open the report in the browser?", True):
        subprocess.Popen(br.as_desktop_user(["xdg-open", page], rc.USER), stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)


def send_email(mail: dict) -> bool:
    """Send the report only: no zip, no images, no customer files."""
    try:
        msg, _warn = bm.build_message({**mail, "attach_zip": False}, SESSION)
        job = STATE["job"]
        ticket = f" #{job['ticket']}" if job.get("ticket") else ""
        msg.replace_header("Subject", f"[PNWC Recovery] {job.get('client') or 'job'}{ticket} - {outcome()}")
        bm.send(mail, msg)
    except Exception as exc:  # noqa: BLE001 - a mail problem must not stop the console
        print(f"[!] Email not sent: {bm.explain(exc, mail)}")
        return False
    print(f"  Emailed to {mail['to']}")
    return True


def email_report() -> None:
    header("Email the report")
    if not SESSION or not os.path.exists(os.path.join(SESSION, "FINDINGS_REPORT.md")):
        raise rc.RecoveryError("export the report first.")
    mail = bm.load_config()
    if not bm.configured(mail):
        raise rc.RecoveryError("email is not set up. Set it up in the Bench Console (Settings > Email).")
    send_email(mail)


# ── Menus ──────────────────────────────────────────────────────────────────────

def edit_job() -> None:
    job = STATE["job"]
    print("\nJob details (Enter keeps the current value):")
    for key, label in (("client", "Client name"), ("ticket", "Job / ticket number"),
                       ("device", "Device the drive came from"), ("wanted", "What the customer most needs back"),
                       ("technician", "Technician")):
        job[key] = ask(f"  {label}", job.get(key, ""))
    save()


def edit_notes() -> None:
    if STATE["job"].get("notes"):
        print("\nCurrent notes:\n" + STATE["job"]["notes"])
    print("\nType notes to add. An empty line finishes.")
    lines = [STATE["job"].get("notes", "")]
    while ln := ask("  >"):
        lines.append(ln)
    STATE["job"]["notes"] = "\n".join(lines).strip()
    save()


def results() -> None:
    header("Results")
    if not STATE["stages"]:
        print("\n  No steps run yet.")
    for k in [k for k in STAGES if k in STATE["stages"]]:
        s = STATE["stages"][k]
        print(f"\n  {bc.ICONS.get(s['verdict'], '')} {STAGES[k]}: {s['verdict']}  "
              f"({bc.fmt_duration(s['duration_s'])}, {s['started']})")
        for c in s["checks"]:
            print(f"       {c['status']:<6} {c['name']}: {c['detail']}")
    print(f"\n  Overall: {outcome()}\n  Customer data: {STATE['case'] or '-'}")


def settings() -> None:
    while True:
        header("Settings")
        free = shutil.disk_usage(S["storage"]).free if os.path.isdir(S["storage"]) else 0
        print(f"   1) Storage folder ........ {S['storage']}  ({rc.fmt_size(free) + ' free' if free else 'not there yet'})")
        print("   2) Use a plugged-in drive for storage")
        print(f"   3) Bad sector retries .... {S['retries']}")
        print(f"   4) Copy .................. {'customer files only' if S['user_files_only'] else 'everything'}")
        print("   0) Back")
        c = ask("\nChoose")
        if c in ("0", "", "q"):
            return
        if c in ("1", "2") and STATE["case"]:
            print("  This job keeps its current storage folder; the change applies to new jobs.")
        try:
            if c == "1":
                path = os.path.abspath(os.path.expanduser(ask("Folder", S["storage"])))
                if not os.path.isdir(os.path.dirname(path)):
                    raise rc.RecoveryError(f"{os.path.dirname(path)} does not exist.")
                S["storage"] = path
            elif c == "2":
                S["storage"] = os.path.join(writable_drive("to store images on"), "PNWC_Recovery")
                print(f"  Storage is now {S['storage']}")
            elif c == "3":
                n = ask("Retries (0-20)", str(S["retries"]))
                S["retries"] = min(20, int(n)) if n.isdigit() else S["retries"]
            elif c == "4":
                S["user_files_only"] = not S["user_files_only"]
        except rc.RecoveryError as exc:
            print(f"[!] {exc}")
        save_settings()
        if c in ("1", "2"):
            pause()


def previous() -> None:
    header("Previous jobs")
    parent = sessions_parent()
    dirs = sorted((d for d in (os.listdir(parent) if os.path.isdir(parent) else [])
                   if os.path.isfile(os.path.join(parent, d, "session.json"))), reverse=True)[:20]
    for n, d in enumerate(dirs, 1):
        try:
            with open(os.path.join(parent, d, "session.json")) as fh:
                verdict = json.load(fh).get("verdict", "?")
        except (OSError, json.JSONDecodeError):
            verdict = "?"
        print(f"   {n:>2}) {d:<48} {verdict}")
    c = ask("\nNumber to open, Enter to go back" if dirs else "\n  None yet. Press Enter")
    if c.isdigit() and 1 <= int(c) <= len(dirs):
        load_session(os.path.join(parent, dirs[int(c) - 1]))


MENU = """
   G) Guided recovery (start here)

   1) Job details                        6) Copy existing files
   2) Pick the customer drive            7) Search for deleted files
   3) Assess the drive                   8) Carve by file type (last resort)
   4) Image the drive / continue         9) Check recovered files
   5) Find volumes                       T) TestDisk: lost partitions

   I) Use an existing image file         R) Export the report
   V) View results                       E) Email the report
   D) Copy files to a return drive       X) Delete this job's customer data
   S) Settings (storage, retries)        P) Open a previous job
   N) New job                            Q) Quit
"""


def main_menu() -> None:
    global SESSION, STATE
    steps = {"g": guided, "2": pick_drive, "3": assess, "4": image_drive, "5": analyze, "6": copy_files,
             "7": deleted_files, "8": carve, "9": check_recovered, "t": testdisk, "i": use_image_file,
             "v": results, "r": export_report, "e": email_report, "d": deliver, "x": delete_customer_data}
    while True:
        header("Main menu")
        print(MENU)
        c = ask("Choose").lower()
        if c in steps:
            guarded(steps[c])
        elif c == "1":
            edit_job()
        elif c == "s":
            settings()
        elif c == "p":
            previous()
        elif c == "n" and yes("Start a new job? The current one stays saved.", True):
            SESSION, STATE = "", new_state()
            edit_job()
        elif c in ("q", "quit", "exit"):
            return


def main() -> int:
    global STATE
    ap = argparse.ArgumentParser(description="PNWC menu-driven data recovery console")
    ap.add_argument("--client", default="", help="Client / job name")
    ap.add_argument("--session", default="", metavar="DIR", help="Open an existing recovery session")
    ap.add_argument("--self-test", action="store_true", help="Check this PC with a practice drive (needs sudo)")
    args = ap.parse_args()
    if args.self_test:
        import recovery_selftest
        return recovery_selftest.main()
    load_settings()
    STATE = new_state(args.client)
    if args.session and not load_session(args.session):
        return 3
    if os.geteuid() != 0:
        print("Not running as root: drives cannot be write-protected, imaged or opened.")
        if sys.stdin.isatty() and yes("Restart with sudo now?", True):
            os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    guard = rc.guard_on()
    try:
        if guard:
            print("\n  Drives plugged in from now until you quit come up read-only and are not mounted.")
        elif os.geteuid() == 0:
            print("\n[!] Could not turn on protection for newly plugged drives. They may auto-mount.")
        if not args.session and not args.client:
            edit_job()
        main_menu()
    except KeyboardInterrupt:
        print("\n")
    finally:
        rc.guard_off()
        save()
        if SESSION:
            print(f"\nSession saved in {SESSION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
