#!/usr/bin/env python3
"""
bench_run.py — PNWC Staged Bench Runner v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Runs the bench scripts as one unattended, gated sequence and writes a single
session folder with every report plus a combined SUMMARY.md.

  sudo python3 bench_run.py --client "Client Name"                 # standard, ~1.5 h
  sudo python3 bench_run.py --profile quick --client "Client Name" # ~20 min
  sudo python3 bench_run.py --profile burnin --client "Client Name"
  sudo python3 bench_run.py --stages cpu,ram --client "Client Name"
  sudo python3 bench_run.py --resume bench_sessions/20260101_120000_client

Stages, in order:
  inventory  system/BIOS/tool inventory                        (never gates)
  storage    SMART health of every fixed drive, read-only       (never gates)
  cpu        intel_cpu_tester.py
  ram        standalone_ram_tester.py
  gpu        nvidia_gpu_tester.py, or standalone_gpu_tester.py on other GPUs
  soak       stress_soak.py combined load (standard and burnin profiles)

A FAIL in cpu, ram or gpu stops the run so a faulty part is not pushed into
longer combined-load stages; use --keep-going to run everything regardless.
Run from a desktop terminal with sudo: the GPU stage is handed back to the
desktop user so the benchmarks can reach the display.

Exit code: 0 PASS, 1 FAIL, 2 REVIEW/INCOMPLETE, 3 could not run.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_common as bc  # noqa: E402
import bench_live as bl  # noqa: E402
import bench_power as bp  # noqa: E402

LIVE_EVERY_S = 15   # how often the live status block is printed during a test
PUBLISH_EVERY_S = 2          # live.json, for the monitor window

SCRIPT = "bench_run.py v1.2"
STAGE_ORDER = ["inventory", "storage", "cpu", "ram", "gpu", "soak"]
GATING = {"cpu", "ram", "gpu"}
NEEDS_ROOT = {"storage", "ram", "soak"}
SETTLE_S = 15

PROFILES = {
    "quick": {
        "about": "~20 min smoke test",
        "cpu": ["--profile", "quick"],
        "ram": ["--size", "2G", "--passes", "1"],
        "gpu_nvidia": ["--memtest-duration", "120", "--vkmark-timeout", "120", "--glmark2-timeout", "300"],
        "gpu_generic": ["--quick", "--memtest-timeout", "120", "--vkmark-timeout", "120"],
        "soak": None,
    },
    "standard": {
        "about": "~1.5-2 h acceptance test",
        "cpu": ["--profile", "standard"],
        "ram": ["--size", "auto", "--passes", "1", "--vm-stress", "300"],
        "gpu_nvidia": ["--gpu-burn", "--gpu-burn-duration", "300"],
        "gpu_generic": [],
        "soak": "quick",
    },
    "burnin": {
        "about": "~8 h burn-in before return to client",
        "cpu": ["--profile", "extended", "--mprime", "900"],
        "ram": ["--size", "auto", "--passes", "2", "--vm-stress", "900"],
        "gpu_nvidia": ["--memtest-duration", "900", "--glmark2-run-forever", "--glmark2-timeout", "900",
                       "--gpu-burn", "--gpu-burn-duration", "900"],
        "gpu_generic": ["--memtest-timeout", "900", "--glmark2-run-forever", "--glmark2-timeout", "900"],
        "soak": "standard",
    },
}

_current: subprocess.Popen | None = None
_interrupted = False


def _on_signal(signum, frame):
    global _interrupted
    if not _interrupted:
        print("\n\n[!] Interrupted - asking the running stage to stop and write its report...", flush=True)
    _interrupted = True
    proc = _current
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGINT)
        except (ProcessLookupError, PermissionError):
            pass


# ── Desktop-user handling ──────────────────────────────────────────────────────

def desktop_user() -> pwd.struct_passwd | None:
    name = os.environ.get("SUDO_USER")
    if os.geteuid() != 0 or not name or name == "root":
        return None
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def as_desktop_user(cmd: list[str], user: pwd.struct_passwd | None) -> list[str]:
    """Wrap cmd so it runs as the desktop user with access to the display."""
    if user is None:
        return cmd
    runtime = f"/run/user/{user.pw_uid}"
    env = {
        "HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
        "XDG_RUNTIME_DIR": runtime, "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONUNBUFFERED": "1",
        "DISPLAY": os.environ.get("DISPLAY") or ":0",
        "XAUTHORITY": os.environ.get("XAUTHORITY") or os.path.join(user.pw_dir, ".Xauthority"),
    }
    wayland = os.environ.get("WAYLAND_DISPLAY")
    if not wayland and os.path.exists(os.path.join(runtime, "wayland-0")):
        wayland = "wayland-0"
    if wayland:
        env["WAYLAND_DISPLAY"] = wayland
    return ["runuser", "-u", user.pw_name, "--", "env", *[f"{k}={v}" for k, v in env.items()], *cmd]


# ── Built-in stages ────────────────────────────────────────────────────────────

REQUIRED_TOOLS = {
    "cpu": ["stress-ng", "taskset"],
    "ram": ["memtester", "dmidecode", "sysbench"],
    "gpu": ["glmark2", "vkmark", "vulkaninfo", "glxinfo", "memtest_vulkan"],
    "storage": ["smartctl", "lsblk"],
    "soak": ["stress-ng", "fio", "memtester", "sensors"],
    **{k: ["stress-ng", "taskset"] for k in ("cpucores", "cpuswing", "cpucache")},
    "cpuverify": ["stress-ng", "openssl"],
    "cpuvector": ["stress-ng", "mprime"],
    "cputorture": ["mprime"],
    "cpubench": ["7z", "sysbench", "openssl"],
    **{k: ["stress-ng", "dmidecode"] for k in ("ramspd", "rambw", "rampatterns", "ramretention", "ramhot")},
    "ramsat": ["stress-ng", "stressapptest"],
    "ramimc": ["mprime"],
}
OPTIONAL_TOOLS = ["mprime", "stressapptest", "7z", "gpu-burn", "nvidia-smi", "inxi", "turbostat", "nvtop"]


def stage_inventory(session: str, stages: list[str]) -> dict:
    checks = []
    missing_all = []
    for stage in stages:
        missing = [t for t in REQUIRED_TOOLS.get(stage, []) if not bc.tool_exists(t)]
        if missing:
            missing_all += missing
            checks.append(bc.check(f"Tools for {stage}", "REVIEW", "missing: " + ", ".join(missing)))
    if not missing_all:
        checks.append(bc.check("Required Tools", "PASS", "all tools for the selected stages are installed"))
    opt_missing = [t for t in OPTIONAL_TOOLS if not bc.tool_exists(t)]
    checks.append(bc.check("Optional Tools", "INFO", "not installed: " + (", ".join(opt_missing) or "none")))

    dmi = "/sys/class/dmi/id"
    board = f"{bc.read_text(f'{dmi}/board_vendor')} {bc.read_text(f'{dmi}/board_name')}"
    bios = f"{bc.read_text(f'{dmi}/bios_version')} ({bc.read_text(f'{dmi}/bios_date')})"
    checks.append(bc.check("Board / BIOS", "INFO", f"{board} / BIOS {bios}"))
    sections = []
    for title, cmd in [
        ("System (inxi)", ["inxi", "-Fzx", "-c0"]),
        ("Block devices", ["lsblk", "-o", "NAME,SIZE,TYPE,TRAN,MODEL,FSTYPE,MOUNTPOINTS"]),
        ("PCI display devices", "lspci -nnk | grep -A3 -Ei 'vga|3d|display'"),
        ("NVIDIA", ["nvidia-smi", "-L"]),
    ]:
        if isinstance(cmd, list) and not bc.tool_exists(cmd[0]):
            continue
        rc, out = bc.run_capture(cmd, timeout=60)
        if out:
            sections.append(f"## {title}\n```text\n{out}\n```\n")
    report = os.path.join(session, "Inventory.md")
    with open(report, "w") as fh:
        fh.write(f"# Bench Inventory\n\n**Date:** {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n"
                 f"**Board:** {board}\n**BIOS:** {bios}\n**Kernel:** {os.uname().release}\n\n"
                 + bc.checks_table(checks) + "\n\n" + "\n".join(sections))
    return {"verdict": bc.overall_verdict(checks), "checks": checks, "artifacts": {"report": report},
            "metrics": {"board": board, "bios": bios}}


def _os_disk() -> str:
    rc, src = bc.run_capture(["findmnt", "-no", "SOURCE", "/"], timeout=10)
    src = re.sub(r"\[.*\]$", "", src.strip())
    rc, parent = bc.run_capture(["lsblk", "-no", "PKNAME", src], timeout=10)
    return parent.strip().splitlines()[0] if parent.strip() else ""


def evaluate_smart(dev: str, data: dict, is_os: bool) -> tuple[str, str]:
    """Return (status, detail) for one drive from `smartctl -j -a` output."""
    problems, notes = [], []
    status = "PASS"

    def worse(new):
        nonlocal status
        order = ["PASS", "REVIEW", "FAIL"]
        if order.index(new) > order.index(status):
            status = new

    passed = (data.get("smart_status") or {}).get("passed")
    if passed is False:
        worse("FAIL")
        problems.append("SMART overall health FAILED")
    elif passed is None:
        worse("REVIEW")
        problems.append("no SMART health status returned")

    nv = data.get("nvme_smart_health_information_log")
    if nv:
        if nv.get("critical_warning"):
            worse("FAIL")
            problems.append(f"critical warning flags {nv['critical_warning']:#x}")
        if nv.get("media_errors"):
            worse("FAIL")
            problems.append(f"{nv['media_errors']} media/data-integrity errors")
        spare, thresh = nv.get("available_spare"), nv.get("available_spare_threshold")
        if spare is not None and thresh is not None and spare <= thresh:
            worse("FAIL")
            problems.append(f"spare {spare}% at/below threshold {thresh}%")
        used = nv.get("percentage_used")
        if used is not None and used >= 90:
            worse("REVIEW")
            problems.append(f"{used}% of rated endurance used")
        notes.append(f"wear {used}%, spare {spare}%, {nv.get('power_on_hours')} h, "
                     f"{nv.get('unsafe_shutdowns')} unsafe shutdowns")
    table = ((data.get("ata_smart_attributes") or {}).get("table")) or []
    attrs = {a.get("id"): (a.get("raw") or {}).get("value", 0) for a in table}
    if attrs:
        if attrs.get(5):
            worse("REVIEW")
            problems.append(f"{attrs[5]} reallocated sectors")
        if attrs.get(197):
            worse("FAIL")
            problems.append(f"{attrs[197]} pending sectors")
        if attrs.get(198):
            worse("FAIL")
            problems.append(f"{attrs[198]} offline-uncorrectable sectors")
        if attrs.get(199):
            worse("REVIEW")
            problems.append(f"{attrs[199]} interface CRC errors (check the cable)")
        notes.append(f"{attrs.get(9, '?')} power-on hours")
    model = data.get("model_name") or data.get("scsi_model_name") or "unknown model"
    role = "OS drive" if is_os else "attached drive"
    detail = f"{model} ({role}): " + ("; ".join(problems) if problems else "healthy") + \
        (f" [{'; '.join(notes)}]" if notes else "")
    return status, detail


def stage_storage(session: str) -> dict:
    checks, raw = [], []
    rc, out = bc.run_capture(["lsblk", "-dn", "-o", "NAME,TYPE,TRAN,RM"], timeout=15)
    os_disk = _os_disk()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1] != "disk":
            continue
        name = parts[0]
        tran = parts[2] if len(parts) > 3 else ""
        if tran == "usb" or name.startswith(("loop", "zram", "sr")):
            continue
        dev = f"/dev/{name}"
        rc, text = bc.run_capture(["smartctl", "-j", "-a", dev], timeout=45)
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            checks.append(bc.check(dev, "REVIEW", "smartctl returned no readable data"))
            continue
        status, detail = evaluate_smart(dev, data, name == os_disk)
        checks.append(bc.check(dev, status, detail))
        rc, human = bc.run_capture(["smartctl", "-a", dev], timeout=45)
        raw.append(f"## {dev}\n```text\n{human}\n```\n")
    if not checks:
        checks.append(bc.check("Drives", "REVIEW", "no fixed drives found to check"))
    report = os.path.join(session, "Storage_Health.md")
    with open(report, "w") as fh:
        fh.write(f"# Storage Health (SMART, read-only)\n\n**Date:** {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n\n"
                 + bc.checks_table(checks) + "\n\nNo write test is run by this stage.\n\n" + "\n".join(raw))
    return {"verdict": bc.overall_verdict(checks), "checks": checks, "artifacts": {"report": report}, "metrics": {}}


# ── Script stages ──────────────────────────────────────────────────────────────

def has_nvidia() -> bool:
    if not bc.tool_exists("nvidia-smi"):
        return False
    rc, out = bc.run_capture(["nvidia-smi", "-L"], timeout=20)
    return rc == 0 and "GPU" in out


def stage_command(stage: str, profile: dict, client: str, json_path: str, soak_mode: str | None,
                  user: pwd.struct_passwd | None) -> tuple[list[str], bool] | None:
    """Return (command, json_supported) for a script-backed stage, or None to skip."""
    py = [sys.executable]
    common = ["--client", client] if client else []
    if stage == "cpu":
        args = list(profile["cpu"])
        if "--mprime" in args and not bc.tool_exists("mprime"):
            i = args.index("--mprime")
            del args[i:i + 2]
        return [*py, os.path.join(HERE, "intel_cpu_tester.py"), *args, *common,
                "--non-interactive", "--json-out", json_path], True
    if stage == "ram":
        return [*py, os.path.join(HERE, "standalone_ram_tester.py"), *profile["ram"], *common,
                "--non-interactive", "--json-out", json_path], True
    if stage == "gpu":
        if has_nvidia():
            args = list(profile["gpu_nvidia"])
            if "--gpu-burn" in args and not bc.tool_exists("gpu-burn"):
                i = args.index("--gpu-burn")
                del args[i:i + 3]
            cmd = [*py, os.path.join(HERE, "nvidia_gpu_tester.py"), *args, *common,
                   "--non-interactive", "--json-out", json_path]
            return as_desktop_user(cmd, user), True
        cmd = [*py, os.path.join(HERE, "standalone_gpu_tester.py"), *profile["gpu_generic"],
               "--client", client or "bench"]
        return as_desktop_user(cmd, user), False
    if stage == "soak":
        if not soak_mode:
            return None
        return [*py, os.path.join(HERE, "stress_soak.py"), "--mode", soak_mode, *common,
                "--non-interactive", "--json-out", json_path], True
    return None


def run_script_stage(stage: str, cmd: list[str], json_supported: bool, session: str, json_path: str,
                     progress: bl.Progress | None = None) -> dict:
    """Run a tester, stream its output, and print a live progress/stats block every LIVE_EVERY_S."""
    global _current
    log_path = os.path.join(session, f"log_{stage}.txt")
    before = set(os.listdir(session))
    progress = progress or bl.Progress(stage, bl.estimate_s(stage, cmd))
    print(f"    $ {' '.join(cmd[-12:]) if len(cmd) > 14 else ' '.join(cmd)}\n", flush=True)
    lock = threading.Lock()
    stop = threading.Event()
    power = bp.start_recorder(session, stage, lambda: progress.phases.main)
    stats = bl.LiveStats(power)

    cpu_power = bl.CpuPower()

    def ticker():
        last = time.monotonic()
        while not stop.wait(PUBLISH_EVERY_S):
            bl.write_live(session, [progress.as_dict()], cpu_power.read())
            if time.monotonic() - last < LIVE_EVERY_S:
                continue
            last = time.monotonic()
            block = bl.status_block([progress], stats.sample())
            with lock:
                sys.stdout.write(block)
                sys.stdout.flush()

    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    with open(log_path, "w") as log:
        try:
            proc = subprocess.Popen(cmd, cwd=session, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, bufsize=1, start_new_session=True, env=env)
        except OSError as exc:
            if power:
                power.stop()
            return {"verdict": "ERROR", "checks": [bc.check("Launch", "FAIL", str(exc))],
                    "artifacts": {"log": log_path}, "metrics": {}}
        _current = proc
        bl.write_live(session, [progress.as_dict()])
        tick = threading.Thread(target=ticker, daemon=True)
        tick.start()
        try:
            for line in proc.stdout:
                progress.phases.feed(line)
                if power:
                    power.feed_line(line)
                with lock:
                    sys.stdout.write("  | " + line)
                    sys.stdout.flush()
                log.write(line)
                log.flush()
            rc = proc.wait()
        finally:
            stop.set()
            tick.join(timeout=5)
            _current = None
            bl.clear_live(session)
            power_summary = power.stop() if power else None
    result = collect_result(stage, rc, json_supported, session, json_path, before, log_path)
    result["power"] = power_summary
    return result


def collect_result(stage: str, rc: int | None, json_supported: bool, session: str, json_path: str,
                   before: set[str], log_path: str, interrupted: bool | None = None) -> dict:
    """Load a finished stage's result JSON, or fall back to the verdict in its newest report."""
    if interrupted is None:
        interrupted = _interrupted
    result = None
    if os.path.exists(json_path):
        try:
            with open(json_path) as fh:
                result = json.load(fh)
        except (OSError, json.JSONDecodeError):
            result = None
    if result is None:
        # Script without a JSON result: fall back to the verdict line in its newest report.
        new_reports = sorted(f for f in set(os.listdir(session)) - before if f.endswith(".md"))
        verdict, report = "ERROR", ""
        for name in new_reports:
            text = bc.read_text(os.path.join(session, name)) or ""
            m = re.search(r"Overall Verdict:\s*\W*\s*(PASS|FAIL|REVIEW|INCOMPLETE)", text)
            if m:
                verdict, report = m.group(1), os.path.join(session, name)
        detail = ("verdict taken from the report" if report else
                  f"stage exited rc={rc} without writing a result - see {os.path.basename(log_path)}")
        result = {"verdict": verdict, "checks": [bc.check("Stage Result", "INFO" if report else "FAIL", detail)],
                  "artifacts": {"report": report}, "metrics": {}}
        if json_supported and not report and interrupted:
            result["verdict"] = "INCOMPLETE"
    result.setdefault("artifacts", {})["log"] = log_path
    result["exit_code"] = rc
    return result


def overall_progress(stage: str, planned: list[str], profile: dict, client: str, soak_mode: str | None,
                     user, done_s: float) -> bl.Progress:
    """Progress for one stage, with the whole run's estimate behind it."""
    def est(s):
        spec = stage_command(s, profile, client, "x.json", soak_mode, user)
        return bl.estimate_s(s, spec[0] if spec else None)
    idx = planned.index(stage)
    after = sum(est(s) for s in planned[idx + 1:])
    return bl.Progress(stage, est(stage), idx + 1, len(planned), done_s, after)


# ── Session handling ───────────────────────────────────────────────────────────

def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()[:40] or "bench"


def save_state(session: str, state: dict) -> None:
    tmp = os.path.join(session, "session.json.tmp")
    with open(tmp, "w") as fh:
        json.dump(state, fh, indent=2, default=str)
        fh.write("\n")
    os.replace(tmp, os.path.join(session, "session.json"))


def session_verdict(state: dict, planned: list[str]) -> str:
    verdicts = [state["stages"].get(s, {}).get("verdict", "NOT RUN") for s in planned]
    if any(v in ("FAIL", "ERROR") for v in verdicts):
        return "FAIL"
    if any(v in ("INCOMPLETE", "NOT RUN") for v in verdicts):
        return "INCOMPLETE"
    if "REVIEW" in verdicts:
        return "REVIEW"
    return "PASS"


def write_summary(session: str, state: dict, planned: list[str], verdict: str) -> str:
    rows = ["| Stage | Verdict | Duration | Report |", "| :--- | :---: | ---: | :--- |"]
    findings = []
    for s in planned:
        st = state["stages"].get(s)
        if not st:
            rows.append(f"| {s} | ➖ NOT RUN | - | - |")
            continue
        report = (st.get("artifacts") or {}).get("report") or ""
        link = f"[{os.path.basename(report)}]({os.path.basename(report)})" if report else "-"
        rows.append(f"| {s} | {bc.ICONS.get(st['verdict'], '')} {st['verdict']} | "
                    f"{bc.fmt_duration(st.get('duration_s') or 0)} | {link} |")
        for c in st.get("checks", []):
            if c["status"] in ("FAIL", "REVIEW"):
                findings.append(f"- **{s} / {c['name']}** - {c['status']}: {c['detail']}")
    power_md = ""
    power_rows = bp.report_rows({s: state["stages"].get(s) for s in planned})
    if power_rows:
        table = [bp.REPORT_HEAD, [":---"] + ["---:"] * (len(bp.REPORT_HEAD) - 1), *power_rows]
        warn = [f"- {w}" for w in bp.report_warnings({s: state["stages"].get(s) for s in planned})]
        power_md = "\n## PSU Power\n\n" + "\n".join("| " + " | ".join(r) + " |" for r in table) + \
                   f"\n\n{bp.REPORT_NOTE}\n" + ("\n" + "\n".join(warn) + "\n" if warn else "")
    for heading, head, detail, note in bp.detail_tables({s: state["stages"].get(s) for s in planned}):
        table = [head, [":---"] * len(head), *[[str(c).replace("|", "/") for c in r] for r in detail]]
        power_md += f"\n### {heading}\n\n" + "\n".join("| " + " | ".join(r) + " |" for r in table) + f"\n\n{note}\n"
    client_line = f"**Prepared For:** {state['client']}\n" if state.get("client") else ""
    stopped = ""
    if state.get("stopped_after"):
        stopped = (f"\n> The run stopped after the **{state['stopped_after']}** stage failed. Later stages were "
                   "not run. Fix or replace the part, then use `--resume` on this folder.\n")
    text = f"""# PNWC Bench Session Summary

{client_line}**Started:** {state['started']}
**Finished:** {datetime.datetime.now():%Y-%m-%d %H:%M:%S}
**Profile:** {state['profile']} ({PROFILES[state['profile']]['about']})
**System:** {state.get('board', '')}

## Overall Verdict: {verdict}
{stopped}
{chr(10).join(rows)}

## Findings To Review

{chr(10).join(findings) if findings else 'No FAIL or REVIEW findings.'}
{power_md}
## Verdict Meanings

- **PASS** - every check in the stage passed.
- **REVIEW** - nothing failed outright, but a check needs a technician's judgement (see findings).
- **FAIL** - a check failed; see the stage report for the evidence.
- **INCOMPLETE / NOT RUN** - the stage was interrupted or skipped after an earlier failure.

---
*Generated by PNWC {SCRIPT}*
"""
    path = os.path.join(session, "SUMMARY.md")
    with open(path, "w") as fh:
        fh.write(text)
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description="PNWC staged bench runner",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="Profiles: " + "; ".join(f"{k} = {v['about']}" for k, v in PROFILES.items()))
    ap.add_argument("--client", default="", help="Client / job name for the reports and folder name")
    ap.add_argument("--profile", choices=list(PROFILES), default="standard")
    ap.add_argument("--stages", default="", help=f"Comma list to run (default all): {','.join(STAGE_ORDER)}")
    ap.add_argument("--skip", default="", help="Comma list of stages to leave out")
    ap.add_argument("--soak-mode", default="", choices=["", "none", "quick", "short", "standard", "extended", "overnight"],
                    help="Override the profile's soak length ('none' disables the soak stage)")
    ap.add_argument("--keep-going", action="store_true", help="Do not stop after a failed stage")
    ap.add_argument("--resume", default="", metavar="DIR", help="Continue a previous session folder, rerunning only "
                    "stages that did not pass")
    ap.add_argument("--out", default="", metavar="DIR", help="Parent folder for sessions (default ./bench_sessions)")
    args = ap.parse_args()

    user = desktop_user()
    if args.resume:
        session = os.path.abspath(args.resume)
        try:
            with open(os.path.join(session, "session.json")) as fh:
                state = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"❌  Cannot resume {session}: {exc}")
            return 3
        args.profile = state["profile"]
        args.client = args.client or state.get("client", "")
        state.pop("stopped_after", None)
    else:
        parent = os.path.abspath(args.out or os.path.join(os.getcwd(), "bench_sessions"))
        session = os.path.join(parent, f"{bc.now_stamp()}_{slug(args.client)}")
        os.makedirs(session, exist_ok=True)
        state = {"schema": "pnwc-bench-session/1", "client": args.client, "profile": args.profile,
                 "started": f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}", "stages": {}}
    profile = PROFILES[args.profile]
    soak_mode = profile["soak"] if not args.soak_mode else (None if args.soak_mode == "none" else args.soak_mode)

    wanted = [s.strip() for s in args.stages.split(",") if s.strip()] or list(STAGE_ORDER)
    skipped = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = [s for s in [*wanted, *skipped] if s not in STAGE_ORDER]
    if unknown:
        print(f"❌  Unknown stage(s): {', '.join(unknown)}.  Valid: {', '.join(STAGE_ORDER)}")
        return 3
    planned = [s for s in STAGE_ORDER if s in wanted and s not in skipped]
    if "soak" in planned and not soak_mode:
        planned.remove("soak")
    if os.geteuid() != 0:
        blocked = [s for s in planned if s in NEEDS_ROOT]
        if blocked:
            print(f"❌  Run with sudo: the {', '.join(blocked)} stage(s) need root.")
            print("    (Without sudo only these can run:  --stages inventory,cpu,gpu)")
            if not args.resume:
                try:
                    os.rmdir(session)
                    os.rmdir(os.path.dirname(session))
                except OSError:
                    pass
            return 3
    if user is not None:
        shutil.chown(session, user.pw_name)
    state["planned"] = planned
    state["board"] = f"{bc.read_text('/sys/class/dmi/id/board_name')} / {bc.read_text('/proc/sys/kernel/hostname')}"

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    inhibitor = None
    if bc.tool_exists("systemd-inhibit"):
        inhibitor = subprocess.Popen(
            ["systemd-inhibit", "--what=sleep:idle", "--who=bench_run", "--why=hardware test in progress",
             "sleep", "infinity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print("=" * 64)
    print(f"  PNWC Staged Bench Runner   profile: {args.profile} ({profile['about']})")
    print(f"  Stages : {' -> '.join(planned)}" + (f"   (soak: {soak_mode})" if "soak" in planned else ""))
    print(f"  Session: {session}")
    print("=" * 64)

    done_s = 0.0
    try:
        for n, stage in enumerate(planned, 1):
            if _interrupted:
                break
            prev = state["stages"].get(stage, {}).get("verdict")
            if args.resume and prev in ("PASS", "REVIEW"):
                print(f"\n[{n}/{len(planned)}] {stage}: already {prev} - skipped (resume)")
                continue
            print(f"\n{'━' * 64}\n[{n}/{len(planned)}] STAGE: {stage}\n{'━' * 64}", flush=True)
            t0 = time.time()
            json_path = os.path.join(session, f"result_{stage}.json")
            if os.path.exists(json_path):
                os.remove(json_path)
            if stage == "inventory":
                result = stage_inventory(session, planned)
            elif stage == "storage":
                result = stage_storage(session)
            else:
                spec = stage_command(stage, profile, args.client, json_path, soak_mode, user)
                if spec is None:
                    continue
                prog = overall_progress(stage, planned, profile, args.client, soak_mode, user, done_s)
                result = run_script_stage(stage, spec[0], spec[1], session, json_path, prog)
            result["duration_s"] = round(time.time() - t0)
            done_s += result["duration_s"]
            state["stages"][stage] = {k: result.get(k) for k in
                                      ("verdict", "exit_code", "duration_s", "checks", "artifacts", "metrics", "power")}
            save_state(session, state)
            v = result["verdict"]
            print(f"\n  {bc.ICONS.get(v, '')}  {stage}: {v}  ({bc.fmt_duration(result['duration_s'])})", flush=True)
            for c in result.get("checks", []):
                if c["status"] in ("FAIL", "REVIEW"):
                    print(f"      {c['status']:<6} {c['name']}: {c['detail']}")
            if v in ("FAIL", "ERROR") and stage in GATING and not args.keep_going:
                state["stopped_after"] = stage
                print(f"\n  [!] {stage} failed - stopping here. Use --keep-going to run the remaining stages anyway.")
                break
            if stage not in ("inventory", "storage") and n < len(planned) and not _interrupted:
                time.sleep(SETTLE_S)
    finally:
        if inhibitor is not None:
            inhibitor.terminate()

    verdict = session_verdict(state, planned)
    state["verdict"] = verdict
    save_state(session, state)
    summary = write_summary(session, state, planned, verdict)
    if user is not None:
        for root, dirs, files in os.walk(session):
            for name in [root, *[os.path.join(root, f) for f in files]]:
                try:
                    shutil.chown(name, user.pw_name)
                except OSError:
                    pass

    print(f"\n{'=' * 64}\n  {bc.ICONS.get(verdict, '')}  OVERALL: {verdict}")
    for s in planned:
        st = state["stages"].get(s)
        print(f"     {s:<10} {st['verdict'] if st else 'NOT RUN'}")
    print(f"\n  Summary -> {summary}\n{'=' * 64}")
    return {"PASS": 0, "FAIL": 1}.get(verdict, 2)


if __name__ == "__main__":
    sys.exit(main())
