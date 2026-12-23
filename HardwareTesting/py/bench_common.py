#!/usr/bin/env python3
"""
bench_common.py — shared helpers for the PNWC staged bench scripts.

Used by intel_cpu_tester.py, standalone_ram_tester.py and bench_run.py.
Provides: streamed subprocess execution with hard timeouts, a kernel-journal
fault scan, and the machine-readable result file every staged script writes.

Result contract
---------------
Each script writes a JSON file (``--json-out PATH``, or next to its Markdown
report) and exits with a code derived from the verdict:

    PASS = 0    FAIL = 1    REVIEW / INCOMPLETE = 2    ERROR (could not run) = 3

A check is ``{"name", "status", "detail"}`` with status PASS / FAIL / REVIEW /
INFO. INFO rows are shown in reports but never change the verdict.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time

EXIT_CODES = {"PASS": 0, "FAIL": 1, "REVIEW": 2, "INCOMPLETE": 2, "ERROR": 3}
ICONS = {"PASS": "✅", "FAIL": "❌", "REVIEW": "⚠️", "INFO": "ℹ️",
         "INCOMPLETE": "⚠️", "ERROR": "❌", "SKIPPED": "➖"}


def now_stamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def read_text(path: str) -> str | None:
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def read_int(path: str) -> int | None:
    text = read_text(path)
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def parse_cpu_list(text: str | None) -> list[int]:
    """Expand a sysfs CPU list such as '0-15,20' into [0..15, 20]."""
    cpus: list[int] = []
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.extend(range(int(lo), int(hi) + 1))
        else:
            cpus.append(int(part))
    return cpus


def fmt_duration(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def check(name: str, status: str, detail: str = "") -> dict:
    return {"name": name, "status": status, "detail": detail}


def overall_verdict(checks: list[dict], interrupted: bool = False) -> str:
    statuses = [c["status"] for c in checks]
    if "FAIL" in statuses:
        return "FAIL"
    if interrupted:
        return "INCOMPLETE"
    if "REVIEW" in statuses:
        return "REVIEW"
    if not [s for s in statuses if s != "INFO"]:
        return "REVIEW"
    return "PASS"


def checks_table(checks: list[dict]) -> str:
    rows = ["| Result | Check | Detail |", "| :---: | :--- | :--- |"]
    for c in checks:
        detail = str(c.get("detail", "")).replace("|", "/").replace("\n", " ")
        rows.append(f"| {ICONS.get(c['status'], '')} {c['status']} | {c['name']} | {detail} |")
    return "\n".join(rows)


def write_result(path: str, script: str, verdict: str, checks: list[dict],
                 metrics: dict | None = None, artifacts: dict | None = None,
                 client: str = "", started: float | None = None) -> str:
    """Write the machine-readable result file and return its path."""
    payload = {
        "schema": "pnwc-bench-result/1",
        "script": script,
        "verdict": verdict,
        "exit_code": EXIT_CODES.get(verdict, 3),
        "client": client,
        "finished": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration_s": round(time.time() - started, 1) if started else None,
        "checks": checks,
        "metrics": metrics or {},
        "artifacts": artifacts or {},
    }
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(payload, fh, indent=2, default=str)
        fh.write("\n")
    os.replace(tmp, path)
    return path


def run_capture(cmd, timeout: int = 30, env: dict | None = None) -> tuple[int | None, str]:
    """Run a short command; return (returncode, combined output). rc None = could not run."""
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                           text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"{type(exc).__name__}: {exc}"


_children: list[subprocess.Popen] = []
# Output lines that mean a workload just reported a real error. These are the exact forms each tool
# prints, so healthy lines ("errors: 0", "failed: 0") and instructions that mention failures do not match.
ERROR_LINE_RE = re.compile("|".join((
    r"FAILURE: (0x)?[0-9a-f]+ != ",                                  # memtester
    r"Error found\. Mode",                                           # memtest_vulkan
    r"\bGPU \d+: *FAULTY", r"proc'd:.*\berrors: *[1-9]",             # gpu-burn
    r"FATAL ERROR:", r"Hardware failure detected", r"Possible hardware failure",   # mprime
    r"Report Error: ", r"Hardware Error: miscompare",                # stressapptest
    r"stress-ng: fail:", r"VK_ERROR_DEVICE_LOST",
)), re.IGNORECASE)
HIDDEN_ERROR_LINES = 20     # error lines printed even when a tester filters its output

_children_lock = threading.Lock()


def kill_children() -> None:
    """Terminate every process group started through run_stream (signal-handler safe)."""
    with _children_lock:
        procs = list(_children)
    for p in procs:
        _kill_group(p)


def _kill_group(proc: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue


def run_stream(cmd: list[str], timeout: float, label: str = "", echo=None,
               env: dict | None = None, cwd: str | None = None,
               stop_event: threading.Event | None = None) -> tuple[list[str], int | None, bool]:
    """
    Run a long command, streaming its output. Returns (lines, returncode, timed_out).

    echo: None prints every line; a tuple prints only lines containing one of
    its substrings; False prints nothing. Real error lines are always shown. The child gets its own process group
    so a timeout or stop_event kills the whole tree.
    """
    lines: list[str] = []
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, env=env, cwd=cwd,
                                start_new_session=True)
    except OSError as exc:
        return [f"could not start {cmd[0]}: {exc}"], None, False
    with _children_lock:
        _children.append(proc)

    prefix = f"    [{label}] " if label else "    "
    hidden = 0

    def _reader():
        nonlocal hidden
        for raw in proc.stdout:
            line = raw.rstrip()
            lines.append(line)
            if not line.strip():
                continue
            if echo is None or (echo and any(k in line for k in echo)):
                print(prefix + line, flush=True)
            elif hidden < HIDDEN_ERROR_LINES and ERROR_LINE_RE.search(line):
                hidden += 1             # shown as it happens, so the bench console can time it
                print(prefix + line, flush=True)

    reader = threading.Thread(target=_reader, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    timed_out = False
    while proc.poll() is None:
        if time.monotonic() >= deadline:
            timed_out = True
            break
        if stop_event is not None and stop_event.is_set():
            break
        time.sleep(0.5)
    if proc.poll() is None:
        _kill_group(proc)
    reader.join(timeout=5)
    with _children_lock:
        if proc in _children:
            _children.remove(proc)
    return lines, proc.returncode, timed_out


# Kernel messages that indicate a CPU / memory / platform hardware fault.
HW_FAULT_PATTERNS = [
    r"\bmce:", r"machine check", r"\[Hardware Error\]", r"\bEDAC\b.*\b(CE|UE|error)",
    r"uncorrect(ed|able) (memory|error)",
]
# Signs of instability that also have software causes: reported as REVIEW.
INSTABILITY_PATTERNS = [
    r"segfault at", r"general protection fault", r"\bBUG:", r"kernel panic",
    r"soft lockup", r"hard LOCKUP", r"rcu.*stall", r"AER:.*error",
]
THROTTLE_PATTERNS = [r"temperature above threshold", r"clock throttled"]
OOM_PATTERNS = [r"out of memory", r"oom-kill", r"Killed process"]


def kernel_scan(since_epoch: float, patterns: list[str]) -> tuple[bool, list[str]]:
    """
    Return (journal_readable, matching kernel lines since since_epoch).
    A False first element means the scan could not run and must not be reported as clean.
    """
    rc, out = run_capture(
        ["journalctl", "-k", "--no-pager", "-o", "short-iso", "--since", f"@{int(since_epoch)}"],
        timeout=30,
    )
    if rc != 0:
        return False, []
    if "not seeing messages from other users" in out or "No journal files were opened" in out:
        return False, []
    rx = re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)
    return True, [l for l in out.splitlines() if rx.search(l)]


def kernel_check(name: str, since_epoch: float, patterns: list[str],
                 fail_status: str = "FAIL") -> tuple[dict, list[str]]:
    readable, hits = kernel_scan(since_epoch, patterns)
    if not readable:
        return check(name, "REVIEW", "kernel journal not readable - NOT monitored (run with sudo)"), []
    if hits:
        return check(name, fail_status, f"{len(hits)} kernel event(s); first: {hits[0][-140:]}"), hits
    return check(name, "PASS", "no matching kernel events during the run"), hits


def coretemp_dir() -> str | None:
    base = "/sys/class/hwmon"
    try:
        for entry in sorted(os.listdir(base)):
            if read_text(os.path.join(base, entry, "name")) == "coretemp":
                return os.path.join(base, entry)
    except OSError:
        pass
    return None


def install_sigint(stop_event: threading.Event) -> None:
    """First Ctrl+C sets stop_event and kills children; the report is still written."""
    def _handler(signum, frame):
        if not stop_event.is_set():
            print("\n\n[!] Interrupted - stopping workloads and writing the report...", flush=True)
        stop_event.set()
        kill_children()
    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)
