#!/usr/bin/env python3
"""
standalone_ram_tester.py — PNWC RAM Diagnostic & Benchmark Tool v3.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Requires : dmidecode, sysbench, memtester   (stress-ng optional, for --vm-stress)
Run with sudo — memtester needs root to lock memory pages and dmidecode
needs root to read the DIMM table.

  sudo python3 standalone_ram_tester.py --client "Client Name"
  sudo python3 standalone_ram_tester.py --size auto --passes 2 --vm-stress 600
  sudo python3 standalone_ram_tester.py --size 2G --non-interactive

What it does:
  1. DIMM inventory from DMI: slots, size, part numbers, rated vs configured speed
  2. sysbench memory bandwidth
  3. memtester pattern test. --size auto covers most of the free RAM and splits
     it across parallel memtester jobs so a large test finishes in reasonable time
  4. Optional stress-ng --vm verified load (--vm-stress SECONDS)
  5. Kernel log scan for machine-check / EDAC / OOM events during the run

Writes RAM_Report_<timestamp>.md plus a JSON result, and exits 0 PASS,
1 FAIL, 2 REVIEW, 3 could-not-run.

An in-OS test cannot reach memory the kernel itself is using. For a full
pre-boot test, run memtest86+ from the boot menu as well.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import datetime
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402

SCRIPT = "standalone_ram_tester.py v3.0"
REPORT_DIR = os.getcwd()
BW_TOTAL_SIZE = "10G"            # data moved by the sysbench bandwidth test
HEADROOM_MIN_MIB = 1536          # RAM always left for the OS in --size auto
HEADROOM_FRACTION = 0.12         # ...or this share of installed RAM, whichever is larger
MAX_JOBS = 4                     # parallel memtester processes in auto mode
SECONDS_PER_GIB_PASS = 900       # generous per-job timeout budget
VM_STRESS_PERCENT = 70           # share of RAM the optional stress-ng --vm stage uses

SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([MG])(?:i?B)?$", re.IGNORECASE)


# ── Helpers ────────────────────────────────────────────────────────────────────

def meminfo_mib() -> dict:
    out = {}
    for line in (bc.read_text("/proc/meminfo") or "").splitlines():
        m = re.match(r"(\w+):\s+(\d+) kB", line)
        if m:
            out[m.group(1)] = int(m.group(2)) // 1024
    return out


def parse_size_mib(text: str) -> int:
    m = SIZE_RE.match(text.strip())
    if not m:
        raise argparse.ArgumentTypeError("size must be 'auto' or a number with M or G, e.g. 2G or 1536M")
    value = float(m.group(1))
    return int(value * 1024) if m.group(2).upper() == "G" else int(value)


def size_arg(text: str):
    return "auto" if text.strip().lower() == "auto" else parse_size_mib(text)


def parse_dmi_memory(text: str) -> list[dict]:
    """Return one dict per populated DIMM from `dmidecode -t memory` output."""
    dimms = []
    for block in re.split(r"\n\s*\n", text):
        if "Memory Device" not in block:
            continue
        fields = {}
        for line in block.splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                fields[key.strip()] = val.strip()
        size = fields.get("Size", "")
        if not size or "No Module" in size or size.startswith("Unknown"):
            continue
        # dmidecode prints "8 GB" up to 3.6 and "8 GiB" from 3.7.
        m = re.match(r"(\d+)\s*([MGT])i?B", size, re.I)
        mib = 0
        if m:
            mib = int(m.group(1)) * {"M": 1, "G": 1024, "T": 1024 * 1024}[m.group(2).upper()]

        def speed(key):
            sm = re.match(r"(\d+)", fields.get(key, ""))
            return int(sm.group(1)) if sm else None

        dimms.append({
            "slot": fields.get("Locator", "?"),
            "size_mib": mib,
            "type": fields.get("Type", "?"),
            "rated_speed": speed("Speed"),
            "configured_speed": speed("Configured Memory Speed") or speed("Configured Clock Speed"),
            "manufacturer": fields.get("Manufacturer", "?"),
            "part_number": fields.get("Part Number", "?").strip(),
            "voltage": fields.get("Configured Voltage", ""),
        })
    return dimms


def clean_memtester_line(raw: str) -> str:
    """memtester redraws progress with backspaces; keep the label and the final word."""
    if "\x08" not in raw:
        return raw.strip()
    label = raw.split(":", 1)[0].strip()
    tail = raw.rsplit("\x08", 1)[-1].strip()
    return f"{label}: {tail}" if ":" in raw else tail


# ── Test stages ────────────────────────────────────────────────────────────────

class RAMTester:
    def __init__(self, stop: threading.Event):
        self.stop = stop
        self.start_epoch = time.time()
        self.started = datetime.datetime.now()
        self.checks: list[dict] = []
        self.dimms: list[dict] = []
        self.dmi_raw = ""
        self.metrics: dict = {}
        self.memtester_tail: list[str] = []
        self.failure_lines: list[str] = []

    # 1 ─ inventory
    def inventory(self):
        print("\n[1] DIMM inventory")
        mem = meminfo_mib()
        self.metrics["mem_total_mib"] = mem.get("MemTotal")
        self.metrics["mem_available_mib"] = mem.get("MemAvailable")
        rc, out = bc.run_capture(["dmidecode", "-t", "memory"], timeout=20)
        if rc != 0 or "Memory Device" not in out:
            self.checks.append(bc.check("DIMM Inventory", "INFO",
                                        "DMI table not readable (needs sudo); DIMM details not recorded"))
            return
        self.dmi_raw = out
        self.dimms = parse_dmi_memory(out)
        self.metrics["dimms"] = self.dimms
        if not self.dimms:
            self.checks.append(bc.check("DIMM Inventory", "REVIEW", "DMI lists no populated memory devices"))
            return
        total = sum(d["size_mib"] for d in self.dimms)
        for d in self.dimms:
            print(f"    {d['slot']}: {d['size_mib'] // 1024} GB {d['type']} {d['manufacturer']} "
                  f"{d['part_number']}  rated {d['rated_speed']} / running {d['configured_speed']} MT/s")
        parts = {d["part_number"] for d in self.dimms}
        sizes = {d["size_mib"] for d in self.dimms}
        detail = f"{len(self.dimms)} DIMM(s), {total // 1024} GB installed"
        status = "INFO"
        if len(parts) > 1 or len(sizes) > 1:
            status = "REVIEW"
            detail += f"; mixed modules ({', '.join(sorted(parts))}) - mismatched kits are a common instability cause"
        elif len(self.dimms) == 1:
            detail += "; single DIMM (single-channel)"
        self.checks.append(bc.check("DIMM Inventory", status, detail))

        rated = [d["rated_speed"] for d in self.dimms if d["rated_speed"]]
        running = [d["configured_speed"] for d in self.dimms if d["configured_speed"]]
        if rated and running:
            if min(running) < max(rated):
                note = (f"running {min(running)} MT/s, modules rated {max(rated)} MT/s: XMP/EXPO profile is off "
                        "(or the board fell back after a failed training)")
            else:
                note = f"running at rated speed {min(running)} MT/s (XMP/EXPO active if above JEDEC)"
            self.checks.append(bc.check("Memory Speed", "INFO", note))
            self.metrics["rated_speed"] = max(rated)
            self.metrics["configured_speed"] = min(running)

        usable = mem.get("MemTotal") or 0
        if total and usable < total * 0.85:
            self.checks.append(bc.check("Usable vs Installed", "REVIEW",
                                        f"OS sees {usable} MiB of {total} MiB installed - a DIMM may not be fully mapped"))

    # 2 ─ bandwidth
    def bandwidth(self):
        print("\n[2] Memory bandwidth (sysbench)")
        if not bc.tool_exists("sysbench"):
            self.checks.append(bc.check("Memory Bandwidth", "INFO", "sysbench not installed - skipped"))
            return
        rc, out = bc.run_capture(["sysbench", "memory", "--memory-block-size=1M",
                                  f"--memory-total-size={BW_TOTAL_SIZE}", "run"], timeout=180)
        m = re.search(r"\(([\d.]+) MiB/sec\)", out)
        if rc == 0 and m:
            mibs = float(m.group(1))
            self.metrics["bandwidth_mib_s"] = mibs
            print(f"    {mibs:,.0f} MiB/sec")
            self.checks.append(bc.check("Memory Bandwidth", "INFO", f"{mibs:,.0f} MiB/sec (single thread, 1M blocks)"))
        else:
            self.checks.append(bc.check("Memory Bandwidth", "REVIEW", f"sysbench did not produce a result (rc={rc})"))

    # 3 ─ memtester
    def plan(self, size, jobs: int) -> tuple[int, int]:
        mem = meminfo_mib()
        total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        if size == "auto":
            headroom = max(HEADROOM_MIN_MIB, int(total * HEADROOM_FRACTION))
            size_mib = max(256, avail - headroom)
        else:
            size_mib = size
            if size_mib > avail - 256:
                print(f"    [!] Requested {size_mib} MiB exceeds free memory; reducing to fit.")
                size_mib = max(256, avail - 512)
        if jobs <= 0:
            jobs = max(1, min(MAX_JOBS, os.cpu_count() or 1, size_mib // 2048))
        return size_mib, jobs

    def memtester(self, size, jobs: int, passes: int):
        print("\n[3] Pattern test (memtester)")
        if not bc.tool_exists("memtester"):
            self.checks.append(bc.check("memtester Pattern Test", "FAIL", "memtester is not installed"))
            return
        size_mib, jobs = self.plan(size, jobs)
        per_job = size_mib // jobs
        timeout = 900 + int(per_job / 1024 * passes * SECONDS_PER_GIB_PASS)
        total = self.metrics.get("mem_total_mib") or 0
        coverage = (per_job * jobs / total * 100) if total else 0
        self.metrics.update({"memtester_mib": per_job * jobs, "memtester_jobs": jobs,
                             "memtester_passes": passes, "coverage_pct": round(coverage, 1)})
        print(f"    {per_job * jobs} MiB in {jobs} job(s) x {passes} pass(es)  "
              f"= {coverage:.0f}% of installed RAM   [timeout {bc.fmt_duration(timeout)}]")
        print("    Watching for FAILURE lines - none is good.")

        results: list[tuple[list[str], int | None, bool]] = [([], None, False)] * jobs

        def _job(idx: int):
            lines, rc, timed_out = bc.run_stream(
                ["memtester", f"{per_job}M", str(passes)], timeout=timeout,
                label=f"job {idx + 1}", echo=("Loop", "FAILURE", "Done", "unlocked", "failed"),
                stop_event=self.stop,
            )
            results[idx] = ([clean_memtester_line(l) for l in lines], rc, timed_out)

        t0 = time.monotonic()
        threads = [threading.Thread(target=_job, args=(i,), daemon=True) for i in range(jobs)]
        for t in threads:
            t.start()
        last_note = t0
        while any(t.is_alive() for t in threads):
            time.sleep(1)
            if time.monotonic() - last_note >= 120:
                last_note = time.monotonic()
                print(f"    ... memtester running, {bc.fmt_duration(last_note - t0)} elapsed", flush=True)
        elapsed = time.monotonic() - t0
        self.metrics["memtester_seconds"] = round(elapsed)

        failures, rcs, timed_out, unlocked, actual_mib = [], [], False, False, 0
        for idx, (lines, rc, t_out) in enumerate(results):
            rcs.append(rc)
            # memtester shrinks its allocation until mlock succeeds ("got  NMB ..."):
            # the last such line is what was really tested, not what was requested.
            got = [int(m.group(1)) for l in lines for m in [re.search(r"got\s+(\d+)MB", l)] if m]
            actual_mib += got[-1] if got else 0
            timed_out = timed_out or t_out
            unlocked = unlocked or any("unlocked memory" in l for l in lines)
            failures += [f"[job {idx + 1}] {l}" for l in lines if "FAILURE" in l]
            self.memtester_tail += [f"[job {idx + 1}] {l}" for l in lines if l][-22:]
        self.failure_lines = failures
        name = "memtester Pattern Test"
        requested = per_job * jobs
        shrunk = actual_mib < requested * 0.9
        coverage = (actual_mib / total * 100) if total else 0
        self.metrics.update({"memtester_mib": actual_mib, "memtester_requested_mib": requested,
                             "coverage_pct": round(coverage, 1)})
        size_note = f"{actual_mib} MiB x {passes} pass(es) in {bc.fmt_duration(elapsed)}"
        if failures or any(rc is not None and rc > 0 and rc & 0x06 for rc in rcs):
            self.checks.append(bc.check(name, "FAIL",
                                        f"{len(failures)} FAILURE line(s) over {size_note}: reseat/test sticks one at a time, "
                                        "then retest with XMP/EXPO off"))
        elif self.stop.is_set():
            self.checks.append(bc.check(name, "REVIEW", f"interrupted after {bc.fmt_duration(elapsed)}"))
        elif timed_out:
            self.checks.append(bc.check(name, "REVIEW", f"timed out after {bc.fmt_duration(elapsed)} with no failures so far"))
        elif any(rc != 0 for rc in rcs):
            self.checks.append(bc.check(name, "REVIEW", f"memtester exit codes {rcs}: could not allocate/lock the memory"))
        elif shrunk:
            self.checks.append(bc.check(name, "REVIEW",
                                        f"no errors, but only {actual_mib} of {requested} MiB could be locked and tested "
                                        "(run with sudo, or lower --size)"))
        else:
            note = "; memory was NOT locked (run with sudo for a reliable test)" if unlocked else ""
            self.checks.append(bc.check(name, "REVIEW" if unlocked else "PASS", f"no errors over {size_note}{note}"))
        self.checks.append(bc.check("Test Coverage", "INFO",
                                    f"{coverage:.0f}% of installed RAM tested in-OS; use memtest86+ from the boot menu for 100%"))

    # 4 ─ optional verified VM load
    def vm_stress(self, seconds: int):
        if seconds <= 0 or self.stop.is_set():
            return
        print(f"\n[4] Verified memory load (stress-ng --vm, {bc.fmt_duration(seconds)})")
        if not bc.tool_exists("stress-ng"):
            self.checks.append(bc.check("stress-ng VM Load", "INFO", "stress-ng not installed - skipped"))
            return
        workers = max(1, min(4, os.cpu_count() or 1))
        cmd = ["stress-ng", "--vm", str(workers), "--vm-bytes", f"{VM_STRESS_PERCENT}%", "--vm-method", "all",
               "--verify", "--metrics-brief", "--timeout", f"{seconds}s"]
        print(f"    $ {' '.join(cmd)}")
        lines, rc, timed_out = bc.run_stream(cmd, timeout=seconds + 180, label="stress-ng",
                                             echo=("fail", "error", "metrc", "passed", "failed"),
                                             stop_event=self.stop)
        fails = [l for l in lines if re.search(r"\bfail:|\bfailed: [1-9]|verification failed", l)]
        self.failure_lines += [f"[stress-ng] {l}" for l in fails[:10]]
        name = "stress-ng VM Load"
        if fails:
            self.checks.append(bc.check(name, "FAIL", f"verification failures under memory load: {fails[0][-120:]}"))
        elif self.stop.is_set():
            self.checks.append(bc.check(name, "REVIEW", "interrupted"))
        elif rc != 0 or timed_out:
            self.checks.append(bc.check(name, "REVIEW", f"did not finish cleanly (rc={rc}, timed_out={timed_out})"))
        else:
            self.checks.append(bc.check(name, "PASS", f"{workers} workers on {VM_STRESS_PERCENT}% of RAM for "
                                                        f"{bc.fmt_duration(seconds)}, all results verified"))

    # 5 ─ kernel log
    def kernel(self):
        hw, hits = bc.kernel_check("Kernel Memory/Hardware Errors", self.start_epoch, bc.HW_FAULT_PATTERNS, "FAIL")
        self.checks.append(hw)
        self.failure_lines += [f"[kernel] {h}" for h in hits[:10]]
        if hw["status"] != "REVIEW":
            oom, _ = bc.kernel_check("Out-Of-Memory Events", self.start_epoch, bc.OOM_PATTERNS, "REVIEW")
            if oom["status"] == "REVIEW":
                oom["detail"] += " - the test was disturbed by memory pressure; rerun with a smaller --size"
            self.checks.append(oom)

    # report
    def write_report(self, path: str, client: str, verdict: str) -> None:
        cb = "```"
        dimm_rows = ["| Slot | Size | Type | Manufacturer | Part Number | Rated | Running | Voltage |",
                     "| :--- | ---: | :--- | :--- | :--- | ---: | ---: | :--- |"]
        for d in self.dimms:
            dimm_rows.append(f"| {d['slot']} | {d['size_mib'] // 1024} GB | {d['type']} | {d['manufacturer']} | "
                             f"{d['part_number']} | {d['rated_speed'] or '-'} | {d['configured_speed'] or '-'} | {d['voltage']} |")
        dimm_table = "\n".join(dimm_rows) if self.dimms else "DIMM table not available (run with sudo)."
        fail_block = ""
        if self.failure_lines:
            fail_block = f"\n## Failure Output\n{cb}text\n" + "\n".join(self.failure_lines[:60]) + f"\n{cb}\n"
        tail = "\n".join(self.memtester_tail) or "memtester produced no output."
        m = self.metrics
        client_line = f"**Prepared For:** {client}\n" if client else ""
        report = f"""# PNWC RAM Diagnostic Report

{client_line}**Date:** {self.started.strftime('%Y-%m-%d %H:%M:%S')}
**Installed / usable:** {sum(d['size_mib'] for d in self.dimms) or '?'} MiB / {m.get('mem_total_mib')} MiB
**Tested:** {m.get('memtester_mib', 0)} MiB x {m.get('memtester_passes', 0)} pass(es) in {m.get('memtester_jobs', 0)} job(s) ({m.get('coverage_pct', 0)}% of installed RAM)

## Overall Verdict: {verdict}

{bc.checks_table(self.checks)}

## Installed Modules

{dimm_table}
{fail_block}
## memtester Output (last lines per job)
{cb}text
{tail}
{cb}

## How To Read This

- A single **FAILURE** line from memtester is a real fault. Retest each stick alone in the
  board's primary slot, then with XMP/EXPO disabled, to separate a bad module from unstable timings.
- A system that only fails with XMP/EXPO enabled points at the profile, board or memory controller
  rather than a dead module.
- An in-OS test cannot reach memory the kernel is using. For full coverage boot **memtest86+**
  from the boot menu and let it complete at least one pass.

---
*Generated by PNWC {SCRIPT}*
"""
        with open(path, "w") as fh:
            fh.write(report)


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(description="PNWC RAM diagnostic")
    ap.add_argument("--client", default="", help="Client name for the report")
    ap.add_argument("--size", type=size_arg, default=parse_size_mib("1G"),
                    help="memtester allocation: 'auto' (most free RAM) or e.g. 2G / 1536M (default 1G)")
    ap.add_argument("--passes", type=int, default=1, help="memtester passes (default 1; 2-3 for full validation)")
    ap.add_argument("--jobs", type=int, default=0, help="parallel memtester processes (default: automatic)")
    ap.add_argument("--vm-stress", type=int, default=0, metavar="SECONDS",
                    help="also run a verified stress-ng --vm load for SECONDS")
    ap.add_argument("--skip-bandwidth", action="store_true", help="skip the sysbench bandwidth test")
    ap.add_argument("--non-interactive", action="store_true", help="never prompt (for bench_run.py and unattended runs)")
    ap.add_argument("--allow-non-root", action="store_true",
                    help="run without sudo (memory is not locked and DIMM details are unavailable)")
    ap.add_argument("--json-out", default="", help="path for the machine-readable result file")
    args = ap.parse_args()

    ts = bc.now_stamp()
    report_path = os.path.join(REPORT_DIR, f"RAM_Report_{ts}.md")
    json_path = args.json_out or os.path.join(REPORT_DIR, f"RAM_Report_{ts}.json")

    if os.geteuid() != 0 and not args.allow_non_root:
        print("❌  This script must be run with sudo.")
        print("    memtester requires root to lock memory pages.")
        return bc.EXIT_CODES["ERROR"]

    print("=" * 60)
    print("  PNWC RAM Diagnostic & Benchmark Tool v3.0")
    print("=" * 60)

    stop = threading.Event()
    bc.install_sigint(stop)
    tester = RAMTester(stop)
    try:
        tester.inventory()
        if not args.skip_bandwidth and not stop.is_set():
            tester.bandwidth()
        if not stop.is_set():
            tester.memtester(args.size, args.jobs, max(1, args.passes))
        tester.vm_stress(args.vm_stress)
    finally:
        bc.kill_children()
    tester.kernel()

    verdict = bc.overall_verdict(tester.checks, interrupted=stop.is_set())
    client = args.client
    if not client and not args.non_interactive and sys.stdin.isatty():
        client = input("\nClient name (Enter to skip): ").strip()
    tester.write_report(report_path, client, verdict)
    bc.write_result(json_path, SCRIPT, verdict, tester.checks, metrics=tester.metrics,
                    artifacts={"report": report_path}, client=client, started=tester.start_epoch)

    print(f"\n{bc.ICONS.get(verdict, '')}  RAM verdict: {verdict}")
    for c in tester.checks:
        print(f"    {c['status']:<7} {c['name']}: {c['detail']}")
    print(f"\n    Report -> {report_path}\n    Result -> {json_path}")
    return bc.EXIT_CODES.get(verdict, 3)


if __name__ == "__main__":
    sys.exit(main())
