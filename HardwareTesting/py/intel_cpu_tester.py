#!/usr/bin/env python3
"""
intel_cpu_tester.py — PNWC Intel CPU Staged Diagnostic v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Requires : stress-ng (taskset from util-linux; mprime optional)
Run with sudo for package-power telemetry (RAPL) and the kernel journal.
Without sudo the test still runs; power columns are reported as unavailable.

  sudo python3 intel_cpu_tester.py --client "Client Name"
  sudo python3 intel_cpu_tester.py --profile quick --non-interactive

Stages (durations depend on --profile):
  1. Idle baseline
  2. Single-thread boost check          - does one P-core reach its turbo clock?
  3. All-core mixed load (--verify)     - every stress-ng CPU method, results checked
  4. All-core matrix/FPU load (--verify)- highest sustained power draw
  5. P-core cluster only / E-core cluster only (hybrid CPUs)
  6. Optional mprime torture test       - --mprime SECONDS
  7. Cooldown

Throughout, package temperature, per-cluster clock, package power and the
thermal-throttle counters are sampled to a CSV, and the kernel log is scanned
for machine-check / hardware-error events.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import csv
import datetime
import glob
import os
import re
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402

SCRIPT = "intel_cpu_tester.py v1.0"
REPORT_DIR = os.getcwd()
POLL_S = 2

# seconds per stage:        idle, single, mixed, matrix, cluster, cooldown
PROFILES = {
    "quick":    {"idle": 15,  "single": 20, "mixed": 120,  "matrix": 90,   "cluster": 45,  "cooldown": 20},
    "standard": {"idle": 45,  "single": 30, "mixed": 600,  "matrix": 300,  "cluster": 180, "cooldown": 60},
    "extended": {"idle": 60,  "single": 60, "mixed": 1800, "matrix": 900,  "cluster": 600, "cooldown": 120},
}

TEMP_REVIEW_MARGIN_C = 5      # REVIEW when the peak is within this many C of TjMax
BOOST_MIN_FRACTION = 0.90     # single-thread peak clock must reach this share of the rated max
# Raptor Lake-S desktop (family 6, model 183): Intel's instability mitigations
# shipped in microcode 0x129, 0x12B and 0x12F; older revisions should be updated first.
RPL_S_MODEL = 183
RPL_S_MIN_MICROCODE = 0x12F

CPU_ROOT = "/sys/devices/system/cpu"
RAPL_PKG = "/sys/class/powercap/intel-rapl:0"


# ── CPU description ────────────────────────────────────────────────────────────

def cpu_identity() -> dict:
    info = {"model_name": "unknown", "family": None, "model": None, "stepping": None,
            "microcode": None, "vendor": ""}
    text = bc.read_text("/proc/cpuinfo") or ""
    for line in text.splitlines():
        if ":" not in line:
            if info["model"] is not None:
                break
            continue
        key, val = [x.strip() for x in line.split(":", 1)]
        if key == "model name":
            info["model_name"] = val
        elif key == "vendor_id":
            info["vendor"] = val
        elif key == "cpu family":
            info["family"] = int(val)
        elif key == "model":
            info["model"] = int(val)
        elif key == "stepping":
            info["stepping"] = int(val)
        elif key == "microcode":
            info["microcode"] = val
    return info


def topology() -> dict:
    online = bc.parse_cpu_list(bc.read_text(f"{CPU_ROOT}/online"))
    p = bc.parse_cpu_list(bc.read_text("/sys/devices/cpu_core/cpus"))
    e = bc.parse_cpu_list(bc.read_text("/sys/devices/cpu_atom/cpus"))
    hybrid = bool(p and e)
    if not hybrid:
        p, e = online, []
    return {"online": online, "p": p, "e": e, "hybrid": hybrid}


def cpu_khz(cpu: int, name: str) -> int | None:
    return bc.read_int(f"{CPU_ROOT}/cpu{cpu}/cpufreq/{name}")


def power_limits() -> dict:
    out = {}
    for i in range(3):
        name = bc.read_text(f"{RAPL_PKG}/constraint_{i}_name")
        uw = bc.read_int(f"{RAPL_PKG}/constraint_{i}_power_limit_uw")
        if name and uw:
            out[name] = round(uw / 1e6, 1)
    return out


def throttle_counts(cpus: list[int]) -> tuple[int, int]:
    """Return (sum of per-core throttle counts, package throttle count)."""
    core = 0
    seen = set()
    for c in cpus:
        core_id = bc.read_text(f"{CPU_ROOT}/cpu{c}/topology/core_id")
        if core_id in seen:
            continue
        seen.add(core_id)
        core += bc.read_int(f"{CPU_ROOT}/cpu{c}/thermal_throttle/core_throttle_count") or 0
    pkg = bc.read_int(f"{CPU_ROOT}/cpu{cpus[0]}/thermal_throttle/package_throttle_count") or 0
    return core, pkg


# ── Telemetry ──────────────────────────────────────────────────────────────────

class CpuMonitor:
    """Samples temperature, clocks, package power and throttle counters to a CSV."""

    FIELDS = ["time", "stage", "pkg_temp_c", "max_core_temp_c", "p_avg_mhz", "p_max_mhz",
              "e_avg_mhz", "pkg_watts", "core_throttle", "pkg_throttle"]

    def __init__(self, topo: dict, csv_path: str):
        self.topo = topo
        self.csv_path = csv_path
        self.stage = "setup"
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._hwmon = bc.coretemp_dir()
        self._temp_inputs = sorted(glob.glob(f"{self._hwmon}/temp*_input")) if self._hwmon else []
        self.tjmax = None
        if self._hwmon:
            crit = bc.read_int(f"{self._hwmon}/temp1_crit")
            self.tjmax = crit / 1000 if crit else None
        self._energy_max = bc.read_int(f"{RAPL_PKG}/max_energy_range_uj")
        self._last_energy = None
        self.power_available = bc.read_int(f"{RAPL_PKG}/energy_uj") is not None

    def _freqs(self, cpus: list[int]) -> list[float]:
        vals = [cpu_khz(c, "scaling_cur_freq") for c in cpus]
        return [v / 1000 for v in vals if v]

    def _sample(self) -> dict:
        now = time.time()
        temps = [t / 1000 for t in (bc.read_int(p) for p in self._temp_inputs) if t is not None]
        pkg_t = None
        if self._hwmon:
            raw = bc.read_int(f"{self._hwmon}/temp1_input")
            pkg_t = raw / 1000 if raw is not None else None
        pf = self._freqs(self.topo["p"])
        ef = self._freqs(self.topo["e"])
        watts = None
        energy = bc.read_int(f"{RAPL_PKG}/energy_uj")
        if energy is not None:
            if self._last_energy is not None:
                last_e, last_t = self._last_energy
                delta = energy - last_e
                if delta < 0 and self._energy_max:
                    delta += self._energy_max
                if now > last_t and delta >= 0:
                    watts = delta / 1e6 / (now - last_t)
            self._last_energy = (energy, now)
        core_thr, pkg_thr = throttle_counts(self.topo["online"])
        return {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "stage": self.stage,
            "pkg_temp_c": pkg_t,
            "max_core_temp_c": max(temps) if temps else None,
            "p_avg_mhz": sum(pf) / len(pf) if pf else None,
            "p_max_mhz": max(pf) if pf else None,
            "e_avg_mhz": sum(ef) / len(ef) if ef else None,
            "pkg_watts": watts,
            "core_throttle": core_thr,
            "pkg_throttle": pkg_thr,
        }

    def _loop(self):
        with open(self.csv_path, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=self.FIELDS)
            writer.writeheader()
            while not self._stop.is_set():
                s = self._sample()
                self.samples.append(s)
                writer.writerow({k: (f"{v:.1f}" if isinstance(v, float) else v) for k, v in s.items()})
                fh.flush()
                self._stop.wait(POLL_S)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=POLL_S + 5)

    def has_temperature(self) -> bool:
        return any(s["pkg_temp_c"] is not None for s in self.samples[-3:])

    def stage_stats(self, stage: str) -> dict:
        rows = [s for s in self.samples if s["stage"] == stage]
        # Drop the first sample: it still reflects the previous stage.
        body = rows[1:] if len(rows) > 2 else rows

        def col(name):
            return [r[name] for r in body if r[name] is not None]

        def avg(vals):
            return round(sum(vals) / len(vals), 1) if vals else None

        def peak(vals):
            return round(max(vals), 1) if vals else None

        thr_core = (rows[-1]["core_throttle"] - rows[0]["core_throttle"]) if rows else 0
        thr_pkg = (rows[-1]["pkg_throttle"] - rows[0]["pkg_throttle"]) if rows else 0
        return {
            "samples": len(rows),
            "temp_avg_c": avg(col("pkg_temp_c")), "temp_peak_c": peak(col("max_core_temp_c") or col("pkg_temp_c")),
            "p_avg_mhz": avg(col("p_avg_mhz")), "p_peak_mhz": peak(col("p_max_mhz")),
            "e_avg_mhz": avg(col("e_avg_mhz")),
            "watts_avg": avg(col("pkg_watts")), "watts_peak": peak(col("pkg_watts")),
            "core_throttle_events": thr_core, "pkg_throttle_events": thr_pkg,
        }


# ── Workloads ──────────────────────────────────────────────────────────────────

METRIC_RE = re.compile(r"metrc:\s+\[\d+\]\s+(\S+)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)")


def cpu_list_arg(cpus: list[int]) -> str:
    return ",".join(str(c) for c in cpus)


class Runner:
    def __init__(self, monitor: CpuMonitor, stop: threading.Event):
        self.monitor = monitor
        self.stop = stop
        self.stages: list[dict] = []
        self.thermal_abort = False

    def _thermal_guard(self, limit_c: float | None, done: threading.Event):
        """Stop the workload if the package sits at the hard limit for 3 samples."""
        hot = 0
        while not done.is_set() and not self.stop.is_set():
            last = self.monitor.samples[-1] if self.monitor.samples else None
            if limit_c and last and last["max_core_temp_c"] is not None and last["max_core_temp_c"] >= limit_c:
                hot += 1
                if hot >= 3:
                    self.thermal_abort = True
                    print(f"\n[!] Core temperature held at >= {limit_c:.0f}C - stopping the workload.", flush=True)
                    bc.kill_children()
                    return
            else:
                hot = 0
            done.wait(POLL_S)

    def idle(self, key: str, title: str, seconds: int):
        print(f"\n[{title}] {bc.fmt_duration(seconds)}", flush=True)
        self.monitor.stage = key
        end = time.monotonic() + seconds
        while time.monotonic() < end and not self.stop.is_set():
            time.sleep(0.5)
        self.stages.append({"key": key, "title": title, "seconds": seconds, "kind": "idle",
                            **self.monitor.stage_stats(key)})

    def stress(self, key: str, title: str, seconds: int, stress_args: list[str],
               cpus: list[int] | None = None, abort_temp: float | None = None):
        if self.stop.is_set() or self.thermal_abort:
            return
        cmd = ["stress-ng", *stress_args, "--verify", "--metrics-brief", "--timeout", f"{seconds}s"]
        if cpus is not None:
            cmd = ["taskset", "-c", cpu_list_arg(cpus), *cmd]
        print(f"\n[{title}] {bc.fmt_duration(seconds)}\n    $ {' '.join(cmd)}", flush=True)
        self.monitor.stage = key
        done = threading.Event()
        guard = threading.Thread(target=self._thermal_guard, args=(abort_temp, done), daemon=True)
        guard.start()
        lines, rc, timed_out = bc.run_stream(
            cmd, timeout=seconds + 90, label="stress-ng",
            echo=("fail", "error", "metrc", "passed", "failed", "unsuccessful"),
            stop_event=self.stop,
        )
        done.set()
        guard.join(timeout=POLL_S + 2)
        fails = [l for l in lines if re.search(r"\bfail:|\bfailed: [1-9]|verification failed|unsuccessful run", l)]
        ops = None
        for l in lines:
            m = METRIC_RE.search(l)
            if m:
                ops = (ops or 0) + float(m.group(6))
        stats = self.monitor.stage_stats(key)
        ok = rc == 0 and not fails and not timed_out
        self.stages.append({"key": key, "title": title, "seconds": seconds, "kind": "load",
                            "rc": rc, "timed_out": timed_out, "ok": ok,
                            "fail_lines": fails[:10], "bogo_ops_per_s": round(ops, 1) if ops else None,
                            "interrupted": self.stop.is_set(), "thermal_abort": self.thermal_abort,
                            **stats})
        print(f"    -> rc={rc}  peak {stats['temp_peak_c']}C  P avg {stats['p_avg_mhz']} MHz"
              f"  power {stats['watts_avg']} W  throttle +{stats['core_throttle_events']}", flush=True)

    def mprime(self, seconds: int, abort_temp: float | None):
        if self.stop.is_set() or self.thermal_abort:
            return
        title = "mprime torture test"
        print(f"\n[{title}] {bc.fmt_duration(seconds)}", flush=True)
        self.monitor.stage = "mprime"
        done = threading.Event()
        guard = threading.Thread(target=self._thermal_guard, args=(abort_temp, done), daemon=True)
        guard.start()
        with tempfile.TemporaryDirectory(prefix="pnwc-mprime-") as work:
            lines, rc, timed_out = bc.run_stream(
                ["mprime", "-t", f"-W{work}"], timeout=seconds, label="mprime",
                echo=("ERROR", "error", "failed", "passed", "Torture", "FATAL"),
                stop_event=self.stop, cwd=work,
            )
            results = bc.read_text(os.path.join(work, "results.txt")) or ""
        done.set()
        guard.join(timeout=POLL_S + 2)
        text = "\n".join(lines) + "\n" + results
        fails = [l for l in text.splitlines()
                 if re.search(r"FATAL ERROR|Hardware failure detected|ROUND OFF|ILLEGAL SUMOUT|TORTURE TEST FAILED", l, re.I)]
        passed = len(re.findall(r"Self-test \S+ passed", text))
        # mprime runs until killed: a timeout with no error lines is the normal, passing outcome.
        ok = not fails and (timed_out or rc == 0) and not self.stop.is_set()
        self.stages.append({"key": "mprime", "title": title, "seconds": seconds, "kind": "load",
                            "rc": rc, "timed_out": timed_out, "ok": ok, "fail_lines": fails[:10],
                            "self_tests_passed": passed, "bogo_ops_per_s": None,
                            "interrupted": self.stop.is_set(), "thermal_abort": self.thermal_abort,
                            **self.monitor.stage_stats("mprime")})


# ── Verdict & report ───────────────────────────────────────────────────────────

def build_checks(ident: dict, topo: dict, monitor: CpuMonitor, runner: Runner,
                 start_epoch: float, throttle_fail: bool) -> list[dict]:
    checks: list[dict] = []
    loads = [s for s in runner.stages if s["kind"] == "load"]

    bad = [s for s in loads if not s["ok"] and not s["interrupted"] and not s["thermal_abort"]]
    if not loads:
        checks.append(bc.check("Computation Stability", "REVIEW", "no load stage completed"))
    elif bad:
        detail = "; ".join(f"{s['title']}: rc={s['rc']}" + (f" ({s['fail_lines'][0][-90:]})" if s["fail_lines"] else "")
                           for s in bad)
        checks.append(bc.check("Computation Stability", "FAIL", detail))
    else:
        checks.append(bc.check("Computation Stability", "PASS",
                               f"{len(loads)} verified load stage(s) completed without a computation error"))

    hw, _ = bc.kernel_check("Kernel Hardware Errors", start_epoch, bc.HW_FAULT_PATTERNS, "FAIL")
    checks.append(hw)
    if hw["status"] != "REVIEW":
        inst, _ = bc.kernel_check("Kernel Instability Events", start_epoch, bc.INSTABILITY_PATTERNS, "REVIEW")
        checks.append(inst)

    peaks = [s["temp_peak_c"] for s in runner.stages if s.get("temp_peak_c") is not None]
    tjmax = monitor.tjmax
    if not peaks:
        checks.append(bc.check("Peak Temperature", "REVIEW", "no CPU temperature sensor readings (run sensors-detect)"))
    else:
        peak = max(peaks)
        limit = f"TjMax {tjmax:.0f}C" if tjmax else "TjMax unknown"
        if runner.thermal_abort:
            checks.append(bc.check("Peak Temperature", "FAIL",
                                   f"peak {peak:.0f}C - held at the limit, workload stopped early ({limit})"))
        elif tjmax and peak >= tjmax:
            checks.append(bc.check("Peak Temperature", "FAIL" if throttle_fail else "REVIEW",
                                   f"peak {peak:.0f}C reached {limit}: check cooler mount, paste, pump/fans and BIOS power limits"))
        elif tjmax and peak >= tjmax - TEMP_REVIEW_MARGIN_C:
            checks.append(bc.check("Peak Temperature", "REVIEW", f"peak {peak:.0f}C is within {TEMP_REVIEW_MARGIN_C}C of {limit}"))
        else:
            checks.append(bc.check("Peak Temperature", "PASS", f"peak {peak:.0f}C ({limit})"))

    thr = sum(s.get("core_throttle_events", 0) + s.get("pkg_throttle_events", 0) for s in runner.stages)
    if thr:
        checks.append(bc.check("Thermal Throttling", "FAIL" if throttle_fail else "REVIEW",
                               f"{thr} thermal-throttle event(s) counted during the run"))
    else:
        checks.append(bc.check("Thermal Throttling", "PASS", "throttle counters did not increase"))

    single = next((s for s in runner.stages if s["key"] == "single"), None)
    rated = cpu_khz(topo["p"][0], "cpuinfo_max_freq")
    if single and rated and single.get("p_peak_mhz"):
        rated_mhz = rated / 1000
        frac = single["p_peak_mhz"] / rated_mhz
        status = "PASS" if frac >= BOOST_MIN_FRACTION else "REVIEW"
        note = "" if status == "PASS" else " - turbo may be disabled or power-limited in BIOS"
        checks.append(bc.check("Single-Thread Boost", status,
                               f"peak {single['p_peak_mhz']:.0f} MHz of {rated_mhz:.0f} MHz rated ({frac * 100:.0f}%){note}"))

    base = cpu_khz(topo["p"][0], "base_frequency")
    heavy = next((s for s in runner.stages if s["key"] == "matrix"), None) or \
        next((s for s in runner.stages if s["key"] == "mixed"), None)
    if heavy and base and heavy.get("p_avg_mhz"):
        base_mhz = base / 1000
        status = "PASS" if heavy["p_avg_mhz"] >= base_mhz else "REVIEW"
        note = "" if status == "PASS" else " - sustained clock below base frequency: heavy thermal or power limiting"
        checks.append(bc.check("All-Core Sustained Clock", status,
                               f"P-core average {heavy['p_avg_mhz']:.0f} MHz under '{heavy['title']}' (base {base_mhz:.0f} MHz){note}"))

    micro = ident.get("microcode")
    if micro:
        status, detail = "INFO", f"revision {micro}"
        try:
            if ident["family"] == 6 and ident["model"] == RPL_S_MODEL and int(micro, 16) < RPL_S_MIN_MICROCODE:
                status = "REVIEW"
                detail += (f" is older than {RPL_S_MIN_MICROCODE:#x}: update the BIOS before judging "
                           "13th/14th Gen stability")
        except ValueError:
            pass
        checks.append(bc.check("Microcode", status, detail))

    if not monitor.power_available:
        checks.append(bc.check("Package Power Telemetry", "INFO", "unavailable without sudo (RAPL is root-only)"))
    if any(s.get("interrupted") for s in runner.stages):
        checks.append(bc.check("Run Completion", "REVIEW", "interrupted before all stages finished"))
    return checks


def fmt(v, unit=""):
    return "-" if v is None else f"{v:g}{unit}"


def write_report(path: str, client: str, ident: dict, topo: dict, limits: dict,
                 monitor: CpuMonitor, runner: Runner, checks: list[dict], verdict: str,
                 profile: str, started: datetime.datetime, csv_path: str) -> None:
    cb = "```"
    rows = ["| Stage | Time | Result | Peak °C | P avg MHz | E avg MHz | Avg W | Peak W | Throttle | bogo ops/s |",
            "| :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for s in runner.stages:
        if s["kind"] == "idle":
            res = "-"
        elif s.get("thermal_abort"):
            res = "❌ thermal stop"
        elif s.get("interrupted"):
            res = "⚠️ interrupted"
        else:
            res = "✅" if s["ok"] else f"❌ rc={s['rc']}"
        rows.append(
            f"| {s['title']} | {bc.fmt_duration(s['seconds'])} | {res} | {fmt(s['temp_peak_c'])} | "
            f"{fmt(s['p_avg_mhz'])} | {fmt(s['e_avg_mhz'])} | {fmt(s['watts_avg'])} | {fmt(s['watts_peak'])} | "
            f"{s['core_throttle_events'] + s['pkg_throttle_events']} | {fmt(s.get('bogo_ops_per_s'))} |")
    fail_block = ""
    fails = [(s["title"], l) for s in runner.stages for l in s.get("fail_lines", [])]
    if fails:
        fail_block = "\n## Failure Output\n" + cb + "text\n" + "\n".join(f"[{t}] {l}" for t, l in fails) + "\n" + cb + "\n"
    rated = cpu_khz(topo["p"][0], "cpuinfo_max_freq")
    base = cpu_khz(topo["p"][0], "base_frequency")
    layout = (f"{len(topo['p'])} P-threads + {len(topo['e'])} E-cores (hybrid)" if topo["hybrid"]
              else f"{len(topo['online'])} threads")
    limit_str = ", ".join(f"{k} {v:g} W" for k, v in limits.items()) or "not exposed"
    client_line = f"**Prepared For:** {client}\n" if client else ""
    report = f"""# PNWC Intel CPU Diagnostic Report

{client_line}**Date:** {started.strftime('%Y-%m-%d %H:%M:%S')}
**Profile:** {profile}
**CPU:** {ident['model_name']}

## Overall Verdict: {verdict}

{bc.checks_table(checks)}

## Stage Results

{chr(10).join(rows)}

## Platform

| Item | Value |
| :--- | :--- |
| CPU | {ident['model_name']} (family {ident['family']}, model {ident['model']}, stepping {ident['stepping']}) |
| Topology | {layout} |
| Microcode | {ident['microcode']} |
| Rated max / base clock | {fmt(rated / 1000 if rated else None, ' MHz')} / {fmt(base / 1000 if base else None, ' MHz')} |
| TjMax | {fmt(monitor.tjmax, ' C')} |
| Firmware power limits (RAPL) | {limit_str} |
| Governor / turbo | {bc.read_text(f'{CPU_ROOT}/cpu0/cpufreq/scaling_governor')} / {'disabled' if bc.read_text(f'{CPU_ROOT}/intel_pstate/no_turbo') == '1' else 'enabled'} |
| Board / BIOS | {bc.read_text('/sys/class/dmi/id/board_name')} / {bc.read_text('/sys/class/dmi/id/bios_version')} ({bc.read_text('/sys/class/dmi/id/bios_date')}) |
| Kernel | {os.uname().release} |
{fail_block}
## How To Read This

- **Computation Stability** uses `stress-ng --verify`: every stressor checks its own results, so a
  failure here is a wrong answer from the CPU (or memory path), not just a crash.
- **Peak Temperature / Thermal Throttling** at REVIEW means cooling or BIOS power limits, not
  necessarily a defective CPU. Compare the firmware power limits above with the cooler's capacity.
- **Single-Thread Boost** and **All-Core Sustained Clock** confirm the CPU reaches its rated clocks.
- Telemetry for every sample is in `{os.path.basename(csv_path)}`.

---
*Generated by PNWC {SCRIPT}*
"""
    with open(path, "w") as fh:
        fh.write(report)


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(description="PNWC Intel CPU staged diagnostic")
    ap.add_argument("--client", default="", help="Client name for the report")
    ap.add_argument("--profile", choices=list(PROFILES), default="standard", help="Stage duration preset")
    ap.add_argument("--mprime", type=int, default=0, metavar="SECONDS", help="Also run an mprime torture test for SECONDS")
    ap.add_argument("--abort-temp", type=float, default=None, metavar="C",
                    help="Stop a load stage if a core holds at/above this temperature (default: TjMax + 2)")
    ap.add_argument("--throttle-fail", action="store_true",
                    help="Treat reaching TjMax / thermal throttling as FAIL instead of REVIEW")
    ap.add_argument("--skip-clusters", action="store_true", help="Skip the separate P-core / E-core stages")
    ap.add_argument("--non-interactive", action="store_true", help="Never prompt (for bench_run.py and unattended runs)")
    ap.add_argument("--json-out", default="", help="Path for the machine-readable result file")
    args = ap.parse_args()

    started = datetime.datetime.now()
    start_epoch = time.time()
    ts = bc.now_stamp()
    report_path = os.path.join(REPORT_DIR, f"CPU_Report_{ts}.md")
    csv_path = os.path.join(REPORT_DIR, f"cpu_telemetry_{ts}.csv")
    json_path = args.json_out or os.path.join(REPORT_DIR, f"CPU_Report_{ts}.json")

    print("=" * 60)
    print(f"  PNWC Intel CPU Staged Diagnostic  ({args.profile})")
    print("=" * 60)

    ident = cpu_identity()
    if not bc.tool_exists("stress-ng"):
        print("❌  stress-ng is not installed:  sudo pacman -S --needed stress-ng")
        bc.write_result(json_path, SCRIPT, "ERROR", [bc.check("Prerequisites", "FAIL", "stress-ng not installed")],
                        client=args.client, started=start_epoch)
        return bc.EXIT_CODES["ERROR"]
    if args.mprime and not bc.tool_exists("mprime"):
        print("[!] mprime not installed - skipping the torture stage.")
        args.mprime = 0

    topo = topology()
    limits = power_limits()
    print(f"  CPU       : {ident['model_name']}")
    print(f"  Topology  : {len(topo['p'])} P-threads, {len(topo['e'])} E-cores" if topo["hybrid"]
          else f"  Topology  : {len(topo['online'])} threads")
    print(f"  Microcode : {ident['microcode']}")
    if os.geteuid() != 0:
        print("  [!] Not running as root: package power will not be recorded.")
    if ident["vendor"] != "GenuineIntel":
        print("  [!] Not an Intel CPU: boost/base-clock checks may be skipped.")

    monitor = CpuMonitor(topo, csv_path)
    stop = threading.Event()
    bc.install_sigint(stop)
    monitor.start()
    time.sleep(POLL_S + 0.5)

    abort_temp = args.abort_temp or ((monitor.tjmax + 2) if monitor.tjmax else None)
    if not monitor.has_temperature():
        # Without a reading there is nothing to stop a runaway: keep stages but say so.
        print("  [!] No CPU temperature sensor found - thermal cutoff is NOT active.")
        abort_temp = None

    d = PROFILES[args.profile]
    runner = Runner(monitor, stop)
    n_all = len(topo["online"])
    try:
        runner.idle("idle", "Idle baseline", d["idle"])
        runner.stress("single", "Single-thread boost", d["single"],
                      ["--cpu", "1", "--cpu-method", "matrixprod"], cpus=[topo["p"][0]], abort_temp=abort_temp)
        runner.stress("mixed", "All-core mixed load", d["mixed"],
                      ["--cpu", str(n_all), "--cpu-method", "all"], abort_temp=abort_temp)
        runner.stress("matrix", "All-core matrix/FPU load", d["matrix"],
                      ["--matrix", str(n_all)], abort_temp=abort_temp)
        if topo["hybrid"] and not args.skip_clusters:
            runner.stress("pcores", "P-cores only", d["cluster"],
                          ["--cpu", str(len(topo["p"])), "--cpu-method", "all"], cpus=topo["p"], abort_temp=abort_temp)
            runner.stress("ecores", "E-cores only", d["cluster"],
                          ["--cpu", str(len(topo["e"])), "--cpu-method", "all"], cpus=topo["e"], abort_temp=abort_temp)
        if args.mprime:
            runner.mprime(args.mprime, abort_temp)
        if not stop.is_set():
            runner.idle("cooldown", "Cooldown", d["cooldown"])
    finally:
        bc.kill_children()
        monitor.stop()

    checks = build_checks(ident, topo, monitor, runner, start_epoch, args.throttle_fail)
    verdict = bc.overall_verdict(checks, interrupted=stop.is_set())
    client = args.client
    if not client and not args.non_interactive and sys.stdin.isatty():
        client = input("\nClient name (Enter to skip): ").strip()

    write_report(report_path, client, ident, topo, limits, monitor, runner, checks, verdict,
                 args.profile, started, csv_path)
    bc.write_result(
        json_path, SCRIPT, verdict, checks, client=client, started=start_epoch,
        metrics={"cpu": ident, "hybrid": topo["hybrid"], "p_threads": len(topo["p"]),
                 "e_cores": len(topo["e"]), "tjmax_c": monitor.tjmax, "power_limits_w": limits,
                 "profile": args.profile, "stages": runner.stages},
        artifacts={"report": report_path, "telemetry_csv": csv_path},
    )
    print(f"\n{bc.ICONS.get(verdict, '')}  CPU verdict: {verdict}")
    for c in checks:
        print(f"    {c['status']:<7} {c['name']}: {c['detail']}")
    print(f"\n    Report    -> {report_path}\n    Telemetry -> {csv_path}\n    Result    -> {json_path}")
    return bc.EXIT_CODES.get(verdict, 3)


if __name__ == "__main__":
    sys.exit(main())
