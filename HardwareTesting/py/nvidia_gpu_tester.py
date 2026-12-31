#!/usr/bin/env python3
"""
PNWC NVIDIA GPU Diagnostic & Benchmark Tool v2.5.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
What this script DOES:
  • Polls nvidia-smi every second during the full GPU test window
  • Builds a per-second CSV load curve: temp, power, clocks, utilization,
    memory utilization, P-state, PCIe link, fan, and throttle reasons
  • Verifies PCIe link generation + width against max reported capability
  • Checks ECC volatile error counters when supported
  • Runs optional-but-default deeper diagnostics when tools are installed:
      - memtest_vulkan for VRAM stability
      - vkmark for Vulkan load
      - glmark2 for OpenGL load
      - gpu-burn for CUDA compute stress when requested/installed
      - GpuTest/FurMark as opt-in legacy thermal torture only
  • Watches kernel logs during the test for NVRM, Xid, fallen-off-bus,
    PCIe AER, and related GPU fault events
  • Detects likely software rendering / wrong renderer paths
  • Writes a timestamped Markdown report and telemetry CSV

Changes in v2.5.0:
  • VRAM Coverage check: REVIEW when memtest_vulkan reached only part of the
    card. With Resizable BAR on, the upstream build stops near 4 GB; the
    build from install_testbench_tools.sh is patched to use all free VRAM.
  • vkmark uses a present mode the driver supports (it never ran under the
    NVIDIA X11 driver before), and glmark2 renders off-screen at 3840x2160 so
    the card, not the desktop, is the limit. glmark2 scores are therefore not
    comparable with v2.4.1 and older reports.
  • New checks: sustained power against the card's limit, a power swing test
    (repeated gpu-burn bursts), HW power brake, and a bit-exact NVENC/NVDEC
    check with ffmpeg.
  • A requested test that did not run or gave no result is REVIEW, not hidden
    behind an overall PASS. The report lists temp/power/clock per test.
  • The PCIe link is judged from its speed under load, and the idle reading
    waits for the card to settle.

Changes in v2.4.1:
  • VRAM (memtest_vulkan) and CUDA (gpu-burn) results are named checks in the
    verdict table and result JSON, so a VRAM failure is listed as a finding.

Changes in v2.4.0:
  • Driver VRAM-allocation messages (mmuWalkMap / dmaAllocMapping /
    NV_ERR_NO_MEMORY) logged while memtest_vulkan fills VRAM are no longer
    counted as GPU faults: the open kernel module emits thousands of them on
    a healthy card. Outside the memtest window they are reported as REVIEW.
  • --non-interactive never prompts; --json-out PATH (default: next to the
    report) writes a machine-readable result for bench_run.py.
  • Exit code now reflects the verdict: 0 PASS, 1 FAIL, 2 REVIEW, 3 could
    not run (previously always 0 once the report was written).

Changes in v2.3.2:
  • gpu-burn result parsing no longer false-fails on the literal word
    "errors" (e.g. "errors: 0"); it now keys on FAULTY / nonzero counts.
  • Throttle telemetry understands the nvidia-smi field rename (present by
    the R535 branch)
    (clocks_throttle_reasons.* -> clocks_event_reasons.*). When neither set
    is supported, the Thermal Throttling check reports REVIEW instead of a
    silent PASS, and verdicts are now tri-state (PASS / FAIL / REVIEW).
  • Kernel fault monitoring probes journal access up front; if the kernel
    journal is unreadable the Kernel GPU Faults check reports REVIEW instead
    of a falsely-clean PASS.
  • OpenGL path forces the NVIDIA GPU on hybrid/Optimus benches
    (__NV_PRIME_RENDER_OFFLOAD / __GLX_VENDOR_LIBRARY_NAME) and warns if the
    glxinfo renderer string is not NVIDIA.

Requires : nvidia-utils, inxi
Recommended: vulkan-tools, mesa-utils, memtest_vulkan, vkmark, glmark2
Optional : gpu-burn, gputest (AUR — FurMark; legacy/opt-in)

Run from a desktop session for vkmark/glmark2/FurMark. memtest_vulkan may work
without a desktop depending on the Vulkan stack.

Install baseline:
  sudo pacman -S --needed nvidia-utils inxi vulkan-tools mesa-utils vkmark glmark2

Optional:
  # memtest_vulkan: install/build from trusted package source or upstream
  # gpu-burn: build from upstream if CUDA stress is desired. gpu-burn loads
  #   compare.fatbin from its working directory; this script runs it from
  #   /usr/local/share/gpu-burn (where install_testbench_tools.sh copies it),
  #   the resolved gpu-burn binary's directory, or ~/src/gpu-burn.
  pamac build gputest libpng12
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

import argparse
import csv
import datetime
import getpass
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Optional

# ── Configuration ──────────────────────────────────────────────────────────────
REPORT_DIR              = os.getcwd()
SMI_POLL_S              = 1
MEMTEST_DURATION        = 360       # upstream recommends at least ~6 minutes
VKMARK_TIMEOUT          = 600
GLMARK2_TIMEOUT         = 600
GPUBURN_DURATION        = 300
GPUTEST_DURATION        = 60
SWING_CYCLES            = 6         # power swing test: gpu-burn bursts
SWING_BURST_S           = 10
SWING_REST_S            = 5
VRAM_COVERAGE_MIN       = 0.80      # of total VRAM in use during memtest_vulkan
VRAM_UNTESTED_OK_MIB    = 1200      # small cards: this much left over is normal
SUSTAINED_POWER_MIN     = 0.85      # of the power limit, median during gpu-burn
IDLE_SETTLE_S           = 20
VKMARK_PRESENT_MODES    = ("immediate", "mailbox", "fifo")
TEMP_WARN_C             = 83
TEMP_FAIL_C             = 90
THERMAL_SLOWDOWN_FAIL   = True
GPU_UTIL_MIN_WARN       = 35        # warn if load tests never engage GPU
# ───────────────────────────────────────────────────────────────────────────────

SOFTWARE_RENDERERS = ("llvmpipe", "lavapipe", "softpipe", "software rasterizer", "swrast")

# These patterns are treated as utility/display compatibility issues unless
# accompanied by NVIDIA kernel faults or true memory corruption messages.
VULKAN_UTILITY_EDGE_PATTERNS = [
    r"Selected present mode Mailbox is not supported",
    r"present mode .* not supported",
    r"surface.*not supported",
    r"no supported present modes",
]

# These are high-confidence card/driver-path fault indicators when observed
# during a test window. They are not treated as simple benchmark utility issues.
HIGH_CONFIDENCE_GPU_FAULT_PATTERNS = [
    r"NVRM",
    r"Xid",
    r"NV_ERR",
    r"ERROR_DEVICE_LOST",
    r"fallen off the bus",
    r"PCIe Bus Error",
    r"AER:",
]

# Driver messages logged when a process asks for more VRAM / GPU address space
# than is free. memtest_vulkan does this on purpose (it allocates until the
# driver refuses), so the NVIDIA open kernel module logs thousands of these on
# a healthy card. Inside the memtest_vulkan window they are expected and are not
# counted as faults; outside it they are reported as REVIEW. A line that also
# carries an Xid is always a fault.
VRAM_ALLOC_NOISE_RE = re.compile(
    r"NVRM:.*(mmuWalkMap|dmaAllocMapping|virt_mem_allocator|mmu_walk|gpu_vaspace|"
    r"NV_ERR_NO_MEMORY|Out of memory|last print repeated)",
    re.IGNORECASE,
)
ALLOC_WINDOW_MARGIN_S = 15
MONOTONIC_RE = re.compile(r"^\[\s*(\d+\.\d+)\]")

KERNEL_PATTERNS = [
    r"NVRM",
    r"Xid",
    r"GPU has fallen off the bus",
    r"fallen off the bus",
    r"PCIe Bus Error",
    r"AER:",
    r"pcieport.*error",
    r"nvidia.*error",
    r"nvidia.*timeout",
]

# Throttle-reason suffixes. By the R535 driver branch nvidia-smi had renamed the
# field family from clocks_throttle_reasons.* to clocks_event_reasons.*; both
# variants are probed and whichever the driver supports is used.
THROTTLE_REASON_SUFFIXES = [
    "active",
    "hw_thermal_slowdown",
    "sw_thermal_slowdown",
    "hw_power_brake_slowdown",
    "sw_power_cap",
]
THROTTLE_FIELD_NAMES = (
    [f"clocks_throttle_reasons.{s}" for s in THROTTLE_REASON_SUFFIXES]
    + [f"clocks_event_reasons.{s}" for s in THROTTLE_REASON_SUFFIXES]
)

# nvidia-smi fields to try. Unsupported fields are dropped dynamically.
SMI_FIELDS_DESIRED = [
    "timestamp",
    "temperature.gpu",
    "utilization.gpu",
    "utilization.memory",
    "memory.used",
    "memory.total",
    "clocks.current.graphics",
    "clocks.current.sm",
    "clocks.current.memory",
    "power.draw",
    "fan.speed",
    "pstate",
    "pcie.link.gen.current",
    "pcie.link.width.current",
    "clocks_throttle_reasons.active",
    "clocks_throttle_reasons.hw_thermal_slowdown",
    "clocks_throttle_reasons.sw_thermal_slowdown",
    "clocks_throttle_reasons.hw_power_brake_slowdown",
    "clocks_throttle_reasons.sw_power_cap",
    # Newer (R535+) field-name fallback; unsupported variants are dropped by the probe.
    "clocks_event_reasons.active",
    "clocks_event_reasons.hw_thermal_slowdown",
    "clocks_event_reasons.sw_thermal_slowdown",
    "clocks_event_reasons.hw_power_brake_slowdown",
    "clocks_event_reasons.sw_power_cap",
]

SMI_STATIC_FIELDS_DESIRED = [
    "name",
    "driver_version",
    "vbios_version",
    "memory.total",
    "power.limit",
    "power.max_limit",
    "clocks.max.graphics",
    "clocks.max.sm",
    "clocks.max.memory",
    "pcie.link.gen.current",
    "pcie.link.gen.max",
    "pcie.link.width.current",
    "pcie.link.width.max",
]

SMI_IDLE_FIELDS_DESIRED = [
    "temperature.gpu",
    "power.draw",
    "clocks.current.graphics",
    "clocks.current.memory",
    "utilization.gpu",
    "utilization.memory",
    "memory.used",
    "pstate",
    "pcie.link.gen.current",
    "pcie.link.width.current",
]

ECC_FIELDS_DESIRED = [
    "ecc.errors.corrected.volatile.total",
    "ecc.errors.uncorrected.volatile.total",
]


EXIT_CODES = {"PASS": 0, "FAIL": 1, "REVIEW": 2, "INCOMPLETE": 2, "ERROR": 3}


def write_result_json(path, script, verdict, checks, client="", metrics=None, artifacts=None):
    """Machine-readable result for bench_run.py (schema pnwc-bench-result/1)."""
    payload = {
        "schema": "pnwc-bench-result/1", "script": script, "verdict": verdict,
        "exit_code": EXIT_CODES.get(verdict, 3), "client": client,
        "finished": datetime.datetime.now().isoformat(timespec="seconds"),
        "checks": checks, "metrics": metrics or {}, "artifacts": artifacts or {},
    }
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2, default=str)
        fh.write("\n")


def timestamp_file() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def printable_cmd(cmd) -> str:
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(c) for c in cmd)
    return str(cmd)


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def safe_float(v: str) -> Optional[float]:
    if v is None:
        return None
    v = str(v).strip()
    if v in ("", "[N/A]", "N/A", "[Not Supported]", "Not Supported"):
        return None
    try:
        return float(v.replace(",", ""))
    except ValueError:
        return None


def trim_block(text: str, max_chars: int = 4000) -> str:
    text = text or ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... [trimmed] ..."


def print_banner(report_file_path="Not Generated Yet"):
    """Render the PNWC toolkit ASCII banner to the terminal window."""
    if platform.system() == "Windows":
        os.system("title PNWC NVIDIA GPU Diagnostic v2.5.0")
    else:
        print("\033]0;PNWC NVIDIA GPU Diagnostic v2.5.0\a", end="")

    os.system('cls' if os.name == 'nt' else 'clear')

    formatted_time = datetime.datetime.now().strftime('%A %B %d %Y  %H:%M:%S')

    print("")
    print("  ######   ##  ##   ##    ##   ######")
    print("  ##  ##   ### ##   ##    ##   ##    ")
    print("  ######   ######   ## ## ##   ##    ")
    print("  ##       ## ###   ########   ##    ")
    print("  ##       ##  ##   ##    ##   ######")
    print("")
    print("  Pacific Northwest Computers")
    print("  NVIDIA GPU Testing & Benchmark Script v2.5.0")
    print("")
    print("=" * 70)
    print("   PNWC Diagnostic Tool - NVIDIA GPU Hardware & Load Benchmarking")
    print("   Pacific Northwest Computers  |  pnwcomputers@pm.me")
    print("   v2.5.0 -- Robust Classification Variant")
    print("=" * 70)
    print("")
    print(f"  Started  : {formatted_time}")
    print(f"  Computer : {platform.node()}")
    print(f"  Operator : {getpass.getuser()}")
    print(f"  CSV Log  : {report_file_path}")
    print("")


class ProcessRunner:
    def __init__(self, errors: list, warnings: list):
        self.errors = errors
        self.warnings = warnings

    def run_cmd(self, cmd, timeout: int = 60, cwd=None, allow_fail: bool = False, env=None) -> str:
        print(f"    -> {printable_cmd(cmd)}")
        shell = isinstance(cmd, str)
        try:
            r = subprocess.run(
                cmd,
                shell=shell,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                cwd=cwd,
                env=env,
            )
            if r.returncode != 0 and not allow_fail:
                err = r.stderr.strip()
                if err:
                    self.errors.append(f"[{printable_cmd(cmd).split()[0]}] rc={r.returncode}: {err[:500]}")
            return r.stdout.strip()
        except subprocess.TimeoutExpired:
            self.errors.append(f"TIMEOUT ({timeout}s): {printable_cmd(cmd)}")
            return "TIMEOUT"
        except Exception as exc:
            self.errors.append(f"EXEC ERROR: {printable_cmd(cmd)} -> {exc}")
            return "ERROR"

    def run_streaming(self, cmd, timeout: int, cwd=None, label: str = "process", env=None, allow_fail: bool = False):
        lines: list = []
        timed_out = False
        rc = None
        shell = isinstance(cmd, str)

        print(f"    -> {printable_cmd(cmd)}")
        print(f"       [streaming output — timeout {timeout}s / {timeout//60}m{timeout%60:02d}s]")

        try:
            proc = subprocess.Popen(
                cmd,
                shell=shell,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=cwd,
                start_new_session=True,
                env=env,
            )

            def _reader():
                if proc.stdout is None:
                    return
                for raw in proc.stdout:
                    line = raw.rstrip()
                    lines.append(line)
                    if any(k.lower() in line.lower() for k in [
                        "[", "score", "error", "failed", "warning", "fault", "xid", "nvrm",
                        "gpu", "mismatch", "corrupt", "timeout", "faulty"
                    ]):
                        print(f"       {line}")

            reader = threading.Thread(target=_reader, daemon=True)
            reader.start()
            reader.join(timeout=timeout)

            if reader.is_alive():
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    time.sleep(2)
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    try:
                        proc.terminate()
                        time.sleep(2)
                        proc.kill()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                self.warnings.append(f"{label} stopped after {timeout}s timeout; partial output collected.")
            else:
                proc.wait()
                rc = proc.returncode
                if rc not in (0, None) and not allow_fail:
                    self.errors.append(f"{label} exited with rc={rc}.")
        except Exception as exc:
            timed_out = True
            self.errors.append(f"STREAM ERROR ({label}): {exc}")

        return lines, timed_out, rc


class KernelFaultWatcher:
    def __init__(self, start_epoch: int, patterns: list, errors: list, warnings: list):
        self.start_epoch = start_epoch
        self.patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        self.errors = errors
        self.warnings = warnings
        self.events: list = []
        self.running = False
        self.accessible = True
        self._thread = None
        self._seen = set()
        self._lock = threading.Lock()
        self.alloc_noise: list = []          # (monotonic_seconds or None, line)
        self.expected_windows: list = []     # (start, end) monotonic seconds
        self._noise_announced = False

    def expect_alloc_noise(self, start: float, end: float):
        """Mark a monotonic-time window in which VRAM-exhaustion messages are expected."""
        self.expected_windows.append((start - ALLOC_WINDOW_MARGIN_S, end + ALLOC_WINDOW_MARGIN_S))

    def alloc_noise_counts(self) -> tuple:
        """Return (expected, unexpected) counts of driver VRAM-allocation messages."""
        expected = unexpected = 0
        with self._lock:
            noise = list(self.alloc_noise)
        for ts, _ in noise:
            if ts is not None and any(a <= ts <= b for a, b in self.expected_windows):
                expected += 1
            else:
                unexpected += 1
        return expected, unexpected

    def probe_access(self) -> bool:
        """Verify the kernel journal is readable before relying on a clean run.

        Without root or membership in 'systemd-journal', journalctl -k yields
        nothing and the watcher would silently report no faults. We surface that
        as a warning and flag the run as un-monitored so the report does not show
        a falsely-clean Kernel GPU Faults PASS.
        """
        try:
            r = subprocess.run(
                ["journalctl", "-k", "--no-pager", "-n", "1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
            )
            if r.returncode != 0:
                self.accessible = False
                detail = (r.stderr or "").strip().splitlines()
                hint = detail[0] if detail else f"rc={r.returncode}"
                self.warnings.append(
                    "Kernel journal not accessible (" + hint + "); kernel GPU fault "
                    "monitoring is DISABLED for this run. Run as root or add the user "
                    "to the 'systemd-journal' group."
                )
                return False
            return True
        except Exception as exc:
            self.accessible = False
            self.warnings.append(
                f"Kernel journal access check failed ({exc}); kernel GPU fault "
                "monitoring is DISABLED for this run (is journalctl present?)."
            )
            return False

    def _poll(self):
        try:
            out = subprocess.run(
                ["journalctl", "-k", "--since", f"@{self.start_epoch}", "--no-pager", "--output=short-monotonic"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=15,
            ).stdout
        except Exception:
            return

        for line in out.splitlines():
            if any(p.search(line) for p in self.patterns):
                sig = line.strip()
                if VRAM_ALLOC_NOISE_RE.search(sig) and "xid" not in sig.lower():
                    if sig not in self._seen:
                        self._seen.add(sig)
                        m = MONOTONIC_RE.match(sig)
                        with self._lock:
                            self.alloc_noise.append((float(m.group(1)) if m else None, sig))
                        if not self._noise_announced:
                            self._noise_announced = True
                            print("\n  [i] Driver VRAM-allocation messages in the kernel log "
                                  "(expected while memtest_vulkan fills VRAM; counted separately).")
                    continue
                if sig not in self._seen:
                    self._seen.add(sig)
                    with self._lock:
                        self.events.append(sig)
                    print(f"\n  🔴 NVIDIA/KERNEL GPU EVENT: {sig[:140]}")

    def _run_loop(self):
        while self.running:
            self._poll()
            time.sleep(5)

    def start(self):
        self.probe_access()
        self.running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=8)
        self._poll()
        if self.count() > 0:
            self.errors.append(f"{self.count()} NVIDIA/kernel GPU fault event(s) detected during testing.")
        expected, unexpected = self.alloc_noise_counts()
        if unexpected:
            self.warnings.append(
                f"{unexpected} driver VRAM-allocation message(s) were logged outside the memtest_vulkan "
                "window; review the kernel log (possible VRAM exhaustion by another workload or a driver issue)."
            )

    def count(self) -> int:
        with self._lock:
            return len(self.events)

    def snapshot(self) -> list:
        with self._lock:
            return list(self.events)


class NvidiaMonitor:
    """Background nvidia-smi monitor writing every sample to CSV."""

    def __init__(self, gpu_index: int, csv_path: str, fields: list):
        self.gpu_index = gpu_index
        self.csv_path = csv_path
        self.fields = fields
        self.query = ",".join(fields)
        self.running = False
        self._thread = None
        self._lock = threading.Lock()
        self._samples = 0
        self.phase = ""               # name of the running test, set by the suite
        self.phases: dict = {}

        # True only if the driver actually exposed a throttle/event-reason field.
        self.throttle_measured = any(f in fields for f in THROTTLE_FIELD_NAMES)

        self.temps: list = []
        self.powers: list = []
        self.gclks: list = []
        self.mclks: list = []
        self.utils: list = []
        self.memutils: list = []
        self.vram_used: list = []
        self.pcie_gen_seen: list = []
        self.pcie_width_seen: list = []

        self.hw_thermal_events = 0
        self.sw_thermal_events = 0
        self.power_brake_events = 0
        self.sw_power_cap_events = 0
        self.active_throttle_reasons: set = set()

    @staticmethod
    def _tr(d: dict, suffix: str) -> str:
        """Read a throttle reason from whichever field family the driver used.

        Prefers clocks_throttle_reasons.* and falls back to the newer (R535+)
        clocks_event_reasons.* so values are counted exactly once even if a
        driver happens to alias both.
        """
        v = d.get(f"clocks_throttle_reasons.{suffix}")
        if v is None:
            v = d.get(f"clocks_event_reasons.{suffix}", "")
        return v or ""

    def _sample(self):
        try:
            r = subprocess.run(
                [
                    "nvidia-smi", "-i", str(self.gpu_index),
                    f"--query-gpu={self.query}",
                    "--format=csv,noheader,nounits",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            if r.returncode != 0 or not r.stdout.strip():
                return None
            line = r.stdout.strip().splitlines()[0]
            return [c.strip() for c in line.split(",")]
        except Exception:
            return None

    def _run_loop(self):
        try:
            with open(self.csv_path, "w", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerow(self.fields)
                while self.running:
                    row = self._sample()
                    if row and len(row) == len(self.fields):
                        writer.writerow(row)
                        fh.flush()
                        self._ingest(row)
                    time.sleep(SMI_POLL_S)
        except Exception as e:
            print(f"\n[!] Monitor encountered a structural logging error: {e}")

    def _ingest(self, row: list):
        d = dict(zip(self.fields, row))
        with self._lock:
            self._samples += 1
            for series, key in [
                (self.temps, "temperature.gpu"),
                (self.powers, "power.draw"),
                (self.gclks, "clocks.current.graphics"),
                (self.mclks, "clocks.current.memory"),
                (self.utils, "utilization.gpu"),
                (self.memutils, "utilization.memory"),
                (self.vram_used, "memory.used"),
            ]:
                val = safe_float(d.get(key, ""))
                if val is not None:
                    series.append(val)

            if self.phase:
                ph = self.phases.setdefault(self.phase, {})
                for name, key in (("temp", "temperature.gpu"), ("power", "power.draw"),
                                  ("gclk", "clocks.current.graphics"), ("util", "utilization.gpu"),
                                  ("vram", "memory.used")):
                    val = safe_float(d.get(key, ""))
                    if val is not None:
                        ph.setdefault(name, []).append(val)

            if d.get("pcie.link.gen.current"):
                self.pcie_gen_seen.append(d.get("pcie.link.gen.current", ""))
            if d.get("pcie.link.width.current"):
                self.pcie_width_seen.append(d.get("pcie.link.width.current", ""))

            active = self._tr(d, "active").strip()
            if active and active not in ("Not Active", "N/A", "[N/A]"):
                self.active_throttle_reasons.add(f"Active throttle: {active}")
            if self._tr(d, "hw_thermal_slowdown").strip() == "Active":
                self.hw_thermal_events += 1
                self.active_throttle_reasons.add("HW thermal slowdown")
            if self._tr(d, "sw_thermal_slowdown").strip() == "Active":
                self.sw_thermal_events += 1
                self.active_throttle_reasons.add("SW thermal slowdown")
            if self._tr(d, "hw_power_brake_slowdown").strip() == "Active":
                self.power_brake_events += 1
                self.active_throttle_reasons.add("HW power brake")
            if self._tr(d, "sw_power_cap").strip() == "Active":
                self.sw_power_cap_events += 1
                self.active_throttle_reasons.add("SW power cap")

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=SMI_POLL_S + 5)

    def samples(self) -> int:
        with self._lock:
            return self._samples

    @staticmethod
    def _stats(series):
        if not series:
            return (0.0, 0.0, 0.0)
        return (min(series), sum(series) / len(series), max(series))

    @staticmethod
    def _mode(series):
        if not series:
            return ""
        return max(set(series), key=series.count)

    @staticmethod
    def _median(series):
        s = sorted(series)
        return s[len(s) // 2] if s else 0.0

    def phase_summary(self) -> dict:
        """Per-test stats. loaded_power is the median draw while the GPU was at least 90% busy."""
        out = {}
        with self._lock:
            for name, ph in self.phases.items():
                util, power = ph.get("util", []), ph.get("power", [])
                busy = [p for p, u in zip(power, util) if u >= 90] if len(util) == len(power) else []
                out[name] = {k: self._stats(ph.get(k, [])) for k in ("temp", "power", "gclk", "util", "vram")}
                out[name].update(samples=len(power), loaded_samples=len(busy), loaded_power=self._median(busy))
        return out

    def summary(self) -> dict:
        phases = self.phase_summary()
        with self._lock:
            gens = [int(g) for g in self.pcie_gen_seen if g.isdigit()]
            return {
                "phases": phases,
                "pcie_gen_peak": str(max(gens)) if gens else "",
                "samples": self._samples,
                "temp": self._stats(self.temps),
                "power": self._stats(self.powers),
                "gclk": self._stats(self.gclks),
                "mclk": self._stats(self.mclks),
                "util": self._stats(self.utils),
                "memutil": self._stats(self.memutils),
                "vram_used": self._stats(self.vram_used),
                "pcie_gen_mode": self._mode(self.pcie_gen_seen),
                "pcie_width_mode": self._mode(self.pcie_width_seen),
                "throttle_measured": self.throttle_measured,
                "hw_thermal": self.hw_thermal_events,
                "sw_thermal": self.sw_thermal_events,
                "power_brake": self.power_brake_events,
                "sw_power_cap": self.sw_power_cap_events,
                "reasons": sorted(self.active_throttle_reasons),
            }


class NvidiaGPUTester:
    def __init__(self, gpu_index: int):
        self.gpu_index = gpu_index
        self.ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.data = {
            "inxi_gpu": "",
            "lspci": "",
            "vulkan_summary": "",
            "glxinfo": "",
            "static_info": {},
            "idle_snap": {},
            "ecc": "",
            "tests": {},
            "scene_scores": [],
            "load_summary": {},
            "kernel_events": [],
            "kernel_monitored": True,
            "csv_path": "",
            "supported_smi_fields": [],
            "unsupported_smi_fields": [],
            "errors": [],
            "warnings": [],
            "utility_notes": [],
            "tool_edge_notes": [],
            "hardware_suspect_notes": [],
        }
        self.runner = ProcessRunner(self.data["errors"], self.data["warnings"])

    def _which(self, b: str) -> bool:
        return tool_exists(b)

    def _detect_display(self):
        if os.environ.get("WAYLAND_DISPLAY"):
            return "wayland"
        if os.environ.get("DISPLAY"):
            return "x11"
        return None

    def _pick_glmark2(self, display: str):
        order = (["glmark2-wayland", "glmark2-es2-wayland", "glmark2-es2", "glmark2"]
                 if display == "wayland" else ["glmark2", "glmark2-es2"])
        return next((b for b in order if self._which(b)), None)

    def _nvidia_vulkan_env(self) -> dict:
        """Prefer the NVIDIA Vulkan ICD for NVIDIA-specific validation.

        This helps prevent llvmpipe/Intel/other Vulkan ICDs from being selected
        on mixed-GPU Linux benches. If the ICD is not found, the system Vulkan
        loader is used and the report explicitly notes that.
        """
        env = os.environ.copy()
        candidates = [
            Path("/usr/share/vulkan/icd.d/nvidia_icd.json"),
            Path("/usr/share/vulkan/icd.d/nvidia_icd.x86_64.json"),
            Path("/etc/vulkan/icd.d/nvidia_icd.json"),
        ]
        icd_dir = Path("/usr/share/vulkan/icd.d")
        if icd_dir.exists():
            candidates.extend(sorted(icd_dir.glob("*nvidia*.json")))
        icd = next((c for c in candidates if c.exists()), None)
        if icd:
            env["VK_DRIVER_FILES"] = str(icd)
            env["VK_ICD_FILENAMES"] = str(icd)
            note = f"NVIDIA Vulkan ICD forced for NVIDIA tests: {icd}"
            if note not in self.data["utility_notes"]:
                self.data["utility_notes"].append(note)
        else:
            note = "NVIDIA Vulkan ICD file not found; using system Vulkan loader/device selection."
            if note not in self.data["tool_edge_notes"]:
                self.data["tool_edge_notes"].append(note)
        return env

    def _nvidia_gl_env(self) -> dict:
        """Force the NVIDIA GPU for OpenGL on hybrid/Optimus (PRIME) benches.

        On a single-NVIDIA desktop these variables are harmless no-ops; on an
        Optimus laptop where the X server runs on the iGPU they push GLX onto
        the NVIDIA GPU so the OpenGL load actually exercises the card under test.
        """
        env = os.environ.copy()
        env["__NV_PRIME_RENDER_OFFLOAD"] = "1"
        env["__GLX_VENDOR_LIBRARY_NAME"] = "nvidia"
        note = "OpenGL forced onto NVIDIA via __NV_PRIME_RENDER_OFFLOAD/__GLX_VENDOR_LIBRARY_NAME."
        if note not in self.data["utility_notes"]:
            self.data["utility_notes"].append(note)
        return env

    @staticmethod
    def _has_utility_edge(text: str) -> bool:
        return any(re.search(p, text, re.I) for p in VULKAN_UTILITY_EDGE_PATTERNS)

    @staticmethod
    def _gl_renderer_warning(glxinfo_text: str):
        """Return a warning string if the GL renderer is not the NVIDIA GPU.

        Returns None when the renderer is NVIDIA, the renderer is unknown, or it
        is already a software renderer (handled/flagged separately).
        """
        if not glxinfo_text:
            return None
        m = re.search(r"OpenGL renderer string:\s*(.+)", glxinfo_text)
        if not m:
            return None
        renderer = m.group(1).strip()
        low = renderer.lower()
        if "nvidia" in low:
            return None
        if any(s in low for s in SOFTWARE_RENDERERS):
            return None  # software-renderer case is reported by the dedicated check
        return (f"OpenGL renderer is not NVIDIA ('{renderer}') - possible iGPU/Optimus "
                "path; the glmark2 result may not reflect the NVIDIA GPU.")

    @staticmethod
    def _classify_gpu_burn_lines(lines: list):
        """Return (is_fault, detail) for gpu-burn output.

        gpu-burn prints benign lines such as 'errors: 0' on every healthy
        iteration, so matching the bare word 'error' false-fails a good card.
        A real failure is the per-GPU 'FAULTY' verdict, a nonzero error count,
        or hard device-loss/Xid/NVRM text.
        """
        faulty = False
        detail = []
        count_re = re.compile(r"errors?\s*[:=]?\s*(\d+)", re.I)
        count_re_pre = re.compile(r"(\d+)\s+errors?\b", re.I)
        hard_re = re.compile(r"(FAULTY|device lost|Xid|NVRM|NV_ERR|VK_ERROR|segmentation fault|unstable)", re.I)
        for line in lines:
            if hard_re.search(line):
                faulty = True
                detail.append(line.strip())
                continue
            for rx in (count_re, count_re_pre):
                m = rx.search(line)
                if m and int(m.group(1)) > 0:
                    faulty = True
                    detail.append(line.strip())
                    break
        return faulty, detail[:12]

    @staticmethod
    def _classify_memtest_vulkan_lines(lines: list):
        """Return (classification, bad_lines) for memtest_vulkan output.

        memtest_vulkan is often stopped by timeout/SIGINT, so the parser must
        not treat every non-zero/controlled-stop condition as a card fault.
        It also must not misread phrases like "no any errors" as an error.
        """
        good_re = re.compile(r"(no\s+(any\s+)?errors|0\s+errors|testing\s+pass(ed)?|pass(ed)?!)", re.I)
        bad_re = re.compile(r"(error found|runtime error|device lost|mismatch|corrupt|failed|fault)", re.I)
        bad_lines = []
        for line in lines:
            if good_re.search(line):
                continue
            if bad_re.search(line):
                bad_lines.append(line)
        if bad_lines:
            return "FAIL", bad_lines
        if any(good_re.search(line) for line in lines):
            return "PASS", []
        return "NO_ERRORS_PARSED", []

    def _query_named(self, fields: list, allow_fail: bool = True) -> dict:
        if not fields:
            return {}
        out = self.runner.run_cmd(
            [
                "nvidia-smi", "-i", str(self.gpu_index),
                f"--query-gpu={','.join(fields)}",
                "--format=csv,noheader,nounits",
            ],
            timeout=15,
            allow_fail=allow_fail,
        )
        if out in ("TIMEOUT", "ERROR", ""):
            return {}
        line = out.splitlines()[0]
        values = [v.strip() for v in line.split(",")]
        if len(values) != len(fields):
            return {}
        return dict(zip(fields, values))

    def _probe_smi_fields(self, desired: list) -> list:
        supported = []
        unsupported = []
        for field in desired:
            test = self._query_named([field], allow_fail=True)
            if test:
                supported.append(field)
            else:
                unsupported.append(field)
        if unsupported:
            self.data["unsupported_smi_fields"].extend(unsupported)
            self.data["warnings"].append(
                "Some nvidia-smi fields are unsupported on this card/driver and were skipped: "
                + ", ".join(unsupported)
            )
        return supported

    def gather_static(self) -> bool:
        print("\n[1/8] NVIDIA GPU hardware, driver, and API identification...")
        if not self._which("nvidia-smi"):
            self.data["errors"].append("nvidia-smi NOT FOUND. Install with: sudo pacman -S nvidia-utils")
            self.data["inxi_gpu"] = self.runner.run_cmd(["inxi", "-G", "-c0"], timeout=30, allow_fail=True)
            return False

        self.data["inxi_gpu"] = self.runner.run_cmd(["inxi", "-G", "-c0"], timeout=30, allow_fail=True)
        self.data["lspci"] = self.runner.run_cmd("lspci -nnk | grep -A4 -E 'VGA|3D|Display|NVIDIA'", timeout=15, allow_fail=True)

        static_fields = self._probe_smi_fields(SMI_STATIC_FIELDS_DESIRED)
        idle_fields = self._probe_smi_fields(SMI_IDLE_FIELDS_DESIRED)
        monitor_fields = self._probe_smi_fields(SMI_FIELDS_DESIRED)
        self.data["supported_smi_fields"] = monitor_fields

        self.data["static_info"] = self._query_named(static_fields)
        # The queries above wake the card; wait for it to drop out of its 3D clocks.
        deadline = time.monotonic() + IDLE_SETTLE_S
        while True:
            self.data["idle_snap"] = self._query_named(idle_fields)
            m = re.match(r"P(\d+)", self.data["idle_snap"].get("pstate", ""))
            if not m or int(m.group(1)) >= 5 or time.monotonic() >= deadline:
                break
            time.sleep(2)

        ecc_fields = self._probe_smi_fields(ECC_FIELDS_DESIRED)
        ecc = self._query_named(ecc_fields) if ecc_fields else {}
        if ecc:
            corr = ecc.get("ecc.errors.corrected.volatile.total", "N/A")
            unco = ecc.get("ecc.errors.uncorrected.volatile.total", "N/A")
            self.data["ecc"] = f"Corrected: {corr}  |  Uncorrected: {unco}"
            unco_clean = str(unco).replace(",", "")
            if unco_clean.isdigit() and int(unco_clean) > 0:
                self.data["errors"].append(f"{unco} UNCORRECTABLE ECC ERRORS - failing/suspect VRAM.")
        else:
            self.data["ecc"] = "Not supported or not applicable on this card."

        if self._which("vulkaninfo"):
            self.data["vulkan_summary"] = self.runner.run_cmd(["vulkaninfo", "--summary"], timeout=30, allow_fail=True)
        else:
            self.data["warnings"].append("vulkaninfo not found. Install: sudo pacman -S vulkan-tools")

        if self._which("glxinfo"):
            self.data["glxinfo"] = self.runner.run_cmd(
                ["glxinfo", "-B"], timeout=30, allow_fail=True, env=self._nvidia_gl_env()
            )
        else:
            self.data["warnings"].append("glxinfo not found. Install: sudo pacman -S mesa-utils")

        renderer_text = f"{self.data['vulkan_summary']}\n{self.data['glxinfo']}".lower()
        if any(s in renderer_text for s in SOFTWARE_RENDERERS):
            self.data["errors"].append("Software renderer detected (llvmpipe/lavapipe/softpipe). Test may not be hitting NVIDIA GPU.")

        gl_warn = self._gl_renderer_warning(self.data["glxinfo"])
        if gl_warn:
            self.data["warnings"].append(gl_warn)
            note = "OpenGL renderer string did not contain 'NVIDIA'; GL load may have targeted a non-NVIDIA device."
            if note not in self.data["tool_edge_notes"]:
                self.data["tool_edge_notes"].append(note)

        return True

    def run_memtest_vulkan(self, duration: int):
        print("\n[2/8] Vulkan VRAM stability test (memtest_vulkan)...")
        if not self._which("memtest_vulkan"):
            self.data["tests"]["memtest_vulkan"] = "SKIPPED - memtest_vulkan not installed."
            self.data["warnings"].append("memtest_vulkan not installed; VRAM-specific Vulkan memory test skipped.")
            return
        env = self._nvidia_vulkan_env()
        _alloc_t0 = time.monotonic()
        lines, timed_out, rc = self.runner.run_streaming(
            ["memtest_vulkan"], timeout=duration, label="memtest_vulkan", env=env, allow_fail=True
        )
        if getattr(self, '_watcher', None) is not None:
            self._watcher.expect_alloc_noise(_alloc_t0, time.monotonic())
        text = "\n".join(lines)
        classification, bad_lines = self._classify_memtest_vulkan_lines(lines)
        if classification == "FAIL":
            self.data["errors"].append("memtest_vulkan reported true error/device-loss/failure text.")
            self.data["hardware_suspect_notes"].append(
                "memtest_vulkan reported actual error/device-loss/failure text; this is not treated as a simple utility edge case."
            )
            status = "FAILED - memtest_vulkan reported true error/device-loss/failure text."
        elif not any(re.search(r"NO ERRORS\s+written", l) for l in lines):
            status = f"NOT VERIFIED - memtest_vulkan never reported a completed test pass (rc={rc}); review output."
        elif timed_out:
            status = f"NO DATA ERRORS PARSED during {duration}s timed run; controlled stop/timeout is expected for this test style."
        elif classification == "PASS":
            status = "PASS - memtest_vulkan reported no errors."
        elif rc == 0:
            status = "COMPLETED - no obvious data errors parsed."
        else:
            status = f"COMPLETED with rc={rc}; no true data-error lines parsed; review output."
        if bad_lines:
            status += "\n\nNotable failure lines:\n" + "\n".join(bad_lines[:12])
        self.data["tests"]["memtest_vulkan"] = status + "\n" + trim_block(text, 2500)

    def run_vkmark(self, display, timeout: int):
        print("\n[3/8] Vulkan rendering/load test (vkmark)...")
        if display is None:
            self.data["tests"]["vkmark"] = "SKIPPED - no display session detected."
            self.data["warnings"].append("No display session; vkmark skipped.")
            return
        if not self._which("vkmark"):
            self.data["tests"]["vkmark"] = "SKIPPED - vkmark not installed."
            self.data["warnings"].append("vkmark not installed; Vulkan rendering/load benchmark skipped.")
            return
        env = self._nvidia_vulkan_env()
        winsys = "xcb" if display == "x11" else "wayland"
        parts = []
        for mode in VKMARK_PRESENT_MODES:
            cmd = ["vkmark", "--winsys", winsys, "-p", mode, "-s", "1920x1080"]
            lines, timed_out, rc = self.runner.run_streaming(cmd, timeout=timeout, label="vkmark", env=env, allow_fail=True)
            parts.append(f"Command: {' '.join(cmd)}\n" + "\n".join(lines))
            if not self._has_utility_edge("\n".join(lines)):
                break
        else:
            note = "vkmark found no present mode this display supports; the Vulkan rendering test did not run."
            if note not in self.data["tool_edge_notes"]:
                self.data["tool_edge_notes"].append(note)
        text = "\n\n".join(parts)
        self.data["vkmark_ok"] = any("vkmark Score" in l for l in lines) or (
            timed_out and any("FPS:" in l for l in lines))

        score = next((l for l in reversed(text.splitlines()) if "score" in l.lower()), "No score parsed.")
        high_conf = any(re.search(r"(segmentation fault|device lost|VK_ERROR_DEVICE_LOST)", l, re.I) for l in text.splitlines())
        generic_error = any(re.search(r"(failed|error)", l, re.I) for l in text.splitlines())
        if high_conf:
            self.data["errors"].append("vkmark reported high-confidence crash/device-loss indicators.")
            self.data["hardware_suspect_notes"].append("vkmark produced crash/device-loss text; treat as suspect if reproducible.")
        elif generic_error and not self._has_utility_edge(text):
            self.data["warnings"].append("vkmark returned generic error text; review output, but not automatically treated as card failure.")
        self.data["tests"]["vkmark"] = f"Result: {score}\nTimed out: {timed_out}\n" + trim_block(text, 3000)

    def run_glmark2(self, display, timeout: int, run_forever: bool):
        print("\n[4/8] OpenGL rendering/load test (glmark2)...")
        if display is None:
            self.data["tests"]["glmark2"] = "SKIPPED - no display detected ($DISPLAY / $WAYLAND_DISPLAY unset)."
            self.data["warnings"].append("Headless session; glmark2 skipped.")
            return
        binary = self._pick_glmark2(display)
        if binary is None:
            self.data["tests"]["glmark2"] = "SKIPPED - no compatible glmark2 binary found."
            self.data["warnings"].append("glmark2 not installed.")
            return
        # Off-screen 4K: on-screen 1080p is limited by the desktop and leaves the card mostly idle.
        cmd = [binary, "--off-screen", "-s", "3840x2160"]
        if run_forever:
            cmd.append("--run-forever")
        print(f"    Binary  : {binary}  |  Display : {display.upper()}")
        lines, timed_out, rc = self.runner.run_streaming(
            cmd, timeout=timeout, label="glmark2", env=self._nvidia_gl_env()
        )
        scenes, final = [], None
        for ln in lines:
            s = ln.strip()
            if s.startswith("[") and "FPS:" in s:
                scenes.append(s)
            if "glmark2 Score" in s:
                final = s
        self.data["scene_scores"] = scenes
        self.data["glmark2_ok"] = bool(final or (scenes and timed_out))
        if final:
            result = final
        elif scenes and timed_out:
            result = f"PARTIAL/TORTURE STOPPED after {timeout}s - {len(scenes)} scenes. Last: {scenes[-1]}"
        elif not lines:
            result = "FAILED - no output. Check driver/display."
            self.data["errors"].append("glmark2 produced no output.")
        else:
            result = "FAILED - glmark2 exited without parseable score."
            if rc not in (0, None):
                self.data["errors"].append(f"glmark2 returned rc={rc}.")
        self.data["tests"]["glmark2"] = f"Command: {' '.join(cmd)}\nResult: {result}"

    @staticmethod
    def _gpu_burn_kernel_candidates() -> list:
        """Directories that may hold gpu-burn's compare.fatbin, in search order."""
        candidates = [Path("/usr/local/share/gpu-burn")]
        burn = shutil.which("gpu-burn")
        if burn:
            candidates.append(Path(os.path.realpath(burn)).parent)
        candidates.append(Path.home() / "src" / "gpu-burn")
        seen, ordered = set(), []
        for d in candidates:
            if d not in seen:
                seen.add(d)
                ordered.append(d)
        return ordered

    def _gpu_burn_kernel_dir(self) -> Optional[Path]:
        return next((d for d in self._gpu_burn_kernel_candidates() if (d / "compare.fatbin").is_file()), None)

    def run_gpu_burn(self, duration: int):
        print("\n[5/8] NVIDIA CUDA compute stress (gpu-burn)...")
        if not self._which("gpu-burn"):
            self.data["tests"]["gpu_burn"] = "SKIPPED - gpu-burn not installed."
            self.data["warnings"].append("gpu-burn not installed; CUDA compute stress skipped.")
            return
        kernel_dir = self._gpu_burn_kernel_dir()
        if kernel_dir is None:
            self.data["tests"]["gpu_burn"] = (
                "SKIPPED - gpu-burn compare kernel (compare.fatbin) not found.\n"
                "Searched: " + ", ".join(str(d) for d in self._gpu_burn_kernel_candidates())
            )
            self.data["warnings"].append(
                "gpu-burn is installed but compare.fatbin was not found; gpu-burn loads it from its "
                "working directory. Re-run install_testbench_tools.sh or copy compare.fatbin from the "
                "gpu-burn build directory to /usr/local/share/gpu-burn/."
            )
            return
        # gpu-burn opens its default compare kernel ("compare.fatbin") relative to
        # the current working directory, so run it from the directory that holds it.
        lines, timed_out, rc = self.runner.run_streaming(
            ["gpu-burn", str(duration)], timeout=duration + 60, cwd=str(kernel_dir), label="gpu-burn"
        )
        text = "\n".join(lines)
        is_fault, fault_lines = self._classify_gpu_burn_lines(lines)
        if is_fault:
            self.data["errors"].append("gpu-burn reported FAULTY result or nonzero error count.")
            self.data["hardware_suspect_notes"].append(
                "gpu-burn flagged FAULTY/nonzero errors; treat as suspect if reproducible."
            )
        status = "FAULTY/errors detected" if is_fault else "No FAULTY verdict or nonzero error count parsed"
        fault_block = ("\n\nNotable lines:\n" + "\n".join(fault_lines)) if fault_lines else ""
        self.data["tests"]["gpu_burn"] = f"Result: {status}\nTimed out: {timed_out}; rc={rc}{fault_block}\n" + trim_block(text, 2500)

    def run_power_swing(self):
        """Repeated idle-to-full-load steps: finds weak power delivery that a steady load hides."""
        print(f"\n[6/8] Power swing test ({SWING_CYCLES} gpu-burn bursts)...")
        kernel_dir = self._gpu_burn_kernel_dir()
        if not self._which("gpu-burn") or kernel_dir is None:
            self.data["tests"]["power_swing"] = "SKIPPED - gpu-burn or its compare.fatbin not found."
            return
        good, bad = 0, []
        for i in range(SWING_CYCLES):
            lines, timed_out, rc = self.runner.run_streaming(
                ["gpu-burn", str(SWING_BURST_S)], timeout=SWING_BURST_S + 60, cwd=str(kernel_dir),
                label=f"power swing burst {i + 1}", allow_fail=True)
            fault, detail = self._classify_gpu_burn_lines(lines)
            if fault:
                bad.append(f"burst {i + 1}: " + "; ".join(detail[:3]))
            elif rc == 0 and not timed_out:
                good += 1
            time.sleep(SWING_REST_S)
        self.data["power_swing"] = {"good": good, "faults": bad}
        if bad:
            self.data["errors"].append("Power swing test: gpu-burn reported errors - " + bad[0][:200])
        self.data["tests"]["power_swing"] = (
            f"{good} of {SWING_CYCLES} bursts completed with no errors ({SWING_BURST_S}s load, {SWING_REST_S}s rest)."
            + ("\n" + "\n".join(bad) if bad else ""))

    def run_video_engines(self):
        """Encode on NVENC, then decode on NVDEC and on the CPU: the frames must match exactly."""
        print("\n[7/8] Video encoder/decoder check (NVENC/NVDEC)...")
        if not self._which("ffmpeg"):
            self.data["tests"]["video_engines"] = "SKIPPED - ffmpeg not installed."
            return
        with tempfile.TemporaryDirectory(prefix="pnwc-nvenc-") as tmp:
            clip = os.path.join(tmp, "t.mkv")
            base = ["ffmpeg", "-nostdin", "-v", "error"]
            jobs = [
                ("encode", [*base, "-f", "lavfi", "-i", "testsrc2=size=1920x1080:rate=60", "-frames:v", "600",
                            "-pix_fmt", "yuv420p", "-c:v", "h264_nvenc", "-gpu", str(self.gpu_index), "-y", clip]),
                ("NVDEC", [*base, "-hwaccel", "cuda", "-hwaccel_device", str(self.gpu_index),
                           "-hwaccel_output_format", "cuda", "-i", clip,
                           "-vf", "hwdownload,format=nv12,format=yuv420p", "-f", "md5", "-"]),
                ("CPU decode", [*base, "-i", clip, "-pix_fmt", "yuv420p", "-f", "md5", "-"]),
            ]
            sums = {}
            for name, cmd in jobs:
                print(f"    -> {printable_cmd(cmd)}")
                try:
                    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
                    rc, out, err = p.returncode, p.stdout, p.stderr
                except (OSError, subprocess.TimeoutExpired) as exc:
                    rc, out, err = 1, "", str(exc)
                if rc != 0:
                    tail = err.strip()[-400:]
                    if name == "encode" and re.search(r"No capable devices|Unknown encoder|not support", err, re.I):
                        self.data["tests"]["video_engines"] = f"SKIPPED - no usable NVENC on this card/ffmpeg.\n{tail}"
                        return
                    self.data["video_engines"] = ("REVIEW", f"{name} step failed (rc={rc}) - see the report")
                    self.data["tests"]["video_engines"] = f"{name} step failed (rc={rc}).\n{tail}"
                    return
                m = re.search(r"MD5=(\w+)", out)
                sums[name] = m.group(1) if m else ""
        same = bool(sums["NVDEC"]) and sums["NVDEC"] == sums["CPU decode"]
        self.data["video_engines"] = (("PASS", "600 frames encoded; hardware and CPU decode match exactly") if same
                                      else ("FAIL", "hardware-decoded frames differ from the CPU-decoded frames"))
        self.data["tests"]["video_engines"] = "\n".join(f"{k}: {v}" for k, v in sums.items() if k != "encode")

    def run_furmark(self, monitor_csv_base: str):
        print("\n[8/8] Optional legacy FurMark thermal torture (GpuTest)...")
        gputest_dir = "/opt/gputest"
        gputest_bin = os.path.join(gputest_dir, "GpuTest")
        if not os.path.exists(gputest_bin):
            self.data["tests"]["furmark"] = "SKIPPED - gputest not installed."
            self.data["warnings"].append("gputest not installed; skipped FurMark.")
            return
        furmark_csv = monitor_csv_base.replace(".csv", "_furmark.csv")
        fields = self.data["supported_smi_fields"] or self._probe_smi_fields(SMI_FIELDS_DESIRED)
        mon = NvidiaMonitor(self.gpu_index, furmark_csv, fields)
        cmd = [
            "./GpuTest", "/test=fur", "/width=1920", "/height=1080", "/msaa=0",
            "/benchmark", f"/benchmark_duration_ms={GPUTEST_DURATION * 1000}", "/no_scorebox",
        ]
        print(f"    Monitor : nvidia-smi every {SMI_POLL_S}s -> {furmark_csv}")
        mon.start()
        lines, timed_out, rc = self.runner.run_streaming(cmd, timeout=GPUTEST_DURATION + 60, cwd=gputest_dir, label="GpuTest/FurMark")
        mon.stop()
        summ = mon.summary()
        t, p = summ["temp"], summ["power"]
        self.data["tests"]["furmark"] = (
            f"FurMark {GPUTEST_DURATION}s @ 1920x1080\n"
            f"Peak temp: {t[2]:.0f}C (avg {t[1]:.0f}C) | Peak power: {p[2]:.0f}W (avg {p[1]:.0f}W)\n"
            f"HW thermal slowdown events: {summ['hw_thermal']} | Power brake events: {summ['power_brake']}\n"
            f"Per-second log: {furmark_csv}\n"
            + trim_block("\n".join(lines), 1500)
        )
        if t[2] >= TEMP_FAIL_C:
            self.data["warnings"].append(f"FurMark peak {t[2]:.0f}C >= {TEMP_FAIL_C}C - check cooling.")

    def run_test_suite(self, args, display, monitor: NvidiaMonitor, watcher: KernelFaultWatcher):
        self._watcher = watcher
        monitor.start()
        watcher.start()
        try:
            if not args.skip_memtest:
                monitor.phase = "memtest_vulkan"
                self.run_memtest_vulkan(args.memtest_duration)
            else:
                self.data["tests"]["memtest_vulkan"] = "SKIPPED by operator flag."
            if not args.skip_vkmark:
                monitor.phase = "vkmark"
                self.run_vkmark(display, args.vkmark_timeout)
            else:
                self.data["tests"]["vkmark"] = "SKIPPED by operator flag."
            if not args.skip_glmark2:
                monitor.phase = "glmark2"
                self.run_glmark2(display, args.glmark2_timeout, args.glmark2_run_forever)
            else:
                self.data["tests"]["glmark2"] = "SKIPPED by operator flag."
            if args.gpu_burn:
                monitor.phase = "gpu_burn"
                self.run_gpu_burn(args.gpu_burn_duration)
                if not args.skip_power_swing:
                    monitor.phase = "power_swing"
                    time.sleep(SWING_REST_S)
                    self.run_power_swing()
            if not args.skip_video:
                monitor.phase = "video_engines"
                self.run_video_engines()
        finally:
            watcher.stop()
            monitor.stop()
        self.data["load_summary"] = monitor.summary()
        self.data["kernel_events"] = watcher.snapshot()
        self.data["kernel_monitored"] = watcher.accessible
        self.data["alloc_noise_expected"], self.data["alloc_noise_unexpected"] = watcher.alloc_noise_counts()

    def _coverage_checks(self) -> list:
        """Checks that each requested test really ran and really loaded the card."""
        checks = []
        tests, si = self.data["tests"], self.data["static_info"]
        phases = (self.data["load_summary"] or {}).get("phases", {})

        if "memtest_vulkan" in phases and not tests.get("memtest_vulkan", "").startswith("SKIPPED"):
            total = safe_float(si.get("memory.total", "")) or 0
            peak = phases["memtest_vulkan"]["vram"][2]
            if total and peak:
                ok = peak / total >= VRAM_COVERAGE_MIN or total - peak <= VRAM_UNTESTED_OK_MIB
                checks.append(("VRAM Coverage", "PASS" if ok else "REVIEW",
                               f"about {peak:.0f} of {total:.0f} MiB in use during the VRAM test ({peak / total:.0%})"
                               + ("" if ok else " - the rest was NOT tested. Re-run install_testbench_tools.sh to get "
                                                "the patched memtest_vulkan, and close other GPU programs")))
            else:
                checks.append(("VRAM Coverage", "REVIEW", "VRAM use was not reported - coverage NOT measured"))

        for key, name in (("vkmark", "Vulkan Rendering (vkmark)"), ("glmark2", "OpenGL Rendering (glmark2)")):
            if key in tests and not tests[key].startswith("SKIPPED"):
                ok = self.data.get(f"{key}_ok", False)
                checks.append((name, "PASS" if ok else "REVIEW",
                               "completed" if ok else "gave no result - this test did NOT run properly"))

        if "gpu_burn" in phases and not tests.get("gpu_burn", "").startswith("SKIPPED"):
            limit = safe_float(si.get("power.limit", "")) or 0
            ph = phases["gpu_burn"]
            if limit and ph["loaded_samples"] >= 10:
                share = ph["loaded_power"] / limit
                ok = share >= SUSTAINED_POWER_MIN
                checks.append(("Sustained Power (gpu-burn)", "PASS" if ok else "REVIEW",
                               f"{ph['loaded_power']:.0f} W typical of a {limit:.0f} W limit ({share:.0%})"
                               + ("" if ok else " - the card did not reach its power limit; check power cables, "
                                                "temperature and clocks")))
            else:
                checks.append(("Sustained Power (gpu-burn)", "REVIEW", "too few loaded power readings - NOT measured"))

        swing = self.data.get("power_swing")
        if swing:
            status = "FAIL" if swing["faults"] else "PASS" if swing["good"] == SWING_CYCLES else "REVIEW"
            checks.append(("Power Swing", status, f"{swing['good']} of {SWING_CYCLES} load bursts completed cleanly"))
        if self.data.get("video_engines"):
            checks.append(("Video Engines (NVENC/NVDEC)", *self.data["video_engines"]))

        # ffmpeg/NVENC is optional and FurMark is opt-in; every other missing test is a gap in the result.
        missing = [k for k, v in tests.items() if k not in ("video_engines", "furmark")
                   and str(v).startswith("SKIPPED") and "by operator flag" not in str(v)]
        if missing:
            checks.append(("Tests Not Run", "REVIEW", ", ".join(missing) + " - see the report for the reason"))
        return checks

    def build_report(self, client: str = "") -> str:
        print("\n[REPORT] Compiling PNWC NVIDIA diagnostic report...")
        cb = "```"
        ts_file = timestamp_file()
        client_str = f"**Prepared For:** {client}\n" if client else ""
        si = self.data["static_info"]
        idle = self.data["idle_snap"]
        ls = self.data["load_summary"]

        # Each check is (name, status, detail) with status in PASS/FAIL/REVIEW.
        checks = []
        if si:
            # The link drops to a low speed at idle, so prefer the best speed seen under load.
            cur_gen = (ls or {}).get("pcie_gen_peak") or si.get("pcie.link.gen.current", "?")
            max_gen = si.get("pcie.link.gen.max", "?")
            cur_w = si.get("pcie.link.width.current", "?")
            max_w = si.get("pcie.link.width.max", "?")
            if "?" in (cur_gen, max_gen, cur_w, max_w):
                pcie_status = "REVIEW"
                pcie_detail = f"Gen{cur_gen} x{cur_w} (max Gen{max_gen} x{max_w}) - link capability not fully reported"
            else:
                pcie_ok = (cur_gen == max_gen and cur_w == max_w)
                pcie_status = "PASS" if pcie_ok else "FAIL"
                pcie_detail = f"Gen{cur_gen} x{cur_w} (max Gen{max_gen} x{max_w})" + ("" if pcie_ok else " - not at full link")
            checks.append(("PCIe Link", pcie_status, pcie_detail))
        if ls:
            peak_t = ls.get("temp", (0, 0, 0))[2]
            checks.append(("Load Temperature", "PASS" if peak_t < TEMP_FAIL_C else "FAIL", f"Peak {peak_t:.0f}C (limit {TEMP_FAIL_C}C)"))
            peak_util = ls.get("util", (0, 0, 0))[2]
            checks.append(("GPU Engaged", "PASS" if peak_util >= GPU_UTIL_MIN_WARN else "FAIL",
                           f"Peak GPU util {peak_util:.0f}%" + ("" if peak_util >= GPU_UTIL_MIN_WARN else " - load may not have hit GPU")))
            if not ls.get("throttle_measured", True):
                checks.append(("Thermal Throttling", "REVIEW",
                               "throttle/event-reason fields unsupported on this driver - NOT measured"))
            else:
                hw_th = ls.get("hw_thermal", 0)
                checks.append(("Thermal Throttling", "PASS" if not (THERMAL_SLOWDOWN_FAIL and hw_th > 0) else "FAIL",
                               f"{hw_th} HW thermal slowdown sample(s)"))
                brake = ls.get("power_brake", 0)
                checks.append(("Power Brake", "REVIEW" if brake else "PASS",
                               f"{brake} sample(s) with the external power brake active"
                               + (" - check the PSU and the card's power cables" if brake else "")))
        # Name the VRAM and CUDA results so a failure shows up as its own finding,
        # not only as an unnamed entry in the error list.
        mt = (self.data["tests"].get("memtest_vulkan") or "").split("\n", 1)[0]
        if mt and not mt.startswith("SKIPPED"):
            if mt.startswith("FAILED"):
                checks.append(("VRAM Test (memtest_vulkan)", "FAIL",
                               "memtest_vulkan reported memory errors or device loss - see the report"))
            elif mt.startswith(("COMPLETED with rc=", "NOT VERIFIED")):
                checks.append(("VRAM Test (memtest_vulkan)", "REVIEW", mt))
            else:
                checks.append(("VRAM Test (memtest_vulkan)", "PASS", "no VRAM errors reported"))
        gb = (self.data["tests"].get("gpu_burn") or "").split("\n", 1)[0]
        if gb and not gb.startswith("SKIPPED"):
            # Match the failure text only: the healthy result says "No FAULTY verdict ...".
            faulty = "FAULTY/errors detected" in gb
            checks.append(("CUDA Stress (gpu-burn)", "FAIL" if faulty else "PASS",
                           "gpu-burn reported FAULTY results or compute errors" if faulty
                           else "no compute errors reported"))
        checks.extend(self._coverage_checks())
        if not self.data.get("kernel_monitored", True):
            checks.append(("Kernel GPU Faults", "REVIEW", "kernel journal not accessible - NOT monitored (run as root / add to systemd-journal)"))
        elif self.data["kernel_events"]:
            checks.append(("Kernel GPU Faults", "FAIL", f"{len(self.data['kernel_events'])} event(s) detected"))
        else:
            ignored = self.data.get("alloc_noise_expected", 0)
            note = (f" ({ignored} driver VRAM-allocation message(s) during memtest_vulkan ignored: expected when it fills VRAM)"
                    if ignored else "")
            checks.append(("Kernel GPU Faults", "PASS", "No NVIDIA/Xid/PCIe fault events detected during run" + note))
        if self.data.get("alloc_noise_unexpected", 0):
            checks.append(("Driver Allocation Messages", "REVIEW",
                           f"{self.data['alloc_noise_unexpected']} VRAM-allocation message(s) outside the memtest_vulkan window"))
        if self.data["ecc"]:
            ecc_ok = "Uncorrected: 0" in self.data["ecc"] or "Not supported" in self.data["ecc"] or "N/A" in self.data["ecc"]
            checks.append(("ECC Memory", "PASS" if ecc_ok else "FAIL", self.data["ecc"]))
        if any("Software renderer detected" in e for e in self.data["errors"]):
            checks.append(("Renderer Path", "FAIL", "Software renderer detected"))

        statuses = [s for _, s, _ in checks]
        if not checks:
            verdict = "REVIEW"
        elif any(s == "FAIL" for s in statuses) or self.data["errors"]:
            verdict = "FAIL"
        elif any(s == "REVIEW" for s in statuses):
            verdict = "REVIEW"
        else:
            verdict = "PASS"

        verdict_rows = "".join(f"| {status} | {name} | {detail} |\n" for name, status, detail in checks) or "| - | No checks performed | - |\n"
        self.data["verdict"] = verdict
        self.data["checks"] = [{"name": n, "status": s, "detail": d} for n, s, d in checks]

        static_block = "nvidia-smi static query unavailable."
        if si:
            static_block = (
                f"Name              : {si.get('name','?')}\n"
                f"Driver            : {si.get('driver_version','?')}\n"
                f"VBIOS             : {si.get('vbios_version','?')}\n"
                f"VRAM              : {si.get('memory.total','?')} MiB\n"
                f"Power limit       : {si.get('power.limit','?')} W (max {si.get('power.max_limit','?')} W)\n"
                f"Max graphics clock: {si.get('clocks.max.graphics','?')} MHz\n"
                f"Max memory clock  : {si.get('clocks.max.memory','?')} MHz\n"
                f"PCIe link         : Gen{si.get('pcie.link.gen.current','?')} x{si.get('pcie.link.width.current','?')} "
                f"(max Gen{si.get('pcie.link.gen.max','?')} x{si.get('pcie.link.width.max','?')})"
            )

        def _fmt_stat(s):
            return f"{s[0]:.0f} / {s[1]:.0f} / {s[2]:.0f}" if s else "- / - / -"

        if ls and idle:
            load_table = (
                f"| Metric | Idle | Load min/avg/max |\n"
                f"| :--- | ---: | ---: |\n"
                f"| Temp (C) | {idle.get('temperature.gpu','?')} | {_fmt_stat(ls['temp'])} |\n"
                f"| Power (W) | {idle.get('power.draw','?')} | {_fmt_stat(ls['power'])} |\n"
                f"| Graphics clk (MHz) | {idle.get('clocks.current.graphics','?')} | {_fmt_stat(ls['gclk'])} |\n"
                f"| Memory clk (MHz) | {idle.get('clocks.current.memory','?')} | {_fmt_stat(ls['mclk'])} |\n"
                f"| GPU util (%) | {idle.get('utilization.gpu','?')} | {_fmt_stat(ls['util'])} |\n"
                f"| Memory util (%) | {idle.get('utilization.memory','?')} | {_fmt_stat(ls['memutil'])} |\n"
                f"| VRAM used (MiB) | {idle.get('memory.used','?')} | {_fmt_stat(ls['vram_used'])} |\n"
            )
            if ls.get("reasons"):
                throttle_note = ", ".join(ls["reasons"])
            elif not ls.get("throttle_measured", True):
                throttle_note = "Throttle/event-reason fields not supported on this driver - NOT measured"
            else:
                throttle_note = "None observed"
        else:
            load_table = "_No load monitoring data collected._\n"
            throttle_note = "n/a"

        phase_rows = "".join(
            f"| {name} | {p['temp'][2]:.0f} | {p['power'][1]:.0f} / {p['power'][2]:.0f} | {p['gclk'][1]:.0f} "
            f"| {p['util'][1]:.0f} | {p['vram'][2]:.0f} |\n"
            for name, p in (ls or {}).get("phases", {}).items() if p["samples"])
        phase_table = ("| Test | Peak temp (C) | Power avg/peak (W) | Avg core clock (MHz) | Avg util (%) | Peak VRAM (MiB) |\n"
                       "| :--- | ---: | ---: | ---: | ---: | ---: |\n" + phase_rows) if phase_rows else ""

        scenes_block = "\n".join(self.data["scene_scores"]) if self.data["scene_scores"] else "No per-scene data."
        test_blocks = []
        for name, body in self.data["tests"].items():
            test_blocks.append(f"### {name}\n{cb}text\n{trim_block(str(body), 5000)}\n{cb}\n")
        tests_section = "\n".join(test_blocks) if test_blocks else "No workload tests recorded."

        kernel_block = "\n".join(self.data["kernel_events"]) if self.data["kernel_events"] else "No matching NVIDIA/kernel GPU fault events detected during test window."
        if not self.data.get("kernel_monitored", True):
            kernel_block = "KERNEL JOURNAL NOT ACCESSIBLE - kernel GPU fault monitoring was disabled for this run."

        if self.data["kernel_events"]:
            kernel_text_lower = "\n".join(self.data["kernel_events"]).lower()
            if any(re.search(p, kernel_text_lower, re.I) for p in HIGH_CONFIDENCE_GPU_FAULT_PATTERNS):
                note = (
                    "High-confidence NVIDIA/kernel GPU fault events were recorded during the workload window. "
                    "These are treated as card/driver-path suspect, not as simple benchmark utility failures."
                )
                if note not in self.data["hardware_suspect_notes"]:
                    self.data["hardware_suspect_notes"].append(note)

        interpretation_lines = []
        if self.data["utility_notes"]:
            interpretation_lines.append("Utility controls applied:")
            interpretation_lines.extend(f"- {x}" for x in dict.fromkeys(self.data["utility_notes"]))
        if self.data["tool_edge_notes"]:
            interpretation_lines.append("Tool/display edge cases isolated:")
            interpretation_lines.extend(f"- {x}" for x in dict.fromkeys(self.data["tool_edge_notes"]))
        if self.data["hardware_suspect_notes"]:
            interpretation_lines.append("Hardware/driver-path suspect indicators:")
            interpretation_lines.extend(f"- {x}" for x in dict.fromkeys(self.data["hardware_suspect_notes"]))
        if not interpretation_lines:
            interpretation_lines.append("No utility edge cases or hardware-suspect interpretation notes were generated.")
        interpretation_block = "\n".join(interpretation_lines)

        issues = self.data["errors"] + self.data["warnings"]
        diag = (f"\n## Diagnostics Log\n{cb}text\n" + "\n".join(issues) + f"\n{cb}\n") if issues else "\n**Status:** No errors or warnings.\n"

        report = f"""# NVIDIA GPU Diagnostic & Benchmark Report
**Date:** {self.ts}
{client_str}---

## Overall Verdict: {verdict}

| Result | Check | Detail |
| :--- | :--- | :--- |
{verdict_rows}
---

## 1. Hardware & Driver
{cb}text
{static_block}
{cb}

inxi:
{cb}text
{self.data['inxi_gpu']}
{cb}

lspci:
{cb}text
{self.data['lspci']}
{cb}

---

## 2. API / Renderer Validation

vulkaninfo --summary:
{cb}text
{trim_block(self.data['vulkan_summary'], 3000) or 'Not collected.'}
{cb}

glxinfo -B:
{cb}text
{trim_block(self.data['glxinfo'], 3000) or 'Not collected.'}
{cb}

---

## 3. Utility Edge-Case Controls / Interpretation
{cb}text
{interpretation_block}
{cb}

---

## 4. Idle vs Load Comparison
*nvidia-smi polled every {SMI_POLL_S}s during workload test window*

{load_table}
{phase_table}
**Throttle reasons observed under load:** {throttle_note}

---

## 5. Workload Tests
{tests_section}

### glmark2 Per-Scene FPS
{cb}text
{scenes_block}
{cb}

---

## 6. ECC Memory
{cb}text
{self.data['ecc'] or 'Not applicable / not supported.'}
{cb}

---

## 7. Kernel Stability
{cb}text
{kernel_block}
{cb}
{diag}
---
*Per-second monitoring log: {self.data['csv_path']}*  
*Generated by PNWC nvidia_gpu_tester.py v2.5.0*
"""
        fname = os.path.join(REPORT_DIR, f"NVIDIA_GPU_Report_{ts_file}.md")
        with open(fname, "w") as fh:
            fh.write(report)
        print(f"\n[OK] Report -> {fname}")
        self.data["report_path"] = fname
        return fname

    def write_result(self, json_out: str, client: str = "") -> int:
        """Write the JSON result next to the report (or to json_out); return the exit code."""
        verdict = self.data.get("verdict", "ERROR")
        report = self.data.get("report_path", "")
        path = json_out or (os.path.splitext(report)[0] + ".json" if report else
                            os.path.join(REPORT_DIR, f"NVIDIA_GPU_Report_{timestamp_file()}.json"))
        checks = list(self.data.get("checks", []))
        for err in self.data.get("errors", []):
            checks.append({"name": "Error", "status": "FAIL", "detail": str(err)[:300]})
        si = self.data.get("static_info") or {}
        ls = self.data.get("load_summary") or {}
        write_result_json(
            path, "nvidia_gpu_tester.py v2.5.0", verdict, checks, client=client,
            metrics={"gpu": si.get("name"), "driver": si.get("driver_version"),
                     "vbios": si.get("vbios_version"), "load_summary": ls,
                     "kernel_events": len(self.data.get("kernel_events", [])),
                     "warnings": self.data.get("warnings", [])},
            artifacts={"report": report, "telemetry_csv": self.data.get("csv_path", "")},
        )
        print(f"[OK] Result -> {path}  ({verdict})")
        return EXIT_CODES.get(verdict, 3)


def main():
    ap = argparse.ArgumentParser(description="PNWC NVIDIA GPU Tester v2.5.0")
    ap.add_argument("--client", default="", help="Client name for the report")
    ap.add_argument("--gpu-index", type=int, default=0, help="nvidia-smi GPU index to test")
    ap.add_argument("--skip-memtest", action="store_true", help="Skip memtest_vulkan")
    ap.add_argument("--memtest-duration", type=int, default=MEMTEST_DURATION, help="memtest_vulkan runtime seconds")
    ap.add_argument("--skip-vkmark", action="store_true", help="Skip vkmark")
    ap.add_argument("--vkmark-timeout", type=int, default=VKMARK_TIMEOUT, help="vkmark timeout seconds")
    ap.add_argument("--skip-glmark2", action="store_true", help="Skip glmark2")
    ap.add_argument("--glmark2-timeout", type=int, default=GLMARK2_TIMEOUT, help="glmark2 timeout seconds")
    ap.add_argument("--glmark2-run-forever", action="store_true", help="Run glmark2 in timed torture mode")
    ap.add_argument("--gpu-burn", action="store_true", help="Run gpu-burn CUDA stress if installed")
    ap.add_argument("--gpu-burn-duration", type=int, default=GPUBURN_DURATION, help="gpu-burn duration seconds")
    ap.add_argument("--skip-power-swing", action="store_true", help="With --gpu-burn: skip the repeated load bursts")
    ap.add_argument("--skip-video", action="store_true", help="Skip the NVENC/NVDEC check")
    ap.add_argument("--furmark", action="store_true", help="Also run legacy FurMark/GpuTest torture")
    ap.add_argument("--non-interactive", action="store_true", help="Never prompt (for bench_run.py and unattended runs)")
    ap.add_argument("--json-out", default="", help="Path for the machine-readable result file")
    args = ap.parse_args()

    csv_report_name = os.path.join(REPORT_DIR, f"nvidia_load_{timestamp_file()}.csv")
    print_banner(csv_report_name)

    tester = NvidiaGPUTester(gpu_index=args.gpu_index)
    tester.data["csv_path"] = csv_report_name

    if not tester.gather_static():
        print("\n[!] Diagnostic aborted. Static gathering failed (check nvidia-smi / driver).")
        tester.build_report(client=args.client)
        tester.data["verdict"] = "ERROR"
        tester.data.setdefault("checks", []).append(
            {"name": "Static Query", "status": "FAIL", "detail": "nvidia-smi static query failed - driver not loaded?"})
        tester.write_result(args.json_out, client=args.client)
        sys.exit(EXIT_CODES["ERROR"])

    display_server = tester._detect_display()
    if display_server is None:
        print("\n[!] No display detected ($DISPLAY / $WAYLAND_DISPLAY unset).")
        print("    memtest_vulkan may still run; vkmark/glmark2/FurMark will be skipped.")
    else:
        print(f"\nDisplay server : {display_server.upper()}")

    monitor_fields = tester.data["supported_smi_fields"] or tester._probe_smi_fields(SMI_FIELDS_DESIRED)
    monitor = NvidiaMonitor(args.gpu_index, csv_report_name, monitor_fields)
    watcher = KernelFaultWatcher(int(time.time()), KERNEL_PATTERNS, tester.data["errors"], tester.data["warnings"])

    tester.run_test_suite(args, display_server, monitor, watcher)

    if args.furmark:
        tester.run_furmark(csv_report_name)

    print("\n[OK] Diagnostic Routine Complete.")
    print(f"    Total data samples   : {monitor.samples()}")
    print(f"    Kernel fault events  : {len(tester.data['kernel_events'])}")

    client = args.client
    if not client and not args.non_interactive and sys.stdin.isatty():
        client = input("\nClient name (Enter to skip): ").strip()
    tester.build_report(client=client)
    sys.exit(tester.write_result(args.json_out, client=client))


if __name__ == "__main__":
    main()
