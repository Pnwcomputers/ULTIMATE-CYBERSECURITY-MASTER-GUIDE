#!/usr/bin/env python3
"""
stress_soak.py — PNWC Hardware Stress & Reliability Soak Tester v1.4
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
What this does that the diagnostic scripts do NOT:
  • Hammers CPU + RAM + storage + GPU simultaneously (not sequentially)
  • Runs for hours, not seconds — exposing thermal soak, XMP instability,
    PSU marginal capacity, and VRM/cooler mount failures
  • Monitors thermals continuously, logs every reading to CSV
  • Watches kernel ring buffer for throttle events and hardware errors
  • Enforces memtester multi-pass RAM validation before combined load
  • Produces a PASS / FAIL verdict with per-check reasoning

Requires : stress-ng, fio, memtester, lm_sensors, inxi
Optional : glmark2 or glmark2-wayland (GPU stress), turbostat (Intel power)

Run with sudo from a desktop terminal (memtester needs root):
  sudo python3 stress_soak.py --mode quick
  sudo python3 stress_soak.py --mode standard
  sudo python3 stress_soak.py --mode overnight --client "Acme Corp"

Install missing tools:
  sudo pacman -S --needed stress-ng fio memtester lm_sensors
  pamac build glmark2    # optional GPU stress
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

import argparse
import csv
import datetime
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import threading
import tempfile
import time

# ── Duration presets ───────────────────────────────────────────────────────────
# mt_gb     = memtester allocation (GB)
# mt_passes = memtester pass count
# stress_s  = combined CPU+RAM+IO stress duration (seconds)
# cooldown_s= post-stress monitoring window (seconds)
MODES = {
    "quick": {
        "label": "Quick (15 min)", "mt_gb": 2,  "mt_passes": 1,
        "stress_s": 9 * 60,        "cooldown_s": 3  * 60,
    },
    "short": {
        "label": "Short (1 hr)",   "mt_gb": 4,  "mt_passes": 2,
        "stress_s": 45 * 60,       "cooldown_s": 5  * 60,
    },
    "standard": {
        "label": "Standard (4 hr)","mt_gb": 8,  "mt_passes": 3,
        "stress_s": 3 * 3600,      "cooldown_s": 15 * 60,
    },
    "extended": {
        "label": "Extended (8 hr)","mt_gb": 16, "mt_passes": 5,
        "stress_s": 7 * 3600,      "cooldown_s": 30 * 60,
    },
    "overnight": {
        "label": "Overnight (24 hr)","mt_gb": 16,"mt_passes": 10,
        "stress_s": 23 * 3600,     "cooldown_s": 60 * 60,
    },
}

# ── Thresholds & tuning ────────────────────────────────────────────────────────
CPU_TEMP_WARN      = 90    # °C   — warn in report above this
CPU_TEMP_FAIL      = 100   # °C   — fail verdict above this (sustained throttle range)
THROTTLE_FAIL      = 5     # kernel throttle events before verdict is FAIL
HW_ERROR_FAIL      = 1     # any kernel hardware error = FAIL
GPU_FPS_DEGRADE_PCT= 25    # % FPS drop from first 3 scenes → GPU throttle flag
SENSOR_POLL_S      = 5     # seconds between sensor polls
FAN_HOT_BAND_C     = 5     # °C   — fan speed is averaged while the CPU is this close to its peak
KERNEL_POLL_S      = 30    # seconds between journalctl polls
VM_BYTES_PCT       = 60    # % of RAM stress-ng vm workers consume
FIO_SIZE           = "2G"
EXIT_GRACE_S       = 60    # seconds stress-ng and fio get to write results and exit after the load ends
REPORT_DIR         = os.getcwd()   # save reports next to wherever the script is invoked from

# ── Global process registry (for clean signal-handler shutdown) ────────────────
_active_procs: list[subprocess.Popen] = []
_procs_lock  = threading.Lock()
_interrupted = False
_last_result: dict = {}   # verdict + checks from the most recent write_report()
FIO_DIR      = "/tmp"   # replaced in main(); must be a disk-backed filesystem
GPU_LOAD     = "auto"   # replaced in main(): auto | gpu-burn | glmark2 | none

STATUS = {True: ("PASS", "✅"), False: ("FAIL", "❌"), None: ("INFO", "ℹ️"), "REVIEW": ("REVIEW", "⚠️")}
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


def _fs_type(path: str) -> str:
    out = _run(f"findmnt -no FSTYPE -T {path}", timeout=10) if shutil.which("findmnt") else ""
    return out.strip().splitlines()[0] if out.strip() else "unknown"


def default_fio_dir() -> str:
    """Pick a disk-backed directory: /tmp is RAM (tmpfs) on many distros."""
    for cand in ("/var/tmp", "/tmp"):
        if os.path.isdir(cand) and _fs_type(cand) not in ("tmpfs", "ramfs"):
            return cand
    return "/var/tmp"



def make_log_dir(fallback: str) -> str:
    """
    Private directory in RAM for the tools' own logs. On the drive under test, a log write can
    block for minutes behind fio's queue and keep a tool that has finished from exiting.
    """
    if _fs_type("/dev/shm") == "tmpfs":
        try:
            return tempfile.mkdtemp(prefix="pnwc-stress-soak-", dir="/dev/shm")
        except OSError:
            pass
    return fallback


def _register(proc: subprocess.Popen) -> subprocess.Popen:
    with _procs_lock:
        _active_procs.append(proc)
    return proc


def _kill_all():
    """Terminate then force-kill every registered child process."""
    with _procs_lock:
        for p in _active_procs:
            try:
                p.terminate()
            except Exception:
                pass
    time.sleep(3)
    with _procs_lock:
        for p in _active_procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    p.kill()
                except Exception:
                    pass
            except Exception:
                pass
        for p in _active_procs:
            try:
                p.wait(timeout=3)
            except Exception:
                pass


def _sigint_handler(sig, frame):
    global _interrupted
    if _interrupted:
        return
    _interrupted = True
    print("\n\n⚠️  Ctrl+C — stopping all stress processes and writing partial report...")
    _kill_all()


signal.signal(signal.SIGINT,  _sigint_handler)
signal.signal(signal.SIGTERM, _sigint_handler)


# ── Utilities ──────────────────────────────────────────────────────────────────

def _which(binary: str) -> bool:
    return shutil.which(binary) is not None


def _run(cmd: str, timeout: int = 30) -> str:
    """Run a short command and return stdout. Stderr silenced."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True,
                           text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def _fmt_s(seconds: int) -> str:
    """Format seconds as e.g. '3h 15m 42s'."""
    h, rem = divmod(int(seconds), 3600)
    m, s   = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m {s:02d}s"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def _progress(label: str, elapsed: int, total: int):
    """Overwrite the current line with a progress bar."""
    pct  = min(elapsed / total, 1.0)
    bars = int(pct * 30)
    bar  = "█" * bars + "░" * (30 - bars)
    rem  = max(0, total - elapsed)
    sys.stdout.write(
        f"\r  [{bar}] {pct*100:5.1f}%  {label}  "
        f"elapsed {_fmt_s(elapsed)}  remaining {_fmt_s(rem)}   "
    )
    sys.stdout.flush()


# ── Pre-flight ─────────────────────────────────────────────────────────────────

REQUIRED_BINS = ["stress-ng", "fio", "memtester", "sensors"]

def preflight() -> list[str]:
    """Return list of missing required binaries."""
    missing = [b for b in REQUIRED_BINS if not _which(b)]
    return missing


# ── Sensor polling ─────────────────────────────────────────────────────────────

HWMON_DIR = "/sys/class/hwmon"


def read_fans() -> dict[str, tuple[int, int | None]]:
    """{"chip/fanN": (RPM, drive % or None)} for every fan header the kernel exposes."""
    def read_int(path: pathlib.Path) -> int | None:
        try:
            return int(path.read_text())
        except (OSError, ValueError):
            return None

    fans: dict[str, tuple[int, int | None]] = {}
    for path in sorted(pathlib.Path(HWMON_DIR).glob("hwmon*/fan*_input")):
        rpm = read_int(path)
        if rpm is None:
            continue
        fan = path.name.removesuffix("_input")
        pwm = read_int(path.with_name(fan.replace("fan", "pwm")))
        try:
            chip = path.with_name("name").read_text().strip()
        except OSError:
            chip = path.parent.name
        key = f"{chip}/{fan}"
        if key in fans:      # two chips with the same name
            key = f"{chip}-{path.parent.name}/{fan}"
        fans[key] = (rpm, None if pwm is None else round(pwm * 100 / 255))
    return fans


class SensorPoller:
    """
    Background thread: polls `sensors` every SENSOR_POLL_S seconds.
    Stores all readings in memory and flushes each row to a CSV log.

    Parsing strategy:
      1. Try `sensors -j` (JSON) for structured access.
      2. Fall back to plain `sensors` text with regex if JSON fails.

    Both paths produce a flat {label: float_celsius} dict per sample.
    Fan speeds are read separately (read_fans), so they never mix with temperatures.
    """

    _TEMP_RE = re.compile(r'^(.+?):\s+\+?([+-]?\d+\.\d+)°C', re.MULTILINE)
    _INPUT_RE = re.compile(r'_input$')

    def __init__(self, csv_path: str):
        self.csv_path   = csv_path
        self.running    = False
        self._thread: threading.Thread | None = None
        self._lock      = threading.Lock()

        # Raw per-sensor value lists
        self._all: dict[str, list[float]] = {}

        # Quick-access list of CPU package temps for threshold checks
        self._pkg_temps: list[float] = []
        self._pkg_label = ""           # detected label for CPU package sensor

        # (CPU package temp, read_fans() result) per sample
        self._fan_samples: list[tuple[float, dict[str, tuple[int, int | None]]]] = []

        self._sample_count = 0
        self._last_cpu_sample_monotonic: float | None = None

    # ── JSON parsing ──────────────────────────────────────────────────────────

    def _parse_json(self) -> dict[str, float]:
        out = _run("sensors -j", timeout=10)
        if not out:
            return {}
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return {}

        flat: dict[str, float] = {}
        for chip, chip_data in data.items():
            if not isinstance(chip_data, dict):
                continue
            for sensor, sensor_data in chip_data.items():
                if not isinstance(sensor_data, dict):
                    continue
                for key, val in sensor_data.items():
                    if self._INPUT_RE.search(key) and "temp" in key:
                        try:
                            flat[f"{chip}/{sensor}"] = float(val)
                        except (TypeError, ValueError):
                            pass
        return flat

    # ── Text fallback parsing ─────────────────────────────────────────────────

    def _parse_text(self) -> dict[str, float]:
        out = _run("sensors 2>/dev/null", timeout=10)
        flat: dict[str, float] = {}
        for name, val in self._TEMP_RE.findall(out):
            flat[name.strip()] = float(val)
        return flat

    # ── Identify the CPU package sensor label ─────────────────────────────────

    def _find_pkg_label(self, sample: dict[str, float]) -> str:
        for label in sample:
            lo = label.lower()
            if "package id 0" in lo or "pkg" in lo:
                return label
        # Fallback: largest temp value usually is the package
        if sample:
            return max(sample, key=sample.get)
        return ""

    # ── Thread body ───────────────────────────────────────────────────────────

    def _sample(self) -> dict[str, float]:
        data = self._parse_json()
        if not data:
            data = self._parse_text()
        return data

    def _run_loop(self):
        csv_file   = open(self.csv_path, "w", newline="")
        csv_writer = None

        while self.running:
            ts   = datetime.datetime.now().isoformat(timespec="seconds")
            data = self._sample()

            if data:
                fans = read_fans()
                fan_row = {}
                for fan, (rpm, duty) in fans.items():
                    fan_row[f"{fan} RPM"] = rpm
                    if duty is not None:
                        fan_row[f"{fan} drive %"] = duty
                # First sample: set up CSV header and detect package sensor
                if csv_writer is None:
                    fields     = ["timestamp"] + sorted(data.keys()) + list(fan_row)
                    csv_writer = csv.DictWriter(csv_file, fieldnames=fields,
                                               extrasaction="ignore")
                    csv_writer.writeheader()
                    self._pkg_label = self._find_pkg_label(data)

                csv_writer.writerow({"timestamp": ts, **data, **fan_row})
                csv_file.flush()

                with self._lock:
                    self._sample_count += 1
                    for label, val in data.items():
                        self._all.setdefault(label, []).append(val)
                    if self._pkg_label and self._pkg_label in data:
                        self._pkg_temps.append(data[self._pkg_label])
                        self._last_cpu_sample_monotonic = time.monotonic()
                        if fans:
                            self._fan_samples.append((data[self._pkg_label], fans))

            time.sleep(SENSOR_POLL_S)

        csv_file.close()

    # ── Public interface ──────────────────────────────────────────────────────

    def start(self):
        self.running  = True
        self._thread  = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=SENSOR_POLL_S + 5)

    def sample_count(self) -> int:
        with self._lock:
            return self._sample_count

    def has_fresh_temperature(self, max_age_s: int = 15) -> bool:
        with self._lock:
            return (
                bool(self._pkg_temps)
                and self._last_cpu_sample_monotonic is not None
                and time.monotonic() - self._last_cpu_sample_monotonic <= max_age_s
            )

    def peak_cpu_temp(self) -> float:
        with self._lock:
            return max(self._pkg_temps) if self._pkg_temps else 0.0

    def avg_cpu_temp(self) -> float:
        with self._lock:
            if not self._pkg_temps:
                return 0.0
            return sum(self._pkg_temps) / len(self._pkg_temps)

    def time_above(self, threshold: float) -> int:
        """Estimated seconds the CPU package temp exceeded the threshold."""
        with self._lock:
            count = sum(1 for v in self._pkg_temps if v >= threshold)
        return count * SENSOR_POLL_S

    def fan_summary(self) -> list[dict]:
        """Speed range of every fan that turned, and its average near the CPU's peak (fans lag a brief spike)."""
        with self._lock:
            samples = list(self._fan_samples)
        if not samples:
            return []
        peak = max(temp for temp, _ in samples)
        hot = [fans for temp, fans in samples if temp >= peak - FAN_HOT_BAND_C]
        rows = []
        for fan in dict.fromkeys(name for _, fans in samples for name in fans):
            rpms = [fans[fan][0] for _, fans in samples if fan in fans]
            if max(rpms) <= 0:
                continue      # empty header
            hot_rpms = [fans[fan][0] for fans in hot if fan in fans]
            hot_duties = [fans[fan][1] for fans in hot if fan in fans and fans[fan][1] is not None]
            rows.append({"fan": fan, "min_rpm": min(rpms), "avg_rpm": round(sum(rpms) / len(rpms)),
                         "max_rpm": max(rpms), "cpu_peak_c": peak,
                         "rpm_near_cpu_peak": round(sum(hot_rpms) / len(hot_rpms)) if hot_rpms else None,
                         "drive_pct_near_cpu_peak": round(sum(hot_duties) / len(hot_duties)) if hot_duties else None})
        return rows

    def summary(self) -> dict[str, dict]:
        """Return {label: {min, avg, max, samples}} for every tracked sensor."""
        with self._lock:
            return {
                label: {
                    "min":     min(vals),
                    "avg":     sum(vals) / len(vals),
                    "max":     max(vals),
                    "samples": len(vals),
                }
                for label, vals in self._all.items()
                if vals
            }


# ── Kernel event watcher ───────────────────────────────────────────────────────

class KernelWatcher:
    """
    Background thread: polls journalctl for kernel warnings/errors.
    Separates CPU throttle events from hardware faults so the report
    can distinguish "ran hot" from "hardware problem".
    """

    # Throttle/thermal events
    _THROTTLE_PAT = re.compile(
        r'throttl|thermal|prochot|package power limit|cpu freq|power cap',
        re.IGNORECASE
    )
    # Hardware fault events
    _HW_ERROR_PAT = re.compile(
        r'hardware error|machine check|mce:|corrected error|uncorrectable|'
        r'edac |gpu hang|drm:.*error|amdgpu.*error|nvidia.*error|'
        r'i/o error|ata.*error|nvme.*error',
        re.IGNORECASE
    )

    _CPU_ROOT = "/sys/devices/system/cpu"

    def __init__(self, start_epoch: int):
        self._start_epoch   = start_epoch
        # Modern kernels no longer log each throttle event, so the kernel log
        # alone reads 0 on a CPU that is throttling hard. The per-CPU sysfs
        # counters are the reliable source; snapshot them at start.
        self._sysfs_base    = self._read_sysfs_throttle()
        self._seen          = set()          # deduplicate by message body
        self.throttle_events: list[str] = []
        self.hw_errors:       list[str] = []
        self.running        = False
        self._thread: threading.Thread | None = None
        self._lock          = threading.Lock()

    def _poll(self):
        out = _run(
            f"journalctl -k --since @{self._start_epoch} "
            f"-p 4 --no-pager --output=short-monotonic 2>/dev/null",
            timeout=15,
        )
        if not out:
            return

        for line in out.splitlines():
            sig = line[20:].strip() if len(line) > 20 else line
            if sig in self._seen:
                continue
            self._seen.add(sig)

            ts_label = datetime.datetime.now().strftime("%H:%M:%S")
            entry    = f"[{ts_label}] {sig}"

            with self._lock:
                if self._THROTTLE_PAT.search(line):
                    self.throttle_events.append(entry)
                    print(f"\n  ⚠️  THROTTLE EVENT: {sig[:100]}")
                elif self._HW_ERROR_PAT.search(line):
                    self.hw_errors.append(entry)
                    print(f"\n  🔴 HARDWARE ERROR: {sig[:100]}")

    def _run_loop(self):
        while self.running:
            self._poll()
            time.sleep(KERNEL_POLL_S)

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=KERNEL_POLL_S + 5)

    @classmethod
    def _read_sysfs_throttle(cls) -> tuple[int, int] | None:
        """Return (sum of per-core throttle counts, package count), or None."""
        root = cls._CPU_ROOT
        core_total, seen, pkg = 0, set(), None
        try:
            cpus = sorted(int(d[3:]) for d in os.listdir(root)
                          if d.startswith("cpu") and d[3:].isdigit())
        except OSError:
            return None
        found = False
        for c in cpus:
            base = f"{root}/cpu{c}"
            try:
                key = tuple(pathlib.Path(f"{base}/topology/{n}").read_text().strip()
                            for n in ("physical_package_id", "core_id"))
            except OSError:
                key = ("", str(c))
            try:
                with open(f"{base}/thermal_throttle/core_throttle_count") as f:
                    val = int(f.read().strip())
            except (OSError, ValueError):
                continue
            found = True
            if key not in seen:
                seen.add(key)
                core_total += val
            if pkg is None:
                try:
                    with open(f"{base}/thermal_throttle/package_throttle_count") as f:
                        pkg = int(f.read().strip())
                except (OSError, ValueError):
                    pkg = 0
        return (core_total, pkg or 0) if found else None

    def sysfs_throttle_delta(self) -> tuple[int, int] | None:
        """Core and package throttle events counted by the CPU since start."""
        now = self._read_sysfs_throttle()
        if now is None or self._sysfs_base is None:
            return None
        return (max(0, now[0] - self._sysfs_base[0]), max(0, now[1] - self._sysfs_base[1]))

    def throttle_count(self) -> int:
        with self._lock:
            n = len(self.throttle_events)
        delta = self.sysfs_throttle_delta()
        return n + (delta[0] + delta[1] if delta else 0)

    def hw_error_count(self) -> int:
        with self._lock:
            return len(self.hw_errors)


# ── Phase 1: memtester ─────────────────────────────────────────────────────────

def run_memtester(gb: int, passes: int, poller: SensorPoller) -> dict:
    """
    Run memtester for RAM validation. Streams output live so FAILURE lines
    are visible immediately. Returns result dict.
    """
    print(f"\n{'─'*60}")
    print(f"  PHASE 1 — RAM Validation")
    print(f"  memtester {gb}G × {passes} pass(es)")
    print(f"  Every test line ending with 'ok' is good.")
    print(f"  Any 'FAILURE' line = bad RAM or unstable XMP/EXPO.")
    print(f"{'─'*60}\n")

    result = {
        "ran": True, "passed": True,
        "failed_lines": [], "output_tail": [],
        "start_temp": poller.peak_cpu_temp(),
    }

    cmd    = ["memtester", f"{gb}G", str(passes)]
    lines: list[str] = []
    failed_detected   = False

    try:
        proc = _register(subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        ))

        def _reader():
            nonlocal failed_detected
            for raw in proc.stdout:
                line = _clean_memtester(raw)
                lines.append(line)
                # Print everything so operator can watch
                if any(k in line for k in
                       ["Loop", "Test", " ok", "FAILURE", "FAILED", "Done",
                        "memtester", "Memtester", "got"]):
                    print(f"  {line}")
                if "FAILURE" in line or "FAILED" in line:   # memtester prints "FAILURE: 0x... != 0x..."
                    failed_detected = True
                    result["failed_lines"].append(line)

        reader = threading.Thread(target=_reader, daemon=True)
        reader.start()

        # Stop the RAM test if thermals cross the cutoff or sensor data goes stale.
        while proc.poll() is None and not _interrupted:
            if not poller.has_fresh_temperature():
                result["thermal_cutoff"] = True
                result["thermal_cutoff_message"] = (
                    "Temperature readings became unavailable; memtester was stopped."
                )
                break
            peak = poller.peak_cpu_temp()
            if peak >= CPU_TEMP_FAIL:
                result["thermal_cutoff"] = True
                result["thermal_cutoff_message"] = (
                    f"CPU temperature reached {peak:.1f}°C (cutoff {CPU_TEMP_FAIL}°C); "
                    "memtester was stopped."
                )
                break
            time.sleep(2)

        if _interrupted or result.get("thermal_cutoff"):
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        else:
            reader.join(timeout=30)

    except Exception as exc:
        result["error"] = str(exc)
        result["ran"]   = False

    result["passed"]      = not failed_detected and not result.get("thermal_cutoff", False)
    result["output_tail"] = lines[-20:]
    return result


def _gpu_burn_dir() -> str | None:
    """Directory holding gpu-burn's compare.fatbin, if gpu-burn and an NVIDIA GPU are present."""
    burn = shutil.which("gpu-burn")
    if not burn or not shutil.which("nvidia-smi"):
        return None
    if "GPU" not in (_run("nvidia-smi -L 2>/dev/null", timeout=20) or ""):
        return None
    candidates = ["/usr/local/share/gpu-burn", os.path.dirname(os.path.realpath(burn))]
    home = os.path.expanduser("~" + (os.environ.get("SUDO_USER") or ""))
    candidates.append(os.path.join(home, "src", "gpu-burn"))
    return next((d for d in candidates if os.path.isfile(os.path.join(d, "compare.fatbin"))), None)


def _classify_gpu_burn(lines: list[str]) -> tuple[bool, list[str]]:
    """gpu-burn prints 'errors: 0' when healthy; only FAULTY or a nonzero count is a fault."""
    hard = re.compile(r"(FAULTY|device lost|Xid|NV_ERR|segmentation fault)", re.I)
    counts = [re.compile(r"errors?\s*[:=]?\s*(\d+)", re.I), re.compile(r"(\d+)\s+errors?\b", re.I)]
    bad = []
    for line in lines:
        if hard.search(line) or any((m := rx.search(line)) and int(m.group(1)) > 0 for rx in counts):
            bad.append(line.strip())
    return bool(bad), bad


_MT_NOISE = re.compile(r"(?:[\\|/-]{2,})|(?:(?:setting|testing)\s+\d+\s*)+")


def _clean_memtester(raw: str) -> str:
    """Drop memtester's backspace progress spinner so reports stay readable."""
    line = raw.replace("\b", "").rstrip()
    line = _MT_NOISE.sub(" ", line)
    return re.sub(r"\s{2,}", " ", line).rstrip()


# ── Phase 2: combined stress ───────────────────────────────────────────────────

def run_combined_stress(stress_s: int, poller: SensorPoller,
                        watcher: KernelWatcher) -> dict:
    """
    Launch stress-ng (CPU + VM), fio (storage), and optionally glmark2 (GPU)
    simultaneously. Monitor all three for the full stress_s duration.
    Kill everything cleanly when done or interrupted.
    """
    print(f"\n{'─'*60}")
    print(f"  PHASE 2 — Combined Stress Soak ({_fmt_s(stress_s)})")
    print(f"  Stressors: CPU (all methods) + RAM (vm workers) + Storage (fio)")

    # ── Display/GPU detection ────────────────────────────────────────────────
    # gpu-burn (CUDA) is the heavier, error-checking load and needs no display,
    # so it is preferred on NVIDIA cards. glmark2 is the fallback for others.
    burn_dir = _gpu_burn_dir() if GPU_LOAD in ("auto", "gpu-burn") else None
    if GPU_LOAD == "gpu-burn" and burn_dir is None:
        print("  [!] --gpu-load gpu-burn requested but gpu-burn, an NVIDIA GPU or compare.fatbin is missing.")
    display = os.environ.get("WAYLAND_DISPLAY") and "wayland" or \
              (os.environ.get("DISPLAY") and "x11") or None
    glmark2_bin = None
    if display and burn_dir is None and GPU_LOAD in ("auto", "glmark2"):
        prefs = (["glmark2-wayland", "glmark2-es2-wayland", "glmark2-es2", "glmark2"]
                 if display == "wayland"
                 else ["glmark2", "glmark2-es2"])
        glmark2_bin = next((b for b in prefs if _which(b)), None)

    if burn_dir is not None:
        print(f"  GPU:       gpu-burn CUDA stress + compute error check ({_fmt_s(stress_s)})")
    elif glmark2_bin:
        print(f"  GPU:       {glmark2_bin} --run-forever ({display.upper()})")
    else:
        print("  GPU:       skipped — no gpu-burn/NVIDIA, and no display or glmark2")
    print(f"{'─'*60}\n")

    result = {
        "stress_ng_ok": False,
        "fio_ok":       False,
        "gpu_fps":      [],        # list of (scene, fps) tuples
        "gpu_ok":       None,      # None = not tested
        "gpu_tool":     "gpu-burn" if burn_dir is not None else ("glmark2" if glmark2_bin else None),
        "stress_ng_log": "",
        "fio_iops":     "",
        "thermal_cutoff": False,
    }

    # A threshold cannot protect the machine if sensors produced no readings.
    if not poller.has_fresh_temperature():
        result["thermal_monitor_ok"] = False
        result["thermal_monitor_message"] = (
            "No recent CPU temperature sample is available; combined stress was not started."
        )
        print(f"  STOP: {result['thermal_monitor_message']}")
        return result
    result["thermal_monitor_ok"] = True
    result["thermal_monitor_message"] = "Temperature monitoring active."

    # tempfile creates a private (mode 0700) directory, preventing other local
    # users from pre-placing symlinks at the root-run fio target or log paths.
    fio_tmpdir = tempfile.mkdtemp(prefix="pnwc-stress-soak-", dir=FIO_DIR)
    result["fio_dir"] = FIO_DIR
    result["fio_fs"] = _fs_type(FIO_DIR)
    print(f"  fio target: {FIO_DIR} ({result['fio_fs']})")
    os.chmod(fio_tmpdir, 0o700)
    fio_testfile = os.path.join(fio_tmpdir, "fio-target.bin")
    log_dir = make_log_dir(fio_tmpdir)
    fio_log = os.path.join(log_dir, "fio.log")
    stress_ng_log = os.path.join(log_dir, "stress-ng.log")

    nproc = int(_run("nproc") or 4)

    # ── Launch stress-ng ─────────────────────────────────────────────────────
    # --cpu N --cpu-method all: cycles all stressor methods (widest instruction coverage)
    # --vm 2 --vm-bytes 60%:   two workers consuming 60% of RAM with bit-flip patterns
    # --metrics-brief:         print per-stressor metrics at end
    # --log-file:              redirect metrics to file (avoids polluting stdout)
    stress_cmd = [
        "stress-ng", "--cpu", str(nproc), "--cpu-method", "all",
        "--vm", "2", "--vm-bytes", f"{VM_BYTES_PCT}%", "--vm-method", "all",
        "--metrics-brief", "--log-file", stress_ng_log,
        "--timeout", str(stress_s),
    ]
    try:
        stress_proc = _register(subprocess.Popen(
            stress_cmd,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
    except Exception as exc:
        result["stress_ng_error"] = str(exc)
        stress_proc = None

    # ── Launch fio ───────────────────────────────────────────────────────────
    # --time_based --runtime N: run for exactly stress_s regardless of size
    # --rw=randrw:              mixed random read/write — most stressful for storage
    fio_cmd = [
        "fio", "--name=soak", "--ioengine=libaio", "--iodepth=32",
        "--rw=randrw", "--bs=4k", "--direct=1", f"--size={FIO_SIZE}",
        "--numjobs=2", f"--runtime={stress_s}", "--time_based",
        "--group_reporting", f"--output={fio_log}", f"--filename={fio_testfile}",
    ]
    try:
        fio_proc = _register(subprocess.Popen(
            fio_cmd,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
    except Exception as exc:
        result["fio_error"] = str(exc)
        fio_proc = None

    # ── Launch GPU stress (background) ───────────────────────────────────────
    gpu_proc   = None
    gpu_lines: list[str] = []
    gpu_thread = None

    if burn_dir is not None or glmark2_bin:
        result["gpu_ok"] = True   # assume pass until FPS drop / compute errors detected
        if burn_dir is not None:
            gpu_cmd, gpu_cwd = ["gpu-burn", str(stress_s)], burn_dir
        else:
            gpu_cmd, gpu_cwd = [glmark2_bin, "-s", "1920x1080", "--run-forever"], None
        try:
            gpu_proc = _register(subprocess.Popen(
                gpu_cmd, cwd=gpu_cwd,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            ))

            def _gpu_reader():
                for raw in gpu_proc.stdout:
                    gpu_lines.append(raw.rstrip())

            gpu_thread = threading.Thread(target=_gpu_reader, daemon=True)
            gpu_thread.start()
        except Exception as exc:
            result["gpu_error"] = str(exc)
            result["gpu_ok"]    = None
            gpu_proc = None

    # ── Progress loop ─────────────────────────────────────────────────────────
    start    = time.time()
    deadline = start + stress_s

    while time.time() < deadline and not _interrupted:
        elapsed = int(time.time() - start)
        pkg_t   = poller.peak_cpu_temp()
        if not poller.has_fresh_temperature():
            result["thermal_cutoff"] = True
            result["thermal_monitor_ok"] = False
            result["thermal_monitor_message"] = (
                "Temperature readings became unavailable; all stress workloads were stopped."
            )
            print(f"\n  STOP: {result['thermal_monitor_message']}")
            break
        if pkg_t >= CPU_TEMP_FAIL:
            result["thermal_cutoff"] = True
            result["thermal_monitor_message"] = (
                f"CPU temperature reached {pkg_t:.1f}°C (cutoff {CPU_TEMP_FAIL}°C); "
                "all stress workloads were stopped."
            )
            print(f"\n  STOP: {result['thermal_monitor_message']}")
            break
        throt   = watcher.throttle_count()
        hw_err  = watcher.hw_error_count()

        status = (f"CPU_peak={pkg_t:.0f}°C  "
                  f"throttle={throt}  hw_err={hw_err}  "
                  f"samples={poller.sample_count()}")
        _progress("stress", elapsed, stress_s)
        sys.stdout.write(f"  {status}  ")
        sys.stdout.flush()
        time.sleep(5)

    print()   # newline after progress bar

    # ── Graceful shutdown ─────────────────────────────────────────────────────
    active = list(filter(None, [stress_proc, fio_proc, gpu_proc]))

    # The CPU/storage tools have their own bounded runtime. At a normal
    # deadline, allow their final reporting/flush to finish before stopping any
    # process that remains. On thermal cutoff or interruption, stop promptly.
    if (time.time() >= deadline and not _interrupted
            and not result.get("thermal_cutoff")):
        grace_end = time.monotonic() + EXIT_GRACE_S      # shared, so two stuck tools do not wait twice
        for key, proc in (("stress_ng", stress_proc), ("fio", fio_proc),
                          ("gpu", gpu_proc if burn_dir is not None else None)):
            if proc is None:
                continue
            try:
                proc.wait(timeout=30 if key == "gpu" else max(0.1, grace_end - time.monotonic()))
            except subprocess.TimeoutExpired:
                if key != "gpu":
                    result[f"{key}_stuck"] = True
            except Exception:
                pass

    for proc in active:
        if proc.poll() is not None:
            continue
        try:
            proc.terminate()
        except Exception:
            pass

    for proc in active:
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
        except Exception:
            pass
    for proc in active:
        try:
            proc.wait(timeout=3)
        except Exception:
            pass

    # ── Collect results ───────────────────────────────────────────────────────
    # Both workloads are configured with a bounded runtime. A clean result
    # requires each process to exit normally; a launch alone is not success.
    result["stress_ng_ok"] = (
        stress_proc is not None and stress_proc.returncode == 0
    )
    result["stress_ng_returncode"] = (
        stress_proc.returncode if stress_proc is not None else None
    )
    result["fio_ok"] = fio_proc is not None and fio_proc.returncode == 0
    result["fio_returncode"] = (
        fio_proc.returncode if fio_proc is not None else None
    )
    try:
        with open(fio_log, "r", encoding="utf-8", errors="replace") as stream:
            fio_out = stream.read()
    except OSError:
        fio_out = ""
    result["fio_iops"] = "\n".join(
        l.strip() for l in fio_out.splitlines()
        if "IOPS=" in l or "bw=" in l or "err=" in l
    )
    # A stopped fio exits 128 with or without a drive error; only its log tells them apart ("err= 0" is clean).
    result["fio_failed"] = bool(re.search(r"\bio_u error\b|\berr=\s*[1-9]", fio_out))

    try:
        with open(stress_ng_log, "r", encoding="utf-8", errors="replace") as stream:
            stress_out = stream.read()
    except OSError:
        stress_out = ""
    result["stress_ng_log"] = stress_out[:3000]
    result["stress_ng_failed"] = bool(re.search(r"\bfail:|\bfailed: [1-9]", stress_out))

    # ── Parse GPU results ────────────────────────────────────────────────────
    if gpu_thread is not None:
        gpu_thread.join(timeout=5)      # the last lines, such as "FAULTY", may still be in the pipe
    if gpu_proc is not None and burn_dir is not None:
        faulty, bad = _classify_gpu_burn(gpu_lines)
        result["gpu_ok"] = not faulty
        result["gpu_fault_lines"] = bad[:12]
        result["gpu_burn_tail"] = [ln for ln in gpu_lines if ln.strip()][-15:]
        # gpu-burn prints a "proc'd" line per finished batch. Without one it never
        # got past its setup, so the absence of errors proves nothing.
        if not faulty and not any("proc'd" in ln for ln in gpu_lines):
            result["gpu_ok"] = None
            result["gpu_unmeasured"] = ("gpu-burn produced no output" if not gpu_lines else
                                        "gpu-burn finished no work before it was stopped; not judged")
    elif gpu_proc is not None and gpu_lines:
        fps_re = re.compile(r'^\[(.+?)\].+?FPS:\s+(\d+)', re.MULTILINE)
        scores = [(m.group(1), int(m.group(2))) for m in
                  fps_re.finditer("\n".join(gpu_lines))]
        result["gpu_fps"] = scores
        if len(scores) >= 6:
            first_avg = sum(s[1] for s in scores[:3]) / 3
            last_avg  = sum(s[1] for s in scores[-3:]) / 3
            drop_pct  = (first_avg - last_avg) / first_avg * 100
            if drop_pct > GPU_FPS_DEGRADE_PCT:
                result["gpu_ok"] = False
                result["gpu_degrade_pct"] = drop_pct
            else:
                result["gpu_degrade_pct"] = drop_pct
        else:
            # Too few scenes to compare: not evidence of a stable GPU.
            result["gpu_ok"] = None
            result["gpu_unmeasured"] = (f"glmark2 reported only {len(scores)} scene score(s); "
                                        "GPU load not confirmed (no display access?)")
    elif gpu_proc is not None:
        result["gpu_ok"] = None
        result["gpu_unmeasured"] = "glmark2 produced no output; GPU load not confirmed (no display access?)"

    # Remove the private directory only after every workload has been stopped
    # and its output has been collected.
    shutil.rmtree(fio_tmpdir, ignore_errors=True)
    if log_dir != fio_tmpdir:
        shutil.rmtree(log_dir, ignore_errors=True)

    return result


# ── Phase 3: cooldown ─────────────────────────────────────────────────────────

def run_cooldown(cooldown_s: int, poller: SensorPoller):
    """Watch temps recover after stress. Useful for diagnosing thermal paste."""
    print(f"\n{'─'*60}")
    print(f"  PHASE 3 — Cooldown Monitoring ({_fmt_s(cooldown_s)})")
    print(f"  Watching for thermal recovery...")
    print(f"{'─'*60}\n")

    start = time.time()
    while time.time() - start < cooldown_s and not _interrupted:
        elapsed = int(time.time() - start)
        _progress("cooldown", elapsed, cooldown_s)
        sys.stdout.write(f"  CPU_peak={poller.peak_cpu_temp():.0f}°C  ")
        sys.stdout.flush()
        time.sleep(5)
    print()


# ── Report ─────────────────────────────────────────────────────────────────────

def write_report(
    mode_cfg:    dict,
    client_name: str,
    start_dt:    datetime.datetime,
    end_dt:      datetime.datetime,
    sysinfo:     str,
    poller:      SensorPoller,
    watcher:     KernelWatcher,
    mt_result:   dict,
    stress_result: dict,
    csv_path:    str,
    interrupted: bool,
) -> str:

    # ── Verdict ───────────────────────────────────────────────────────────────
    # (check_name, passed, detail); None = INFO, "REVIEW" = not a failure, but a technician must look
    checks: list[tuple[str, bool | str | None, str]] = []

    # RAM
    ram_pass = mt_result.get("passed", True) and mt_result.get("ran", True)
    ram_detail = (
        "No FAILURE lines detected"
        if ram_pass else
        f"{len(mt_result.get('failed_lines', []))} FAILURE line(s) — bad stick or unstable XMP"
    )
    checks.append(("RAM (memtester)", ram_pass, ram_detail))

    # Peak CPU temp
    peak_t   = poller.peak_cpu_temp()
    temp_pass = peak_t < CPU_TEMP_FAIL
    temp_detail = (
        f"Peak {peak_t:.1f}°C (limit {CPU_TEMP_FAIL}°C)"
        if temp_pass else
        f"Peak {peak_t:.1f}°C reached the {CPU_TEMP_FAIL}°C limit — check cooler and BIOS power limits"
    )
    checks.append(("CPU Temperature", temp_pass, temp_detail))
    checks.append((
        "Thermal monitor",
        None if stress_result.get("thermal_cutoff") else bool(stress_result.get("thermal_monitor_ok", True)),
        stress_result.get("thermal_monitor_message", "No combined-stress thermal status recorded."),
    ))

    # CPU temp warning (non-fatal)
    if peak_t >= CPU_TEMP_WARN and peak_t < CPU_TEMP_FAIL:
        warn_s = poller.time_above(CPU_TEMP_WARN)
        checks.append((
            f"CPU Temp Warning (>{CPU_TEMP_WARN}°C)",
            True,     # doesn't fail the verdict by itself
            f"Spent ~{_fmt_s(warn_s)} above {CPU_TEMP_WARN}°C — monitor cooling"
        ))

    # Fan speed (recorded for the technician, never judged)
    fan_stats = poller.fan_summary()
    fan_details = []
    for f in fan_stats:
        at_peak = "no reading" if f["rpm_near_cpu_peak"] is None else f"{f['rpm_near_cpu_peak']} RPM"
        if f["drive_pct_near_cpu_peak"] is not None:
            at_peak += f" ({f['drive_pct_near_cpu_peak']}% drive)"
        fan_details.append(f"{f['fan']}: {at_peak} near the CPU's {f['cpu_peak_c']:.0f}°C peak, "
                           f"range {f['min_rpm']}-{f['max_rpm']} RPM")
    checks.append(("Fan Speed", None, "; ".join(fan_details) or "No fan speed reported by this motherboard"))

    # Throttle events
    throt     = watcher.throttle_count()
    throt_pass = throt < THROTTLE_FAIL
    delta = watcher.sysfs_throttle_delta()
    src = (f"{delta[0]} core + {delta[1]} package from CPU counters, "
           f"{len(watcher.throttle_events)} from kernel log" if delta else "kernel log only")
    checks.append((
        "CPU Throttle Events",
        throt_pass,
        f"{throt} event(s) detected ({src}; threshold: {THROTTLE_FAIL})"
    ))

    # Hardware errors
    hw_err     = watcher.hw_error_count()
    hw_err_pass = hw_err < HW_ERROR_FAIL
    checks.append((
        "Hardware Errors",
        hw_err_pass,
        f"{hw_err} error(s) detected" if hw_err else "None detected"
    ))

    # Workload processes must complete successfully, not merely launch.
    # A workload stopped by the soak's own thermal cutoff did not fail on its
    # own; the cutoff is already reported by the CPU Temperature check.
    cutoff = bool(stress_result.get("thermal_cutoff"))
    # One still open after the full load and the grace period was stuck, usually on a slow drive;
    # that is not evidence of a computation error, but its own final result is missing.
    for label, key in (("stress-ng Stability", "stress_ng"), ("fio Storage Workload", "fio")):
        ok = stress_result.get(f"{key}_ok") is True
        rc = stress_result.get(f"{key}_returncode")
        # stress-ng also exits 0 when the cutoff stops it, so exit 0 alone does not mean a full run.
        if ok and not cutoff and not stress_result.get(f"{key}_stuck"):
            checks.append((label, True, "Completed full duration (exit 0)"))
        elif cutoff and stress_result.get(f"{key}_failed"):
            checks.append((label, False, f"Reported a failure before the thermal cutoff stopped it (exit {rc})"))
        elif cutoff:
            checks.append((label, None, f"Stopped early by the thermal cutoff (exit {rc}); not judged"))
        elif stress_result.get(f"{key}_stuck") and not stress_result.get(f"{key}_failed"):
            checks.append((label, "REVIEW",
                           f"Still running {EXIT_GRACE_S}s after the full load ended, so its final result is "
                           "missing; check for a slow or failing drive, then rerun"))
        else:
            checks.append((label, False, f"Did not complete successfully (exit {rc})"))

    # GPU
    if stress_result.get("gpu_unmeasured"):
        checks.append(("GPU Load", None, stress_result["gpu_unmeasured"]))
    elif stress_result.get("gpu_ok") is not None and stress_result.get("gpu_tool") == "gpu-burn":
        ok = bool(stress_result["gpu_ok"])
        if cutoff and not stress_result.get("gpu_fault_lines"):
            checks.append(("GPU Stability (gpu-burn)", None,
                           "Stopped early by the thermal cutoff; no compute errors up to then, not judged"))
        else:
            checks.append(("GPU Stability (gpu-burn)", ok,
                           "No compute errors under full-system load" if ok
                           else "gpu-burn reported FAULTY results or compute errors under load"))
    elif stress_result.get("gpu_ok") is not None:
        gpu_pass    = bool(stress_result["gpu_ok"])
        drop        = stress_result.get("gpu_degrade_pct", 0)
        gpu_detail  = (
            f"FPS degraded {drop:.1f}% (threshold: {GPU_FPS_DEGRADE_PCT}%) — GPU throttling"
            if not gpu_pass else
            f"FPS stable (max drop: {drop:.1f}%)"
        )
        if cutoff and gpu_pass:
            gpu_pass, gpu_detail = None, "Stopped early by the thermal cutoff; not judged"
        checks.append(("GPU Stability (glmark2)", gpu_pass, gpu_detail))

    results = [c[1] for c in checks]
    verdict = "FAIL" if False in results else ("REVIEW" if "REVIEW" in results else "PASS")
    verdict_str = {"PASS": "✅ PASS", "FAIL": "❌ FAIL", "REVIEW": "⚠️ REVIEW"}[verdict]
    if interrupted:
        verdict_str = "⚠️ INCOMPLETE (interrupted)"
    _last_result.clear()
    _last_result["verdict"] = "INCOMPLETE" if interrupted else verdict
    _last_result["checks"] = [
        {"name": name, "status": STATUS[passed][0], "detail": detail}
        for name, passed, detail in checks
    ]

    # ── Build report string ───────────────────────────────────────────────────
    cb          = "```"
    ts_str      = start_dt.strftime("%Y-%m-%d %H:%M:%S")
    elapsed_str = _fmt_s(int((end_dt - start_dt).total_seconds()))
    client_str  = f"**Prepared For:** {client_name}\n" if client_name else ""

    # Verdict table
    verdict_rows = ""
    for name, passed, detail in checks:
        verdict_rows += f"| {STATUS[passed][1]} | {name} | {detail} |\n"

    # Temperature summary table
    sensor_rows = ""
    for label, stats in sorted(poller.summary().items()):
        warn = " ⚠️" if stats["max"] >= CPU_TEMP_WARN else ""
        fail = " 🔴" if stats["max"] >= CPU_TEMP_FAIL else ""
        sensor_rows += (
            f"| {label} | {stats['min']:.1f} | "
            f"{stats['avg']:.1f} | {stats['max']:.1f}{warn}{fail} | "
            f"{stats['samples']} |\n"
        )
    if not sensor_rows:
        sensor_rows = "| — | no sensor data collected | — | — | — |\n"

    fan_rows = "".join(
        f"| {f['fan']} | {f['min_rpm']} | {f['avg_rpm']} | {f['max_rpm']} | "
        f"{'-' if f['rpm_near_cpu_peak'] is None else f['rpm_near_cpu_peak']} | "
        f"{'-' if f['drive_pct_near_cpu_peak'] is None else str(f['drive_pct_near_cpu_peak']) + '%'} |\n"
        for f in fan_stats
    ) or "| - | no fan speed reported | - | - | - | - |\n"

    # Throttle events
    throttle_block = (
        "\n".join(watcher.throttle_events) if watcher.throttle_events
        else "None detected."
    )
    hw_error_block = (
        "\n".join(watcher.hw_errors) if watcher.hw_errors
        else "None detected."
    )

    # memtester output
    mt_output = "\n".join(mt_result.get("output_tail", ["No output captured."]))
    mt_failed  = "\n".join(mt_result.get("failed_lines", ["None"]))

    # GPU FPS table
    gpu_section = ""
    if stress_result.get("gpu_fps"):
        fps_rows = ""
        scores   = stress_result["gpu_fps"]
        for i, (scene, fps) in enumerate(scores):
            note = ""
            if i >= len(scores) - 3:
                # Compare to first 3
                first3_avg = sum(s[1] for s in scores[:3]) / min(3, len(scores))
                drop       = (first3_avg - fps) / first3_avg * 100
                if drop > GPU_FPS_DEGRADE_PCT:
                    note = f" ⚠️ {drop:.0f}% drop"
            fps_rows += f"| {i+1} | {scene} | {fps} |{note}\n"
        drop_pct = stress_result.get("gpu_degrade_pct", 0)
        gpu_section = f"""
## 6. GPU Stress (glmark2 --run-forever)

**FPS degradation from first→last 3 scenes:** {drop_pct:.1f}%
*(>{GPU_FPS_DEGRADE_PCT}% sustained drop indicates GPU thermal throttling)*

| # | Scene | FPS |
| :--- | :--- | :--- |
{fps_rows}"""
    elif stress_result.get("gpu_tool") == "gpu-burn":
        tail = "\n".join(stress_result.get("gpu_burn_tail") or ["No output captured."])
        faults = "\n".join(stress_result.get("gpu_fault_lines") or ["None"])
        gpu_section = (f"\n## 6. GPU Stress (gpu-burn CUDA)\n\n### Fault lines\n```text\n{faults}\n```\n\n"
                       f"### Last lines of output\n```text\n{tail}\n```\n")
    elif stress_result.get("gpu_ok") is None:
        gpu_section = ("\n## 6. GPU Stress\n\n"
                       + (stress_result.get("gpu_unmeasured") or "Skipped — no GPU load tool available.") + "\n")

    # stress-ng metrics
    stress_log_block = (
        stress_result.get("stress_ng_log", "").strip()
        or "No metrics file found (stress-ng may not have been installed)."
    )

    # fio results
    fio_block = (
        stress_result.get("fio_iops", "").strip()
        or "No fio output captured."
    )

    report = f"""# Hardware Stress & Reliability Soak Report
**Date:** {ts_str}
**Mode:** {mode_cfg['label']}
**Elapsed:** {elapsed_str}
{client_str}
---

## Overall Verdict: {verdict_str}

| Result | Check | Detail |
| :--- | :--- | :--- |
{verdict_rows}
> **Interpreting FAIL:** A single ❌ is enough to flag the machine as unreliable.
> Always investigate the failing check before returning hardware to a client.
> **REVIEW** (⚠️) means nothing failed, but a check could not be confirmed.

---

## 1. System Under Test
{cb}text
{sysinfo}
{cb}

---

## 2. Continuous Temperature Log

*{poller.sample_count()} samples at {SENSOR_POLL_S}s intervals.
Full CSV: `{csv_path}`*

| Sensor | Min °C | Avg °C | Max °C | Samples |
| :--- | ---: | ---: | ---: | ---: |
{sensor_rows}
> Thresholds: ⚠️ >{CPU_TEMP_WARN}°C (warning)  🔴 >{CPU_TEMP_FAIL}°C (FAIL)

### Fan Speed

| Fan | Min RPM | Avg RPM | Max RPM | RPM near CPU peak | Drive near CPU peak |
| :--- | ---: | ---: | ---: | ---: | ---: |
{fan_rows}
> Drive is the level the motherboard asked for. Both peak columns are averages
> while the CPU was within {FAN_HOT_BAND_C}°C of its peak. Well below 100% there means the fan curve held the
> fan back; close to 100% means that fan had little more airflow to give.
> Headers that never reported a turning fan are left out.

---

## 3. Kernel Events

### Throttle Events ({watcher.throttle_count()})
{cb}text
{throttle_block}
{cb}

### Hardware Errors ({watcher.hw_error_count()})
{cb}text
{hw_error_block}
{cb}

---

## 4. RAM Validation (memtester {mode_cfg['mt_gb']}G × {mode_cfg['mt_passes']} pass)

**Result:** {'✅ PASSED — no bit errors detected' if mt_result.get('passed') else '❌ FAILED — bit errors detected'}

### FAILURE lines (if any)
{cb}text
{mt_failed}
{cb}

### Last 20 lines of output
{cb}text
{mt_output}
{cb}

---

## 5. Combined Stress — stress-ng + fio ({_fmt_s(mode_cfg['stress_s'])})

### stress-ng Metrics
{cb}text
{stress_log_block}
{cb}

### fio Storage IOPS During Stress
{cb}text
{fio_block}
{cb}
{gpu_section}
---
*Generated by PNWC stress_soak.py v1.4*
"""

    ts_file  = start_dt.strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(REPORT_DIR, f"Soak_Report_{ts_file}.md")
    with open(filename, "w") as fh:
        fh.write(report)

    return filename


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="PNWC Hardware Stress & Reliability Soak Tester v1.4"
    )
    parser.add_argument(
        "--mode", choices=list(MODES.keys()), default="standard",
        help="Soak duration preset (default: standard = 4 hours)",
    )
    parser.add_argument(
        "--client", default="", metavar="NAME",
        help="Client name to embed in the report header",
    )
    parser.add_argument(
        "--skip-gpu", action="store_true",
        help="Skip GPU stress (same as --gpu-load none)",
    )
    parser.add_argument(
        "--gpu-load", choices=["auto", "gpu-burn", "glmark2", "none"], default="auto",
        help="GPU workload during the combined soak. auto = gpu-burn on NVIDIA when installed "
             "(CUDA + compute error check, no display needed), else glmark2",
    )
    parser.add_argument(
        "--fio-dir", default="", metavar="DIR",
        help="Directory for the fio storage-load file. Default: /var/tmp, or /tmp "
             "when it is disk-backed. A tmpfs target would load RAM, not storage.",
    )
    parser.add_argument(
        "--non-interactive", action="store_true",
        help="Never prompt (for bench_run.py and unattended runs)",
    )
    parser.add_argument(
        "--json-out", default="", metavar="PATH",
        help="Path for the machine-readable result file",
    )
    args = parser.parse_args()

    global FIO_DIR
    FIO_DIR = os.path.abspath(args.fio_dir) if args.fio_dir else default_fio_dir()
    if not os.path.isdir(FIO_DIR):
        print(f"❌  --fio-dir {FIO_DIR} is not a directory.")
        sys.exit(EXIT_CODES["ERROR"])
    if _fs_type(FIO_DIR) in ("tmpfs", "ramfs"):
        print(f"⚠️   {FIO_DIR} is RAM-backed (tmpfs): the fio stage will load memory, not a disk.")
        print("     Pass --fio-dir with a directory on the drive you want exercised.")

    if os.geteuid() != 0:
        print("❌  Must be run with sudo (memtester requires root).")
        sys.exit(1)

    mode_cfg = MODES[args.mode]

    print("=" * 60)
    print(f"  PNWC Stress & Reliability Soak Tester v1.4")
    print(f"  Mode    : {mode_cfg['label']}")
    print(f"  memtest : {mode_cfg['mt_gb']}G × {mode_cfg['mt_passes']} pass(es)")
    print(f"  Stress  : {_fmt_s(mode_cfg['stress_s'])} combined load")
    print(f"  Cooldown: {_fmt_s(mode_cfg['cooldown_s'])}")
    print("=" * 60)

    # Pre-flight
    missing = preflight()
    if missing:
        print(f"\n❌  Missing required tools: {', '.join(missing)}")
        print("    Install with:")
        print(f"    sudo pacman -S --needed {' '.join(missing)}")
        sys.exit(1)

    global GPU_LOAD
    GPU_LOAD = "none" if args.skip_gpu else args.gpu_load
    if GPU_LOAD == "none":
        os.environ.pop("DISPLAY", None)
        os.environ.pop("WAYLAND_DISPLAY", None)

    # Gather system info
    sysinfo = _run("inxi -Fzx -c0 2>/dev/null", timeout=30) or "(inxi unavailable)"

    # Set up monitoring output files
    ts_str   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = os.path.join(REPORT_DIR, f"soak_temps_{ts_str}.csv")

    start_dt    = datetime.datetime.now()
    start_epoch = int(start_dt.timestamp())

    # Start background monitors
    poller  = SensorPoller(csv_path)
    watcher = KernelWatcher(start_epoch)
    poller.start()
    watcher.start()

    print(f"\n  Sensor log   → {csv_path}")
    print(f"  Start time   : {start_dt.strftime('%Y-%m-%d %H:%M:%S')}")

    mt_result     = {"ran": False, "passed": True, "failed_lines": [], "output_tail": []}
    stress_result = {}

    try:
        # Wait briefly for a usable CPU sensor sample. Continuing without one
        # would make the runtime cutoff ineffective.
        sample_deadline = time.monotonic() + 2 * SENSOR_POLL_S
        while not poller.has_fresh_temperature() and time.monotonic() < sample_deadline:
            time.sleep(1)

        if not poller.has_fresh_temperature():
            mt_result = {
                "ran": False, "passed": False, "failed_lines": [],
                "output_tail": [], "error": "No recent CPU temperature sample is available.",
            }
            stress_result = {
                "thermal_monitor_ok": False,
                "thermal_monitor_message": "No recent CPU temperature sample; tests were not started.",
            }
        else:
            # Phase 1 — RAM validation
            mt_result = run_memtester(mode_cfg["mt_gb"], mode_cfg["mt_passes"], poller)

            if _interrupted:
                raise KeyboardInterrupt

            if mt_result.get("thermal_cutoff"):
                stress_result = {
                    "thermal_monitor_ok": poller.has_fresh_temperature(),
                    "thermal_cutoff": True,
                    "thermal_monitor_message": mt_result["thermal_cutoff_message"],
                }
            else:
                # Phase 2 — Combined stress
                stress_result = run_combined_stress(mode_cfg["stress_s"], poller, watcher)

                if _interrupted:
                    raise KeyboardInterrupt

                if not stress_result.get("thermal_cutoff"):
                    # Phase 3 — Cooldown
                    run_cooldown(mode_cfg["cooldown_s"], poller)

    except KeyboardInterrupt:
        pass
    finally:
        _kill_all()
        poller.stop()
        watcher.stop()

    end_dt = datetime.datetime.now()
    print(f"\n\n  Soak complete — elapsed {_fmt_s(int((end_dt - start_dt).total_seconds()))}")
    print("  Compiling report...")

    client = args.client
    if not client and not args.non_interactive and sys.stdin.isatty():
        client = input("Client name (Enter to skip): ").strip()

    report_path = write_report(
        mode_cfg=mode_cfg,
        client_name=client,
        start_dt=start_dt,
        end_dt=end_dt,
        sysinfo=sysinfo,
        poller=poller,
        watcher=watcher,
        mt_result=mt_result,
        stress_result=stress_result,
        csv_path=csv_path,
        interrupted=_interrupted,
    )

    verdict = _last_result.get("verdict", "ERROR")
    json_path = args.json_out or os.path.splitext(report_path)[0] + ".json"
    write_result_json(
        json_path, "stress_soak.py v1.4", verdict, _last_result.get("checks", []), client=client,
        metrics={"mode": args.mode, "fio_dir": FIO_DIR, "fio_fs": stress_result.get("fio_fs"),
                 "elapsed_s": int((end_dt - start_dt).total_seconds()),
                 "memtester": {k: mt_result.get(k) for k in ("ran", "passed")},
                 "fans": poller.fan_summary()},
        artifacts={"report": report_path, "telemetry_csv": csv_path},
    )
    print(f"\n✅  Report → {report_path}")
    print(f"    Temps  → {csv_path}")
    print(f"    Result → {json_path}  ({verdict})")
    sys.exit(EXIT_CODES.get(verdict, 3))


if __name__ == "__main__":
    main()
