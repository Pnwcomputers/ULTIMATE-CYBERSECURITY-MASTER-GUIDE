#!/usr/bin/env python3
"""
bench_live.py — live system stats and progress bars for the PNWC bench scripts.

Used by bench_run.py and bench_menu.py to print a status block while a test
runs, and by bench_monitor.py for the full-screen monitor window.

  LiveStats   samples CPU, RAM, GPU and drive activity without root
              (CPU package power needs root: Intel RAPL is root-readable only)
  estimate_s  estimates a test's runtime from the command that runs it
  bar         text progress bar
  PhaseTracker  picks the current phase out of a tester's output lines

Standard library only. Every reading is optional: a missing sensor shows "?".
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_power as bp  # noqa: E402

CPU_ROOT = "/sys/devices/system/cpu"
HWMON = "/sys/class/hwmon"
RAPL = "/sys/class/powercap/intel-rapl:0/energy_uj"
RAPL_MAX = "/sys/class/powercap/intel-rapl:0/max_energy_range_uj"


def _read(path: str) -> str | None:
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def _int(path: str) -> int | None:
    v = _read(path)
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def fmt_s(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02d}m" if h else (f"{m}m{s:02d}s" if m else f"{s}s")


def bar(fraction: float, width: int = 24) -> str:
    fraction = min(1.0, max(0.0, fraction))
    full = int(fraction * width)
    part = ("", "▏", "▎", "▍", "▌", "▋", "▊", "▉")[int((fraction * width - full) * 8)] if full < width else ""
    return "█" * full + part + "·" * (width - full - len(part))


# ── Stats ──────────────────────────────────────────────────────────────────────

class CpuPower:
    """CPU package watts, averaged between calls to read(). None without root or without RAPL."""

    def __init__(self):
        self._prev = (time.monotonic(), _int(RAPL))

    def read(self) -> float | None:
        now, energy = time.monotonic(), _int(RAPL)
        t0, e0 = self._prev
        self._prev = (now, energy)
        if energy is None or e0 is None or now <= t0:
            return None
        used = energy - e0
        if used < 0:                # the counter wraps, about every 20 minutes at 200 W
            used += _int(RAPL_MAX) or 0
        return used / 1e6 / (now - t0) if used >= 0 else None


class LiveStats:
    """Point-in-time system readings; rates are measured between calls to sample()."""

    def __init__(self, power=None):
        self.power = power       # a running bench_power.PowerRecorder, or None
        self._cpu_prev = self._cpu_times()
        self._disk_prev = (time.monotonic(), self._disk_sectors())
        self._cpu_power = CpuPower()
        self._thr_base = self._throttle_total()
        self._hwmon = self._find_hwmon()
        self.has_nvidia = bool(shutil.which("nvidia-smi"))
        self._amd = self._find_amdgpu()
        self.peak: dict[str, float] = {}

    # discovery
    @staticmethod
    def _find_hwmon() -> dict[str, str]:
        found = {}
        try:
            for entry in sorted(os.listdir(HWMON)):
                name = _read(os.path.join(HWMON, entry, "name")) or ""
                found.setdefault(name, os.path.join(HWMON, entry))
        except OSError:
            pass
        return found

    @staticmethod
    def _find_amdgpu() -> str | None:
        base = "/sys/class/drm"
        try:
            for card in sorted(os.listdir(base)):
                dev = os.path.join(base, card, "device")
                if re.fullmatch(r"card\d+", card) and _read(os.path.join(dev, "vendor")) == "0x1002" \
                        and os.path.exists(os.path.join(dev, "gpu_busy_percent")):
                    return dev
        except OSError:
            pass
        return None

    # raw counters
    @staticmethod
    def _cpu_times() -> tuple[int, int]:
        line = (_read("/proc/stat") or "cpu 0 0 0 0").splitlines()[0].split()[1:]
        vals = [int(x) for x in line]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return idle, sum(vals)

    @staticmethod
    def _disk_sectors() -> dict[str, tuple[int, int]]:
        out = {}
        for ln in (_read("/proc/diskstats") or "").splitlines():
            p = ln.split()
            if len(p) > 9 and re.fullmatch(r"(sd[a-z]+|nvme\d+n\d+|vd[a-z]+|mmcblk\d+)", p[2]):
                out[p[2]] = (int(p[5]), int(p[9]))
        return out

    @staticmethod
    def _throttle_total() -> int:
        total = 0
        try:
            cpus = [d for d in os.listdir(CPU_ROOT) if re.fullmatch(r"cpu\d+", d)]
        except OSError:
            return 0
        for c in cpus:
            total += _int(f"{CPU_ROOT}/{c}/thermal_throttle/core_throttle_count") or 0
        return total

    # readings
    def cpu(self) -> dict:
        idle, total = self._cpu_times()
        pi, pt = self._cpu_prev
        self._cpu_prev = (idle, total)
        util = 100.0 * (1 - (idle - pi) / (total - pt)) if total > pt else 0.0
        freqs = []
        try:
            for d in os.listdir(CPU_ROOT):
                if re.fullmatch(r"cpu\d+", d):
                    f = _int(f"{CPU_ROOT}/{d}/cpufreq/scaling_cur_freq")
                    if f:
                        freqs.append(f / 1000)
        except OSError:
            pass
        temp, cores = None, []
        hw = self._hwmon.get("coretemp") or self._hwmon.get("k10temp") or self._hwmon.get("zenpower")
        if hw:
            for i in range(1, 260):
                v = _int(f"{hw}/temp{i}_input")
                if v is None:
                    continue
                label = _read(f"{hw}/temp{i}_label") or f"temp{i}"
                if label.startswith(("Package", "Tctl", "Tdie")) and temp is None:
                    temp = v / 1000
                elif label.startswith("Core"):
                    cores.append((label, v / 1000))
            if temp is None and cores:
                temp = max(c[1] for c in cores)
        watts = self._cpu_power.read()
        load1 = (_read("/proc/loadavg") or "0").split()[0]
        return {"util": util, "mhz_avg": sum(freqs) / len(freqs) if freqs else None,
                "mhz_max": max(freqs) if freqs else None, "temp": temp, "cores": cores, "watts": watts,
                "throttle": self._throttle_total() - self._thr_base, "load1": load1}

    @staticmethod
    def ram() -> dict:
        info = {}
        for ln in (_read("/proc/meminfo") or "").splitlines():
            k, _, v = ln.partition(":")
            if v.strip():
                info[k] = int(v.split()[0])
        total = info.get("MemTotal", 0) / 1048576
        avail = info.get("MemAvailable", 0) / 1048576
        swap = (info.get("SwapTotal", 0) - info.get("SwapFree", 0)) / 1048576
        return {"used": total - avail, "total": total, "swap_used": swap}

    def gpu(self) -> dict | None:
        if self.has_nvidia:
            try:
                out = subprocess.run(
                    ["nvidia-smi", "--query-gpu=name,temperature.gpu,utilization.gpu,clocks.sm,clocks.mem,"
                     "power.draw,power.limit,memory.used,memory.total,fan.speed,pstate",
                     "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=8).stdout
            except (OSError, subprocess.TimeoutExpired):
                out = ""
            line = out.splitlines()[0] if out.strip() else ""
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 11:
                def num(x):
                    try:
                        return float(x)
                    except ValueError:
                        return None
                return {"name": p[0], "temp": num(p[1]), "util": num(p[2]), "mhz": num(p[3]), "mem_mhz": num(p[4]),
                        "watts": num(p[5]), "watt_limit": num(p[6]), "vram_used": (num(p[7]) or 0) / 1024,
                        "vram_total": (num(p[8]) or 0) / 1024, "fan": num(p[9]), "pstate": p[10]}
        if self._amd:
            dev = self._amd
            hw = next((os.path.join(dev, "hwmon", h) for h in os.listdir(os.path.join(dev, "hwmon"))), None) \
                if os.path.isdir(os.path.join(dev, "hwmon")) else None
            temp = _int(f"{hw}/temp1_input") if hw else None
            power = (_int(f"{hw}/power1_average") or _int(f"{hw}/power1_input")) if hw else None
            used, total = _int(f"{dev}/mem_info_vram_used"), _int(f"{dev}/mem_info_vram_total")
            return {"name": "AMD GPU", "temp": temp / 1000 if temp else None, "util": _int(f"{dev}/gpu_busy_percent"),
                    "mhz": None, "mem_mhz": None, "watts": power / 1e6 if power else None, "watt_limit": None,
                    "vram_used": (used or 0) / 2**30, "vram_total": (total or 0) / 2**30, "fan": None, "pstate": ""}
        return None

    def disks(self) -> dict[str, tuple[float, float]]:
        now, cur = time.monotonic(), self._disk_sectors()
        t0, prev = self._disk_prev
        self._disk_prev = (now, cur)
        dt = max(now - t0, 1e-6)
        rates = {}
        for dev, (r, w) in cur.items():
            if dev in prev:
                rates[dev] = ((r - prev[dev][0]) * 512 / dt / 1e6, (w - prev[dev][1]) * 512 / dt / 1e6)
        return rates

    def sample(self) -> dict:
        snap = {"cpu": self.cpu(), "ram": self.ram(), "gpu": self.gpu(), "disks": self.disks(),
                "power": self.power.latest() if self.power else None, "t": time.time()}
        for key, val in (("cpu_temp", snap["cpu"]["temp"]), ("cpu_util", snap["cpu"]["util"]),
                         ("cpu_watts", snap["cpu"]["watts"]), ("ram_used", snap["ram"]["used"]),
                         ("gpu_temp", (snap["gpu"] or {}).get("temp")), ("gpu_watts", (snap["gpu"] or {}).get("watts")),
                         ("gpu_util", (snap["gpu"] or {}).get("util"))):
            if val is not None:
                self.peak[key] = max(self.peak.get(key, val), val)
        snap["peak"] = dict(self.peak)
        return snap


def _f(v, fmt: str, unit: str = "") -> str:
    return "?" if v is None else f"{v:{fmt}}{unit}"


def stats_lines(s: dict) -> list[str]:
    c, r, g = s["cpu"], s["ram"], s["gpu"]
    cpu = (f"CPU  {_f(c['temp'], '.0f', '°C'):>5} {_f(c['util'], '3.0f', '%')}  "
           f"{_f((c['mhz_avg'] or 0) / 1000 if c['mhz_avg'] else None, '.2f', ' GHz')} avg / "
           f"{_f((c['mhz_max'] or 0) / 1000 if c['mhz_max'] else None, '.2f', ' GHz')} max")
    if c["watts"] is not None:
        cpu += f"  {c['watts']:.0f} W"
    if c["throttle"]:
        cpu += f"  throttled x{c['throttle']}"
    lines = [cpu, f"RAM  {r['used']:.1f} / {r['total']:.1f} GiB ({100 * r['used'] / max(r['total'], 0.1):.0f}%)"
                  + (f"  swap {r['swap_used']:.1f} GiB" if r["swap_used"] >= 0.1 else "")]
    if g:
        gl = (f"GPU  {_f(g['temp'], '.0f', '°C'):>5} {_f(g['util'], '3.0f', '%')}  {_f(g['mhz'], '.0f', ' MHz')}  "
              f"{_f(g['watts'], '.0f', ' W')}  VRAM {g['vram_used']:.1f} / {g['vram_total']:.1f} GiB")
        if g.get("fan") is not None:
            gl += f"  fan {g['fan']:.0f}%"
        lines.append(gl)
    if s.get("power"):
        lines.append(bp.live_line(s["power"]))
    busy = sorted(((d, rw) for d, rw in s["disks"].items() if rw[0] + rw[1] >= 0.5), key=lambda x: -(x[1][0] + x[1][1]))
    if busy:
        lines.append("DISK " + "  ".join(f"{d} r {rw[0]:.0f} / w {rw[1]:.0f} MB/s" for d, rw in busy[:3]))
    return lines


# ── Progress ───────────────────────────────────────────────────────────────────

_PHASE_RE = re.compile(r"^\s*(?:\|\s*)?\[(?!OK\]|!\]|REPORT\]|\d+/\d+\]\s*$)([^\]]{1,48})\]\s*(.{0,70})")
_PHASE_ALT = re.compile(r"^\s*(PHASE \d+\s*[—-].{0,60}|STAGE: .{0,40})")


_MAIN_RE = re.compile(r"^\[(?!OK\]|!\]|i\]|\+\])([^\]]{1,80})\]\s*(.*)")     # testers start real headers in column 0
_TRAILING = re.compile(r"\s*\((?:start )?\d[^)]*\)\s*$|\.\.\.\s*$")          # "(9m 00s)", "(start 27C, ...)", "..."


class PhaseTracker:
    """
    Follows the phase headers a tester prints. ``phase`` is the latest header-like line, for display.
    ``main`` is the test phase proper, without tool chatter such as '[texture] ...', for grouping results.
    """

    def __init__(self):
        self.phase = ""
        self.main = ""
        self._outer = ""

    def _feed_main(self, line: str) -> None:
        m = _PHASE_ALT.match(line)
        if m:
            self.main = _TRAILING.sub("", m.group(1).strip())
            self._outer = self.main if line[:1].strip() else ""      # the fan test nests a whole tester in each PHASE
            return
        m = _MAIN_RE.match(line)
        if not m:
            return
        title, rest = m.group(1).strip(), m.group(2)
        if title == "REPORT":
            name = "Writing the report"
        elif re.fullmatch(r"\d+(/\d+)?", title):
            name = _TRAILING.sub("", rest) or title
        else:
            name = title
        self.main = (f"{self._outer} > {name}" if self._outer else name)[:90]

    def feed(self, line: str) -> None:
        self._feed_main(line)
        m = _PHASE_RE.match(line)
        if m:
            self.phase = f"[{m.group(1)}] {m.group(2)}".strip()[:72]
            return
        m = _PHASE_ALT.match(line)
        if m:
            self.phase = m.group(1).strip()[:72]


def _arg(cmd: list[str], flag: str, default=None):
    if flag in cmd:
        i = cmd.index(flag)
        if i + 1 < len(cmd):
            return cmd[i + 1]
    return default


def estimate_s(stage: str, cmd: list[str] | None) -> int:
    """Rough runtime of a test from the command that runs it (for progress bars only)."""
    cmd = cmd or []
    script = next((os.path.basename(c) for c in cmd if c.endswith(".py")), "")
    try:
        if stage in ("inventory", "storage"):
            return 10
        if script == "intel_cpu_tester.py":
            prof = {"quick": (15, 20, 120, 90, 45, 20), "standard": (45, 30, 600, 300, 180, 60),
                    "extended": (60, 60, 1800, 900, 600, 120)}[_arg(cmd, "--profile", "standard")]
            idle, single, mixed, matrix, cluster, cool = prof
            return idle + single + mixed + matrix + 2 * cluster + cool + int(_arg(cmd, "--mprime", 0)) + 30
        if script in ("cpu_deep_tester.py", "ram_deep_tester.py"):
            # Imported here: only these two need it, and they load the whole test engine.
            import importlib
            import deep_common
            mod = importlib.import_module(script[:-3])
            return deep_common.estimate(mod.durations(), _arg(cmd, "--tests", "").split(","), _arg(cmd, "--level", "standard"))
        if script == "standalone_ram_tester.py":
            size = _arg(cmd, "--size", "auto")
            passes = int(_arg(cmd, "--passes", 1))
            if size == "auto":
                r = LiveStats.ram()
                mib = max(256, (r["total"] - r["used"]) * 1024 - max(1536, r["total"] * 1024 * 0.12))
                jobs = max(1, min(4, os.cpu_count() or 1, int(mib // 2048)))
            else:
                m = re.match(r"(\d+)\s*([MG])", size.upper())
                mib = int(m.group(1)) * (1024 if m.group(2) == "G" else 1) if m else 2048
                jobs = int(_arg(cmd, "--jobs", 1))
            per_job_gib = mib / jobs / 1024
            slow = 1.0 if jobs == 1 else 1.35       # parallel jobs share memory bandwidth
            return int(per_job_gib * passes * 130 * slow) + int(_arg(cmd, "--vm-stress", 0)) + 30
        if script == "nvidia_gpu_tester.py" or script == "amd_gpu_tester.py":
            total = 20
            if "--skip-memtest" not in cmd:
                total += int(_arg(cmd, "--memtest-duration", 360))
            if "--skip-vkmark" not in cmd:
                total += min(int(_arg(cmd, "--vkmark-timeout", 600)), 105)
            if "--skip-glmark2" not in cmd:
                g = int(_arg(cmd, "--glmark2-timeout", 600))
                total += g if "--glmark2-run-forever" in cmd else min(g, 300)
            if "--gpu-burn" in cmd:
                total += int(_arg(cmd, "--gpu-burn-duration", 300)) + 15
                if script == "nvidia_gpu_tester.py" and "--skip-power-swing" not in cmd:
                    total += 110
            return total
        if script == "standalone_gpu_tester.py":
            total = 45
            if "--no-memtest" not in cmd:
                total += int(_arg(cmd, "--memtest-timeout", 360))
            if "--no-vkmark" not in cmd:
                total += min(int(_arg(cmd, "--vkmark-timeout", 300)), 150)
            if "--no-glmark2" not in cmd:
                total += min(int(_arg(cmd, "--glmark2-timeout", 600)), 300)
            return total
        if script == "gpu_fan_test.py":
            run = int(_arg(cmd, "--duration", 600))
            return 2 * (run + min(run, 300) + 35) + 120
        if script == "stress_soak.py":
            mode = {"quick": (2, 1, 540, 180), "short": (4, 2, 2700, 300), "standard": (8, 3, 10800, 900),
                    "extended": (16, 5, 25200, 1800), "overnight": (16, 10, 82800, 3600)}[_arg(cmd, "--mode", "standard")]
            gb, passes, stress, cool = mode
            return int(gb * passes * 130) + stress + cool + 30
    except (ValueError, KeyError, IndexError):
        pass
    return 600


class Progress:
    """Tracks one test and the whole run, for the status block and live.json."""

    def __init__(self, label: str, est_s: int, index: int = 1, count: int = 1,
                 done_s: float = 0, remaining_after_s: float = 0):
        self.label, self.est = label, max(1, est_s)
        self.index, self.count = index, count
        self.done_s, self.after_s = done_s, remaining_after_s
        self.t0 = time.time()
        self.phases = PhaseTracker()

    def lines(self) -> list[str]:
        el = time.time() - self.t0
        frac = min(el / self.est, 0.99)
        over = el - self.est
        timing = f"{fmt_s(el)} of ~{fmt_s(self.est)}" + (f" (running {fmt_s(over)} over estimate)" if over > 30 else "")
        out = [f"TEST {bar(frac)} {frac * 100:3.0f}%  {self.label}: {timing}"]
        if self.phases.phase:
            out.append(f"     phase: {self.phases.phase}")
        if self.count > 1:
            total = self.done_s + self.est + self.after_s
            done = self.done_s + min(el, self.est)
            left = max(self.est - el, 0) + self.after_s
            out.append(f"ALL  {bar(done / total)} {100 * done / total:3.0f}%  test {self.index} of {self.count}, "
                       f"~{fmt_s(left)} left")
        return out

    def as_dict(self) -> dict:
        return {"label": self.label, "est_s": self.est, "started": self.t0, "index": self.index,
                "count": self.count, "done_s": self.done_s, "after_s": self.after_s, "phase": self.phases.phase}


def write_live(session: str, items: list[dict], cpu_watts: float | None = None) -> None:
    """
    Publish current progress for bench_monitor.py (atomic replace). CPU power goes with it, because the
    tests run as root and can read it, while the monitor window runs as the desktop user and cannot.
    """
    if not session:
        return
    path = os.path.join(session, "live.json")
    try:
        with open(path + ".tmp", "w") as fh:
            json.dump({"updated": time.time(), "tests": items, "cpu_watts": cpu_watts}, fh)
        os.replace(path + ".tmp", path)
        os.chmod(path, 0o644)
    except OSError:
        pass


def clear_live(session: str) -> None:
    try:
        os.remove(os.path.join(session, "live.json"))
    except OSError:
        pass


def status_block(progress: list[Progress], stats: dict) -> str:
    rule = "─" * 78
    lines = [rule]
    for p in progress:
        lines += p.lines()
    lines += stats_lines(stats)
    lines.append(rule)
    return "\n".join("  " + ln for ln in lines) + "\n"


if __name__ == "__main__":
    ls = LiveStats()
    time.sleep(1)
    print("\n".join(stats_lines(ls.sample())))
