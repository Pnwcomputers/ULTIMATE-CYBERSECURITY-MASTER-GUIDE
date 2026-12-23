#!/usr/bin/env python3
"""
bench_power.py — ElmorLabs PMD2 power meter support for the PNWC bench v1.1
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Reads voltage, current and power on every PSU cable that passes through an
ElmorLabs PMD2 connected to this PC by USB.

  python3 bench_power.py                 # live readings, Ctrl+C for a summary
  python3 bench_power.py --seconds 30    # stop by itself after 30 s
  python3 bench_power.py --csv power.csv # also log one row per second

bench_menu.py and bench_run.py use PowerRecorder to log power during each
test, and bench_monitor.py uses it for the live view. With no PMD2 plugged in
they carry on without it. During a test it also splits the figures by test phase,
and when a tool or the kernel reports an error it keeps the readings from the
seconds just before, to help tell a power problem from a bad part.

The port is opened with a lock held for each request, so the monitor window
and a running test can read the meter at the same time. Only read commands are
ever sent; calibration and settings on the meter are never touched.

Access: the PMD2 is a USB serial port (/dev/ttyACM*). A normal user needs the
"uucp" group on Arch/Manjaro ("dialout" on Debian/Ubuntu); root does not.

Protocol: ElmorLabs sample code, https://github.com/ElmorLabs/PMD2-Python
Standard library only (no pyserial).
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import collections
import csv
import errno
import fcntl
import glob
import os
import re
import select
import struct
import sys
import termios
import threading
import time
import tty

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402

USB_ID = ("0483", "5740")               # generic STM32 serial ID, shared with other gadgets...
USB_PRODUCT = "STM32 Virtual ComPort"   # ...so match the product name as well before sending anything
VENDOR_ELMOR, PRODUCT_PMD2, PRODUCT_PMD2X = 0xEE, 0x15, 0x17
CMD_VENDOR, CMD_SENSORS = b"\x01", b"\x04"

REPLY_TIMEOUT_S = 0.1
LOCK_TIMEOUT_S = 0.5
RETRY_OPEN_S = 5.0
LOG_HZ = 50        # polling flat out drops replies; 50/s was reliable on the bench
SNAPSHOT_S = 10    # readings kept from before a reported error
RING_S = 40        # how far back an error noticed late can still be looked up
KERNEL_POLL_S = 5
MAX_EVENTS = 20    # error snapshots kept per test
MAX_PHASES = 60
MIN_PHASE_S = 1.0  # shorter phases are left out of the reports
IDLE_A = 0.05      # an input that never passes this current is reported as not in use
LIVE_V = 0.5       # nor is one that never reaches this share of its nominal voltage (sensor noise, nothing connected)
RAIL_TOLERANCE = 0.05   # ATX design guide: +/-5 % on the main rails

# (key, label, group, nominal volts), in the order the PMD2 sends them
RAILS = [
    ("atx12v", "24-pin 12V", "board", 12.0), ("atx5v", "24-pin 5V", "board", 5.0),
    ("atx5vsb", "24-pin 5VSB", "board", 5.0), ("atx3v3", "24-pin 3.3V", "board", 3.3),
    ("hpwr", "GPU 12V high-power", "gpu", 12.0),
    ("eps1", "CPU EPS1", "cpu", 12.0), ("eps2", "CPU EPS2", "cpu", 12.0),
    ("pcie1", "GPU PCIe 1", "gpu", 12.0), ("pcie2", "GPU PCIe 2", "gpu", 12.0), ("pcie3", "GPU PCIe 3", "gpu", 12.0),
]
GROUPS = ("cpu", "gpu", "board")
GROUP_LABELS = {"cpu": "CPU cables", "gpu": "GPU cables", "board": "24-pin", "total": "Total"}
FRAME = struct.Struct("<Hh" + "hii" * len(RAILS) + "4H" + f"{len(RAILS)}B")


class MeterError(Exception):
    """The meter is missing, busy, not readable, or answered with something unexpected."""


def find_ports() -> list[str]:
    """Serial ports whose USB identity matches a PMD2 (nothing is sent to them)."""
    found = []
    for tty_dir in sorted(glob.glob("/sys/class/tty/ttyACM*")):
        usb = os.path.join(os.path.realpath(os.path.join(tty_dir, "device")), "..")

        def attr(name, base=usb):
            try:
                with open(os.path.join(base, name)) as fh:
                    return fh.read().strip()
            except OSError:
                return ""
        if (attr("idVendor"), attr("idProduct")) == USB_ID and attr("product") == USB_PRODUCT:
            found.append("/dev/" + os.path.basename(tty_dir))
    return found


def parse_frame(buf: bytes) -> dict:
    """Decode one sensor reply into {rail: (volts, amps, watts)} plus group and total watts."""
    if len(buf) != FRAME.size:
        raise MeterError(f"short reply ({len(buf)} of {FRAME.size} bytes)")
    raw = FRAME.unpack(buf)
    rails = {key: tuple(v / 1000 for v in raw[2 + 3 * i:5 + 3 * i]) for i, (key, *_rest) in enumerate(RAILS)}
    if any(not -1.0 <= v <= 20.0 for v, _a, _w in rails.values()):
        raise MeterError("implausible voltage in reply")
    watts = {g: sum(rails[k][2] for k, _l, grp, _n in RAILS if grp == g) for g in GROUPS}
    watts["total"] = sum(watts.values())
    return {"rails": rails, "watts": watts}


class PMD2:
    """One open PMD2. Several processes may hold it open; each request is locked."""

    def __init__(self, port: str):
        self.port = port
        try:
            self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
        except PermissionError as exc:
            raise MeterError(f"no permission to open {port}: add your user to its group "
                             "(uucp or dialout), then log out and in") from exc
        except OSError as exc:
            raise MeterError(f"cannot open {port}: {exc.strerror}") from exc
        try:
            self._setup()
            self.firmware = self._identify()
        except (OSError, termios.error) as exc:
            self.close()
            raise MeterError(f"{port}: {exc}") from exc
        except MeterError:
            self.close()
            raise

    def _setup(self) -> None:
        tty.setraw(self.fd, termios.TCSANOW)
        attrs = termios.tcgetattr(self.fd)
        attrs[2] |= termios.CLOCAL | termios.CREAD
        attrs[2] &= ~termios.HUPCL      # closing one reader must not reset the line for another
        attrs[4] = attrs[5] = termios.B115200
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)

    def _identify(self) -> int:
        for _attempt in range(3):       # the greeting sent on open can land in the first reply
            reply = self._request(CMD_VENDOR, 3)
            if len(reply) == 3 and reply[0] == VENDOR_ELMOR:
                if reply[1] == PRODUCT_PMD2:
                    return reply[2]
                if reply[1] == PRODUCT_PMD2X:
                    raise MeterError("this is a PMD2X, which this script does not support yet")
            time.sleep(0.1)
        raise MeterError(f"{self.port} did not identify itself as a PMD2")

    def _request(self, command: bytes, size: int) -> bytes:
        deadline = time.monotonic() + LOCK_TIMEOUT_S
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise MeterError("the meter is busy with another program") from None
                time.sleep(0.002)
        try:
            termios.tcflush(self.fd, termios.TCIFLUSH)
            os.write(self.fd, command)
            buf, deadline = b"", time.monotonic() + REPLY_TIMEOUT_S
            while len(buf) < size:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([self.fd], [], [], left)[0]:
                    break
                chunk = os.read(self.fd, size - len(buf))
                if not chunk:
                    raise OSError(errno.ENODEV, "the meter was unplugged")
                buf += chunk
            return buf
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def read(self) -> dict:
        """One reading. MeterError: try again. OSError: the device is gone."""
        try:
            return parse_frame(self._request(CMD_SENSORS, FRAME.size))
        except termios.error as exc:
            raise OSError(*exc.args) from exc

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


def open_meter(port: str = "") -> PMD2:
    ports = [port] if port else find_ports()
    if not ports:
        raise MeterError("no PMD2 found on USB")
    error: MeterError | None = None
    for p in ports:
        try:
            return PMD2(p)
        except MeterError as exc:
            error = exc
    raise error


# ── Statistics ─────────────────────────────────────────────────────────────────

def _carries_load(rail: dict, nominal: float) -> bool:
    """True if an input was powered and passed current; noise on an empty connector does not count."""
    return rail["a_max"] >= IDLE_A and (rail["v_max"] or 0.0) >= nominal * LIVE_V


class _Totals:
    """Running figures for a set of readings."""

    def __init__(self):
        self.n = 0
        self.rails = {k: {"v_min": None, "v_max": None, "v_sum": 0.0, "a_sum": 0.0, "a_max": 0.0,
                          "w_sum": 0.0, "w_max": 0.0} for k, *_rest in RAILS}
        self.watts = {g: {"sum": 0.0, "max": 0.0} for g in (*GROUPS, "total")}

    def add(self, reading: dict) -> None:
        self.n += 1
        for key, (v, a, w) in reading["rails"].items():
            r = self.rails[key]
            r["v_min"] = v if r["v_min"] is None else min(r["v_min"], v)
            r["v_max"] = v if r["v_max"] is None else max(r["v_max"], v)
            r["v_sum"] += v
            r["a_sum"] += a
            r["w_sum"] += w
            r["a_max"], r["w_max"] = max(r["a_max"], a), max(r["w_max"], w)
        for g, w in reading["watts"].items():
            self.watts[g]["sum"] += w
            self.watts[g]["max"] = max(self.watts[g]["max"], w)

    def summary(self, in_use: set[str] | None = None) -> dict:
        """in_use: inputs known to carry load, so one that has lost its current is still judged."""
        n = max(self.n, 1)
        rails = {}
        for key, label, _group, nominal in RAILS:
            r = self.rails[key]
            used = self.n > 0 and (key in in_use if in_use is not None else _carries_load(r, nominal))
            low, high = nominal * (1 - RAIL_TOLERANCE), nominal * (1 + RAIL_TOLERANCE)
            rails[key] = {"label": label, "in_use": used, "v_min": r["v_min"], "v_max": r["v_max"],
                          "v_avg": round(r["v_sum"] / n, 3), "a_avg": round(r["a_sum"] / n, 3),
                          "a_max": r["a_max"], "w_avg": round(r["w_sum"] / n, 2), "w_max": round(r["w_max"], 2),
                          "in_spec": (low <= r["v_min"] and r["v_max"] <= high) if used else None}
        return {"samples": self.n, "rails": rails,
                "watts": {g: {"avg": round(t["sum"] / n, 1), "max": round(t["max"], 1)}
                          for g, t in self.watts.items()}}


KERNEL_RE = re.compile("|".join(f"(?:{p})" for p in (
    *bc.HW_FAULT_PATTERNS, *bc.INSTABILITY_PATTERNS, r"NVRM: Xid", r"amdgpu.*(ring .* timeout|GPU reset)")), re.IGNORECASE)
KERNEL_IGNORE_RE = re.compile("|".join(bc.THROTTLE_PATTERNS), re.IGNORECASE)


def kernel_errors(since: float) -> list[tuple[float, str]]:
    """(time, message) of kernel hardware or crash messages after ``since``; empty if the journal is unreadable."""
    rc, out = bc.run_capture(["journalctl", "-k", "--no-pager", "-o", "short-unix", "--since", f"@{int(since)}"], timeout=15)
    found = []
    for line in out.splitlines() if rc == 0 else []:
        stamp, _, rest = line.partition(" ")
        try:
            when = float(stamp)
        except ValueError:
            continue
        if when > since and KERNEL_RE.search(rest) and not KERNEL_IGNORE_RE.search(rest):
            found.append((when, rest.partition("kernel: ")[2] or rest))
    return found


CSV_FIELDS = ["time", "phase", "samples", *[f"{g}_w_{s}" for g in ("total", *GROUPS) for s in ("avg", "max")],
              *[f"{k}_{s}" for k, *_rest in RAILS for s in ("v_min", "a_avg", "w_avg")]]


class PowerRecorder:
    """Polls the meter in the background; keeps run totals and, optionally, a per-second CSV."""

    def __init__(self, hz: float = LOG_HZ, csv_path: str = "", port: str = "", phase_of=None, watch_kernel: bool = False):
        self._phase_of = phase_of or (lambda: "")
        self._phases: dict[str, list] = {}          # name -> [_Totals, seconds]
        self._ring = collections.deque(maxlen=int(RING_S * hz))     # (wall clock, phase, reading)
        self._events: list[dict] = []
        self._watch_kernel, self._kernel_seen = watch_kernel, time.time()
        self._watcher: threading.Thread | None = None
        self.hz, self.csv_path, self.port = hz, csv_path, port
        self.error = ""
        self.dropped = 0
        self._meter: PMD2 | None = None
        self._run = _Totals()
        self._last: tuple[float, dict] | None = None     # (monotonic time, summary of the last second)
        self._covered = 0.0
        self._started = time.monotonic()
        self._stop, self._lock = threading.Event(), threading.Lock()
        self._thread: threading.Thread | None = None
        self._csv_fh = self._csv = None

    def start(self) -> bool:
        """Open the meter and begin. False (with .error set) when there is no usable meter."""
        try:
            self._meter = open_meter(self.port)
        except MeterError as exc:
            self.error = str(exc)
            return False
        if self.csv_path:
            try:
                self._csv_fh = open(self.csv_path, "w", newline="")
                self._csv = csv.DictWriter(self._csv_fh, CSV_FIELDS)
                self._csv.writeheader()
            except OSError as exc:
                self.error = f"power log not written: {exc}"
                self._csv = None
        self._started = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        if self._watch_kernel:
            self._watcher = threading.Thread(target=self._watch, daemon=True)
            self._watcher.start()
        return True

    # Errors
    def _poll_kernel(self) -> None:
        for when, text in kernel_errors(self._kernel_seen):
            self._kernel_seen = max(self._kernel_seen, when)
            self.mark(text, "kernel", when)

    def _watch(self) -> None:
        while not self._stop.wait(KERNEL_POLL_S):
            self._poll_kernel()
            if self._csv is not None:
                try:
                    os.fsync(self._csv_fh.fileno())     # so the log survives a sudden power-off
                except (OSError, ValueError):
                    pass

    def feed_line(self, line: str, source: str = "") -> None:
        """Take a snapshot if this line of test output reports a real error."""
        if bc.ERROR_LINE_RE.search(line):
            self.mark(line.strip(), source or "test")

    def mark(self, text: str, source: str, when: float | None = None) -> None:
        """Keep the readings from just before an error. A burst from one source counts as one event."""
        when = when or time.time()
        with self._lock:
            for ev in reversed(self._events):
                if ev["source"] == source and abs(when - ev["last"]) <= SNAPSHOT_S:
                    ev["last"], ev["count"] = max(ev["last"], when), ev["count"] + 1
                    return
            if len(self._events) >= MAX_EVENTS:
                return
            window = [(t, phase, r) for t, phase, r in self._ring if when - SNAPSHOT_S <= t <= when]
            totals = _Totals()
            for _t, _phase, reading in window:
                totals.add(reading)
            self._events.append({"when": when, "last": when, "count": 1, "source": source, "text": text[:200],
                                 "phase": window[-1][1] if window else self._phase_of(), "totals": totals})

    def _event_summaries(self) -> list[dict]:
        out = []
        in_use = {k for k, _label, _group, nominal in RAILS if _carries_load(self._run.rails[k], nominal)}
        for ev in sorted(self._events, key=lambda e: e["when"]):
            out.append({"time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev["when"])), "source": ev["source"],
                        "text": ev["text"], "count": ev["count"], "phase": ev["phase"], **ev["totals"].summary(in_use)})
        return out

    def _phase_summaries(self) -> list[dict]:
        return [{"name": name or "Starting", "seconds": round(secs), **totals.summary()}
                for name, (totals, secs) in self._phases.items() if secs >= MIN_PHASE_S]

    def _loop(self) -> None:
        second, sec_start = _Totals(), time.monotonic()
        prev: float | None = None
        while not self._stop.is_set():
            tick = time.monotonic()
            if self._meter is None:
                prev = None
                if self._stop.wait(RETRY_OPEN_S):
                    break
                try:
                    self._meter = open_meter(self.port)
                    self.error = ""
                except MeterError as exc:
                    self.error = str(exc)
                continue
            try:
                reading = self._meter.read()
                now = time.monotonic()
                step = 0.0 if prev is None else min(now - prev, 0.5)     # a long gap counts as uncovered time
                phase = self._phase_of()
                with self._lock:
                    self._run.add(reading)
                    self._covered += step
                    self._ring.append((time.time(), phase, reading))
                    if phase not in self._phases and len(self._phases) >= MAX_PHASES:
                        phase = "Other phases"
                    entry = self._phases.setdefault(phase, [_Totals(), 0.0])
                    entry[0].add(reading)
                    entry[1] += step
                prev = now
                second.add(reading)
            except MeterError:
                self.dropped += 1
            except OSError as exc:
                self.error = f"lost the power meter: {exc.strerror or exc}"
                self._meter.close()
                self._meter = None
            if time.monotonic() - sec_start >= 1.0:
                self._flush(second)
                second, sec_start = _Totals(), time.monotonic()
            self._stop.wait(max(0.0, 1 / self.hz - (time.monotonic() - tick)))
        self._flush(second)

    def _flush(self, second: _Totals) -> None:
        if not second.n:
            return
        s = second.summary()
        with self._lock:
            self._last = (time.monotonic(), s)
        if self._csv is None:
            return
        row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "phase": self._phase_of(), "samples": s["samples"]}
        for g, w in s["watts"].items():
            row[f"{g}_w_avg"], row[f"{g}_w_max"] = w["avg"], w["max"]
        for k, r in s["rails"].items():
            row[f"{k}_v_min"], row[f"{k}_a_avg"], row[f"{k}_w_avg"] = r["v_min"], r["a_avg"], r["w_avg"]
        try:
            self._csv.writerow(row)
            self._csv_fh.flush()
        except OSError as exc:              # e.g. disk full: keep measuring without the log
            self.error, self._csv = f"power log stopped: {exc}", None

    def latest(self) -> dict | None:
        """Average of the last full second plus peaks so far, or None if nothing recent."""
        with self._lock:
            if self._last is None or time.monotonic() - self._last[0] > 4:
                return None
            return {**self._last[1], "peak": {g: t["max"] for g, t in self._run.watts.items()}}

    def stop(self) -> dict | None:
        """Stop and return the run summary (None if nothing was read)."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        if self._watcher is not None:
            self._watcher.join(timeout=16)
            self._poll_kernel()
        elapsed = time.monotonic() - self._started
        if self._meter is not None:
            self._meter.close()
            self._meter = None
        if self._csv_fh is not None:
            self._csv_fh.close()
        if not self._run.n:
            return None
        return {"meter": "ElmorLabs PMD2", **self._run.summary(), "seconds": round(elapsed),
                "dropped": self.dropped, "coverage_pct": round(min(100.0, 100 * self._covered / max(elapsed, 0.1))),
                "csv": os.path.basename(self.csv_path) if self._csv_fh is not None else "", "note": self.error,
                "phases": self._phase_summaries(), "errors": self._event_summaries()}


def start_recorder(session: str, name: str, phase_of=None) -> PowerRecorder | None:
    """Recorder for a test run, or None when there is no usable meter (the reason is printed if one is plugged in)."""
    rec = PowerRecorder(csv_path=os.path.join(session, f"power_{name}.csv"), phase_of=phase_of, watch_kernel=True)
    if rec.start():
        print("    Power meter: logging PSU power (PMD2)", flush=True)
        return rec
    if find_ports():
        print(f"    [!] Power meter not used: {rec.error}", flush=True)
    return None


# ── Text output ────────────────────────────────────────────────────────────────

def live_line(p: dict) -> str:
    w = p["watts"]
    return (f"PSU  {w['total']['avg']:.0f} W total  (CPU cables {w['cpu']['avg']:.0f}  GPU cables {w['gpu']['avg']:.0f}  "
            f"24-pin {w['board']['avg']:.0f})  peak {p['peak']['total']:.0f} W")


def low_rails(p: dict) -> list[str]:
    return [f"{r['label']} {r['v_min']:.2f}-{r['v_max']:.2f} V" for r in p["rails"].values() if r["in_spec"] is False]


def _logs(stages: dict, titles: dict | None) -> list[tuple[str, dict]]:
    """(test names, power summary) per log: tests run together share a log, so they share an entry."""
    logs: dict[tuple, list] = {}
    for key, st in stages.items():
        p = (st or {}).get("power")
        if p:
            logs.setdefault((p.get("csv") or key, st.get("started")), [[], p])[0].append((titles or {}).get(key, key))
    return [(" + ".join(names), p) for names, p in logs.values()]


def _cells(p: dict) -> list[str]:
    """Watts (average / peak) and lowest voltages, matching FIGURES_HEAD."""
    w = p["watts"]
    cells = [f"{w[g]['avg']:.0f} / {w[g]['max']:.0f}" for g in ("total", "cpu", "gpu", "board")]
    rails = p["rails"]

    def lowest(*keys):
        volts = [rails[k]["v_min"] for k in keys if rails[k]["in_use"]]
        return f"{min(volts):.2f}" if volts else "-"
    return cells + [lowest("atx12v"), lowest("atx5v"), lowest("atx3v3"), lowest("eps1", "eps2"),
                    lowest("hpwr", "pcie1", "pcie2", "pcie3")]


def report_rows(stages: dict, titles: dict | None = None) -> list[list[str]]:
    return [[name, *_cells(p)] for name, p in _logs(stages, titles)]


def error_reading(ev: dict) -> str:
    """What the meter says about the seconds before an error, without claiming more than it can show."""
    if not ev["samples"]:
        return "No meter readings from just before this error."
    if low_rails(ev):
        return f"Voltage out of range: {', '.join(low_rails(ev))}. Check the PSU and its cables first."
    return "Voltages were in range at the meter. This does not rule out dips too short for it to catch."


FIGURES_HEAD = ["Total W", "CPU cables W", "GPU cables W", "24-pin W",
                "Min 12V", "Min 5V", "Min 3.3V", "Min CPU 12V", "Min GPU 12V"]
REPORT_HEAD = ["Test", *FIGURES_HEAD]


def detail_tables(stages: dict, titles: dict | None = None) -> list[tuple[str, list[str], list[list[str]], str]]:
    """(heading, columns, rows, note) for power by phase and power before errors; only tables with content."""
    phases, errors = [], []
    for name, p in _logs(stages, titles):
        if len(p.get("phases") or []) > 1:
            phases += [[name, ph["name"], bc.fmt_duration(ph["seconds"]), *_cells(ph)] for ph in p["phases"]]
        for ev in p.get("errors") or []:
            text = ev["text"][:120] + (f" (+{ev['count'] - 1} more)" if ev["count"] > 1 else "")
            errors.append([name, ev["time"], ev["phase"] or "-", f"{ev['source']}: {text}",
                           *(_cells(ev) if ev["samples"] else ["-"] * len(FIGURES_HEAD)), error_reading(ev)])
    out = []
    if errors:
        out.append(("Power just before errors", ["Test", "Reported at", "Phase", "Error", *FIGURES_HEAD, "Meter reading"], errors,
                    f"Figures cover the {SNAPSHOT_S} s before each error was reported. Some tools report an error a while "
                    "after it happened, so check the power log around that time as well."))
    if phases:
        out.append(("Power by test phase", ["Test", "Phase", "Time", *FIGURES_HEAD], phases,
                    "A phase lasts until the next one starts, so it includes any cooldown or setup in between."))
    return out


REPORT_NOTE = ("Measured at the PSU cables with an ElmorLabs PMD2. Watts are average / peak; volts are the lowest "
               "reading. A graphics card also draws power through its slot, which is counted under the 24-pin. "
               "These readings do not change a test's result.")


def report_warnings(stages: dict, titles: dict | None = None) -> list[str]:
    out = []
    for key, st in stages.items():
        p = (st or {}).get("power")
        if not p:
            continue
        name = (titles or {}).get(key, key)
        if low_rails(p):
            out.append(f"{name}: outside the ATX +/-5 % range: {', '.join(low_rails(p))}")
        if p["coverage_pct"] < 95:
            out.append(f"{name}: the meter was read for only {p['coverage_pct']}% of the test, so peaks may be missed"
                       + (f" ({p['note']})" if p["note"] else ""))
    return out


def summary_lines(p: dict) -> list[str]:
    out = [f"{'Input':<20}{'V min':>8}{'V avg':>8}{'A max':>8}{'W avg':>9}{'W max':>9}"]
    for r in p["rails"].values():
        if not r["in_use"]:
            out.append(f"{r['label']:<20}{'not in use':>16}")
            continue
        flag = "" if r["in_spec"] else "  outside ATX +/-5 %"
        out.append(f"{r['label']:<20}{r['v_min']:>8.2f}{r['v_avg']:>8.2f}{r['a_max']:>8.2f}"
                   f"{r['w_avg']:>9.1f}{r['w_max']:>9.1f}{flag}")
    for g in ("cpu", "gpu", "board", "total"):
        out.append(f"{GROUP_LABELS[g]:<44}{p['watts'][g]['avg']:>9.1f}{p['watts'][g]['max']:>9.1f}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Live readings from an ElmorLabs PMD2 power meter")
    ap.add_argument("--port", default="", help="Serial port (default: find the PMD2 by its USB identity)")
    ap.add_argument("--seconds", type=float, default=0, help="Stop after this long (default: until Ctrl+C)")
    ap.add_argument("--csv", default="", metavar="FILE", help="Write one row per second to FILE")
    args = ap.parse_args()
    rec = PowerRecorder(csv_path=args.csv, port=args.port)
    if not rec.start():
        print(f"[!] {rec.error}", file=sys.stderr)
        return 3
    if rec.error:
        print(f"[!] {rec.error}", file=sys.stderr)
    t0 = time.monotonic()
    try:
        while not args.seconds or time.monotonic() - t0 < args.seconds:
            time.sleep(1)
            p = rec.latest()
            print(f"{time.strftime('%H:%M:%S')}  {live_line(p) if p else 'no reading: ' + (rec.error or 'waiting')}",
                  flush=True)
    except KeyboardInterrupt:
        print()
    p = rec.stop()
    if p is None:
        print("[!] No readings were received.", file=sys.stderr)
        return 1
    print("\n" + "\n".join(summary_lines(p)))
    print(f"\n{p['samples']} readings over {p['seconds']}s, {p['dropped']} dropped, {p['coverage_pct']}% of the time covered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
