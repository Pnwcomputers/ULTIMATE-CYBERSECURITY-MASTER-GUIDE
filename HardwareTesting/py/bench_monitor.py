#!/usr/bin/env python3
"""
bench_monitor.py — PNWC live bench monitor v1.1
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Full-screen view of what the bench is doing, refreshed every 2 seconds:

  * progress of the running test(s) and of the whole run, with the current
    phase (read from <session>/live.json, written by bench_menu.py and
    bench_run.py)
  * CPU: package temperature, per-core temperatures, load, clocks, package
    power and throttle events since the monitor started (without root, power
    comes from the running test through live.json)
  * RAM and swap use
  * GPU: temperature, load, clocks, power against its limit, VRAM, fan
  * PSU cable power and voltages, when an ElmorLabs PMD2 is plugged in by USB
  * drive read/write throughput
  * peak values since the monitor started

  python3 bench_monitor.py                        # follows the newest session
  python3 bench_monitor.py --session DIR
  python3 bench_monitor.py --interval 1

bench_menu.py opens this in its own window when tests start (Settings > Live
monitor window). Read-only; it never changes the system. Ctrl+C closes it.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_live as bl  # noqa: E402
import bench_power as bp  # noqa: E402

POWER_FRESH_S = 10      # older CPU power readings are not shown as live

BOLD, DIM, RED, YEL, GRN, RST = "\033[1m", "\033[2m", "\033[31m", "\033[33m", "\033[32m", "\033[0m"


def colour_temp(t: float | None, warn: float, hot: float) -> str:
    if t is None:
        return "  ?  "
    c = RED if t >= hot else (YEL if t >= warn else GRN)
    return f"{c}{t:4.0f}°C{RST}"


def meter(frac: float, width: int = 30) -> str:
    frac = min(1.0, max(0.0, frac))
    c = RED if frac >= 0.9 else (YEL if frac >= 0.7 else GRN)
    return f"{c}{bl.bar(frac, width)}{RST}"


def newest_session() -> str | None:
    user = os.environ.get("SUDO_USER") or ""
    parent = os.path.join(os.path.expanduser("~" + user), "Documents", "bench_sessions")
    try:
        dirs = [os.path.join(parent, d) for d in os.listdir(parent)]
    except OSError:
        return None
    live = [d for d in dirs if os.path.exists(os.path.join(d, "live.json"))]
    pool = live or [d for d in dirs if os.path.isdir(d)]
    return max(pool, key=os.path.getmtime) if pool else None


def read_live(session: str | None) -> tuple[list[dict], float | None]:
    """The running tests, and the CPU watts they last published (None when missing or stale)."""
    if not session:
        return [], None
    try:
        with open(os.path.join(session, "live.json")) as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return [], None
    age = time.time() - data.get("updated", 0)
    if age > 120:
        return [], None
    return data.get("tests", []), data.get("cpu_watts") if age <= POWER_FRESH_S else None


def progress_lines(tests: list[dict]) -> list[str]:
    if not tests:
        return [f"{DIM}No test running. Start one from the bench console menu.{RST}"]
    out = []
    for t in tests:
        el = time.time() - t["started"]
        est = max(1, t["est_s"])
        frac = min(el / est, 0.99)
        over = f"  {YEL}(over estimate by {bl.fmt_s(el - est)}){RST}" if el - est > 30 else ""
        out.append(f"{BOLD}{t['label']}{RST}")
        out.append(f"  Test  {bl.bar(frac, 40)} {frac * 100:3.0f}%  {bl.fmt_s(el)} of ~{bl.fmt_s(est)}{over}")
        if t.get("phase"):
            out.append(f"  Phase {t['phase']}")
        if t.get("count", 1) > 1:
            total = t["done_s"] + est + t["after_s"]
            done = t["done_s"] + min(el, est)
            left = max(est - el, 0) + t["after_s"]
            out.append(f"  All   {bl.bar(done / total, 40)} {100 * done / total:3.0f}%  "
                       f"test {t['index']} of {t['count']}, ~{bl.fmt_s(left)} left")
    return out


def power_lines(p: dict | None, error: str = "") -> list[str]:
    if p is None:
        return [f"{BOLD}PSU {RST} {YEL}{error}{RST}"] if error else []
    out = [f"{BOLD}{bp.live_line(p).replace('PSU  ', f'PSU {RST} ', 1)}"]
    cells = []
    for r in p["rails"].values():
        if r["in_use"]:
            c = GRN if r["in_spec"] else RED
            cells.append(f"{r['label']} {c}{r['v_avg']:.2f} V{RST} {r['a_avg']:.1f} A")
    for i in range(0, len(cells), 4):
        out.append("      " + "   ".join(cells[i:i + 4]))
    return out


def render(stats: bl.LiveStats, session: str | None, started: float, power_error: str = "") -> str:
    s = stats.sample()
    c, r, g, pk = s["cpu"], s["ram"], s["gpu"], s["peak"]
    tests, test_watts = read_live(session)
    if c["watts"] is None and test_watts is not None:
        c["watts"] = test_watts
        pk["cpu_watts"] = stats.peak["cpu_watts"] = max(stats.peak.get("cpu_watts", 0), test_watts)
    cols = shutil.get_terminal_size((110, 40)).columns
    rule = DIM + "─" * min(cols, 110) + RST
    L = [f"{BOLD}PNWC Live Bench Monitor{RST}   {time.strftime('%H:%M:%S')}   "
         f"watching {bl.fmt_s(time.time() - started)}   {DIM}Ctrl+C closes{RST}",
         f"{DIM}{session or 'no session folder yet'}{RST}", rule]
    L += progress_lines(tests)
    L.append(rule)

    # CPU
    ghz = f"{c['mhz_avg'] / 1000:.2f} GHz avg  {c['mhz_max'] / 1000:.2f} GHz max" if c["mhz_avg"] else "clock ?"
    watts = (f"  {c['watts']:.0f} W" if c["watts"] is not None else
             f"  {DIM}power: {'no reading' if tests else 'shown during tests'}{RST}")
    thr = f"  {RED}throttled x{c['throttle']}{RST}" if c["throttle"] else f"  {GRN}no throttling{RST}"
    L.append(f"{BOLD}CPU {RST} {colour_temp(c['temp'], 85, 95)}  load {meter(c['util'] / 100, 20)} {c['util']:3.0f}%  "
             f"{ghz}{watts}{thr}")
    if c["cores"]:
        cells = [f"{lbl.replace('Core ', 'C')}:{colour_temp(t, 85, 95).strip()}" for lbl, t in c["cores"]]
        per_row = max(1, min(len(cells), (min(cols, 110) - 6) // 11))
        for i in range(0, len(cells), per_row):
            L.append("      " + "  ".join(cells[i:i + per_row]))
    # RAM
    frac = r["used"] / max(r["total"], 0.1)
    swap = f"  swap {r['swap_used']:.1f} GiB" if r["swap_used"] >= 0.1 else ""
    L.append(f"{BOLD}RAM {RST} {meter(frac, 30)} {r['used']:5.1f} / {r['total']:.1f} GiB ({frac * 100:.0f}%){swap}")
    # GPU
    if g:
        L.append(f"{BOLD}GPU {RST} {g['name']}  {DIM}{g.get('pstate', '')}{RST}")
        L.append(f"      temp {colour_temp(g['temp'], 80, 88)}  load {meter((g['util'] or 0) / 100, 20)} "
                 f"{(g['util'] or 0):3.0f}%  core {g['mhz'] or 0:.0f} MHz  mem {g['mem_mhz'] or 0:.0f} MHz")
        pw = (f"{g['watts']:.0f} / {g['watt_limit']:.0f} W" if g.get("watts") is not None and g.get("watt_limit")
              else (f"{g['watts']:.0f} W" if g.get("watts") is not None else "?"))
        fan = f"  fan {g['fan']:.0f}%" if g.get("fan") is not None else ""
        vfrac = g["vram_used"] / g["vram_total"] if g["vram_total"] else 0
        L.append(f"      power {pw}{fan}  VRAM {meter(vfrac, 20)} {g['vram_used']:.1f} / {g['vram_total']:.1f} GiB")
    else:
        L.append(f"{BOLD}GPU {RST} {DIM}no NVIDIA or AMD telemetry available{RST}")
    L += power_lines(s["power"], power_error)
    # Disks
    disks = s["disks"]
    if disks:
        L.append(f"{BOLD}DISK{RST} " + "   ".join(f"{d} r {rw[0]:5.0f} w {rw[1]:5.0f} MB/s" for d, rw in sorted(disks.items())))
    L.append(rule)

    def pv(key, unit, fmt=".0f"):
        return f"{pk[key]:{fmt}}{unit}" if key in pk else "?"
    L.append(f"{BOLD}Peaks{RST}  CPU {pv('cpu_temp', '°C')}  {pv('cpu_util', '%')}  {pv('cpu_watts', ' W')}   "
             f"RAM {pv('ram_used', ' GiB', '.1f')}   GPU {pv('gpu_temp', '°C')}  {pv('gpu_util', '%')}  {pv('gpu_watts', ' W')}")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description="PNWC live bench monitor")
    ap.add_argument("--session", default="", help="Session folder to follow (default: the newest)")
    ap.add_argument("--interval", type=float, default=2.0, help="Refresh seconds (default 2)")
    ap.add_argument("--once", action="store_true", help="Print one frame and exit")
    args = ap.parse_args()
    power = bp.PowerRecorder(hz=10)
    recording = power.start()
    # No meter plugged in is normal; a meter that cannot be read is worth a line on screen.
    problem = "" if recording or not bp.find_ports() else f"power meter: {power.error}"
    stats = bl.LiveStats(power if recording else None)
    started = time.time()
    time.sleep(1.3 if recording else 0.5)
    try:
        while True:
            session = args.session or newest_session()
            frame = render(stats, session, started, problem or (power.error if recording else ""))
            if args.once:
                print(frame)
                return 0
            sys.stdout.write("\033[H\033[2J" + frame + "\n")
            sys.stdout.flush()
            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
