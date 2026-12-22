#!/usr/bin/env python3
"""
ram_deep_tester.py — PNWC RAM deep tests v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Targeted memory tests that go past standalone_ram_tester.py's memtester pass.

  spd        what each stick says about itself: chips, timings, XMP/EXPO, checksum
  bandwidth  measured against theoretical bandwidth: single channel, wrong slots
  sat        stressapptest: heavy copy traffic through the memory controller
  patterns   many bit patterns one by one, so a failure names its pattern
  retention  fill RAM, leave it alone, read it back: weak cells that leak charge
  hot        the same check before and during GPU + RAM heat
  imc        mprime large FFTs over most of the RAM: CPU memory controller

  sudo python3 ram_deep_tester.py --tests spd,bandwidth
  sudo python3 ram_deep_tester.py --tests all --level burnin --client "Client Name"

Requires: stress-ng, dmidecode. stressapptest, mprime and gpu-burn are used when
installed. Run with sudo: SPD data, DIMM details and memory locking need root.
An in-OS test cannot reach memory the kernel is using; boot memtest86+ for that.
Exits 0 PASS, 1 FAIL, 2 REVIEW, 3 could not run.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import ctypes
import glob
import json
import mmap
import os
import random
import re
import shutil
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402
import deep_common as dc  # noqa: E402
import standalone_ram_tester as srt  # noqa: E402

SCRIPT = "ram_deep_tester.py v1.0"
MIB = 1 << 20
STAGE_SECONDS = {
    "sat": {"quick": 120, "standard": 900, "burnin": 5400},
    "patterns": {"quick": 10, "standard": 45, "burnin": 240},      # per pattern
    "retention": {"quick": 15, "standard": 60, "burnin": 300},     # hold time per fill
    "hot": {"quick": 60, "standard": 240, "burnin": 900},          # per check; warm-up is the same again
    "imc": {"quick": 240, "standard": 1200, "burnin": 5400},
}
BANDWIDTH_SECONDS = 12
PATTERNS = ["walk-0d", "walk-1d", "walk-0a", "walk-1a", "galpat-0", "galpat-1", "checkerboard", "move-inv", "mscan",
            "modulo-x", "rand-set", "gray", "prime-0", "prime-1", "cache-stripe", "write64nt", "rowhammer"]
FILLS = ["zeros", "ones", "0xAA", "0x55", "random"]
GPU_BURN_DIRS = ["/usr/local/share/gpu-burn"]


def free_for_test() -> int:
    """MiB a test may use while leaving the OS enough to stay responsive."""
    mem = srt.meminfo_mib()
    headroom = max(srt.HEADROOM_MIN_MIB, int(mem.get("MemTotal", 0) * srt.HEADROOM_FRACTION))
    return max(256, mem.get("MemAvailable", 0) - headroom)


def coverage(mib: int) -> str:
    total = srt.meminfo_mib().get("MemTotal") or 1
    return f"{mib} MiB ({100 * mib / total:.0f}% of RAM)"


def dimms() -> list[dict]:
    rc, out = bc.run_capture(["dmidecode", "-t", "memory"], timeout=20)
    return srt.parse_dmi_memory(out) if rc == 0 else []


# ── SPD ────────────────────────────────────────────────────────────────────────

MAKERS = {(0x80, 0xCE): "Samsung", (0x80, 0x2C): "Micron", (0x80, 0xAD): "SK hynix", (0x01, 0x98): "Kingston",
          (0x85, 0x9B): "Crucial", (0x02, 0x9E): "Corsair", (0x04, 0xCD): "G.Skill", (0x04, 0xCB): "ADATA",
          (0x83, 0x0B): "Nanya", (0x04, 0xEF): "Team Group", (0x8A, 0x91): "CXMT"}


def crc16(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return crc


def _maker(a: int, b: int) -> str:
    return MAKERS.get((a, b)) or ("unknown" if (a, b) in ((0, 0), (0xFF, 0xFF)) else f"JEDEC {a:02X}{b:02X}")


def _s8(v: int) -> int:
    return v - 256 if v > 127 else v


def _speed(tck_ps: float) -> int:
    """MT/s from a clock period, rounded to the nearest standard-looking rate."""
    raw = 2_000_000 / tck_ps
    grid = 200 / 3 if raw < 4000 else 100
    near = round(raw / grid) * grid
    return int(near if abs(near - raw) < raw * 0.006 else raw)


def _clocks(tck: float, *times: float) -> str:
    # JEDEC rounding: a 1% guard band before rounding up to whole clocks.
    return "-".join(str(int(t / tck + 0.99)) for t in times)


def _text(raw: bytes) -> str:
    return "".join(chr(c) for c in raw if 32 <= c < 127).strip()


def _bcd_date(year: int, week: int) -> str:
    return f"20{year:02x} week {week:02x}" if year not in (0, 0xFF) else "?"


def decode_ddr4(d: bytes) -> dict:
    mtb, ftb = 125, 1

    def ps(i, fine):
        return d[i] * mtb + _s8(d[fine]) * ftb

    tck = ps(18, 125)
    tras = (((d[27] & 0x0F) << 8) | d[28]) * mtb
    die_gbit = {0: 0.25, 1: 0.5, 2: 1, 3: 2, 4: 4, 5: 8, 6: 16, 7: 32, 8: 12, 9: 24}.get(d[4] & 0x0F, 0)
    ranks, width = ((d[12] >> 3) & 7) + 1, 4 << (d[12] & 7)
    out = {"type": "DDR4", "size_gb": die_gbit / 8 * (8 << (d[13] & 7)) / width * ranks, "ranks": ranks, "chip_width": width,
           "die_gbit": die_gbit, "jedec_mts": _speed(tck),
           "jedec_timings": _clocks(tck, ps(24, 123), ps(25, 122), ps(26, 121), tras),
           "maker": _maker(d[320], d[321]), "made": _bcd_date(d[323], d[324]), "serial": d[325:329].hex().upper(),
           "part": _text(d[329:349]), "chips": _maker(d[350], d[351]), "profiles": [],
           "crc_ok": crc16(d[0:126]) == d[126] | d[127] << 8 and crc16(d[128:254]) == d[254] | d[255] << 8}
    if d[384:386] == b"\x0c\x4a":
        for n, base in enumerate((393, 440), 1):
            if not d[386] >> (n - 1) & 1:
                continue
            p = d[base:base + 47]
            tck = p[3] * mtb + _s8(p[38])
            if tck < 250:
                continue
            cl, rcd, rp = (p[i] * mtb + _s8(p[f]) for i, f in ((8, 37), (9, 36), (10, 35)))
            ras = (((p[11] & 0x0F) << 8) | p[12]) * mtb
            volts = (p[0] >> 7) + (p[0] & 0x7F) / 100
            out["profiles"].append({"name": f"XMP {n}", "mts": _speed(tck), "volts": round(volts, 2),
                                    "timings": _clocks(tck, cl, rcd, rp, ras)})
    return out


def decode_ddr5(d: bytes) -> dict:
    def u16(i):
        return d[i] | d[i + 1] << 8

    die_gbit = {1: 4, 2: 8, 3: 12, 4: 16, 5: 24, 6: 32, 7: 48, 8: 64}.get(d[4] & 0x1F, 0)
    ranks, width = ((d[234] >> 3) & 7) + 1, 4 << (d[6] >> 5)
    bus, chans = 8 << (d[235] & 7), 1 << ((d[235] >> 5) & 3)
    tck = u16(20) or 1
    out = {"type": "DDR5", "size_gb": die_gbit / 8 * bus * chans / width * ranks, "ranks": ranks, "chip_width": width,
           "die_gbit": die_gbit, "jedec_mts": _speed(tck),
           "jedec_timings": _clocks(tck, u16(30), u16(32), u16(34), u16(36)),
           "maker": _maker(d[512], d[513]), "made": _bcd_date(d[515], d[516]), "serial": d[517:521].hex().upper(),
           "part": _text(d[521:551]), "chips": _maker(d[552], d[553]), "profiles": [],
           "crc_ok": crc16(d[0:510]) == u16(510)}
    # Vendor profiles live in the end-user area; only their presence is reported.
    if b"\x0c\x4a" in d[640:1024]:
        out["profiles"].append({"name": "XMP 3.0"})
    if b"EXPO" in d[640:1024]:
        out["profiles"].append({"name": "EXPO"})
    return out


def decode_spd(d: bytes) -> dict | None:
    if len(d) >= 512 and d[2] == 0x0C:
        return decode_ddr4(d)
    if len(d) >= 1024 and d[2] == 0x12:
        return decode_ddr5(d)
    return None


def read_spd() -> list[dict]:
    found = []
    for path in sorted(glob.glob("/sys/bus/i2c/drivers/ee1004/*-*/eeprom") + glob.glob("/sys/bus/i2c/drivers/spd5118/*-*/eeprom")):
        try:
            with open(path, "rb") as fh:
                info = decode_spd(fh.read())
        except OSError:
            continue
        if info:
            found.append({"address": os.path.basename(os.path.dirname(path)), **info})
    return found


def judge_spd(sticks: list[dict], dmi: list[dict]) -> list[dict]:
    checks = []
    bad = [s["address"] for s in sticks if not s["crc_ok"]]
    checks.append(bc.check("SPD Checksum", "REVIEW" if bad else "PASS",
                           f"wrong checksum on {', '.join(bad)}: corrupted or rewritten SPD" if bad
                           else f"{len(sticks)} stick(s) read, checksums correct"))
    fields = (("part", "part numbers"), ("chips", "memory chip makers"), ("size_gb", "sizes"), ("ranks", "ranks"),
              ("jedec_timings", "base timings"))
    diff = [f"{label} ({' / '.join(sorted({str(s[key]) for s in sticks}))})"
            for key, label in fields if len({s[key] for s in sticks}) > 1]
    if len(sticks) > 1:
        checks.append(bc.check("Matched Sticks", "REVIEW" if diff else "PASS",
                               "sticks differ in " + ", ".join(diff) if diff else "all sticks have the same chips, size and timings"))
    serials = [s["serial"] for s in sticks if s["serial"].strip("0F")]
    if len(serials) != len(set(serials)):
        checks.append(bc.check("Serial Numbers", "REVIEW", "two sticks report the same serial number: possible relabeled or cloned SPD"))
    parts = {d["part_number"] for d in dmi}
    odd = [s["part"] for s in sticks if parts and s["part"] and not any(s["part"] in p or p in s["part"] for p in parts if p)]
    if odd:
        checks.append(bc.check("SPD vs BIOS", "REVIEW", f"BIOS lists {', '.join(sorted(parts))} but the SPD says {', '.join(odd)}"))
    profiles = sorted({p["name"] + (f" {p['mts']} MT/s {p['timings']} {p['volts']} V" if "mts" in p else "")
                       for s in sticks for p in s["profiles"]})
    running = sorted({d["configured_speed"] for d in dmi if d["configured_speed"]})
    checks.append(bc.check("Memory Profiles", "INFO", (", ".join(profiles) or "no XMP or EXPO profile")
                           + (f"; running at {'/'.join(map(str, running))} MT/s" if running else "")))
    return checks


def test_spd(ctx: dc.Context) -> None:
    sticks, dmi = read_spd(), dimms()
    ctx.metrics.update({"spd": sticks, "dimms": dmi})
    if not sticks:
        why = "needs sudo" if os.geteuid() else "no SPD driver bound (ee1004 for DDR4, spd5118 for DDR5), or the BIOS blocks it"
        ctx.check("SPD Readout", "INFO", f"SPD not readable: {why}")
        return
    rows = []
    for s in sticks:
        line = [s["address"], f"{s['size_gb']:g} GB {s['type']}", s["maker"], s["part"] or "?", s["serial"], s["made"],
                f"{s['chips']} {s['die_gbit']:g}Gb x{s['chip_width']}, {s['ranks']} rank(s)", f"{s['jedec_mts']} {s['jedec_timings']}",
                "; ".join(p["name"] + (f" {p['mts']} {p['timings']} {p['volts']} V" if "mts" in p else "") for p in s["profiles"]) or "none"]
        rows.append("| " + " | ".join(x.replace("|", "/") for x in line) + " |")
        print("    " + "  ".join(line))
    ctx.sections.append(("SPD Contents", "| Address | Size | Maker | Part | Serial | Made | Chips | JEDEC | Profiles |\n"
                         + "| :--- " * 9 + "|\n" + "\n".join(rows)))
    ctx.checks += judge_spd(sticks, dmi)


# ── Bandwidth ──────────────────────────────────────────────────────────────────

def judge_bandwidth(gbs: float, dmi: list[dict]) -> tuple[str, str]:
    """Compare measured GB/s with what the installed DIMMs allow. One 64-bit channel moves 8 bytes per transfer."""
    speeds = [d["configured_speed"] for d in dmi if d["configured_speed"]]
    if not speeds:
        return "INFO", f"{gbs:.1f} GB/s (run with sudo to compare with the DIMM speed)"
    one = min(speeds) * 8 / 1000
    if len(dmi) == 1:
        status = "PASS" if gbs >= one * 0.6 else "REVIEW"
        return status, f"{gbs:.1f} GB/s, {100 * gbs / one:.0f}% of one channel at {min(speeds)} MT/s; one stick, so single-channel"
    dual = one * 2
    pct = 100 * gbs / dual
    if gbs <= one * 1.02:
        return "REVIEW", (f"{gbs:.1f} GB/s is no more than one channel can carry ({one:.1f} GB/s): the sticks may share "
                          "a channel - check the slots in the board manual")
    return ("PASS" if pct >= 60 else "REVIEW"), f"{gbs:.1f} GB/s, {pct:.0f}% of dual channel at {min(speeds)} MT/s ({dual:.1f} GB/s)"


def stream_gbs(lines: list[str]) -> float:
    rates = [float(r) + float(w) for ln in lines
             for r, w in re.findall(r"memory rate: ([\d.]+) MB read/sec, ([\d.]+) MB write/sec", ln)]
    return sum(rates) / 1000


def test_bandwidth(ctx: dc.Context) -> None:
    threads = min(16, len(ctx.topo["online"]))
    print(f"\n[Memory bandwidth] {threads} threads", flush=True)
    ctx.monitor.stage = "bandwidth"
    best = 0.0
    for _ in range(2):
        lines, _rc, _t = ctx.guarded(lambda: bc.run_stream(
            ["stress-ng", "--stream", str(threads), "--metrics", "--timeout", f"{BANDWIDTH_SECONDS}s"],
            timeout=BANDWIDTH_SECONDS + 60, echo=False, stop_event=ctx.stop))
        best = max(best, stream_gbs(lines))
        if ctx.halted:
            break
    if not best:
        ctx.check("Memory Bandwidth", "REVIEW", "no bandwidth reading")
        return
    dmi = dimms()
    ctx.metrics["bandwidth_gbs"] = round(best, 2)
    status, detail = judge_bandwidth(best, dmi)
    print(f"    {detail}")
    ctx.check("Memory Bandwidth", status, detail)
    if dmi and not ctx.halted:
        speed = min((d["configured_speed"] or 0 for d in dmi), default=0)
        config = f"ram: {ctx.ident['model_name']}, {len(dmi)}x {dmi[0]['type']}-{speed}"
        ctx.checks += dc.baseline_checks("Bandwidth", dc.compare_baseline(config, {"GB/s": round(best, 1)}), " GB/s")


# ── stressapptest ──────────────────────────────────────────────────────────────

def parse_sat(lines: list[str]) -> tuple[str, list[str], str]:
    """Return (PASS / FAIL / none, error lines, throughput)."""
    text = "\n".join(lines)
    bad = [ln for ln in lines if re.search(r"Report Error|miscompare|Hardware Error|Status: FAIL", ln, re.I)]
    m = re.search(r"with (\d+) hardware incidents, (\d+) errors", text)
    if m and (int(m.group(1)) or int(m.group(2))) and not bad:
        bad = [m.group(0)]
    rate = re.search(r"Completed: \S+ in \S+ (\S+?MB/s)", text)
    status = "FAIL" if bad else ("PASS" if "Status: PASS" in text else "none")
    return status, bad, rate.group(1) if rate else ""


def verified_traffic(ctx: dc.Context, key: str, title: str, seconds: int, mib: int) -> dict | None:
    """Verified memory traffic: stressapptest when installed, otherwise stress-ng."""
    if not bc.tool_exists("stressapptest"):
        n = max(2, min(8, len(ctx.topo["online"]) // 2))
        return ctx.stress(key, title, seconds, ["--vm", str(n), "--vm-bytes", f"{mib // n}M", "--vm-method", "all"])
    if ctx.halted:
        return None
    print(f"\n[{title}] {bc.fmt_duration(seconds)}\n    stressapptest on {coverage(mib)}", flush=True)
    ctx.monitor.stage = key
    lines, rc, timed_out = ctx.guarded(lambda: bc.run_stream(
        ["stressapptest", "-W", "-s", str(seconds), "-M", str(mib), "-m", str(len(ctx.topo["online"])), "-v", "8"],
        timeout=seconds + 180, label="stressapptest", echo=("rror", "Status", "Completed"), stop_event=ctx.stop))
    status, bad, rate = parse_sat(lines)
    stage = {"key": key, "title": title, "seconds": seconds, "kind": "load", "rc": rc, "timed_out": timed_out,
             "ok": status == "PASS" and rc == 0, "fail_lines": bad[:10], "bogo_ops_per_s": None, "rate": rate,
             "interrupted": ctx.stop.is_set(), "thermal_abort": ctx.runner.thermal_abort, **ctx.monitor.stage_stats(key)}
    ctx.runner.stages.append(stage)
    return stage


def test_sat(ctx: dc.Context) -> None:
    seconds, mib = STAGE_SECONDS["sat"][ctx.level], free_for_test()
    if not bc.tool_exists("stressapptest"):
        ctx.check("stressapptest", "INFO", "not installed: using stress-ng memory traffic instead (see install_testbench_tools.sh)")
    stage = verified_traffic(ctx, "sat", "Memory controller traffic", seconds, mib)
    rate = f" at {stage['rate']}" if stage and stage.get("rate") else ""
    ctx.judge("Memory Traffic", stage, f"{coverage(mib)} for {bc.fmt_duration(seconds)}{rate}, no errors")


# ── Pattern sweep ──────────────────────────────────────────────────────────────

def test_patterns(ctx: dc.Context) -> None:
    seconds, mib = STAGE_SECONDS["patterns"][ctx.level], free_for_test()
    workers = max(2, min(8, len(ctx.topo["online"]) // 2))
    passed, failed, other = [], [], []
    for name in PATTERNS:
        stage = ctx.stress(f"pat-{name}", f"Pattern {name}", seconds,
                           ["--vm", str(workers), "--vm-bytes", f"{mib // workers}M", "--vm-method", name])
        if stage is None or stage["interrupted"] or stage["thermal_abort"]:
            other.append(name)
            break
        if name == "rowhammer":
            # Neighbor-row disturbance is a known DRAM weakness, so it is judged apart from ordinary errors.
            ctx.check("Row Hammer", "PASS" if stage["ok"] else "REVIEW",
                      "no neighboring bits flipped in this basic test" if stage["ok"]
                      else f"{(stage['fail_lines'] or ['did not finish'])[0][-120:]}: update the BIOS and retest")
        elif stage["fail_lines"]:
            failed.append(name)
            ctx.fail_lines(name, stage["fail_lines"])
        elif stage["ok"]:
            passed.append(name)
        else:
            other.append(name)
    if failed:
        ctx.check("Pattern Sweep", "FAIL", f"errors with pattern(s) {', '.join(failed)}; {len(passed)} others passed")
    elif other:
        ctx.check("Pattern Sweep", "REVIEW", f"did not finish: {', '.join(other)}; {len(passed)} patterns passed")
    else:
        ctx.check("Pattern Sweep", "PASS", f"{len(passed)} patterns over {coverage(mib)}, {seconds}s each")


# ── Retention ──────────────────────────────────────────────────────────────────

def fill_chunk(kind: str, index: int, base: bytes) -> bytes:
    """The 1 MiB expected at chunk `index`. The random fill shifts per chunk, so address faults show up too."""
    if kind == "random":
        off = (index * 64) % 4096
        return base[off:off + MIB]
    return bytes([{"zeros": 0x00, "ones": 0xFF, "0xAA": 0xAA, "0x55": 0x55}[kind]]) * MIB


def find_errors(got: bytes, want: bytes, limit: int = 8) -> list[tuple[int, int, int]]:
    """(offset, expected, read) for the first differing bytes."""
    out = []
    for page in range(0, len(want), 4096):
        if got[page:page + 4096] == want[page:page + 4096]:
            continue
        for i in range(page, min(page + 4096, len(want))):
            if got[i] != want[i]:
                out.append((i, want[i], got[i]))
                if len(out) >= limit:
                    return out
    return out


def physical_address(virtual: int) -> int | None:
    """Physical address behind a virtual one (root only), so repeat errors can be tied to one spot."""
    try:
        with open("/proc/self/pagemap", "rb") as fh:
            fh.seek(virtual // 4096 * 8)
            entry = struct.unpack("<Q", fh.read(8))[0]
    except (OSError, struct.error):
        return None
    frame = entry & ((1 << 55) - 1)
    return frame * 4096 + virtual % 4096 if entry >> 63 and frame else None


def retention_worker(mib: int, hold: float, seed: int) -> int:
    """Child process: fill, wait, verify. Prints one JSON line."""
    buf = mmap.mmap(-1, mib * MIB, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    view = ctypes.c_char.from_buffer(buf)
    start = ctypes.addressof(view)
    libc = ctypes.CDLL(None, use_errno=True)
    locked = libc.mlock(ctypes.c_void_p(start), ctypes.c_size_t(mib * MIB)) == 0
    base = random.Random(seed).randbytes(MIB + 4096)
    errors = []
    for kind in FILLS:
        for i in range(mib):
            buf[i * MIB:(i + 1) * MIB] = fill_chunk(kind, i, base)
        time.sleep(hold)
        for i in range(mib):
            want = fill_chunk(kind, i, base)
            got = buf[i * MIB:(i + 1) * MIB]
            if got == want:
                continue
            for off, exp, val in find_errors(got, want):
                phys = physical_address(start + i * MIB + off)
                errors.append({"fill": kind, "offset": i * MIB + off, "expected": exp, "read": val,
                               "physical": f"{phys:#x}" if phys else None})
        print(f"    {kind} checked", file=sys.stderr, flush=True)
        if len(errors) > 64:
            break
    print(json.dumps({"mib": mib, "locked": locked, "errors": errors[:64]}), flush=True)
    return 0


def test_retention(ctx: dc.Context) -> None:
    hold, mib = STAGE_SECONDS["retention"][ctx.level], free_for_test()
    workers = max(1, min(4, len(ctx.topo["online"]), mib // 512))
    each = mib // workers
    print(f"\n[Retention] {coverage(each * workers)}, {len(FILLS)} fills held {hold}s each", flush=True)
    ctx.monitor.stage = "retention"
    results: list[dict | None] = [None] * workers

    def _one(i: int):
        lines, _rc, _t = bc.run_stream([sys.executable, os.path.abspath(__file__), "--retention-worker", str(each), str(hold), str(i)],
                                       timeout=len(FILLS) * (hold + 120) + 60, label=f"job {i + 1}", echo=("checked",),
                                       stop_event=ctx.stop)
        for ln in reversed(lines):
            if ln.startswith("{"):
                results[i] = json.loads(ln)
                break

    threads = [threading.Thread(target=_one, args=(i,), daemon=True) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    done = [r for r in results if r]
    errors = [e for r in done for e in r["errors"]]
    ctx.metrics["retention_errors"] = errors
    if errors:
        ctx.fail_lines("retention", [json.dumps(e) for e in errors])
        where = sorted({e["physical"] for e in errors if e["physical"]})
        ctx.check("Data Retention", "FAIL", f"{len(errors)} byte(s) changed while idle (fills: "
                  f"{', '.join(sorted({e['fill'] for e in errors}))})" + (f"; at {', '.join(where[:3])}" if where else ""))
    elif ctx.halted:
        ctx.check("Data Retention", "REVIEW", "interrupted")
    elif len(done) < workers:
        ctx.check("Data Retention", "REVIEW", f"{workers - len(done)} of {workers} jobs did not finish (out of memory?)")
    else:
        locked = all(r["locked"] for r in done)
        ctx.check("Data Retention", "PASS" if locked else "REVIEW",
                  f"{coverage(each * workers)} kept {len(FILLS)} fills for {hold}s each"
                  + ("" if locked else "; memory was NOT locked, so run with sudo for a reliable result"))


# ── Hot memory ─────────────────────────────────────────────────────────────────

def dimm_temps() -> list[float]:
    out = []
    for name in glob.glob("/sys/class/hwmon/hwmon*/name"):
        if bc.read_text(name) in ("jc42", "spd5118"):
            t = bc.read_int(os.path.join(os.path.dirname(name), "temp1_input"))
            if t is not None:
                out.append(t / 1000)
    return out


def gpu_burn_dir() -> str | None:
    if not bc.tool_exists("gpu-burn") or not bc.tool_exists("nvidia-smi"):
        return None
    rc, out = bc.run_capture(["nvidia-smi", "-L"], timeout=20)
    if rc != 0 or "GPU" not in out:
        return None
    dirs = [*GPU_BURN_DIRS, os.path.dirname(os.path.realpath(shutil.which("gpu-burn") or ""))]
    return next((d for d in dirs if os.path.isfile(os.path.join(d, "compare.fatbin"))), None)


def judge_hot(cold: dict | None, hot: dict | None) -> tuple[str, str]:
    """Compare the cold and hot checks."""
    if cold and cold["fail_lines"]:
        return "FAIL", "errors already present cold, so heat is not the (only) cause"
    if hot and hot["fail_lines"]:
        return "FAIL", "clean when cold, errors when hot: heat-related memory fault (airflow, a weak stick, or XMP too tight when warm)"
    if not cold or not hot or not cold["ok"] or not hot["ok"]:
        return "REVIEW", "one of the two checks did not finish"
    return "PASS", "no errors cold or hot"


def test_hot(ctx: dc.Context) -> None:
    seconds, mib = STAGE_SECONDS["hot"][ctx.level], int(free_for_test() * 0.85)
    before = dimm_temps()
    cold = verified_traffic(ctx, "cold", "Cold check", seconds, mib)
    burn = gpu_burn_dir()
    heat_s = seconds * 2 + 30
    gpu: dict = {}
    thread = None
    if burn and not ctx.halted:
        print(f"\n[Heating] gpu-burn for {bc.fmt_duration(heat_s)}", flush=True)

        def _burn():
            lines, rc, _ = bc.run_stream(["gpu-burn", str(heat_s)], timeout=heat_s + 60, echo=False, cwd=burn, stop_event=ctx.stop)
            gpu.update({"rc": rc, "tail": lines[-1:] if lines else []})

        thread = threading.Thread(target=_burn, daemon=True)
        thread.start()
    warm = ctx.stress("warm", "Warm-up", seconds, ["--vm", "2", "--vm-bytes", f"{mib // 4}M", "--memcpy", "2"])
    if warm and warm["fail_lines"]:
        ctx.judge("Warm-Up", warm, "")
    hot = verified_traffic(ctx, "hot", "Hot check", seconds, mib)
    after = dimm_temps()
    if thread:
        thread.join(timeout=heat_s + 90)
    for stage in (cold, hot):
        if stage and stage["fail_lines"]:
            ctx.fail_lines(stage["title"], stage["fail_lines"])
    status, detail = judge_hot(cold, hot)
    if ctx.stop.is_set() and status != "FAIL":
        status, detail = "REVIEW", "interrupted"
    ctx.check("Hot Memory", status, detail)
    if before and after:
        ctx.check("DIMM Temperature", "REVIEW" if max(after) >= 85 else "INFO", f"{max(before):.0f}C before, {max(after):.0f}C at the end of the hot check")
    else:
        ctx.check("DIMM Temperature", "INFO", "these sticks have no readable temperature sensor")
    if not burn:
        ctx.check("Heat Source", "INFO", "no NVIDIA GPU with gpu-burn: memory traffic was the only heat")
    elif gpu.get("rc") not in (0, None) and not ctx.halted:
        ctx.check("Heat Source", "REVIEW", f"gpu-burn exited rc={gpu['rc']}, so the case may not have been fully warm")


# ── Memory controller ──────────────────────────────────────────────────────────

def test_imc(ctx: dc.Context) -> None:
    if not bc.tool_exists("mprime"):
        ctx.check("mprime Large FFT", "REVIEW", "mprime is not installed")
        return
    mib = int(free_for_test() * 0.9)
    ctx.judge_mprime("mprime Large FFT", ctx.mprime("imc", "mprime large FFT in RAM", STAGE_SECONDS["imc"][ctx.level],
                                                    ctx.cores, 448, 8192, mem_mib=mib))


# ── Entry point ────────────────────────────────────────────────────────────────

TESTS = {
    "spd": ("SPD readout and stick matching", test_spd),
    "bandwidth": ("Bandwidth and channel check", test_bandwidth),
    "sat": ("Memory controller traffic (stressapptest)", test_sat),
    "patterns": ("Pattern sweep", test_patterns),
    "retention": ("Data retention", test_retention),
    "hot": ("Hot memory", test_hot),
    "imc": ("Memory controller (mprime large FFT)", test_imc),
}
GROUPS = {"identify": ["spd", "bandwidth"], "errors": ["sat", "patterns", "retention", "imc"]}


def durations() -> dict:
    s = STAGE_SECONDS
    fill = 5 * free_for_test() / 1024 * 0.6          # about 0.6 s per GiB for each write + read pass
    return {
        "spd": {k: 3 for k in dc.LEVELS},
        "bandwidth": {k: 2 * BANDWIDTH_SECONDS + 5 for k in dc.LEVELS},
        "sat": {k: v + 15 for k, v in s["sat"].items()},
        "patterns": {k: (v + 3) * len(PATTERNS) for k, v in s["patterns"].items()},
        "retention": {k: int(v * len(FILLS) + fill) for k, v in s["retention"].items()},
        "hot": {k: v * 3 + 60 for k, v in s["hot"].items()},
        "imc": dict(s["imc"]),
    }


NOTES = """- Any **FAIL** is data that came back wrong. Retest with XMP/EXPO off, then one stick at a time (the console's
  **RAM fault finder** walks through it).
- **Memory Traffic** or **mprime Large FFT** failing while patterns and retention pass points at the memory
  controller, the board or XMP timings rather than one bad cell.
- **Data Retention** or a single failing **pattern** points at the stick. The same physical address failing
  again after a retest is strong evidence of a bad cell.
- **Hot Memory** failing only when hot points at airflow, a weak stick, or timings with no margin.
- These tests cannot reach RAM the operating system is using. Boot **memtest86+** for full coverage."""


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--retention-worker"]:
        return retention_worker(int(argv[1]), float(argv[2]), int(argv[3]))
    return dc.run(argv, script=SCRIPT, title="PNWC RAM Deep Test Report", prefix="RAM_Deep", tests=TESTS,
                  durations=durations(), notes=NOTES, groups=GROUPS,
                  root_hint="SPD, DIMM details and memory locking are unavailable.")


if __name__ == "__main__":
    sys.exit(main())
