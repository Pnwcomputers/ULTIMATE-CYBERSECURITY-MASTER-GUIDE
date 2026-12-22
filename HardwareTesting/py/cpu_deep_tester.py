#!/usr/bin/env python3
"""
cpu_deep_tester.py — PNWC CPU deep tests v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Targeted CPU tests that go past intel_cpu_tester.py's all-core load.

  cores    every physical core on its own at full boost: finds one weak core
  swing    load jumping between idle and full, plus short single-core bursts
  vector   SSE / AVX / FMA math at FFT sizes aimed at L1, L2, L3 and RAM
  cache    L1, L2, L3, core-to-core coherency and TLB
  verify   the same hashes, compression, AES and math on every CPU, compared
  bench    7-Zip, sysbench and OpenSSL speed against earlier results
  power    power limits, what holds the clocks back, and idle sleep states
  torture  long mprime blend on every core

  sudo python3 cpu_deep_tester.py --tests cores --level quick
  sudo python3 cpu_deep_tester.py --tests all --client "Client Name"

Requires: stress-ng, taskset. mprime, 7z, sysbench and openssl are used when
installed. Root adds package power and is not otherwise needed.
Exits 0 PASS, 1 FAIL, 2 REVIEW, 3 could not run.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import bz2
import collections
import hashlib
import json
import lzma
import math
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402
import deep_common as dc  # noqa: E402
import intel_cpu_tester as ict  # noqa: E402

SCRIPT = "cpu_deep_tester.py v1.0"
CORE_BOOST_REVIEW = 0.90      # REVIEW a core that never reaches this share of its rated clock
CORE_SECONDS = {"quick": 20, "standard": 90, "burnin": 360}
STAGE_SECONDS = {             # seconds per stage of each multi-stage test
    "swing": {"quick": 30, "standard": 120, "burnin": 600},
    "vector": {"quick": 120, "standard": 150, "burnin": 600},
    "cache": {"quick": 20, "standard": 90, "burnin": 420},
    "verify": {"quick": 45, "standard": 240, "burnin": 1200},
    "torture": {"quick": 300, "standard": 1800, "burnin": 7200},
}
POWER_SECONDS = {"quick": 45, "standard": 90, "burnin": 180}
IDLE_SECONDS = 20
SWING_PERIODS = (0.5, 2.0, 5.0)


# ── Per-core cycling ───────────────────────────────────────────────────────────

def test_cores(ctx: dc.Context) -> None:
    slot = CORE_SECONDS[ctx.level]
    use_mprime = bc.tool_exists("mprime") and slot >= 60
    rows, bad, slow = [], [], []
    print(f"    {len(ctx.cores)} physical cores, {slot}s each")
    for n, core in enumerate(ctx.cores, 1):
        if ctx.halted:
            break
        label = f"{core['kind']}-core {core['id']} (CPU {core['cpu']})"
        clocks: list[float] = []
        done = threading.Event()

        def _clock(cpu=core["cpu"], out=clocks, end=done):
            while not end.wait(0.5):
                khz = ict.cpu_khz(cpu, "scaling_cur_freq")
                if khz:
                    out.append(khz / 1000)

        sampler = threading.Thread(target=_clock, daemon=True)
        sampler.start()
        first = slot // 3 if use_mprime else slot
        stages = [ctx.stress(f"core{core['cpu']}", f"Core {n}/{len(ctx.cores)}: {label}", first,
                             ["--cpu", "1", "--cpu-method", "all"], cpus=[core["cpu"]])]
        if use_mprime:
            stages.append(ctx.mprime(f"core{core['cpu']}p", f"Core {n}/{len(ctx.cores)}: {label} FFT",
                                     slot - first, [core], 36, 160))
        done.set()
        sampler.join(timeout=2)
        run = [s for s in stages if s]
        fails = [ln for s in run for ln in s["fail_lines"]]
        crashed = [s for s in run if not s["ok"] and not s["interrupted"] and not s["thermal_abort"]]
        peak = max(clocks) if clocks else None
        rated = core["rated_mhz"]
        if fails or crashed:
            bad.append(label)
            ctx.fail_lines(label, fails or [f"rc={s['rc']}" for s in crashed])
        elif peak and rated and peak < rated * CORE_BOOST_REVIEW:
            slow.append(f"{label} {peak:.0f} of {rated:.0f} MHz")
        temp = max((s["temp_peak_c"] or 0 for s in run), default=0)
        ffts = sum(s.get("self_tests_passed") or 0 for s in run)
        rows.append([label, "❌" if fails or crashed else "✅", str(ffts) if use_mprime else "-", ict.fmt(round(peak) if peak else None),
                     ict.fmt(round(rated) if rated else None), f"{temp:.0f}"])
    ctx.metrics["cores"] = rows
    ctx.sections.append(("Per-Core Results", "| Core | Result | FFT self-tests | Peak MHz | Rated MHz | Peak °C |\n"
                         "| :--- | :---: | ---: | ---: | ---: | ---: |\n" + "\n".join(f"| {' | '.join(r)} |" for r in rows)))
    tested = f"{len(rows)} of {len(ctx.cores)} cores"
    if bad:
        ctx.check("Per-Core Stability", "FAIL", f"errors on {', '.join(bad)}; {tested} tested")
    elif len(rows) < len(ctx.cores) or ctx.halted:
        ctx.check("Per-Core Stability", "REVIEW", f"stopped early: {tested} tested, no errors so far")
    else:
        none = sum(1 for r in rows if r[2] == "0")
        ctx.check("Per-Core Stability", "PASS", f"{tested} passed on their own for {bc.fmt_duration(slot)} each"
                  + (f"; {none} had no time to finish an FFT self-test (use the burn-in profile)" if none else ""))
    if slow:
        ctx.check("Per-Core Boost", "REVIEW", "below rated clock: " + "; ".join(slow))
    elif rows:
        ctx.check("Per-Core Boost", "PASS", f"every core tested reached {CORE_BOOST_REVIEW * 100:.0f}% of its rated clock")


# ── Load swings ────────────────────────────────────────────────────────────────

def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def square_wave(ctx: dc.Context, seconds: int, period: float) -> dict | None:
    """All-core load paused and resumed every `period` seconds. The results are still verified."""
    title = f"Load swing {period:g}s on / {period:g}s off"
    if ctx.halted:
        return None
    print(f"\n[{title}] {bc.fmt_duration(seconds)}", flush=True)
    key = f"swing{period:g}"
    ctx.monitor.stage = key
    cmd = ["stress-ng", "--matrix", str(len(ctx.topo["online"])), "--verify", "--timeout", f"{seconds}s"]
    lines: list[str] = []

    def _go():
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        reader = threading.Thread(target=lambda: lines.extend(ln.rstrip() for ln in proc.stdout), daemon=True)
        reader.start()
        end = time.monotonic() + seconds
        swings, hung = 0, False
        try:
            while time.monotonic() < end and proc.poll() is None and not ctx.halted:
                time.sleep(period)
                _signal_group(proc, signal.SIGSTOP)
                time.sleep(period)
                _signal_group(proc, signal.SIGCONT)
                swings += 1
            if ctx.halted:
                _signal_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                hung = not ctx.halted
        finally:
            # Never leave a paused workload behind.
            _signal_group(proc, signal.SIGCONT)
            if proc.poll() is None:
                bc._kill_group(proc)
        reader.join(timeout=5)
        return proc.returncode, swings, hung

    rc, swings, hung = ctx.guarded(_go)
    fails = [ln for ln in lines if dc.STRESS_BAD.search(ln)]
    stage = {"key": key, "title": title, "seconds": seconds, "kind": "load", "rc": rc, "timed_out": hung,
             "ok": rc == 0 and not fails and not hung, "fail_lines": fails[:10], "bogo_ops_per_s": None,
             "swings": swings, "interrupted": ctx.stop.is_set(), "thermal_abort": ctx.runner.thermal_abort,
             **ctx.monitor.stage_stats(key)}
    ctx.runner.stages.append(stage)
    print(f"    -> {swings} swings, rc={rc}, peak {stage['temp_peak_c']}C", flush=True)
    return stage


def test_swing(ctx: dc.Context) -> None:
    seconds = STAGE_SECONDS["swing"][ctx.level]
    for period in SWING_PERIODS:
        stage = square_wave(ctx, seconds, period)
        ctx.judge(f"Load Swing {period:g}s", stage, f"{stage['swings'] if stage else 0} idle-to-full swings, all results verified")
    if ctx.halted:
        ctx.check("Light Burst Stability", "REVIEW", "not run: stopped earlier")
        return
    print(f"\n[Light bursts on random cores] {bc.fmt_duration(seconds)}", flush=True)
    ctx.monitor.stage = "bursts"
    end, bursts, bad = time.monotonic() + seconds, 0, []
    while time.monotonic() < end and not ctx.halted:
        core = random.choice(ctx.cores)
        lines, rc, timed_out = bc.run_stream(
            ["taskset", "-c", str(core["cpu"]), "stress-ng", "--cpu", "1", "--cpu-method", "all", "--verify",
             "--timeout", "1s"], timeout=30, echo=False, stop_event=ctx.stop)
        if ctx.stop.is_set():
            break
        bursts += 1
        fails = [ln for ln in lines if dc.STRESS_BAD.search(ln)]
        if fails or rc != 0 or timed_out:
            bad.append(f"{core['kind']}-core {core['id']}: {(fails or [f'rc={rc}'])[0][-100:]}")
        time.sleep(random.uniform(0.1, 1.2))
    ctx.fail_lines("light bursts", bad)
    if bad:
        ctx.check("Light Burst Stability", "FAIL", f"{len(bad)} of {bursts} bursts failed; first: {bad[0]}")
    else:
        ctx.check("Light Burst Stability", "REVIEW" if ctx.stop.is_set() else "PASS",
                  f"{bursts} short single-core bursts from idle, no errors")


# ── Vector math ───────────────────────────────────────────────────────────────

def test_vector(ctx: dc.Context) -> None:
    seconds = STAGE_SECONDS["vector"][ctx.level]
    everyone = ctx.cores
    if bc.tool_exists("mprime"):
        plan = [("SSE2 small FFT (L1)", 4, 32, False), ("Small FFT (L1/L2)", 4, 32, True),
                ("Medium FFT (L2)", 36, 160, True), ("Large FFT (L3 and memory)", 240, 1024, True)]
        if "avx" not in ctx.flags:
            plan = [(n, lo, hi, avx) for n, lo, hi, avx in plan if not avx or lo > 4]
        for i, (name, lo, hi, avx) in enumerate(plan):
            ctx.judge_mprime(f"mprime {name}", ctx.mprime(f"fft{i}", f"mprime {name}", seconds, everyone, lo, hi, avx=avx))
    else:
        ctx.check("mprime FFT Stages", "INFO", "mprime not installed - using stress-ng only")
    n = str(len(ctx.topo["online"]))
    short = max(15, seconds // 4)
    for name, args in [("Fused multiply-add", ["--fma", n]), ("Vector floating point", ["--vecfp", n]),
                       ("Vector integer", ["--vecmath", n]), ("Wide vectors", ["--vecwide", n]),
                       ("Floating point types", ["--fp", n])]:
        ctx.judge(name, ctx.stress(args[0].strip("-"), name, short, args), f"verified on {n} threads for {bc.fmt_duration(short)}")


# ── Caches ─────────────────────────────────────────────────────────────────────

def test_cache(ctx: dc.Context) -> None:
    seconds = STAGE_SECONDS["cache"][ctx.level]
    n = len(ctx.topo["online"])
    plan = [("L1 Cache", ["--l1cache", str(n)]),
            ("L2 Cache", ["--cache", str(n), "--cache-level", "2"]),
            ("L3 Cache", ["--cache", str(n), "--cache-level", "3"]),
            ("Core-to-Core Coherency", ["--cacheline", "1"]),
            ("Shared Memory Contention", ["--mcontend", str(max(2, n // 4))]),
            ("TLB Shootdown", ["--tlb-shootdown", str(max(2, n // 4))])]
    for i, (name, args) in enumerate(plan):
        ctx.judge(name, ctx.stress(f"cache{i}", name, seconds, args), f"verified for {bc.fmt_duration(seconds)}")


# ── Result comparison across cores ─────────────────────────────────────────────

def _aes(data: bytes) -> bytes:
    # A fixed, public test key: the point is that every core gives the same answer.
    r = subprocess.run(["openssl", "enc", "-aes-256-ctr", "-K", "42" * 32, "-iv", "24" * 16],
                       input=data, capture_output=True, timeout=30, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"openssl rc={r.returncode}")
    return r.stdout


def verify_workloads(with_aes: bool) -> dict:
    """Deterministic calculations; each returns a digest that must match on every core and every loop."""
    data = random.Random(1291).randbytes(1 << 20)
    text = (b"PNWC bench verification block " * 40000)[: 1 << 20]

    def h(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()[:24]

    def packed(mod, *args):
        def _run():
            blob = mod.compress(text + data[: 1 << 17], *args)
            if mod.decompress(blob) != text + data[: 1 << 17]:
                return "decompressed data differs"
            return h(blob)
        return _run

    def float_math():
        acc = 0.0
        for i in range(1, 60000):
            acc += math.sin(i) * math.sqrt(i) / math.log(i + 1)
        return repr(acc)

    work = {"sha256": lambda: h(data), "sha512": lambda: hashlib.sha512(data).hexdigest()[:24],
            "blake2b": lambda: hashlib.blake2b(data).hexdigest()[:24], "crc32": lambda: str(zlib.crc32(data)),
            "zlib": packed(zlib, 6), "bz2": packed(bz2, 5), "lzma": packed(lzma), "float math": float_math,
            "big integers": lambda: h(str(pow(3, 2**14 + 1, 2**4423 - 1)).encode())}
    if with_aes:
        work["aes-256"] = lambda: h(_aes(data))
    return work


def verify_worker(cpu: int, seconds: float) -> int:
    """Child process: pinned to one CPU, repeats every workload and reports what it saw as JSON."""
    os.sched_setaffinity(0, {cpu})
    work = verify_workloads(shutil.which("openssl") is not None)
    first: dict[str, str] = {}
    changed: list[str] = []
    loops, end = 0, time.monotonic() + seconds
    while loops == 0 or time.monotonic() < end:
        for name, fn in work.items():
            try:
                got = fn()
            except Exception as exc:  # noqa: BLE001 - a failed decompression is exactly what we look for
                got = f"{type(exc).__name__}: {exc}"
            if first.setdefault(name, got) != got:
                changed.append(name)
        loops += 1
    print(json.dumps({"cpu": cpu, "loops": loops, "digests": first, "changed": sorted(set(changed))}))
    return 0


def compare_verify(results: dict[int, dict | None]) -> tuple[list[str], list[str]]:
    """Return (wrong-answer descriptions, CPUs that gave no answer). The majority answer is taken as correct."""
    wrong, silent = [], [f"CPU {c}" for c, r in sorted(results.items()) if not r]
    good = {c: r for c, r in results.items() if r}
    for name in sorted({n for r in good.values() for n in r["digests"]}):
        votes = collections.Counter(r["digests"].get(name) for r in good.values())
        truth = votes.most_common(1)[0][0]
        for cpu, r in sorted(good.items()):
            if r["digests"].get(name) != truth:
                wrong.append(f"CPU {cpu}: {name} gave a different answer")
            elif name in r["changed"]:
                wrong.append(f"CPU {cpu}: {name} changed between loops")
    return wrong, silent


def _verify_run(ctx: dc.Context, cpus: list[int], seconds: float) -> dict[int, dict | None]:
    out: dict[int, dict | None] = {}

    def _one(cpu: int):
        lines, _rc, _t = bc.run_stream([sys.executable, os.path.abspath(__file__), "--verify-worker", str(cpu), str(seconds)],
                                       timeout=seconds + 90, echo=False, stop_event=ctx.stop)
        try:
            out[cpu] = json.loads(lines[-1])
        except (IndexError, ValueError):
            out[cpu] = None
            ctx.fail_lines(f"CPU {cpu}", lines[-3:])

    threads = [threading.Thread(target=_one, args=(c,), daemon=True) for c in cpus]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def test_verify(ctx: dc.Context) -> None:
    seconds = STAGE_SECONDS["verify"][ctx.level]
    print(f"\n[Same answers, one core at a time] {len(ctx.cores)} cores", flush=True)
    ctx.monitor.stage = "verify1"
    single: dict[int, dict | None] = {}
    for core in ctx.cores:
        if ctx.halted:
            break
        single.update(_verify_run(ctx, [core["cpu"]], 1.0))
    together: dict[int, dict | None] = {}
    if not ctx.halted:
        print(f"\n[Same answers, all {len(ctx.topo['online'])} CPUs at once] {bc.fmt_duration(seconds)}", flush=True)
        ctx.monitor.stage = "verify2"
        together = ctx.guarded(lambda: _verify_run(ctx, ctx.topo["online"], seconds))
    if ctx.halted:
        ctx.check("Result Comparison", "REVIEW", "stopped early")
        return
    for name, res in (("Result Comparison, single core", single), ("Result Comparison, all cores", together)):
        wrong, silent = compare_verify(res)
        ctx.fail_lines(name, wrong)
        loops = sum(r["loops"] for r in res.values() if r)
        if wrong:
            ctx.check(name, "FAIL", f"{len(wrong)} wrong answer(s): {'; '.join(wrong[:3])}")
        elif silent:
            ctx.check(name, "FAIL", f"the check crashed on {', '.join(silent)}")
        else:
            ctx.check(name, "PASS", f"{len(res)} CPUs agreed on every hash, compression, AES and math result ({loops} loops)")


# ── Performance against earlier results ────────────────────────────────────────

def _bench_scores(ctx: dc.Context) -> dict[str, float]:
    threads = len(ctx.topo["online"])
    fast = max(ctx.cores, key=lambda c: c["rated_mhz"] or 0)["cpu"]
    jobs = []
    if bc.tool_exists("7z"):
        rx = r"^Tot:.*\s(\d+)\s*$"
        jobs += [("7-Zip 1 thread", ["taskset", "-c", str(fast), "7z", "b", "1", "-mmt1"], rx, 1),
                 (f"7-Zip {threads} threads", ["7z", "b", "1", f"-mmt{threads}"], rx, 1)]
    if bc.tool_exists("sysbench"):
        rx = r"events per second:\s+([\d.]+)"
        jobs += [(f"sysbench {n} thread{'s' if n > 1 else ''}",
                  [*(["taskset", "-c", str(fast)] if n == 1 else []), "sysbench", "cpu", "--cpu-max-prime=20000",
                   f"--threads={n}", "--time=8", "run"], rx, 1) for n in (1, threads)]
    if bc.tool_exists("openssl"):
        jobs.append(("AES-256-GCM MB/s", ["taskset", "-c", str(fast), "openssl", "speed", "-seconds", "3", "-bytes", "16384",
                                          "-evp", "aes-256-gcm"], r"^AES-256-GCM\s+([\d.]+)k", 0.001))
    scores = {}
    for name, cmd, rx, scale in jobs:
        if ctx.halted:
            break
        print(f"\n[{name}]", flush=True)
        ctx.monitor.stage = "bench"
        lines, rc, _ = ctx.guarded(lambda c=cmd: bc.run_stream(c, timeout=300, echo=False, stop_event=ctx.stop))
        found = [m.group(1) for ln in lines if (m := re.search(rx, ln))]
        if rc == 0 and found:
            scores[name] = round(float(found[-1]) * scale, 1)
            print(f"    {scores[name]:,.0f}")
        elif not ctx.halted:
            ctx.check(f"Speed: {name}", "REVIEW", f"no score (rc={rc})")
    return scores


def test_bench(ctx: dc.Context) -> None:
    scores = _bench_scores(ctx)
    if not scores:
        ctx.check("Speed", "REVIEW", "no benchmark finished (install 7z, sysbench or openssl)")
        return
    ctx.metrics["scores"] = scores
    result = dc.compare_baseline(f"cpu: {ctx.ident['model_name']}", scores, store=not ctx.halted)
    ctx.checks += dc.baseline_checks("Speed", result)


# ── Power limits and sleep states ──────────────────────────────────────────────

def limiting_factor(clock: float | None, rated: float | None, watts: float | None, limit: float | None,
                    throttled: int, temp: float | None, tjmax: float | None) -> str:
    """Name what held the clocks back under load, from what was measured."""
    if throttled or (temp and tjmax and temp >= tjmax - 1):
        return "heat"
    if watts and limit and watts >= limit * 0.95:
        return "power limit"
    if clock and rated and clock >= rated * 0.93:
        return "nothing"
    return "unknown" if watts is None else "current, voltage or the normal all-core clock limit"


def _idle_residency(cpus: list[int]) -> dict[str, int]:
    out: collections.Counter = collections.Counter()
    for c in cpus:
        base = f"{ict.CPU_ROOT}/cpu{c}/cpuidle"
        try:
            states = os.listdir(base)
        except OSError:
            continue
        for s in states:
            out[bc.read_text(f"{base}/{s}/name") or s] += bc.read_int(f"{base}/{s}/time") or 0
    return dict(out)


def test_power(ctx: dc.Context) -> None:
    limits = ict.power_limits()
    text = ", ".join(f"{k} {v:g} W" for k, v in limits.items()) or "not exposed"
    tau = bc.read_int(f"{ict.RAPL_PKG}/constraint_0_time_window_us")
    if tau:
        text += f", long-term window {tau / 1e6:.0f}s"
    ctx.check("Power Limits", "INFO", text)
    if bc.read_text(f"{ict.CPU_ROOT}/intel_pstate/no_turbo") == "1":
        ctx.check("Turbo", "REVIEW", "turbo boost is disabled in the BIOS or OS")

    print(f"\n[Idle sleep states] {IDLE_SECONDS}s", flush=True)
    ctx.monitor.stage = "idle"
    t0, before = time.monotonic(), _idle_residency(ctx.topo["online"])
    ctx.stop.wait(IDLE_SECONDS)
    window = (time.monotonic() - t0) * 1e6 * len(ctx.topo["online"])
    share = {k: 100 * (v - before.get(k, 0)) / window for k, v in _idle_residency(ctx.topo["online"]).items()}
    deep = sum(v for k, v in share.items() if re.search(r"C([6-9]|10)", k))
    idle = ctx.monitor.stage_stats("idle")
    if share:
        note = ", ".join(f"{k} {v:.0f}%" for k, v in share.items() if v >= 0.5)
        ctx.check("Idle Sleep States", "PASS" if deep >= 40 else "REVIEW",
                  f"{note}; idle {ict.fmt(idle['temp_avg_c'], 'C')}, {ict.fmt(idle['watts_avg'], ' W')}"
                  + ("" if deep >= 40 else " - deep sleep is little used: C-states may be off in the BIOS, or the PC is busy"))
    if ctx.halted:
        return
    seconds = POWER_SECONDS[ctx.level]
    stage = ctx.stress("power", "Sustained power", seconds, ["--matrix", str(len(ctx.topo["online"]))])
    ctx.judge("Sustained Load", stage, f"verified for {bc.fmt_duration(seconds)}")
    if stage:
        rated = max((c["rated_mhz"] or 0 for c in ctx.cores), default=0) or None
        thr = stage["core_throttle_events"] + stage["pkg_throttle_events"]
        what = limiting_factor(stage["p_avg_mhz"], rated, stage["watts_avg"], limits.get("long_term"), thr,
                               stage["temp_peak_c"], ctx.monitor.tjmax)
        ctx.metrics["limiting_factor"] = what
        ctx.check("Clock Limiting Factor", "REVIEW" if what == "heat" else "INFO",
                  f"{what}: average {ict.fmt(stage['p_avg_mhz'], ' MHz')} at {ict.fmt(stage['watts_avg'], ' W')}, "
                  f"peak {ict.fmt(stage['temp_peak_c'], 'C')}")


def test_torture(ctx: dc.Context) -> None:
    if not bc.tool_exists("mprime"):
        ctx.check("mprime Blend", "REVIEW", "mprime is not installed")
        return
    avail = next((int(ln.split()[1]) // 1024 for ln in (bc.read_text("/proc/meminfo") or "").splitlines()
                  if ln.startswith("MemAvailable")), 4096)
    ctx.judge_mprime("mprime Blend", ctx.mprime("blend", "mprime blend, every thread", STAGE_SECONDS["torture"][ctx.level],
                                                ctx.cores, 4, 8192, mem_mib=max(512, int(avail * 0.6)), smt=True))


# ── Entry point ────────────────────────────────────────────────────────────────

TESTS = {
    "cores": ("Per-core cycling", test_cores),
    "swing": ("Load swings and light bursts", test_swing),
    "vector": ("Vector math (SSE/AVX/FMA)", test_vector),
    "cache": ("Cache and coherency", test_cache),
    "verify": ("Same answers on every core", test_verify),
    "bench": ("Speed against earlier results", test_bench),
    "power": ("Power limits and sleep states", test_power),
    "torture": ("mprime torture (blend)", test_torture),
}
GROUPS = {"quickscreen": ["verify", "cores", "bench"], "stability": ["cores", "swing", "vector", "cache", "verify"]}


def durations() -> dict:
    """Seconds per test and level, for progress bars. Core count is read from this machine."""
    cores = len(dc.physical_cores(ict.topology())) or 8
    s = STAGE_SECONDS
    return {
        "cores": {k: cores * (v + 2) for k, v in CORE_SECONDS.items()},
        "swing": {k: v * 4 + 10 for k, v in s["swing"].items()},
        "vector": {k: v * 4 + 5 * max(15, v // 4) + 20 for k, v in s["vector"].items()},
        "cache": {k: v * 6 + 15 for k, v in s["cache"].items()},
        "verify": {k: v + cores * 3 + 10 for k, v in s["verify"].items()},
        "bench": {k: 75 for k in dc.LEVELS},
        "power": {k: v + IDLE_SECONDS + 5 for k, v in POWER_SECONDS.items()},
        "torture": dict(s["torture"]),
    }


NOTES = """- A **FAIL** in any verified stage is a wrong answer or a crash under load, not a slow result. Load BIOS
  defaults (no overclock or undervolt), update the BIOS and retest before blaming the CPU.
- **Per-Core** tests run one core at a time at its highest clock. One failing core with the rest clean points
  at the CPU rather than RAM or cooling.
- **Load Swing** and **Light Burst** failures with clean steady-load tests point at voltage regulation: the
  board's VRM, the PSU, an undervolt or a degraded CPU.
- **Speed** compares with earlier results on this bench. The first result for a CPU model only sets the
  reference. Heat lowers it, so read it together with Peak Temperature."""


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--verify-worker"]:
        return verify_worker(int(argv[1]), float(argv[2]))
    return dc.run(argv, script=SCRIPT, title="PNWC CPU Deep Test Report", prefix="CPU_Deep", tests=TESTS,
                  durations=durations(), notes=NOTES, groups=GROUPS, root_hint="package power will not be recorded.")


if __name__ == "__main__":
    sys.exit(main())
