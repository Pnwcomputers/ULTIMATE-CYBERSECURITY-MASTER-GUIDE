#!/usr/bin/env python3
"""
deep_common.py — shared engine for cpu_deep_tester.py and ram_deep_tester.py.

Provides the test context (telemetry, thermal cutoff, checks), a controlled
mprime runner, stored performance baselines, and the common entry point that
writes the Markdown report and the JSON result bench_menu.py reads.

Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pwd
import re
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common as bc  # noqa: E402
import intel_cpu_tester as ict  # noqa: E402

LEVELS = ("quick", "standard", "burnin")
BASELINE_REVIEW = 0.90        # REVIEW when a score is below this share of the stored median
BASELINE_KEEP = 20            # results kept per CPU/RAM configuration

MPRIME_BAD = re.compile(r"FATAL ERROR|Hardware failure detected|ROUND ?OFF|ILLEGAL SUMOUT|SUM\(INPUTS\)|"
                        r"TORTURE TEST FAILED|Possible hardware failure|completed \d+ tests.* [1-9]\d* errors", re.I)
STRESS_BAD = re.compile(r"\bfail:|\bfailed: [1-9]|verification failed|unsuccessful run")


# ── System description ─────────────────────────────────────────────────────────

def physical_cores(topo: dict) -> list[dict]:
    """One entry per physical core: its first logical CPU, siblings and type (P, E or core)."""
    cores, seen = [], set()
    for cpu in topo["online"]:
        base = f"{ict.CPU_ROOT}/cpu{cpu}/topology"
        siblings = bc.parse_cpu_list(bc.read_text(f"{base}/thread_siblings_list")) or [cpu]
        key = tuple(siblings)
        if key in seen:
            continue
        seen.add(key)
        kind = ("P" if cpu in topo["p"] else "E") if topo["hybrid"] else "core"
        cores.append({"cpu": cpu, "siblings": siblings, "kind": kind,
                      "id": bc.read_int(f"{base}/core_id"),
                      "rated_mhz": (ict.cpu_khz(cpu, "cpuinfo_max_freq") or 0) / 1000 or None})
    return cores


def cpu_flags() -> set[str]:
    for line in (bc.read_text("/proc/cpuinfo") or "").splitlines():
        if line.startswith("flags"):
            return set(line.split(":", 1)[1].split())
    return set()


def desktop_ids() -> tuple[str, int, int]:
    """(home, uid, gid) of the person at the desk, even when running under sudo."""
    name = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and name and name != "root":
        try:
            p = pwd.getpwnam(name)
            return p.pw_dir, p.pw_uid, p.pw_gid
        except KeyError:
            pass
    return os.path.expanduser("~"), os.getuid(), os.getgid()


# ── Performance baselines ──────────────────────────────────────────────────────

def baseline_path() -> str:
    override = os.environ.get("PNWC_BASELINES")
    return override or os.path.join(desktop_ids()[0], ".config", "pnwc-bench", "baselines.json")


def load_baselines() -> dict:
    try:
        with open(baseline_path()) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def compare_baseline(config: str, scores: dict[str, float], store: bool = True) -> dict[str, dict]:
    """
    Compare scores with the median of earlier results for the same configuration,
    then store the ones that look normal. A slow result is never stored, so one
    faulty CPU cannot drag the reference down.
    """
    data = load_baselines()
    entry = data.setdefault(config, {})
    out = {}
    for name, value in scores.items():
        past = [v for v in entry.get(name, []) if isinstance(v, (int, float)) and v > 0]
        median = statistics.median(past) if past else None
        ratio = value / median if median else None
        status = "INFO" if ratio is None else ("PASS" if ratio >= BASELINE_REVIEW else "REVIEW")
        out[name] = {"value": value, "median": median, "count": len(past), "ratio": ratio, "status": status,
                     "stored": store and status != "REVIEW"}
        if store and status != "REVIEW":
            entry[name] = (past + [round(value, 2)])[-BASELINE_KEEP:]
    if store:
        _, uid, gid = desktop_ids()
        path = baseline_path()
        folder = os.path.dirname(path)
        try:
            os.makedirs(folder, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(data, fh, indent=1)
                fh.write("\n")
            os.replace(tmp, path)
            for p in (folder, path):
                shutil.chown(p, uid, gid)
        except OSError as exc:
            print(f"    [!] Could not save the baseline: {exc}")
    return out


def baseline_checks(prefix: str, result: dict[str, dict], unit: str = "") -> list[dict]:
    checks = []
    for name, r in result.items():
        if r["ratio"] is None:
            detail = (f"{r['value']:,.0f}{unit} - first result for this configuration"
                      + (", saved as the reference" if r["stored"] else ""))
        else:
            detail = (f"{r['value']:,.0f}{unit}, {r['ratio'] * 100:.0f}% of the median of {r['count']} earlier "
                      f"result(s) ({r['median']:,.0f}{unit})")
        checks.append(bc.check(f"{prefix}: {name}", r["status"], detail))
    return checks


# ── Test context ───────────────────────────────────────────────────────────────

class Context:
    """Everything one run shares: telemetry, stop flag, thermal cutoff, checks and report sections."""

    def __init__(self, level: str, csv_path: str):
        self.level = level
        self.topo = ict.topology()
        self.ident = ict.cpu_identity()
        self.cores = physical_cores(self.topo)
        self.flags = cpu_flags()
        self.stop = threading.Event()
        self.monitor = ict.CpuMonitor(self.topo, csv_path)
        self.runner = ict.Runner(self.monitor, self.stop)
        self.abort_temp: float | None = None
        self.checks: list[dict] = []
        self.sections: list[tuple[str, str]] = []
        self.failures: list[str] = []
        self.metrics: dict = {}
        self.start_epoch = time.time()
        self.started = datetime.datetime.now()

    @property
    def halted(self) -> bool:
        return self.stop.is_set() or self.runner.thermal_abort

    def check(self, name: str, status: str, detail: str) -> None:
        self.checks.append(bc.check(name, status, detail))

    def fail_lines(self, title: str, lines: list[str]) -> None:
        self.failures += [f"[{title}] {ln}" for ln in lines[:15]]

    def guarded(self, fn):
        """Run fn() with the thermal cutoff active."""
        done = threading.Event()
        guard = threading.Thread(target=self.runner._thermal_guard, args=(self.abort_temp, done), daemon=True)
        guard.start()
        try:
            return fn()
        finally:
            done.set()
            guard.join(timeout=ict.POLL_S + 2)

    def judge(self, name: str, stage: dict | None, good: str) -> None:
        """Turn one load stage into a check. Wrong results FAIL; a run that could not finish is REVIEW."""
        if stage is None:
            self.check(name, "REVIEW", "not run: stopped earlier")
        elif stage["fail_lines"]:
            self.check(name, "FAIL", stage["fail_lines"][0][-150:])
            self.fail_lines(name, stage["fail_lines"])
        elif stage["interrupted"]:
            self.check(name, "REVIEW", "interrupted")
        elif stage["thermal_abort"]:
            self.check(name, "REVIEW", "stopped early by the temperature cutoff")
        elif stage["rc"] == 3 and not stage["timed_out"]:
            self.check(name, "INFO", "not supported on this system - skipped")
        elif not stage["ok"]:
            how = "hung and was killed" if stage["timed_out"] else f"crashed or exited early (rc={stage['rc']})"
            self.check(name, "FAIL", f"the workload {how} under load")
        else:
            self.check(name, "PASS", good)

    def stress(self, key: str, title: str, seconds: int, args: list[str], cpus: list[int] | None = None) -> dict | None:
        """One verified stress-ng stage through the shared runner."""
        before = len(self.runner.stages)
        self.runner.stress(key, title, seconds, args, cpus=cpus, abort_temp=self.abort_temp)
        return self.runner.stages[-1] if len(self.runner.stages) > before else None

    def mprime(self, key: str, title: str, seconds: int, cores: list[dict], min_fft: int, max_fft: int,
               mem_mib: int = 0, avx: bool = True, smt: bool = False) -> dict | None:
        """
        mprime torture test limited to the given cores and FFT sizes (in K).
        Affinity comes from taskset, so mprime's own pinning is switched off.
        """
        if self.halted:
            return None
        cpus = sorted(c for core in cores for c in (core["siblings"] if smt else [core["cpu"]]))
        print(f"\n[{title}] {bc.fmt_duration(seconds)}\n    mprime on {len(cores)} core(s), FFT {min_fft}K-{max_fft}K"
              + (f", {mem_mib} MiB RAM" if mem_mib else ""), flush=True)
        conf = ["V30OptionsConverted=1", "StressTester=1", "UsePrimenet=0", "EnableSetAffinity=0",
                f"MinTortureFFT={min_fft}", f"MaxTortureFFT={max_fft}", f"TortureMem={mem_mib}",
                "TortureAlternateInPlace=0" if mem_mib else "TortureAlternateInPlace=1",
                "TortureTime=1", "TortureThreads=1", f"TortureCores={len(cores)}",
                f"TortureHyperthreading={1 if smt else 0}"]
        if not avx:
            conf += ["CpuSupportsAVX512F=0", "CpuSupportsAVX2=0", "CpuSupportsFMA3=0", "CpuSupportsAVX=0"]
        self.monitor.stage = key
        with tempfile.TemporaryDirectory(prefix="pnwc-mprime-") as work:
            with open(os.path.join(work, "prime.txt"), "w") as fh:
                fh.write("\n".join(conf) + "\n")
            cmd = ["taskset", "-c", ict.cpu_list_arg(cpus), "mprime", "-t", f"-W{work}"]
            lines, rc, timed_out = self.guarded(lambda: bc.run_stream(
                cmd, timeout=seconds, label="mprime", echo=("rror", "FATAL", "ailure"), stop_event=self.stop, cwd=work))
            results = (bc.read_text(os.path.join(work, "results.txt")) or "").splitlines()
        fails = [ln for ln in [*results, *lines] if MPRIME_BAD.search(ln)]
        passed = sum(1 for ln in results if re.search(r"Self-test \S+ passed", ln))
        finished = sum(1 for ln in lines if re.search(r"completed [1-9]\d* tests", ln))
        stats = self.monitor.stage_stats(key)
        # mprime runs until it is killed, so reaching the time limit is the normal outcome.
        stage = {"key": key, "title": title, "seconds": seconds, "kind": "load", "rc": rc, "timed_out": False,
                 "ok": timed_out and not fails, "fail_lines": fails[:10], "self_tests_passed": passed,
                 "workers": len(cores) * (2 if smt else 1), "workers_finished": finished,
                 "bogo_ops_per_s": None, "interrupted": self.stop.is_set(),
                 "thermal_abort": self.runner.thermal_abort, **stats}
        self.runner.stages.append(stage)
        print(f"    -> {passed} self-test(s) passed, {len(fails)} error line(s), peak {stats['temp_peak_c']}C", flush=True)
        return stage

    def judge_mprime(self, name: str, stage: dict | None) -> None:
        if stage and stage["ok"] and not stage["self_tests_passed"] and not stage["interrupted"]:
            self.check(name, "REVIEW", f"no errors in {bc.fmt_duration(stage['seconds'])}, but no self-test had time "
                                       "to finish: use a longer profile")
            return
        good = ""
        if stage:
            good = f"{stage['self_tests_passed']} FFT self-test(s) passed in {bc.fmt_duration(stage['seconds'])}"
            if stage["workers_finished"] < stage["workers"]:
                good += (f"; {stage['workers_finished']} of {stage['workers']} workers finished one, the rest ran without "
                         "errors (a longer profile completes more)")
        self.judge(name, stage, good)


# ── Common checks, report and entry point ──────────────────────────────────────

def common_checks(ctx: Context) -> None:
    hw, hits = bc.kernel_check("Kernel Hardware Errors", ctx.start_epoch, bc.HW_FAULT_PATTERNS, "FAIL")
    ctx.checks.append(hw)
    ctx.fail_lines("kernel", hits)
    if hw["status"] != "REVIEW":
        inst, _ = bc.kernel_check("Kernel Instability Events", ctx.start_epoch, bc.INSTABILITY_PATTERNS, "REVIEW")
        ctx.checks.append(inst)
    samples = ctx.monitor.samples
    temps = [s["max_core_temp_c"] for s in samples if s["max_core_temp_c"] is not None]
    tj = ctx.monitor.tjmax
    if not temps:
        ctx.check("Peak Temperature", "REVIEW", "no CPU temperature sensor readings (run sensors-detect)")
    else:
        peak = max(temps)
        limit = f"TjMax {tj:.0f}C" if tj else "TjMax unknown"
        if ctx.runner.thermal_abort:
            ctx.check("Peak Temperature", "FAIL", f"peak {peak:.0f}C - held above the limit, workload stopped ({limit})")
        elif tj and peak >= tj - ict.TEMP_REVIEW_MARGIN_C:
            ctx.check("Peak Temperature", "REVIEW", f"peak {peak:.0f}C, {limit}: check cooler mount, paste, pump/fans "
                                                    "and BIOS power limits")
        else:
            ctx.check("Peak Temperature", "PASS", f"peak {peak:.0f}C ({limit})")
    if samples:
        thr = sum(samples[-1][k] - samples[0][k] for k in ("core_throttle", "pkg_throttle"))
        ctx.check("Thermal Throttling", "REVIEW" if thr else "PASS",
                  f"{thr} thermal-throttle event(s) during the run" if thr else "throttle counters did not increase")


def stage_table(ctx: Context) -> str:
    stages = [s for s in ctx.runner.stages if s["kind"] == "load"]
    if not stages:
        return ""
    rows = ["| Stage | Time | Result | Peak °C | P avg MHz | E avg MHz | Avg W | Throttle |",
            "| :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: |"]
    for s in stages:
        res = "✅" if s["ok"] else ("⚠️ stopped" if s["interrupted"] or s["thermal_abort"] else f"❌ rc={s['rc']}")
        rows.append(f"| {s['title']} | {bc.fmt_duration(s['seconds'])} | {res} | {ict.fmt(s['temp_peak_c'])} | "
                    f"{ict.fmt(s['p_avg_mhz'])} | {ict.fmt(s['e_avg_mhz'])} | {ict.fmt(s['watts_avg'])} | "
                    f"{s['core_throttle_events'] + s['pkg_throttle_events']} |")
    return "\n".join(rows)


def write_report(path: str, title: str, script: str, ctx: Context, tests: list[str], names: dict[str, str],
                 verdict: str, client: str, notes: str, csv_path: str) -> None:
    dmi = "/sys/class/dmi/id"
    parts = [f"# {title}\n",
             (f"**Prepared For:** {client}\n" if client else "")
             + f"**Date:** {ctx.started:%Y-%m-%d %H:%M:%S}\n**Tests:** {', '.join(names[t] for t in tests)}\n"
             f"**Length:** {ctx.level}\n**CPU:** {ctx.ident['model_name']} (microcode {ctx.ident['microcode']})\n"
             f"**Board / BIOS:** {bc.read_text(f'{dmi}/board_name')} / {bc.read_text(f'{dmi}/bios_version')}\n",
             f"## Overall Verdict: {verdict}\n", bc.checks_table(ctx.checks) + "\n"]
    table = stage_table(ctx)
    if table:
        parts.append(f"## Load Stages\n\n{table}\n")
    parts += [f"## {head}\n\n{body}\n" for head, body in ctx.sections]
    if ctx.failures:
        parts.append("## Failure Output\n\n```text\n" + "\n".join(ctx.failures[:80]) + "\n```\n")
    parts.append(f"## How To Read This\n\n{notes}\n- Telemetry for every sample is in `{os.path.basename(csv_path)}`.\n")
    parts.append(f"---\n*Generated by PNWC {script}*\n")
    with open(path, "w") as fh:
        fh.write("\n".join(parts))


def estimate(durations: dict, tests: list[str], level: str) -> int:
    return sum(durations[t][level] for t in tests if t in durations) + 10


def run(argv: list[str] | None, *, script: str, title: str, prefix: str, tests: dict, durations: dict, notes: str,
        groups: dict[str, list[str]], root_hint: str) -> int:
    """Shared entry point. tests maps a key to (name, function(ctx))."""
    ap = argparse.ArgumentParser(description=title, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="tests:\n" + "\n".join(f"  {k:<12} {v[0]}" for k, v in tests.items())
                                 + "\n\ngroups:\n" + "\n".join(f"  {k:<12} {', '.join(v)}" for k, v in groups.items()))
    ap.add_argument("--tests", default="all", help="comma-separated tests or groups (default: all)")
    ap.add_argument("--level", choices=LEVELS, default="standard", help="test length")
    ap.add_argument("--client", default="", help="client name for the report")
    ap.add_argument("--abort-temp", type=float, default=None, metavar="C",
                    help="stop when a core holds at/above this temperature (default: TjMax + 2)")
    ap.add_argument("--non-interactive", action="store_true", help="accepted for bench_menu.py; this script never prompts")
    ap.add_argument("--json-out", default="", help="path for the machine-readable result file")
    args = ap.parse_args(argv)

    chosen: list[str] = []
    for tok in [t.strip() for t in args.tests.split(",") if t.strip()]:
        found = list(tests) if tok == "all" else groups.get(tok) or ([tok] if tok in tests else None)
        if found is None:
            ap.error(f"unknown test '{tok}'")
        chosen += [t for t in found if t not in chosen]
    if not chosen:
        ap.error("no tests chosen")

    ts = bc.now_stamp()
    tag = chosen[0] if len(chosen) == 1 else "group"
    base = os.path.join(os.getcwd(), f"{prefix}_{tag}_{ts}")
    report_path, csv_path, json_path = base + ".md", base + "_telemetry.csv", args.json_out or base + ".json"
    print("=" * 60 + f"\n  {title}  ({args.level})\n" + "=" * 60)
    if os.geteuid() != 0:
        print(f"  [!] Not running as root: {root_hint}")
    if not bc.tool_exists("stress-ng"):
        print("❌  stress-ng is not installed:  sudo pacman -S --needed stress-ng")
        bc.write_result(json_path, script, "ERROR", [bc.check("Prerequisites", "FAIL", "stress-ng not installed")],
                        client=args.client)
        return bc.EXIT_CODES["ERROR"]

    ctx = Context(args.level, csv_path)
    bc.install_sigint(ctx.stop)
    ctx.monitor.start()
    time.sleep(ict.POLL_S + 0.5)
    if ctx.monitor.has_temperature():
        ctx.abort_temp = args.abort_temp or ((ctx.monitor.tjmax + 2) if ctx.monitor.tjmax else None)
    else:
        print("  [!] No CPU temperature sensor found - thermal cutoff is NOT active.")
    try:
        for n, key in enumerate(chosen, 1):
            if ctx.halted:
                ctx.check(tests[key][0], "REVIEW", "not run: stopped earlier")
                continue
            print(f"\n{'─' * 60}\n{n}/{len(chosen)}  {tests[key][0]}\n{'─' * 60}", flush=True)
            try:
                tests[key][1](ctx)
            except Exception as exc:  # noqa: BLE001 - one broken test must not lose the others' results
                ctx.check(tests[key][0], "REVIEW", f"the test script hit an error: {type(exc).__name__}: {exc}")
    finally:
        bc.kill_children()
        ctx.monitor.stop()
    common_checks(ctx)

    verdict = bc.overall_verdict(ctx.checks, interrupted=ctx.stop.is_set())
    write_report(report_path, title, script, ctx, chosen, {k: v[0] for k, v in tests.items()}, verdict,
                 args.client, notes, csv_path)
    bc.write_result(json_path, script, verdict, ctx.checks, client=args.client, started=ctx.start_epoch,
                    metrics={"level": args.level, "tests": chosen, "cpu": ctx.ident, "stages": ctx.runner.stages,
                             **ctx.metrics},
                    artifacts={"report": report_path, "telemetry_csv": csv_path})
    print(f"\n{bc.ICONS.get(verdict, '')}  Verdict: {verdict}")
    for c in ctx.checks:
        print(f"    {c['status']:<7} {c['name']}: {c['detail']}")
    print(f"\n    Report -> {report_path}\n    Result -> {json_path}")
    return bc.EXIT_CODES.get(verdict, 3)
