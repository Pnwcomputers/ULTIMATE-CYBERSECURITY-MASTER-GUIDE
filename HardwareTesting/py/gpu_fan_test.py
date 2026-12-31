#!/usr/bin/env python3
"""
gpu_fan_test.py — PNWC GPU stock-vs-max fan comparison v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Runs the same GPU load twice, first with the card's automatic fan control and
then with every fan at maximum, and compares the results to show whether a
fault depends on heat.

  sudo python3 gpu_fan_test.py --client "Client Name"
  sudo python3 gpu_fan_test.py --duration 300
  sudo python3 gpu_fan_test.py --restore      # put the fans back on automatic

Each run is nvidia_gpu_tester.py with a VRAM test, then gpu-burn (or glmark2
when gpu-burn is not installed). The card cools down between the runs.

The fans go back to automatic control when the test ends, fails or is stopped.
A small guard process does the same if this script is killed.

NVIDIA only (Maxwell or newer, with fans the driver can control). Changing the
fan speed needs root; the load itself runs as the desktop user.
Only the GPU core temperature is measured: VRAM and VRM heat is not.

Exit code: 0 PASS, 1 FAIL, 2 REVIEW/INCOMPLETE, 3 could not run.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import json
import os
import signal
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_common as bc  # noqa: E402
import bench_run as br  # noqa: E402

SCRIPT = "gpu_fan_test.py v1.0"
SAMPLE_S = 2
VRAM_MAX_S = 300        # the VRAM part of each run is never longer than this
COOL_MAX_S = 300        # longest cooldown between the runs
COOL_MARGIN_C = 3       # cooled down = within this many C of the first run's start
HOT_C = 80              # still this hot at max fan = heat is not leaving the card
WARM_C = 70             # below this, a small temperature drop means nothing
SMALL_DROP_C = 5
FAN_GAP_PCT = 20        # fan speeds must differ this much to judge the drop
POLICY_AUTO = 0         # NVML_FAN_POLICY_TEMPERATURE_CONTINOUS_SW

HEAT_CHECKS = {"Load Temperature", "Thermal Throttling"}
# Setup problems that extra airflow cannot change; kept out of the comparison.
SETUP_CHECKS = {"PCIe Link", "GPU Engaged", "Renderer Path", "VRAM Coverage", "Tests Not Run"}


class NvmlError(RuntimeError):
    pass


class _FanInfo(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint), ("fan", ctypes.c_uint), ("speed", ctypes.c_uint)]


class GpuFans:
    """Fan readings and control for one GPU through the driver's own library (NVML)."""

    def __init__(self, index: int = 0):
        try:
            self.lib = ctypes.CDLL("libnvidia-ml.so.1")
        except OSError as exc:
            raise NvmlError(f"NVIDIA driver library not found: {exc}") from exc
        self.lib.nvmlErrorString.restype = ctypes.c_char_p
        self._call("nvmlInit_v2")
        self.dev = ctypes.c_void_p()
        self._call("nvmlDeviceGetHandleByIndex_v2", ctypes.c_uint(index), ctypes.byref(self.dev))
        self.count = self._uint("nvmlDeviceGetNumFans")
        if not self.count:
            raise NvmlError("this card has no fans the driver can control")
        lo, hi = ctypes.c_uint(), ctypes.c_uint()
        self._call("nvmlDeviceGetMinMaxFanSpeed", self.dev, ctypes.byref(lo), ctypes.byref(hi))
        self.max_pct = hi.value

    def _call(self, name: str, *args) -> None:
        try:
            rc = getattr(self.lib, name)(*args)
        except AttributeError as exc:
            raise NvmlError(f"{name}: not in this driver") from exc
        if rc != 0:
            raise NvmlError(f"{name}: {self.lib.nvmlErrorString(rc).decode()}")

    def _uint(self, name: str, *args) -> int:
        val = ctypes.c_uint()
        self._call(name, self.dev, *args, ctypes.byref(val))
        return val.value

    def temp(self) -> int:
        return self._uint("nvmlDeviceGetTemperature", ctypes.c_uint(0))

    def speeds(self) -> list[int]:
        return [self._uint("nvmlDeviceGetFanSpeed_v2", ctypes.c_uint(i)) for i in range(self.count)]

    def automatic(self) -> bool:
        return all(self._uint("nvmlDeviceGetFanControlPolicy_v2", ctypes.c_uint(i)) == POLICY_AUTO
                   for i in range(self.count))

    def rpms(self) -> list[int] | None:
        """Measured speed of each fan, or None when the driver or card does not report it."""
        out = []
        try:
            for i in range(self.count):
                info = _FanInfo(ctypes.sizeof(_FanInfo) | (1 << 24), i, 0)
                self._call("nvmlDeviceGetFanSpeedRPM", self.dev, ctypes.byref(info))
                out.append(info.speed)
        except NvmlError:
            return None
        return out

    def set_max(self) -> None:
        for i in range(self.count):
            self._call("nvmlDeviceSetFanSpeed_v2", self.dev, ctypes.c_uint(i), ctypes.c_uint(self.max_pct))

    def set_auto(self) -> None:
        """Return every fan to automatic, trying them all even if one fails."""
        errors = []
        for i in range(self.count):
            try:
                self._call("nvmlDeviceSetDefaultFanSpeed_v2", self.dev, ctypes.c_uint(i))
            except NvmlError as exc:
                errors.append(f"fan {i}: {exc}")
        if errors:
            raise NvmlError("; ".join(errors))


class Sampler:
    """Records temperature, fan speed and control mode while a load runs."""

    def __init__(self, fans: GpuFans):
        self.fans = fans
        self.temps: list[int] = []
        self.pcts: list[list[int]] = []
        self.rpms: list[list[int]] = []
        self.auto: list[bool] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        while not self._stop.wait(SAMPLE_S):
            try:
                self.temps.append(self.fans.temp())
                self.pcts.append(self.fans.speeds())
                self.auto.append(self.fans.automatic())
            except NvmlError:
                continue
            rpm = self.fans.rpms()
            if rpm is not None:
                self.rpms.append(rpm)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=10)
        return False

    @staticmethod
    def _median(rows: list[list[int]]) -> list[int]:
        return [round(statistics.median(col)) for col in zip(*rows, strict=True)]

    def summary(self) -> dict:
        return {"peak_c": max(self.temps, default=None),
                "fan_pct_peak": max((max(p) for p in self.pcts), default=None),
                "fan_pct": self._median(self.pcts), "rpm": self._median(self.rpms),
                "always_auto": all(self.auto), "samples": len(self.temps)}


# ── Verdict logic (no hardware access) ─────────────────────────────────────────

def problems(run: dict) -> set[str]:
    return {c["name"] for c in run["checks"] if c["status"] == "FAIL" and c["name"] not in SETUP_CHECKS}


def fan_response(idle: dict, maxed: dict, max_pct: int) -> dict:
    """Did every fan really speed up when told to?"""
    name = "Fan Response"
    if not maxed["fan_pct"]:
        return bc.check(name, "REVIEW", "no fan readings were collected")
    if min(maxed["fan_pct"]) < max_pct - 5:
        return bc.check(name, "FAIL", f"asked for {max_pct}%, card reports {maxed['fan_pct']}%")
    if not maxed["rpm"]:
        return bc.check(name, "INFO", f"card reports {maxed['fan_pct']}% but not RPM: check by eye that every fan spins")
    detail = f"idle {idle['rpm']} RPM at {idle['fan_pct']}%, max {maxed['rpm']} RPM at {maxed['fan_pct']}%"
    if min(maxed["rpm"]) == 0:
        return bc.check(name, "FAIL", f"a fan is not turning at maximum: {detail}")
    slow = [i for i, rpm in enumerate(maxed["rpm"])
            if i < len(idle["rpm"]) and maxed["fan_pct"][i] - idle["fan_pct"][i] >= FAN_GAP_PCT
            and rpm < idle["rpm"][i] * 1.15]
    if slow:
        return bc.check(name, "FAIL", f"fan {', '.join(map(str, slow))} did not speed up: {detail}")
    return bc.check(name, "PASS", detail)


def diagnose(stock: dict, maxed: dict, fan_ok: bool) -> dict:
    """Compare the two runs. INFO when there is nothing to act on, else REVIEW."""
    name = "Heat Diagnosis"
    if not fan_ok:
        return bc.check(name, "REVIEW", "The fans did not respond, so the two runs cannot show whether heat matters. "
                                        "Fix the fan first, then repeat this test.")
    before, after = problems(stock), problems(maxed)
    t1, t2 = stock["peak_c"], maxed["peak_c"]
    temps = f" Peak {t1}C on automatic, {t2}C at max fan."
    faults, still = before - HEAT_CHECKS, after - HEAT_CHECKS
    if still and not faults:
        return bc.check(name, "REVIEW", f"Failed only at max fan ({', '.join(sorted(still))}): an intermittent fault "
                                        "that better cooling does not prevent. Repeat the test." + temps)
    if still:
        return bc.check(name, "REVIEW", f"Still fails with the fans at maximum ({', '.join(sorted(still))}): core heat is "
                                        "probably not the cause. Suspect VRAM, power delivery, PSU or driver." + temps)
    if t1 is not None and t2 is not None:
        gap = (maxed["fan_pct_peak"] or 0) - (stock["fan_pct_peak"] or 0)
        small_drop = t1 >= WARM_C and gap >= FAN_GAP_PCT and t1 - t2 < SMALL_DROP_C
        if t2 >= HOT_C or small_drop or after:
            lead = ("Faults cleared at max fan, but the card stays hot" if faults
                    else "More airflow did not bring the card's temperature under control")
            return bc.check(name, "REVIEW", lead + ": check for clogged fins, poor heatsink contact and dried "
                                                   "paste or pads." + temps)
    if before:
        return bc.check(name, "REVIEW", f"Cleared at max fan ({', '.join(sorted(before))}): probably heat-related. Check "
                                        "the fan curve, dust, paste and pads, then repeat to confirm." + temps)
    return bc.check(name, "INFO", "No load faults in either run; no sign of a heat problem." + temps)


# ── Running the load ───────────────────────────────────────────────────────────

_stop = threading.Event()
_child: subprocess.Popen | None = None


def _on_signal(signum, frame):
    _stop.set()
    # Ctrl+C and bench_menu.py signal the whole process group, so the tester
    # already has SIGINT. Other signals reach only this process: pass them on.
    if signum != signal.SIGINT and _child is not None and _child.poll() is None:
        _child.terminate()


def start_guard(index: int) -> subprocess.Popen:
    """Start a detached process that restores automatic fans when our end of its pipe closes."""
    guard = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--guard", "--gpu-index", str(index)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             start_new_session=True)
    if guard.stdout.readline().strip() != b"ready":
        raise NvmlError("the fan guard process did not start")
    return guard


def run_guard(index: int) -> int:
    fans = GpuFans(index)
    print("ready", flush=True)
    sys.stdin.buffer.read()
    fans.set_auto()
    return 0


def run_load(tag: str, args, fans: GpuFans, burn: bool) -> dict:
    """One tester run. Returns its checks plus our own temperature and fan readings."""
    global _child
    json_path = os.path.join(os.getcwd(), f"result_gpufan_{tag}.json")
    if os.path.exists(json_path):
        os.remove(json_path)
    cmd = [sys.executable, os.path.join(HERE, "nvidia_gpu_tester.py"), "--gpu-index", str(args.gpu_index),
           "--memtest-duration", str(min(args.duration, VRAM_MAX_S)), "--skip-vkmark",
           "--skip-video", "--skip-power-swing",
           "--non-interactive", "--json-out", json_path]
    if burn:
        cmd += ["--skip-glmark2", "--gpu-burn", "--gpu-burn-duration", str(args.duration)]
    else:
        cmd += ["--glmark2-run-forever", "--glmark2-timeout", str(args.duration)]
    if args.client:
        cmd += ["--client", args.client]
    with Sampler(fans) as sampler:
        _child = subprocess.Popen(br.as_desktop_user(cmd, br.desktop_user()))
        rc = _child.wait()
        _child = None
    run = {"tag": tag, "rc": rc, "valid": False, "checks": [], "metrics": {}, "report": "", **sampler.summary()}
    try:
        with open(json_path) as fh:
            data = json.load(fh)
        run.update(valid=data["verdict"] != "ERROR", checks=data["checks"], metrics=data.get("metrics") or {},
                   report=(data.get("artifacts") or {}).get("report") or "")
    except (OSError, json.JSONDecodeError, KeyError):
        pass
    return run


def cool_down(fans: GpuFans, target: int) -> None:
    deadline = time.monotonic() + COOL_MAX_S
    while fans.temp() > target and time.monotonic() < deadline and not _stop.is_set():
        print(f"    cooling: {fans.temp()}C, waiting for {target}C", flush=True)
        _stop.wait(10)


def write_report(checks: list[dict], verdict: str, runs: list[dict], args) -> str:
    def row(label, get):
        return f"| {label} | " + " | ".join(str(get(r)) for r in runs) + " |"

    def avg_clock(r):
        clk = (r["metrics"].get("load_summary") or {}).get("gclk")
        return f"{clk[1]:.0f}" if clk else "-"

    names = {"stock": "Automatic fan", "max": "Max fan"}
    table = "\n".join([
        "| Reading | " + " | ".join(names[r["tag"]] for r in runs) + " |", "| :--- |" + " ---: |" * len(runs),
        row("Peak core temperature (C)", lambda r: r["peak_c"]), row("Highest fan speed (%)", lambda r: r["fan_pct_peak"]),
        row("Median fan RPM", lambda r: r["rpm"] or "not reported"), row("Average graphics clock (MHz)", avg_clock),
        row("Failed load checks", lambda r: ", ".join(sorted(problems(r))) or "none"),
        row("Full report", lambda r: f"[{os.path.basename(r['report'])}]({os.path.basename(r['report'])})"
            if r["report"] else "-")]) if runs else "No run finished."
    path = os.path.join(os.getcwd(), f"GPU_Report_Fan_Test_{bc.now_stamp()}.md")
    with open(path, "w") as fh:
        fh.write(f"# GPU Fan Test: Automatic vs Maximum\n\n**Date:** {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n"
                 + (f"**Prepared For:** {args.client}\n" if args.client else "")
                 + f"\n## Overall Verdict: {verdict}\n\n{bc.checks_table(checks)}\n\n## Comparison\n\n{table}\n\n"
                 "Only the GPU core temperature is measured. VRAM and power-stage (VRM) heat is not, so a cool core "
                 "does not rule those out.\n\nThe verdict includes the automatic-fan run: a card that only passes at "
                 f"max fan does not pass.\n\n---\n*Generated by PNWC {SCRIPT}*\n")
    return path


def compare(args) -> int:
    started = time.time()
    checks: list[dict] = []
    runs: list[dict] = []
    try:
        fans = GpuFans(args.gpu_index)
        if os.geteuid() != 0:
            raise NvmlError("changing the fan speed needs root: run with sudo")
        guard = start_guard(args.gpu_index)
    except NvmlError as exc:
        print(f"❌  Cannot run the fan test: {exc}")
        if args.json_out:
            bc.write_result(args.json_out, SCRIPT, "ERROR", [bc.check("Fan Control", "FAIL", str(exc))],
                            client=args.client, started=started)
        return bc.EXIT_CODES["ERROR"]

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _on_signal)
    burn = bc.tool_exists("gpu-burn")
    fan_check = None
    restore_error = ""
    try:
        was_auto = fans.automatic()
        fans.set_auto()
        _stop.wait(5)
        idle = {"fan_pct": fans.speeds(), "rpm": fans.rpms() or []}
        start_c = fans.temp()
        print(f"PHASE 1 — Automatic fan run (start {start_c}C, fan {idle['fan_pct']}%)", flush=True)
        if not _stop.is_set():
            runs.append(run_load("stock", args, fans, burn))
        if not _stop.is_set():
            fans.set_max()
            print(f"\nPHASE 2 — Cooldown with fans at {fans.max_pct}%", flush=True)
            cool_down(fans, start_c + COOL_MARGIN_C)
        if not _stop.is_set():
            print(f"\nPHASE 3 — Max fan run (start {fans.temp()}C, fan {fans.max_pct}%)", flush=True)
            runs.append(run_load("max", args, fans, burn))
            fan_check = fan_response(idle, runs[-1], fans.max_pct)
        if not was_auto:
            checks.append(bc.check("Fan Mode Before Test", "INFO", "the fan was under manual control; now automatic"))
    except NvmlError as exc:
        checks.append(bc.check("Fan Control", "FAIL", str(exc)))
    finally:
        # Restore before printing anything: a closed terminal makes print() fail.
        try:
            fans.set_auto()
            if not fans.automatic():
                restore_error = "the driver still reports manual control"
        except NvmlError as exc:
            restore_error = str(exc)
        guard.stdin.close()
        try:
            guard.wait(timeout=15)
        except subprocess.TimeoutExpired:
            guard.kill()

    for run in runs:
        label = "Automatic fan" if run["tag"] == "stock" else "Max fan"
        if not run["valid"]:
            checks.append(bc.check(f"{label}: Result", "INFO" if _stop.is_set() else "FAIL",
                                   f"the GPU tester gave no usable result (rc={run['rc']})"))
        checks += [{**c, "name": f"{label}: {c['name']}"} for c in run["checks"]]
        if run["valid"] and burn and not any(c["name"].startswith("CUDA Stress") for c in run["checks"]):
            checks.append(bc.check(f"{label}: Load", "REVIEW", "gpu-burn did not run, so the card was only lightly loaded"))
    if runs and runs[0]["samples"] and not runs[0]["always_auto"]:
        checks.append(bc.check("Automatic Fan Control", "REVIEW", "another program (such as LACT) took over the fan "
                                                                  "during the automatic run; stop it and repeat"))
    if fan_check:
        checks.append(fan_check)
    if len(runs) == 2 and all(r["valid"] for r in runs) and not _stop.is_set():
        checks.append(diagnose(runs[0], runs[1], fan_check["status"] in ("PASS", "INFO")))
    checks.append(bc.check("Fan Restored", "FAIL" if restore_error else "PASS",
                           f"NOT back on automatic ({restore_error}): run gpu_fan_test.py --restore or reboot"
                           if restore_error else "fans are back on automatic control"))

    verdict = bc.overall_verdict(checks, interrupted=_stop.is_set())
    report = write_report(checks, verdict, runs, args)
    artifacts = {"report": report, **{f"{r['tag']}_run_report": r["report"] for r in runs if r["report"]}}
    bc.write_result(args.json_out or os.path.splitext(report)[0] + ".json", SCRIPT, verdict, checks,
                    metrics={"runs": [{k: v for k, v in r.items() if k != "checks"} for r in runs]},
                    artifacts=artifacts, client=args.client, started=started)
    print(f"\n{bc.ICONS.get(verdict, '')}  GPU fan test: {verdict}\n    Report -> {report}")
    return bc.EXIT_CODES[verdict]


def main() -> int:
    ap = argparse.ArgumentParser(description="PNWC GPU stock-vs-max fan comparison (NVIDIA)")
    ap.add_argument("--client", default="", help="Client / job name for the report")
    ap.add_argument("--gpu-index", type=int, default=0, help="nvidia-smi GPU index to test")
    ap.add_argument("--duration", type=int, default=600, metavar="SECONDS",
                    help=f"Main load length for each run (default 600); the VRAM test adds up to {VRAM_MAX_S}s per run")
    ap.add_argument("--restore", action="store_true", help="Only put the fans back on automatic control")
    ap.add_argument("--non-interactive", action="store_true", help="Accepted for bench_menu.py; this script never prompts")
    ap.add_argument("--json-out", default="", help="Path for the machine-readable result file")
    ap.add_argument("--guard", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.duration < 1:
        ap.error("--duration must be at least 1 second")
    if args.guard:
        return run_guard(args.gpu_index)
    if args.restore:
        try:
            GpuFans(args.gpu_index).set_auto()
        except NvmlError as exc:
            print(f"❌  {exc}")
            return 3
        print("Fans are back on automatic control.")
        return 0
    return compare(args)


if __name__ == "__main__":
    sys.exit(main())
