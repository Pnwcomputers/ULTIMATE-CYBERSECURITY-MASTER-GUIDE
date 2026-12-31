#!/usr/bin/env python3
"""
bench_menu.py — PNWC Bench Console v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Menu-driven front end for the bench scripts. Start it, fill in the job
details, then pick tests to run:

  * one test on its own,
  * several tests in sequence (stops to ask after a failed part),
  * several tests at the same time (for example RAM + GPU together),
  * the whole-system stress test (CPU + RAM + storage + GPU loaded at once).

Every run lands in one session folder per job. "Export findings report"
writes FINDINGS_REPORT.md and a printable FINDINGS_REPORT.html (use the
browser's Print > Save as PDF) with the job details, verdicts, findings,
recommended actions and technician notes.

When email is set up (Settings > Email, or bench_mail.py --setup), each
finished run is emailed with its reports attached, and "Email the report"
sends the session on demand.

  sudo python3 bench_menu.py
  sudo python3 bench_menu.py --client "Jane Doe" --profile quick
  sudo python3 bench_menu.py --session ~/Documents/bench_sessions/<folder>

Run it from a desktop terminal with sudo: drive health, RAM and the
whole-system stress need root, and GPU tests are handed back to the
desktop user so they can reach the display.

Uses only the Python standard library and the scripts beside it.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_common as bc  # noqa: E402
import bench_mail as bm  # noqa: E402
import bench_live as bl  # noqa: E402
import bench_power as bp  # noqa: E402
import bench_run as br  # noqa: E402
import ram_fault_finder as rff  # noqa: E402

SCRIPT = "bench_menu.py v1.3"

# key: (menu title, description, needs root)
TESTS = {
    "inventory": ("System inventory", "board, BIOS, drives, GPUs and installed tools", False),
    "storage": ("Drive health (SMART)", "read-only SMART check of every drive", True),
    "cpu": ("CPU stress & thermals", "P/E-core load, boost clocks, temperature, throttling", False),
    "ram": ("RAM test", "DIMM inventory, bandwidth, memtester pattern test", True),
    "gpu": ("GPU full test", "VRAM test, benchmarks, telemetry (+ CUDA burn on standard/burn-in)", False),
    "vram": ("GPU VRAM test only", "memtest_vulkan for the set time", False),
    "gpuburn": ("GPU CUDA stress only", "gpu-burn compute load with error check (NVIDIA)", False),
    "gpufan": ("GPU max fan test", "same GPU load on automatic fan, then max fan: is it heat? (NVIDIA)", True),
    "soak": ("Whole-system stress", "memtester, then CPU + RAM + storage + GPU all loaded together", True),
    # CPU deep tests (cpu_deep_tester.py)
    "cpucores": ("CPU per-core cycling", "each core alone at full boost: finds one weak core", False),
    "cpuswing": ("CPU load swings", "idle-to-full jumps and light bursts: voltage faults", False),
    "cpuvector": ("CPU vector math", "SSE / AVX / FMA sized for L1, L2, L3 and memory", False),
    "cpucache": ("CPU cache & coherency", "L1, L2, L3, core-to-core and TLB", False),
    "cpuverify": ("CPU same-answer check", "hashes, compression, AES and math compared on every core", False),
    "cpubench": ("CPU speed vs. earlier", "7-Zip, sysbench and AES against past results", False),
    "cpupower": ("CPU power & sleep states", "power limits, what limits the clocks, idle C-states", False),
    "cputorture": ("CPU mprime torture", "long blend on every core and most of the RAM", False),
    # RAM deep tests (ram_deep_tester.py)
    "ramspd": ("RAM SPD readout", "chips, timings, XMP/EXPO, mismatched or relabeled sticks", True),
    "rambw": ("RAM bandwidth & channels", "measured vs. possible: single channel or wrong slots", True),
    "ramsat": ("RAM controller traffic", "stressapptest on most of the RAM", True),
    "rampatterns": ("RAM pattern sweep", "17 patterns one by one, names the failing one", True),
    "ramretention": ("RAM data retention", "fill, wait, read back: finds leaky cells", True),
    "ramhot": ("RAM hot test", "same check cold, then with GPU heat", True),
    "ramimc": ("RAM memory controller", "mprime large FFTs across most of the RAM", True),
    # Results entered or worked out by the technician, never started from the test lists
    "ramfinder": ("RAM fault finder", "which stick, slot or setting is at fault", True),
    "memtest86": ("memtest86+ (boot test)", "result typed in after a boot test", False),
}
ORDER = list(TESTS)
MANUAL = {"ramfinder", "memtest86"}
PICKABLE = [k for k in ORDER if k not in MANUAL]
CPU_DEEP = {"cpucores": "cores", "cpuswing": "swing", "cpuvector": "vector", "cpucache": "cache", "cpuverify": "verify",
            "cpubench": "bench", "cpupower": "power", "cputorture": "torture"}
RAM_DEEP = {"ramspd": "spd", "rambw": "bandwidth", "ramsat": "sat", "rampatterns": "patterns", "ramretention": "retention",
            "ramhot": "hot", "ramimc": "imc"}
SECTIONS = [("General", ["inventory", "storage", "soak"]), ("CPU", ["cpu", *CPU_DEEP]), ("RAM", ["ram", *RAM_DEEP]),
            ("GPU", ["gpu", "vram", "gpuburn", "gpufan"])]
GATING = {"cpu", "ram", "gpu", "vram", "gpuburn", "gpufan", *CPU_DEEP, *RAM_DEEP}
# Tests that measure timing, clocks or temperature, so a second load would spoil the result.
SOLO = {"soak", "gpufan", "cpucores", "cpuswing", "cpubench", "cpupower", "rambw", "ramhot"}
# Tests that each claim most of the free RAM: two at once would run the PC out of memory.
RAM_HOGS = {"ram", "ramsat", "rampatterns", "ramretention", "ramimc", "cputorture"}

# Built-in groups: key -> (title, what it is for, tests, how: "sequence" or "together")
GROUPS = {
    "cpuquick": ("CPU quick screen", "fast check of a used or suspect CPU", ["cpuverify", "cpucores", "cpubench"], "sequence"),
    "cpudeep": ("CPU deep test", "every CPU test", ["cpu", *CPU_DEEP], "sequence"),
    "gen1314": ("13th/14th Gen instability check", "microcode, single cores, voltage swings, decompression",
                ["cpuverify", "cpucores", "cpuswing", "cpuvector", "cpu"], "sequence"),
    "ramquick": ("RAM quick screen", "identify the sticks, check channels, first error pass",
                 ["ramspd", "rambw", "ramsat"], "sequence"),
    "ramdeep": ("RAM deep test", "every RAM test", ["ramspd", "rambw", "ram", "ramsat", "rampatterns", "ramretention",
                                                    "ramimc", "ramhot"], "sequence"),
    "xmp": ("XMP / overclock stability", "is this memory or CPU tuning really stable?",
            ["ramspd", "rambw", "ramsat", "ramimc", "cpuvector", "cpucache", "cpuswing"], "sequence"),
    "crash": ("Random crash hunt", "short passes at the usual causes of freezes and blue screens",
              ["inventory", "storage", "cpuverify", "cpucores", "cpuswing", "ramspd", "ramsat", "ramretention"], "sequence"),
    "intake": ("Used parts intake", "identify, compare and screen before buying or reselling",
               ["inventory", "storage", "ramspd", "rambw", "cpuverify", "cpubench", "cpupower"], "sequence"),
    "cpuram": ("CPU + RAM deep test", "every CPU and RAM test; long",
               ["ramspd", "rambw", "cpupower", "cpubench", "cpuverify", "cpucores", "cpuswing", "cpuvector", "cpucache",
                "ramsat", "rampatterns", "ramretention", "ramimc", "ramhot", "cputorture"], "sequence"),
    "together1": ("CPU cache + RAM traffic together", "both sides of the memory controller at once",
                  ["cpucache", "ramsat"], "together"),
    "together2": ("RAM traffic + GPU VRAM together", "PSU and case heat with error checking on both",
                  ["ramsat", "vram"], "together"),
}
GPU_KEYS = {"gpu", "vram", "gpuburn", "gpufan"}

# Per-profile defaults for the menu-only tests and the whole-system stress.
DEFAULTS = {
    "quick": {"vram_s": 300, "burn_s": 300, "soak_mode": "quick"},
    "standard": {"vram_s": 1200, "burn_s": 600, "soak_mode": "short"},
    "burnin": {"vram_s": 3600, "burn_s": 1800, "soak_mode": "standard"},
}
SOAK_MODES = ["quick", "short", "standard", "extended", "overnight"]
SOAK_LABELS = {"quick": "15 min", "short": "1 h", "standard": "4 h", "extended": "8 h", "overnight": "24 h"}

# Recommended actions: (stage regex, check-name regex, statuses, advice)
ADVICE = [
    (r"storage", r".", {"FAIL"},
     "Back up any data on this drive now and replace it: SMART reports media errors or a failing health status."),
    (r"storage", r".", {"REVIEW"},
     "Watch this drive: SMART shows wear or warnings. Recheck it, and plan a replacement if the counts grow."),
    (r"cpu|soak", r"temperature|throttl|thermal", {"FAIL", "REVIEW"},
     "Cooling is not keeping up: check cooler mounting, thermal paste, pump and fans, and the BIOS power limits, "
     "then retest."),
    (r"cpucores", r"per-core stability", {"FAIL"},
     "Named cores give wrong answers on their own: load BIOS defaults, update BIOS and microcode, and retest those "
     "cores. If they still fail, replace the CPU."),
    (r"cpuswing", r"swing|burst", {"FAIL"},
     "Fails when the load changes: remove any undervolt, update the BIOS, use Intel default power settings, and try "
     "another PSU. If it still fails, suspect the CPU or the board's VRM."),
    (r"cpubench", r"speed", {"REVIEW"},
     "Slower than earlier results for this CPU: check temperature, power limits, background load and RAM speed, then retest."),
    (r"cpupower", r"sleep|turbo", {"REVIEW"},
     "Check the C-state and turbo settings in the BIOS, and close background programs before retesting."),
    (r"cpu", r"clock limiting", {"REVIEW"},
     "Heat is holding the clocks back: check cooler mounting, paste, pump and fans, and the BIOS power limits."),
    (r"ramspd", r".", {"REVIEW"},
     "Compare the stick labels with the SPD readout. Use a matched kit, and treat cloned or rewritten SPD data as a "
     "possible counterfeit."),
    (r"rambw", r"bandwidth", {"REVIEW"},
     "Check that the sticks are in the slots the board manual gives for dual channel, and that XMP/EXPO is set as expected."),
    (r"ramhot", r"hot memory", {"FAIL"},
     "Improve airflow over the RAM and retest. If it still fails hot, lower the memory speed or replace the stick."),
    (r"rampatterns", r"row hammer", {"REVIEW"},
     "Update the BIOS and retest. Bits that flip again mean the sticks are vulnerable to Rowhammer; consider replacing them."),
    (r"ramfinder", r".", {"FAIL", "REVIEW"}, "Follow the next step given in this finding."),
    (r"memtest86", r".", {"FAIL"},
     "Memory errors outside the operating system: use the RAM fault finder to find the stick, slot or setting."),
    (r"^ram(sat|patterns|retention|imc)$", r"traffic|pattern sweep|retention|mprime", {"FAIL"},
     "Memory errors: retest with XMP/EXPO off, then use the RAM fault finder to find the stick, slot or setting."),
    (r"^cpu", r"mprime|cache|coherency|contention|tlb|vector|floating|multiply|comparison|sustained", {"FAIL"},
     "Wrong results or a crash under load: load BIOS defaults, update BIOS and microcode, and retest with XMP/EXPO off. "
     "Errors that persist at stock settings point to the CPU or board."),
    (r"cpu", r"computation|stability|kernel", {"FAIL"},
     "CPU errors under load: load BIOS defaults (no overclock or undervolt), update BIOS and microcode, and retest. "
     "Errors that persist at stock settings point to a faulty CPU or board."),
    (r"cpu", r"boost|clock", {"FAIL", "REVIEW"},
     "Clocks are below rating: check BIOS power and current limits and the power plan, and look for VRM overheating."),
    (r"ram|soak", r"memtester|ram \(|memory", {"FAIL"},
     "Memory errors: retest with XMP/EXPO off, then test one DIMM at a time to find the faulty module and replace it."),
    (r"ram", r"speed|usable", {"REVIEW"},
     "Memory configuration: check that every DIMM is detected and that XMP/EXPO is set as the customer expects."),
    (r"gpufan", r"heat diagnosis|automatic fan control", {"REVIEW"},
     "Follow the diagnosis in this finding, then run the GPU max fan test again to confirm the repair."),
    (r"gpufan", r"fan response", {"FAIL", "REVIEW"},
     "A card fan is not following its speed setting: check for blocked blades and a loose fan connector, and replace "
     "the fan if it still does not respond."),
    (r"gpufan", r"fan restored", {"FAIL"},
     "Reboot, or run gpu_fan_test.py --restore with sudo, before using or returning the card."),
    (r"gpu|vram|gpuburn|soak", r"vram|memtest|gpu-burn|cuda|gpu stability", {"FAIL"},
     "Graphics card errors under load: retest at stock clocks with a clean driver install. Errors that persist "
     "mean the card needs repair or RMA."),
    (r"gpu|vram|gpuburn", r"kernel|xid|renderer", {"FAIL"},
     "Driver or PCIe faults: reseat the card, check the PCIe power cables, try another slot, and reinstall the "
     "driver before retesting."),
    (r"gpu|vram|gpuburn", r"pcie", {"FAIL", "REVIEW"},
     "The card is not running at its full PCIe link: reseat it, check the slot and riser, and check BIOS PCIe settings."),
    (r"gpu|vram|gpuburn", r"temperature|throttl", {"FAIL", "REVIEW"},
     "The card is running hot: clean the heatsink and fans, and replace thermal paste and pads if needed."),
    (r"soak", r"fio|storage", {"FAIL"},
     "Storage failed under combined load: check the drive's SMART data and cabling, then retest the drive alone."),
]

USER = br.desktop_user()
S: dict = {}          # settings
STATE: dict = {}      # session state (session.json)
SESSION = ""          # current session folder


# ── Small terminal helpers ─────────────────────────────────────────────────────

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        # Input closed (terminal gone or piped input used up): leave cleanly
        # instead of looping on the default answer forever.
        print()
        raise KeyboardInterrupt from None
    return val or default


def yes(prompt: str, default: bool = False) -> bool:
    val = ask(prompt + (" (Y/n)" if default else " (y/N)")).lower()
    return default if not val else val.startswith("y")


def pause() -> None:
    ask("\nPress Enter to continue")


def header(title: str) -> None:
    print("\033[2J\033[H", end="")
    print("=" * 70)
    print(f"  PNWC Bench Console  |  {title}")
    job = STATE.get("job", {})
    who = job.get("client") or "(no client set)"
    ticket = f"  ticket {job['ticket']}" if job.get("ticket") else ""
    print(f"  Job: {who}{ticket}   Profile: {S['profile']}   Root: {'yes' if os.geteuid() == 0 else 'NO'}")
    if SESSION:
        print(f"  Session: {SESSION}")
    print("=" * 70)


def pick_many(keys: list[str], prompt: str) -> list[str]:
    """Numbered multi-select under section headings. Returns the chosen keys in the order typed."""
    heads = {}
    if len(keys) > 9:
        ordered = []
        for name, members in SECTIONS:
            here = [k for k in members if k in keys]
            if here:
                heads[here[0]] = name
                ordered += here
        keys = ordered + [k for k in keys if k not in ordered]
    for n, key in enumerate(keys, 1):
        if key in heads:
            print(f"  {heads[key]}")
        title, about, root = TESTS[key]
        flag = "  [needs sudo]" if root and os.geteuid() != 0 else ""
        last = STATE.get("stages", {}).get(key, {}).get("verdict")
        last = f"  (last: {last})" if last else ""
        print(f"  {n:>3}) {title:<25} {about}{flag}{last}")
    raw = ask(f"\n{prompt} (numbers separated by spaces, 'all', or Enter to cancel)")
    if not raw:
        return []
    if raw.lower() == "all":
        return list(keys)
    chosen = []
    for tok in re.split(r"[ ,]+", raw):
        if tok.isdigit() and 1 <= int(tok) <= len(keys) and keys[int(tok) - 1] not in chosen:
            chosen.append(keys[int(tok) - 1])
    return chosen


def runnable(keys: list[str]) -> list[str]:
    if os.geteuid() == 0:
        return keys
    blocked = [k for k in keys if TESTS[k][2]]
    if blocked:
        print(f"\n[!] Skipping {', '.join(TESTS[k][0] for k in blocked)}: needs sudo. "
              "Restart with: sudo python3 bench_menu.py")
    return [k for k in keys if not TESTS[k][2]]


# ── Session handling ───────────────────────────────────────────────────────────

def sessions_parent() -> str:
    home = USER.pw_dir if USER else os.path.expanduser("~")
    return os.path.join(home, "Documents", "bench_sessions")


def chown_tree(path: str) -> None:
    if USER is None:
        return
    for root, _dirs, files in os.walk(path):
        for name in [root, *[os.path.join(root, f) for f in files]]:
            try:
                shutil.chown(name, USER.pw_name, USER.pw_gid)
            except OSError:
                pass


def ensure_session() -> None:
    """Create the session folder the first time a test runs."""
    global SESSION
    if SESSION:
        return
    parent = sessions_parent()
    os.makedirs(parent, exist_ok=True)
    SESSION = os.path.join(parent, f"{bc.now_stamp()}_{br.slug(STATE['job'].get('client') or 'bench')}")
    os.makedirs(SESSION, exist_ok=True)
    STATE.setdefault("started", f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    save()
    for d in (os.path.dirname(parent), parent):
        if USER is not None:
            try:
                shutil.chown(d, USER.pw_name, USER.pw_gid)
            except OSError:
                pass
    chown_tree(SESSION)


def save() -> None:
    STATE["client"] = STATE["job"].get("client", "")
    STATE["profile"] = S["profile"]
    STATE["settings"] = dict(S)
    if SESSION:
        br.save_state(SESSION, STATE)


def load_session(path: str) -> bool:
    global SESSION, STATE
    try:
        with open(os.path.join(path, "session.json")) as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] Cannot open {path}: {exc}")
        return False
    data.setdefault("job", {"client": data.get("client", "")})
    data.setdefault("stages", {})
    data.setdefault("planned", list(data["stages"]))
    STATE, SESSION = data, os.path.abspath(path)
    if data.get("profile") in br.PROFILES:
        S["profile"] = data["profile"]
    S.update({k: v for k, v in (data.get("settings") or {}).items() if k in S})
    return True


def new_state(client: str = "") -> dict:
    return {"schema": "pnwc-bench-session/1", "tool": SCRIPT, "profile": S["profile"],
            "job": {"client": client, "ticket": "", "device": "", "technician": "", "notes": ""},
            "stages": {}, "planned": [], "runs": [],
            "board": f"{bc.read_text('/sys/class/dmi/id/board_name')} / {bc.read_text('/proc/sys/kernel/hostname')}"}


# ── Running tests ──────────────────────────────────────────────────────────────

def build_cmd(key: str, json_path: str, quiet: bool = False) -> tuple[list[str], bool] | None:
    py = sys.executable
    client = STATE["job"].get("client", "")
    common = ["--client", client] if client else []
    tail = [*common, "--non-interactive", "--json-out", json_path]
    profile = br.PROFILES[S["profile"]]
    if key in ("cpu", "ram", "gpu"):
        return br.stage_command(key, profile, client, json_path, None, USER)
    if key in CPU_DEEP:
        return [py, os.path.join(HERE, "cpu_deep_tester.py"), "--tests", CPU_DEEP[key], "--level", S["profile"], *tail], True
    if key in RAM_DEEP:
        return [py, os.path.join(HERE, "ram_deep_tester.py"), "--tests", RAM_DEEP[key], "--level", S["profile"], *tail], True
    if key == "soak":
        return [py, os.path.join(HERE, "stress_soak.py"), "--mode", S["soak_mode"], *tail], True
    nvidia = br.has_nvidia()
    if key == "gpufan":
        if not nvidia:
            if not quiet:
                print("[!] The max fan test needs an NVIDIA GPU.")
            return None
        return [py, os.path.join(HERE, "gpu_fan_test.py"), "--duration", str(S["burn_s"]), *tail], True
    if key == "vram":
        if nvidia:
            cmd = [py, os.path.join(HERE, "nvidia_gpu_tester.py"), "--skip-vkmark", "--skip-glmark2", "--skip-video",
                   "--memtest-duration", str(S["vram_s"]), *tail]
            return br.as_desktop_user(cmd, USER), True
        cmd = [py, os.path.join(HERE, "standalone_gpu_tester.py"), "--no-vkmark", "--no-glmark2",
               "--memtest-timeout", str(S["vram_s"]), "--client", client or "bench"]
        return br.as_desktop_user(cmd, USER), False
    if key == "gpuburn":
        if not nvidia or not bc.tool_exists("gpu-burn"):
            if not quiet:
                print("[!] The CUDA stress test needs an NVIDIA GPU and gpu-burn installed.")
            return None
        cmd = [py, os.path.join(HERE, "nvidia_gpu_tester.py"), "--skip-memtest", "--skip-vkmark", "--skip-glmark2", "--skip-video",
               "--gpu-burn", "--gpu-burn-duration", str(S["burn_s"]), *tail]
        return br.as_desktop_user(cmd, USER), True
    return None


def stage_names(keys: list[str]) -> list[str]:
    """Map menu tests onto bench_run stages for the inventory's tool check."""
    out = []
    for k in keys:
        s = "gpu" if k in GPU_KEYS else k
        if s not in out:
            out.append(s)
    return out


def record(key: str, result: dict, mode: str, started: str, together: list[str] | None = None) -> None:
    entry = {k: result.get(k) for k in ("verdict", "exit_code", "duration_s", "checks", "artifacts", "metrics", "power")}
    entry.update({"started": started, "mode": mode})
    if together:
        entry["run_with"] = together
    STATE["stages"][key] = entry
    STATE.setdefault("runs", []).append({"test": key, "verdict": entry["verdict"], "started": started,
                                         "duration_s": entry["duration_s"], "mode": mode,
                                         "run_with": together or []})
    if key not in STATE["planned"]:
        STATE["planned"].append(key)
    save()


def estimate(key: str) -> int:
    if key in ("inventory", "storage", *MANUAL):
        return 10
    spec = build_cmd(key, "x.json", quiet=True)
    return bl.estimate_s(key, spec[0] if spec else None)


def run_one(key: str, planned: list[str], prog: bl.Progress | None = None) -> dict | None:
    """Run one test in the foreground, streaming its output with live progress and stats."""
    json_path = os.path.join(SESSION, f"result_{key}.json")
    if os.path.exists(json_path):
        os.remove(json_path)
    t0 = time.time()
    if key == "inventory":
        result = br.stage_inventory(SESSION, stage_names(planned))
    elif key == "storage":
        result = br.stage_storage(SESSION)
    else:
        spec = build_cmd(key, json_path)
        if spec is None:
            return None
        prog = prog or bl.Progress(TESTS[key][0], bl.estimate_s(key, spec[0]))
        result = br.run_script_stage(key, spec[0], spec[1], SESSION, json_path, prog)
    result["duration_s"] = round(time.time() - t0)
    return result


class RunGuard:
    """Ctrl+C stops the running test (which still writes its report); keeps the PC awake."""

    def __enter__(self):
        br._interrupted = False
        self._old = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
        signal.signal(signal.SIGINT, br._on_signal)
        signal.signal(signal.SIGTERM, br._on_signal)
        self.inhibitor = None
        if bc.tool_exists("systemd-inhibit"):
            self.inhibitor = subprocess.Popen(
                ["systemd-inhibit", "--what=sleep:idle", "--who=bench_menu", "--why=hardware test in progress",
                 "sleep", "infinity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return self

    def __exit__(self, *exc):
        if self.inhibitor is not None:
            self.inhibitor.terminate()
        signal.signal(signal.SIGINT, self._old[0])
        signal.signal(signal.SIGTERM, self._old[1])
        finish()
        return False


def show_result(key: str, result: dict) -> None:
    v = result["verdict"]
    print(f"\n  {bc.ICONS.get(v, '')}  {TESTS[key][0]}: {v}  ({bc.fmt_duration(result.get('duration_s') or 0)})")
    for c in result.get("checks", []):
        if c["status"] in ("FAIL", "REVIEW"):
            print(f"      {c['status']:<6} {c['name']}: {c['detail']}")


def run_sequence(keys: list[str], mode: str = "sequence") -> None:
    keys = runnable(keys)
    if not keys:
        return
    ensure_session()
    print(f"\nRunning in order: {' -> '.join(TESTS[k][0] for k in keys)}")
    print("Ctrl+C stops the current test; its report is still written.")
    ests = {k: estimate(k) for k in keys}
    print(f"Estimated total: ~{bl.fmt_s(sum(ests.values()) + br.SETTLE_S * max(0, len(keys) - 1))}. "
          f"A progress and stats block prints every {br.LIVE_EVERY_S}s.\n")
    maybe_open_monitor()
    done_s = 0.0
    with RunGuard():
        for n, key in enumerate(keys, 1):
            if br._interrupted:
                break
            print(f"\n{'━' * 70}\n[{n}/{len(keys)}] {TESTS[key][0]}  (~{bl.fmt_s(ests[key])})\n{'━' * 70}", flush=True)
            started = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
            prog = bl.Progress(TESTS[key][0], ests[key], n, len(keys), done_s, sum(ests[k] for k in keys[n:]))
            result = run_one(key, keys, prog)
            if result is None:
                continue
            done_s += result.get("duration_s") or 0
            record(key, result, mode, started)
            show_result(key, result)
            if (result["verdict"] in ("FAIL", "ERROR") and key in GATING and n < len(keys)
                    and not br._interrupted and not S["keep_going"]):
                if not yes(f"\n  {TESTS[key][0]} failed. Run the remaining tests anyway?"):
                    break
            if key not in ("inventory", "storage") and n < len(keys) and not br._interrupted:
                print(f"\n  Letting the system settle for {br.SETTLE_S}s...")
                time.sleep(br.SETTLE_S)


def _feed_from_log(p: dict, power: bp.PowerRecorder | None = None, source: str = "") -> None:
    """Pick up phase headers and error lines from a background test's log file."""
    try:
        with open(p["log_path"], errors="replace") as fh:
            fh.seek(p.get("pos", 0))
            chunk = fh.read()
            p["pos"] = fh.tell()
    except OSError:
        return
    *lines, p["tail"] = (p.get("tail", "") + chunk).split("\n")      # keep a half-written line for next time
    for line in lines:
        p["prog"].phases.feed(line)
        if power:
            power.feed_line(line, source)


# ── Live monitor window ────────────────────────────────────────────────────────

_monitor: subprocess.Popen | None = None
TERMINALS = [("xfce4-terminal", ["--title=PNWC Live Monitor", "--geometry=110x40", "-x"]),
             ("konsole", ["-e"]), ("gnome-terminal", ["--"]), ("xterm", ["-geometry", "110x40", "-e"])]


def monitor_available() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and \
        any(bc.tool_exists(t) for t, _ in TERMINALS)


def open_monitor() -> None:
    global _monitor
    if _monitor is not None and _monitor.poll() is None:
        print("  The live monitor window is already open.")
        return
    term = next(((t, a) for t, a in TERMINALS if bc.tool_exists(t)), None)
    if term is None or not monitor_available():
        print("  No desktop terminal found. In another terminal run:  python3 " + os.path.join(HERE, "bench_monitor.py"))
        return
    cmd = [term[0], *term[1], sys.executable, os.path.join(HERE, "bench_monitor.py")]
    if SESSION:
        cmd += ["--session", SESSION]
    _monitor = subprocess.Popen(br.as_desktop_user(cmd, USER), stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
    print("  Opened the live monitor window.")


def maybe_open_monitor() -> None:
    if S.get("monitor_window") and monitor_available():
        open_monitor()


def run_concurrent(keys: list[str]) -> None:
    keys = runnable(keys)
    solo = [k for k in keys if k in SOLO]
    if solo:
        print(f"\n[!] Left out, because another load would spoil the result: {', '.join(TESTS[k][0] for k in solo)}. "
              "Run them on their own.")
        keys = [k for k in keys if k not in SOLO]
    hogs = [k for k in keys if k in RAM_HOGS]
    if len(hogs) > 1:
        print(f"\n[!] Only one test that fills the RAM can run at a time; keeping {TESTS[hogs[0]][0]}.")
        keys = [k for k in keys if k not in RAM_HOGS or k == hogs[0]]
    gpu = [k for k in keys if k in GPU_KEYS]
    if len(gpu) > 1:
        print(f"\n[!] Only one GPU test can run at a time; keeping {TESTS[gpu[0]][0]}.")
        keys = [k for k in keys if k not in GPU_KEYS or k == gpu[0]]
    if not keys:
        return
    ensure_session()
    with RunGuard():
        for key in [k for k in keys if k in ("inventory", "storage")]:
            started = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
            result = run_one(key, keys)
            record(key, result, "sequence", started)
            show_result(key, result)
        loaded = [k for k in keys if k not in ("inventory", "storage")]
        if not loaded:
            return
        print(f"\nStarting together: {', '.join(TESTS[k][0] for k in loaded)}")
        print("Live output goes to each test's log_<test>.txt. Ctrl+C stops them all; reports are still written.")
        print("Note: shared load raises temperatures and lowers clocks, so thermal and clock checks are stricter.\n")
        procs = {}
        started = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
        for key in loaded:
            json_path = os.path.join(SESSION, f"result_{key}.json")
            if os.path.exists(json_path):
                os.remove(json_path)
            spec = build_cmd(key, json_path)
            if spec is None:
                continue
            log_path = os.path.join(SESSION, f"log_{key}.txt")
            before = set(os.listdir(SESSION))
            log = open(log_path, "w")
            proc = subprocess.Popen(spec[0], cwd=SESSION, stdout=log, stderr=subprocess.STDOUT,
                                    text=True, start_new_session=True)
            procs[key] = {"proc": proc, "log": log, "log_path": log_path, "json": json_path,
                          "json_ok": spec[1], "before": before, "t0": time.time()}

        def _stop_all(signum, frame):
            if not br._interrupted:
                print("\n\n[!] Interrupted - asking every test to stop and write its report...", flush=True)
            br._interrupted = True
            for p in procs.values():
                if p["proc"].poll() is None:
                    try:
                        os.killpg(p["proc"].pid, signal.SIGINT)
                    except (ProcessLookupError, PermissionError):
                        pass
        signal.signal(signal.SIGINT, _stop_all)
        signal.signal(signal.SIGTERM, _stop_all)


        def phases_now() -> str:
            return "; ".join(f"{TESTS[k][0]}: {p['prog'].phases.main or 'starting'}" for k, p in procs.items()
                             if "prog" in p and "t1" not in p)
        power = bp.start_recorder(SESSION, "+".join(procs), phases_now) if procs else None
        stats = bl.LiveStats(power)
        cpu_power = bl.CpuPower()
        for key, p in procs.items():
            p["prog"] = bl.Progress(TESTS[key][0], bl.estimate_s(key, build_cmd(key, "x.json", quiet=True)[0]))
        maybe_open_monitor()
        last = 0.0
        while any(p["proc"].poll() is None for p in procs.values()):
            for key, p in procs.items():
                if p["proc"].poll() is not None and "t1" not in p:
                    p["t1"] = time.time()
                    print(f"  ✔ {TESTS[key][0]} finished after {bl.fmt_s(p['t1'] - p['t0'])}", flush=True)
                _feed_from_log(p, power, TESTS[key][0])
            running = [p["prog"] for p in procs.values() if "t1" not in p]
            bl.write_live(SESSION, [r.as_dict() for r in running], cpu_power.read())
            if time.time() - last >= br.LIVE_EVERY_S:
                last = time.time()
                sys.stdout.write(bl.status_block(running, stats.sample()))
                sys.stdout.flush()
            time.sleep(2)
        for key, p in procs.items():        # whatever was written after the last look
            _feed_from_log(p, power, TESTS[key][0])
        bl.clear_live(SESSION)
        power_summary = power.stop() if power else None

        others_prefix = ("CPU_", "RAM_", "NVIDIA_", "Soak_", "Inventory", "Storage_", "SUMMARY", "FINDINGS")
        for key, p in procs.items():
            p["log"].close()
            before = p["before"]
            if not p["json_ok"]:
                # A report-only script: ignore reports the other running tests wrote.
                before = before | {f for f in os.listdir(SESSION) if f.startswith(others_prefix)}
            result = br.collect_result(key, p["proc"].returncode, p["json_ok"], SESSION, p["json"], before,
                                       p["log_path"], interrupted=br._interrupted)
            result["duration_s"] = round(p.get("t1", time.time()) - p["t0"])
            result["power"] = power_summary     # one meter: tests run together share its log
            record(key, result, "concurrent", started, [k for k in procs if k != key])
            show_result(key, result)


def finish() -> None:
    """Refresh session verdict, SUMMARY.md and file ownership after any run."""
    if not SESSION:
        return
    planned = [k for k in ORDER if k in STATE["stages"]]
    STATE["planned"] = planned
    STATE["verdict"] = br.session_verdict(STATE, planned)
    save()
    try:
        br.write_summary(SESSION, STATE, planned, STATE["verdict"])
    except (KeyError, OSError) as exc:
        print(f"[!] Could not write SUMMARY.md: {exc}")
    chown_tree(SESSION)


# ── Findings report ────────────────────────────────────────────────────────────

def system_facts() -> list[tuple[str, str]]:
    facts = []
    dmi = "/sys/class/dmi/id"
    facts.append(("System", f"{bc.read_text(f'{dmi}/sys_vendor') or ''} {bc.read_text(f'{dmi}/product_name') or ''}".strip()))
    facts.append(("Motherboard", f"{bc.read_text(f'{dmi}/board_vendor') or ''} {bc.read_text(f'{dmi}/board_name') or ''}".strip()))
    facts.append(("BIOS", f"{bc.read_text(f'{dmi}/bios_version') or '?'} ({bc.read_text(f'{dmi}/bios_date') or '?'})"))
    cpu = next((ln.split(":", 1)[1].strip() for ln in (bc.read_text("/proc/cpuinfo") or "").splitlines()
                if ln.startswith("model name")), "?")
    facts.append(("CPU", f"{cpu} ({os.cpu_count()} threads)"))
    ram = STATE.get("stages", {}).get("ram", {})
    dimm = next((c["detail"] for c in ram.get("checks", []) if c["name"] == "DIMM Inventory"), "")
    mem_kb = next((int(ln.split()[1]) for ln in (bc.read_text("/proc/meminfo") or "").splitlines()
                   if ln.startswith("MemTotal")), 0)
    facts.append(("Memory", dimm or f"{mem_kb / 1048576:.1f} GiB usable"))
    gpus = []
    if bc.tool_exists("nvidia-smi"):
        rc, out = bc.run_capture(["nvidia-smi", "--query-gpu=name,driver_version,vbios_version",
                                  "--format=csv,noheader"], timeout=15)
        gpus = [f"{ln.split(',')[0].strip()} (driver {ln.split(',')[1].strip()})"
                for ln in out.splitlines() if rc == 0 and ln.count(",") >= 2]
    if not gpus:
        rc, out = bc.run_capture("lspci | grep -Ei 'vga|3d controller|display'", timeout=15)
        gpus = [ln.split(": ", 1)[-1] for ln in out.splitlines() if ln.strip()]
    facts.append(("Graphics", "; ".join(gpus) or "?"))
    rc, out = bc.run_capture(["lsblk", "-dn", "-o", "NAME,SIZE,TYPE,MODEL"], timeout=15)
    disks = []
    for ln in out.splitlines():
        parts = ln.split(None, 3)
        if len(parts) >= 3 and parts[2] == "disk" and not parts[0].startswith(("zram", "loop")):
            disks.append(f"{parts[0]} {parts[1]} {parts[3] if len(parts) > 3 else ''}".strip())
    facts.append(("Drives", "; ".join(disks) or "?"))
    facts.append(("OS / kernel", f"{_os_name()} / {os.uname().release}"))
    return facts


def _os_name() -> str:
    for ln in (bc.read_text("/etc/os-release") or "").splitlines():
        if ln.startswith("PRETTY_NAME="):
            return ln.split("=", 1)[1].strip('"')
    return "Linux"


def advice_for(stage: str, check: dict) -> str:
    for stage_rx, name_rx, statuses, text in ADVICE:
        if check["status"] in statuses and re.search(stage_rx, stage) and re.search(name_rx, check["name"], re.I):
            return text
    return "See the test report for the evidence and retest after any repair."


def build_report_blocks() -> tuple[list, str]:
    job = STATE["job"]
    planned = [k for k in ORDER if k in STATE["stages"]]
    verdict = br.session_verdict(STATE, planned) if planned else "NOT RUN"
    blocks: list = [("h1", "Hardware Test Findings Report")]
    meta = [("Client", job.get("client") or "-"), ("Job / ticket", job.get("ticket") or "-"),
            ("Device", job.get("device") or "-"), ("Technician", job.get("technician") or "-"),
            ("Tests started", STATE.get("started", "-")),
            ("Report date", f"{datetime.datetime.now():%Y-%m-%d %H:%M}"),
            ("Test profile", f"{S['profile']} ({br.PROFILES[S['profile']]['about']})")]
    blocks.append(("kv", meta))
    blocks.append(("verdict", verdict))

    findings = []
    for key in planned:
        for c in STATE["stages"][key].get("checks", []):
            if c["status"] in ("FAIL", "REVIEW"):
                findings.append((key, c))
    findings.sort(key=lambda f: 0 if f[1]["status"] == "FAIL" else 1)
    blocks.append(("h2", "Summary"))
    if not planned:
        blocks.append(("p", "No tests have been run in this session yet."))
    elif not findings:
        blocks.append(("p", "Every test passed. No faults or items needing review were found."))
    else:
        fails = sum(1 for _, c in findings if c["status"] == "FAIL")
        reviews = len(findings) - fails
        blocks.append(("p", f"{fails} failure(s) and {reviews} item(s) needing review were found. "
                            "Each is listed below with a recommended action."))

    blocks.append(("h2", "Results by test"))
    rows = []
    for key in planned:
        st = STATE["stages"][key]
        how = st.get("mode", "sequence")
        if st.get("run_with"):
            how += " with " + ", ".join(TESTS.get(k, (k,))[0] for k in st["run_with"])
        rows.append([TESTS[key][0], st["verdict"], st.get("started", "-"),
                     bc.fmt_duration(st.get("duration_s") or 0), how])
    if rows:
        blocks.append(("table", ["Test", "Result", "Started", "Duration", "Run"], rows))

    if findings:
        blocks.append(("h2", "Findings and recommended actions"))
        for n, (key, c) in enumerate(findings, 1):
            blocks.append(("finding", n, c["status"], f"{TESTS[key][0]}: {c['name']}", c["detail"], advice_for(key, c)))

    stages = {k: STATE["stages"][k] for k in planned}
    titles = {k: TESTS[k][0] for k in planned}
    power_rows = bp.report_rows(stages, titles)
    if power_rows:
        blocks.append(("h2", "PSU power"))
        blocks.append(("table", bp.REPORT_HEAD, power_rows))
        blocks.append(("p", bp.REPORT_NOTE))
        warnings = bp.report_warnings(stages, titles)
        if warnings:
            blocks.append(("ul", warnings))
        for heading, head, rows, note in bp.detail_tables(stages, titles):
            blocks.append(("h3", heading))
            blocks.append(("table", head, rows))
            blocks.append(("p", note))

    if job.get("notes"):
        blocks.append(("h2", "Technician notes"))
        blocks.append(("pre", job["notes"]))

    blocks.append(("h2", "System tested"))
    blocks.append(("kv", system_facts()))

    blocks.append(("h2", "Detailed results"))
    for key in planned:
        st = STATE["stages"][key]
        blocks.append(("h3", f"{TESTS[key][0]} - {st['verdict']}"))
        checks = st.get("checks") or []
        if checks:
            blocks.append(("table", ["Check", "Result", "Detail"], [[c["name"], c["status"], c["detail"]] for c in checks]))
        report = (st.get("artifacts") or {}).get("report")
        if report:
            blocks.append(("p", f"Full report: [{os.path.basename(report)}]({os.path.basename(report)})"))

    history = STATE.get("runs") or []
    if len(history) > len(planned):
        blocks.append(("h2", "Run history"))
        blocks.append(("table", ["Started", "Test", "Result", "Duration", "Run"],
                       [[r["started"], TESTS.get(r["test"], (r["test"],))[0], r["verdict"],
                         bc.fmt_duration(r.get("duration_s") or 0), r.get("mode", "")] for r in history]))

    blocks.append(("h2", "What the results mean"))
    blocks.append(("ul", ["PASS: every check in the test passed.",
                          "REVIEW: nothing failed outright, but a check needs a technician's judgement.",
                          "FAIL: a check failed; the evidence is in the test report.",
                          "INCOMPLETE: the test was stopped before it finished."]))
    blocks.append(("small", f"Generated by PNWC {SCRIPT} on {os.uname().nodename}. Raw logs, telemetry and "
                            "per-test reports are in the session folder."))
    return blocks, verdict


def render_md(blocks: list) -> str:
    out = []
    for b in blocks:
        kind = b[0]
        if kind == "h1":
            out.append(f"# {b[1]}\n")
        elif kind == "h2":
            out.append(f"\n## {b[1]}\n")
        elif kind == "h3":
            out.append(f"\n### {b[1]}\n")
        elif kind == "p":
            out.append(b[1] + "\n")
        elif kind == "small":
            out.append(f"\n---\n\n*{b[1]}*\n")
        elif kind == "kv":
            out.append("| Item | Value |\n| :--- | :--- |")
            out.extend(f"| {k} | {str(v).replace('|', '/')} |" for k, v in b[1])
            out.append("")
        elif kind == "verdict":
            out.append(f"\n## Overall result: {bc.ICONS.get(b[1], '')} {b[1]}\n")
        elif kind == "table":
            out.append("| " + " | ".join(b[1]) + " |")
            out.append("| " + " | ".join([":---"] * len(b[1])) + " |")
            for row in b[2]:
                cells = [f"{bc.ICONS.get(c, '')} {c}".strip() if c in bc.ICONS else str(c) for c in row]
                out.append("| " + " | ".join(c.replace("|", "/").replace("\n", " ") for c in cells) + " |")
            out.append("")
        elif kind == "finding":
            _, n, status, title, detail, advice = b
            out.append(f"{n}. **{bc.ICONS.get(status, '')} {status} - {title}**  \n"
                       f"   Evidence: {detail}  \n   Recommended action: {advice}\n")
        elif kind == "pre":
            out.append(f"```text\n{b[1]}\n```\n")
        elif kind == "ul":
            out.extend(f"- {item}" for item in b[1])
            out.append("")
    return "\n".join(out)


def _inline(text: str) -> str:
    t = html.escape(str(text))
    t = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', t)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", t)


COLORS = {"PASS": "#1a7f37", "FAIL": "#c62828", "REVIEW": "#b26a00", "INCOMPLETE": "#b26a00",
          "ERROR": "#c62828", "INFO": "#555", "NOT RUN": "#555", "SKIPPED": "#555"}


def _badge(status: str) -> str:
    return f'<span class="badge" style="background:{COLORS.get(status, "#555")}">{html.escape(status)}</span>'


def render_html(blocks: list, title: str) -> str:
    body = []
    for b in blocks:
        kind = b[0]
        if kind in ("h1", "h2", "h3"):
            body.append(f"<{kind}>{_inline(b[1])}</{kind}>")
        elif kind == "p":
            body.append(f"<p>{_inline(b[1])}</p>")
        elif kind == "small":
            body.append(f'<p class="small">{_inline(b[1])}</p>')
        elif kind == "kv":
            rows = "".join(f"<tr><th>{_inline(k)}</th><td>{_inline(v)}</td></tr>" for k, v in b[1])
            body.append(f'<table class="kv">{rows}</table>')
        elif kind == "verdict":
            body.append(f'<div class="verdict" style="border-color:{COLORS.get(b[1], "#555")}">'
                        f'Overall result: {_badge(b[1])}</div>')
        elif kind == "table":
            head = "".join(f"<th>{_inline(h)}</th>" for h in b[1])
            rows = "".join("<tr>" + "".join(f"<td>{_badge(c) if c in COLORS else _inline(c)}</td>" for c in row)
                           + "</tr>" for row in b[2])
            body.append(f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>")
        elif kind == "finding":
            _, n, status, ftitle, detail, advice = b
            body.append(f'<div class="finding" style="border-left-color:{COLORS.get(status, "#555")}">'
                        f"<div><b>{n}.</b> {_badge(status)} <b>{_inline(ftitle)}</b></div>"
                        f"<div><b>Evidence:</b> {_inline(detail)}</div>"
                        f"<div><b>Recommended action:</b> {_inline(advice)}</div></div>")
        elif kind == "pre":
            body.append(f"<pre>{html.escape(b[1])}</pre>")
        elif kind == "ul":
            body.append("<ul>" + "".join(f"<li>{_inline(i)}</li>" for i in b[1]) + "</ul>")
    css = """
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;max-width:960px;margin:2rem auto;
padding:0 1.25rem;color:#1d1d1f;line-height:1.45}
h1{font-size:1.7rem;border-bottom:3px solid #1d1d1f;padding-bottom:.4rem}
h2{font-size:1.25rem;margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.25rem}
h3{font-size:1.05rem;margin-top:1.4rem}
table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.92rem}
th,td{border:1px solid #d6d6d6;padding:.35rem .5rem;text-align:left;vertical-align:top}
thead th{background:#f3f3f3}
table.kv th{width:11rem;background:#f7f7f7;font-weight:600}
.badge{color:#fff;border-radius:4px;padding:.05rem .45rem;font-size:.8rem;font-weight:700;white-space:nowrap}
.verdict{border:2px solid;border-radius:8px;padding:.7rem 1rem;font-size:1.2rem;font-weight:600;margin:1rem 0}
.finding{border:1px solid #ddd;border-left:6px solid;border-radius:6px;padding:.6rem .8rem;margin:.6rem 0}
.finding div{margin:.15rem 0}
pre{background:#f6f6f6;padding:.7rem;border-radius:6px;white-space:pre-wrap}
.small{color:#666;font-size:.82rem;margin-top:2rem}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}.finding,tr{break-inside:avoid}a{color:inherit}}
"""
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{html.escape(title)}</title><style>{css}</style></head><body>\n"
            + "\n".join(body) + "\n</body></html>\n")


def export_report() -> None:
    if not SESSION or not STATE.get("stages"):
        print("\nNothing to report yet: run at least one test first.")
        pause()
        return
    if not STATE["job"].get("client") or not STATE["job"].get("technician"):
        print("\nThe report header uses the job details.")
        if yes("Fill them in now?", True):
            edit_job()
    if yes("Add or edit technician notes for the report?", not STATE["job"].get("notes")):
        edit_notes()
    finish()
    blocks, verdict = build_report_blocks()
    title = f"Findings - {STATE['job'].get('client') or 'bench'} - {datetime.datetime.now():%Y-%m-%d}"
    md_path = os.path.join(SESSION, "FINDINGS_REPORT.md")
    html_path = os.path.join(SESSION, "FINDINGS_REPORT.html")
    with open(md_path, "w") as fh:
        fh.write(render_md(blocks))
    with open(html_path, "w") as fh:
        fh.write(render_html(blocks, title))
    chown_tree(SESSION)
    print(f"\n  Overall result: {verdict}")
    print(f"  Markdown : {md_path}")
    print(f"  HTML     : {html_path}   (open it and use Print > Save as PDF for a PDF)")
    mail = bm.load_config()
    if bm.configured(mail) and yes(f"\nEmail the report to {mail['to']} now?", True):
        bm.send_session(SESSION, "Findings report exported.", mail)
    if bc.tool_exists("xdg-open") and yes("\nOpen the HTML report in the browser now?", True):
        subprocess.Popen(br.as_desktop_user(["xdg-open", html_path], USER), stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    pause()


# ── Email ──────────────────────────────────────────────────────────────────────

def auto_email(what: str) -> None:
    """After a run: email the session if email is set up and auto-send is on."""
    if not SESSION or not STATE.get("stages"):
        return
    mail = bm.load_config()
    if not (bm.configured(mail) and mail.get("auto_send")):
        return
    print(f"\n  Emailing the results to {mail['to']}...")
    bm.send_session(SESSION, f"Sent automatically after: {what}.", mail)


def email_report() -> None:
    if not SESSION or not STATE.get("stages"):
        print("\nNothing to email yet: run at least one test first.")
        pause()
        return
    mail = bm.load_config()
    if not bm.configured(mail):
        print("\nEmail is not set up yet.")
        if not yes("Set it up now?", True):
            return
        mail = bm.setup()
    finish()
    if not os.path.exists(os.path.join(SESSION, "FINDINGS_REPORT.md")):
        print("  Tip: export the findings report first (menu 8) to include it.")
    note = ask("Note for the message (optional)")
    bm.send_session(SESSION, note, mail)
    pause()


def email_settings() -> None:
    while True:
        mail = bm.load_config()
        header("Email settings")
        if bm.configured(mail):
            print(f"   From {mail['from']}  to {mail['to']}  via {mail['host']}:{mail['port']} ({mail['security']})")
        else:
            print("   Not set up yet.")
        print("\n   1) Set up sender, recipient and server")
        print(f"   2) Email after each run ....... {'on' if mail.get('auto_send') else 'off'}")
        print(f"   3) Attach a zip of the session  {'on' if mail.get('attach_zip', True) else 'off'}")
        print("   4) Send a test message")
        print("   0) Back")
        c = ask("\nChoose")
        if c == "1":
            bm.setup()
            pause()
        elif c == "2":
            mail["auto_send"] = not mail.get("auto_send")
            bm.save_config(mail)
        elif c == "3":
            mail["attach_zip"] = not mail.get("attach_zip", True)
            bm.save_config(mail)
        elif c == "4":
            bm.send_test(mail)
            pause()
        elif c in ("0", "", "q"):
            return


# ── Menus ──────────────────────────────────────────────────────────────────────

def edit_job() -> None:
    job = STATE["job"]
    print("\nJob details (Enter keeps the current value):")
    job["client"] = ask("  Client name", job.get("client", ""))
    job["ticket"] = ask("  Job / ticket number", job.get("ticket", ""))
    job["device"] = ask("  Device (make, model, serial)", job.get("device", ""))
    job["technician"] = ask("  Technician", job.get("technician", ""))
    save()


def edit_notes() -> None:
    job = STATE["job"]
    if job.get("notes"):
        print("\nCurrent notes:\n" + job["notes"])
        if not yes("Replace them?", False):
            extra = []
            print("Type lines to add; an empty line finishes.")
            while (ln := ask("  >")):
                extra.append(ln)
            job["notes"] = "\n".join([job["notes"], *extra]).strip()
            save()
            return
    print("\nType technician notes (customer complaint, what you changed, parts swapped).")
    print("An empty line finishes.")
    lines = []
    while (ln := ask("  >")):
        lines.append(ln)
    job["notes"] = "\n".join(lines)
    save()


def settings_menu() -> None:
    while True:
        header("Settings")
        print(f"   1) Test profile ............ {S['profile']}  ({br.PROFILES[S['profile']]['about']})")
        print(f"   2) VRAM test length ........ {bc.fmt_duration(S['vram_s'])}")
        print(f"   3) CUDA stress length ...... {bc.fmt_duration(S['burn_s'])}  (also each max fan test run)")
        print(f"   4) Whole-system stress ..... {S['soak_mode']} ({SOAK_LABELS[S['soak_mode']]})")
        print(f"   5) After a failed part ..... {'keep going' if S['keep_going'] else 'ask before continuing'}")
        print(f"   6) Live monitor window ..... {'opens when tests start' if S['monitor_window'] else 'off'}")
        mail = bm.load_config()
        mail_txt = (f"to {mail['to']}, {'after each run' if mail.get('auto_send') else 'on demand'}"
                    if bm.configured(mail) else "not set up")
        print(f"   7) Email reports ........... {mail_txt}")
        print("   0) Back")
        c = ask("\nChoose")
        if c == "1":
            p = ask("Profile: quick / standard / burnin", S["profile"])
            if p in br.PROFILES:
                S["profile"] = p
                S.update(DEFAULTS[p])
        elif c in ("2", "3"):
            key = "vram_s" if c == "2" else "burn_s"
            m = ask("Minutes", str(S[key] // 60))
            if m.isdigit() and int(m) > 0:
                S[key] = int(m) * 60
        elif c == "4":
            m = ask("Length: " + ", ".join(f"{k} ({v})" for k, v in SOAK_LABELS.items()), S["soak_mode"])
            if m in SOAK_MODES:
                S["soak_mode"] = m
        elif c == "5":
            S["keep_going"] = not S["keep_going"]
        elif c == "6":
            S["monitor_window"] = not S["monitor_window"]
        elif c == "7":
            email_settings()
        elif c in ("0", "", "q"):
            save()
            return


def results_menu() -> None:
    while True:
        header("Results")
        planned = [k for k in ORDER if k in STATE.get("stages", {})]
        if not planned:
            print("\n  No tests run in this session yet.")
            pause()
            return
        for n, key in enumerate(planned, 1):
            st = STATE["stages"][key]
            print(f"   {n}) {TESTS[key][0]:<24} {bc.ICONS.get(st['verdict'], '')} {st['verdict']:<10} "
                  f"{bc.fmt_duration(st.get('duration_s') or 0):>8}   {st.get('started', '')}")
        print(f"\n  Session verdict: {br.session_verdict(STATE, planned)}")
        c = ask("\nNumber to see every check, or Enter to go back")
        if not c.isdigit() or not 1 <= int(c) <= len(planned):
            return
        key = planned[int(c) - 1]
        st = STATE["stages"][key]
        print(f"\n{TESTS[key][0]}: {st['verdict']}")
        for chk in st.get("checks", []):
            print(f"   {bc.ICONS.get(chk['status'], '')} {chk['status']:<7} {chk['name']}: {chk['detail']}")
        for label, path in (st.get("artifacts") or {}).items():
            if path:
                print(f"   {label}: {path}")
        if st.get("power"):
            print("\n   PSU power (PMD2):\n      " + "\n      ".join(bp.summary_lines(st["power"])))
            for heading, head, rows, _note in bp.detail_tables({key: st}, {key: TESTS[key][0]}):
                print(f"\n   {heading}:")
                for row in rows:
                    print("      " + "; ".join(f"{h}: {c}" for h, c in zip(head[1:], row[1:]) if c != "-"))
        pause()


def sessions_menu() -> None:
    parent = sessions_parent()
    try:
        dirs = sorted((d for d in os.listdir(parent) if os.path.isfile(os.path.join(parent, d, "session.json"))),
                      reverse=True)[:20]
    except OSError:
        dirs = []
    header("Previous sessions")
    if not dirs:
        print(f"\n  No sessions in {parent}.")
        pause()
        return
    for n, d in enumerate(dirs, 1):
        try:
            with open(os.path.join(parent, d, "session.json")) as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            data = {}
        print(f"   {n:>2}) {d:<48} {data.get('verdict', '?')}")
    c = ask("\nNumber to open (you can view, export or keep testing in it), Enter to go back")
    if c.isdigit() and 1 <= int(c) <= len(dirs):
        if load_session(os.path.join(parent, dirs[int(c) - 1])):
            print("  Opened.")
            time.sleep(1)


# ── Test groups ────────────────────────────────────────────────────────────────

def groups_path() -> str:
    home = USER.pw_dir if USER else os.path.expanduser("~")
    return os.path.join(home, ".config", "pnwc-bench", "groups.json")


def load_groups() -> dict[str, dict]:
    """Groups saved by the technician: name -> {"tests": [...], "how": "sequence" | "together"}."""
    try:
        with open(groups_path()) as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}
    out = {}
    for name, g in (data.items() if isinstance(data, dict) else []):
        tests = [k for k in g.get("tests", []) if k in PICKABLE] if isinstance(g, dict) else []
        if tests:
            out[name] = {"tests": tests, "how": "together" if g.get("how") == "together" else "sequence"}
    return out


def save_groups(groups: dict[str, dict]) -> None:
    path = groups_path()
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    with open(path + ".tmp", "w") as fh:
        json.dump(groups, fh, indent=2)
        fh.write("\n")
    os.replace(path + ".tmp", path)
    if USER is not None:
        for p in (folder, path):
            shutil.chown(p, USER.pw_name, USER.pw_gid)


def group_time(tests: list[str], how: str) -> int:
    ests = [estimate(k) for k in tests]
    return max(ests) if how == "together" else sum(ests) + br.SETTLE_S * (len(ests) - 1)


def groups_menu() -> None:
    while True:
        header("Test groups")
        own = load_groups()
        items = [(t, about, tests, how) for t, about, tests, how in GROUPS.values()]
        items += [(name, "your group", g["tests"], g["how"]) for name, g in own.items()]
        for n, (title, about, tests, how) in enumerate(items, 1):
            print(f"  {n:>3}) {title:<34} ~{bl.fmt_s(group_time(tests, how)):<7} {about}")
        print(f"\n   Times are for the {S['profile']} profile (change it in Settings).")
        print("   C) Create a group     D) Delete one of your groups     0) Back")
        c = ask("\nChoose").lower()
        if c in ("", "0", "q"):
            return
        if c == "c":
            header("Create a test group")
            tests = pick_many(PICKABLE, "Tests in the group, in the order typed")
            name = ask("Name for the group") if tests else ""
            if name:
                how = "together" if len(tests) > 1 and yes("Run them at the same time?") else "sequence"
                own[name] = {"tests": tests, "how": how}
                save_groups(own)
        elif c == "d":
            name = ask("Name of the group to delete")
            if name in own and yes(f"Delete '{name}'?"):
                del own[name]
                save_groups(own)
        elif c.isdigit() and 1 <= int(c) <= len(items):
            title, _about, tests, how = items[int(c) - 1]
            print(f"\n  {title} ({'all at once' if how == 'together' else 'one after another'}):")
            for k in tests:
                print(f"    - {TESTS[k][0]} (~{bl.fmt_s(estimate(k))})")
            if yes("\nStart?", True):
                (run_concurrent if how == "together" else run_sequence)(list(tests))
                auto_email(title)
                pause()


# ── RAM fault finder and memtest86+ ────────────────────────────────────────────

def installed_sticks() -> list[dict]:
    """Slot and a recognizable identity for every stick the BIOS reports."""
    rc, out = bc.run_capture(["dmidecode", "-t", "memory"], timeout=20)
    sticks = []
    for block in re.split(r"\n\s*\n", out if rc == 0 else ""):
        f = dict(re.findall(r"^\s*([^:\n]+):[ \t]*(.*)$", block, re.M))
        if "Memory Device" not in block or not re.match(r"\d", f.get("Size", "")):
            continue
        serial = f.get("Serial Number", "").strip()
        usable = bool(serial.strip("0Ff ")) and "not specified" not in serial.lower() and "unknown" not in serial.lower()
        sticks.append({"slot": f.get("Locator", "?").strip(), "serial": serial if usable else "",
                       "part": f.get("Part Number", "?").strip()})
    return sticks


def save_finder(started: str) -> None:
    result = rff.diagnose(STATE.get("ram_finder", []))
    checks = [bc.check("Cause", result["status"], f"{result['finding']}. Next: {result['next']}")]
    checks += [bc.check(f"Run {n}", "INFO", rff.describe(r)) for n, r in enumerate(STATE["ram_finder"], 1)]
    record("ramfinder", {"verdict": result["status"], "checks": checks, "artifacts": {}, "metrics": {}, "duration_s": 0,
                         "exit_code": None}, "fault finder", started)
    finish()


def fault_finder_menu() -> None:
    while True:
        header("RAM fault finder")
        runs = STATE.setdefault("ram_finder", [])
        print("""
  Finds which stick, slot or setting causes RAM errors. Each round tests the
  sticks that are installed now, then says what to change. Shut the PC down
  and unplug it before moving a stick, then reopen this job with
  P) Open a previous session.
""")
        for n, r in enumerate(runs, 1):
            print(f"   Run {n}: {rff.describe(r)}")
        if runs:
            d = rff.diagnose(runs)
            print(f"\n   {bc.ICONS.get(d['status'], '')} {d['finding']}\n   Next: {d['next']}")
        print("\n   T) Test the sticks installed now    U) Undo the last run\n   C) Clear all runs (after a repair)   0) Back")
        c = ask("\nChoose").lower()
        if c in ("", "0", "q"):
            return
        if c == "u" and runs and yes(f"Remove run {len(runs)}?"):
            runs.pop()
            if runs:
                save_finder(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
            else:
                STATE["stages"].pop("ramfinder", None)
                finish()
        elif c == "c" and runs and yes("Clear every run? Do this after the faulty part is replaced."):
            runs.clear()
            STATE["stages"].pop("ramfinder", None)
            finish()
        elif c == "t":
            if os.geteuid() != 0:
                print("  This needs sudo. Restart with: sudo python3 bench_menu.py")
                pause()
                continue
            sticks = installed_sticks()
            if not sticks:
                print("  The BIOS lists no sticks, so runs cannot be compared.")
                pause()
                continue
            print("\n  Give each stick a label you can write on it, such as 'stick 1'. Use the same label every time.")
            known = STATE.setdefault("ram_labels", {})
            used: list[dict] = []
            for s in sticks:
                guess = known.get(s["serial"], "") if s["serial"] else ""
                label = ""
                while not label or label in [u["id"] for u in used]:
                    label = ask(f"  {s['slot']}: {s['part']} {s['serial'] or '(no serial)'} - label", guess)
                    guess = ""
                if s["serial"]:
                    known[s["serial"]] = label
                used.append({"slot": s["slot"], "id": label})
            xmp = yes("  Is XMP/EXPO on in the BIOS?")
            test = "ramsat" if not yes("  Use the longer memtester test instead of controller traffic?") else "ram"
            started = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
            old = STATE["stages"].get(test, {}).get("started")
            run_sequence([test], mode="fault finder")
            stage = STATE["stages"].get(test, {})
            if not stage or stage.get("started") == old:
                pause()
                continue
            # A run without a FAIL on memory itself counts as clean: heat or speed notes are not RAM errors.
            memory = [k for k in stage.get("checks", []) if re.search(r"traffic|memtester|vm load|memory/hardware|kernel hardware", k["name"], re.I)]
            verdict = ("FAIL" if any(k["status"] == "FAIL" for k in memory) else
                       "PASS" if memory and all(k["status"] in ("PASS", "INFO") for k in memory) else "INCOMPLETE")
            runs.append({"sticks": used, "xmp": xmp, "verdict": verdict, "started": started, "test": test})
            save_finder(started)
            pause()


def memtest86_menu() -> None:
    header("memtest86+ (boot test)")
    present = any(os.path.exists(p) for p in ("/boot/memtest86+/memtest86x64.efi", "/boot/memtest86+/memtest.efi",
                                              "/boot/memtest86+/memtest.bin"))
    print(f"""
  Tests all of the RAM, including the part Linux is using. It runs before
  the operating system starts, so this console cannot start it or read its result.

   1. Save your work and restart the PC.
   2. In the boot menu choose the memtest86+ entry. Turn Secure Boot off if it will not start.
   3. Let it finish at least one full pass; four or more for an intermittent fault.
   4. Come back here, reopen this job, and enter the pass and error counts.

  memtest86+ on this PC: {'installed' if present else 'NOT found (sudo pacman -S memtest86+-efi, then sudo update-grub)'}
""")
    if not yes("Enter a result now?"):
        return
    passes, errors = ask("Full passes completed"), ask("Errors shown")
    if not passes.isdigit() or not errors.isdigit():
        print("  Both must be whole numbers; nothing was saved.")
        pause()
        return
    where = ask("Failing address or test number (Enter to skip)") if int(errors) else ""
    status = "FAIL" if int(errors) else ("PASS" if int(passes) else "REVIEW")
    detail = f"{errors} error(s) in {passes} full pass(es), entered by the technician" + (f"; {where}" if where else "")
    ensure_session()
    record("memtest86", {"verdict": status, "checks": [bc.check("Boot Memory Test", status, detail)], "artifacts": {},
                         "metrics": {}, "duration_s": 0, "exit_code": None}, "boot test",
           f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    finish()
    print("  Saved.")
    pause()


def main_menu() -> None:
    global SESSION, STATE
    while True:
        header("Main menu")
        print("""
   1) Job details (client, ticket, device, technician)
   2) Run a single test
   3) Run tests in sequence
   4) Run tests at the same time
   5) Whole-system stress test (CPU + RAM + storage + GPU together)
   6) Quick full check (every main test in order with the current profile)
   G) Test groups (CPU deep, RAM deep, crash hunt, XMP stability, your own...)
   F) RAM fault finder (which stick, slot or setting is bad)
   B) memtest86+ boot test (instructions and result)
   7) View results
   8) Export findings report (Markdown + printable HTML)
   9) Technician notes
   E) Email the report (summary + reports + session zip)
   M) Open the live monitor window (temperatures, load, clocks, progress)
   S) Settings (profile, test lengths, monitor window, email)
   P) Open a previous session
   N) Start a new job / session
   Q) Quit
""")
        c = ask("Choose").lower()
        if c == "1":
            edit_job()
        elif c == "2":
            header("Run a single test")
            keys = pick_many(PICKABLE, "Test to run")
            if keys:
                run_sequence(keys[:1])
                auto_email(TESTS[keys[0]][0])
                pause()
        elif c == "3":
            header("Run tests in sequence")
            keys = pick_many(PICKABLE, "Tests to run, in the order typed")
            if keys:
                run_sequence(keys)
                auto_email(", ".join(TESTS[k][0] for k in keys))
                pause()
        elif c == "4":
            header("Run tests at the same time")
            print("  Good pairs: RAM + GPU, CPU + GPU, CPU + RAM. One GPU test and one RAM-filling test at a time.\n")
            keys = pick_many([k for k in PICKABLE if k not in SOLO], "Tests to run together")
            if keys:
                run_concurrent(keys)
                auto_email(" + ".join(TESTS[k][0] for k in keys) + " (together)")
                pause()
        elif c == "5":
            header("Whole-system stress test")
            print(f"""
  Runs a memtester pass, then loads everything at once for the set time:
    CPU (all stress-ng methods) + RAM (60% vm workers) + storage (fio
    random read/write) + GPU (gpu-burn CUDA on NVIDIA, else glmark2).
  It watches temperatures, throttling and kernel hardware errors, and
  stops everything if the CPU reaches its temperature limit.

  Length: {S['soak_mode']} ({SOAK_LABELS[S['soak_mode']]}) - change it in Settings.
""")
            if yes("Start it?", True):
                run_sequence(["soak"], mode="whole-system")
                auto_email("whole-system stress test")
                pause()
        elif c == "6":
            keys = ["inventory", "storage", "cpu", "ram", "gpu", "soak"]
            header("Quick full check")
            print(f"  Order: {' -> '.join(TESTS[k][0] for k in keys)}  (profile {S['profile']}, "
                  f"whole-system stress {SOAK_LABELS[S['soak_mode']]})")
            if yes("\nStart?", True):
                run_sequence(keys, mode="full check")
                auto_email("quick full check")
                pause()
        elif c == "g":
            groups_menu()
        elif c == "f":
            fault_finder_menu()
        elif c == "b":
            memtest86_menu()
        elif c == "7":
            results_menu()
        elif c == "8":
            export_report()
        elif c == "9":
            edit_notes()
        elif c == "e":
            email_report()
        elif c == "m":
            open_monitor()
            time.sleep(1)
        elif c == "s":
            settings_menu()
        elif c == "p":
            sessions_menu()
        elif c == "n":
            if yes("Start a new job? The current session stays saved on disk.", True):
                SESSION = ""
                STATE = new_state()
                edit_job()
        elif c in ("q", "quit", "exit"):
            if SESSION:
                finish()
                print(f"\nSession saved in {SESSION}")
            return


def main() -> int:
    global STATE
    ap = argparse.ArgumentParser(description="PNWC menu-driven bench console")
    ap.add_argument("--client", default="", help="Client / job name")
    ap.add_argument("--profile", choices=list(br.PROFILES), default="standard")
    ap.add_argument("--session", default="", metavar="DIR", help="Open an existing session folder")
    args = ap.parse_args()

    S.update({"profile": args.profile, "keep_going": False, "monitor_window": monitor_available(),
              **DEFAULTS[args.profile]})
    STATE = new_state(args.client)
    if args.session and not load_session(args.session):
        return 3
    if os.geteuid() != 0:
        print("Not running as root: drive health, RAM and the whole-system stress will be unavailable.")
        if sys.stdin.isatty() and yes("Restart with sudo now?", True):
            os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    if not args.session and not args.client:
        header("New job")
        edit_job()
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\n")
        finish()
    return 0


if __name__ == "__main__":
    sys.exit(main())
