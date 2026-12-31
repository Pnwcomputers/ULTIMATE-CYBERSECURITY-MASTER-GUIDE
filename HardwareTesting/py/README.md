# 🖥️ PNWC Hardware Testing Scripts (Manjaro Linux - Intel CPU)

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Automated diagnostics, benchmarking and stress testing for bench PCs**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-HardwareTesting-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Python orchestration scripts for automated hardware diagnostics, benchmarking, and reliability stress testing on Manjaro Linux test benches (Z790/i9 platform, broadly compatible).

## ⚙️ Function

Documents CPU, memory, storage and GPU test orchestration, per-script logging and Markdown report formats, thermal monitoring, and the different verdict rules each tool uses.

## 🏆 Goal

Automate the full hardware qualification test suite so results are reproducible, logged, and comparable across systems without manual command-by-command execution.

## 📋 When To Use

- Running a full automated hardware qualification suite on a new system
- Comparing test results across multiple systems for consistency
- Generating documented test reports for hardware procurement or RMA
- Scheduling periodic automated health checks on lab hardware

Python orchestration scripts for diagnostics, benchmarking, and reliability stress testing on Manjaro Linux test benches. They were designed around Z790/i9 systems; support on other hardware depends on the operating system, drivers, sensors, privileges, display session, and availability of each wrapped utility. Validate a new platform with non-destructive checks before relying on its results.

These scripts wrap CLI tools (`stress-ng`, `fio`, `glmark2`, `vkmark`, `memtester`, `sysbench`, etc.) and generate client-facing Markdown reports. Progress output and verdicts vary by script; some produce explicit PASS/FAIL or PASS/FAIL/REVIEW results, while `full_hw_suite.py` reports diagnostic errors without an overall verdict.

## 📑 Table Of Contents

- [Scripts In This Directory](#-scripts-in-this-directory)
- [Prerequisites](#-prerequisites)
- [`bench_menu.py` (V1.3) - Menu Console](#️-bench_menupy-v13---menu-console)
- [`bench_run.py` (V1.2) - Staged Runner](#️-bench_runpy-v12---staged-runner)
- [`intel_cpu_tester.py` (V1.0)](#️-intel_cpu_testerpy-v10)
- [`cpu_deep_tester.py` (V1.0)](#️-cpu_deep_testerpy-v10)
- [`ram_deep_tester.py` (V1.0)](#-ram_deep_testerpy-v10)
- [`full_hw_suite.py` (V2.0)](#-full_hw_suitepy-v20)
- [`standalone_gpu_tester.py` (V2.1)](#-standalone_gpu_testerpy-v21)
- [Vendor GPU Testers: `amd_gpu_tester.py` & `nvidia_gpu_tester.py`](#-vendor-gpu-testers-amd_gpu_testerpy--nvidia_gpu_testerpy)
- [`standalone_ram_tester.py` (V3.0)](#-standalone_ram_testerpy-v30)
- [`stress_soak.py` (V1.4)](#-stress_soakpy-v14)
- [Thresholds (Configurable At Top Of `stress_soak.py`)](#-thresholds-configurable-at-top-of-stress_soakpy)
- [Reference - Cheat Sheet](#-reference---cheat-sheet)
- [See Also](#-see-also)

<a id="scripts-in-this-directory"></a>
## 📂 Scripts In This Directory

| Script | Purpose | Requires sudo |
| :--- | :--- | :---: |
| [`bench_menu.py`](#bench_menupy-v13---menu-console) | **Menu console** - pick tests to run singly, in sequence or at the same time, run the whole-system stress, and export a findings report | ✅ |
| [`bench_mail.py`](#emailing-reports) | **Report mailer** - emails a finished session (summary, reports and a zip of the session) through Proton Mail Bridge or any SMTP server | ❌ |
| `bench_monitor.py` | **Live monitor** - full-screen temperatures, load, clocks, power, VRAM, drive throughput and test progress | ❌ |
| [`bench_power.py`](#psu-power-meter-elmorlabs-pmd2) | **PSU power meter** - live and logged voltage, current and power on every PSU cable, from an ElmorLabs PMD2 on USB | ❌ |
| [`bench_run.py`](#bench_runpy-v12---staged-runner) | **Staged runner** - inventory, SMART, CPU, RAM, GPU and soak in one gated, unattended session with a combined summary | ✅ |
| [`intel_cpu_tester.py`](#intel_cpu_testerpy-v10) | Intel CPU staged diagnostic - verified load, boost check, P/E-core clusters, thermal and power telemetry | ✅ |
| [`full_hw_suite.py`](#full_hw_suitepy-v20) | Full diagnostic pass - system info, CPU, RAM, storage, GPU | ✅ |
| [`standalone_gpu_tester.py`](#standalone_gpu_testerpy-v21) | Universal GPU benchmark (OpenGL/Vulkan validation, memtest, kernel fault scanning) | ❌ |
| [`amd_gpu_tester.py`](#vendor-gpu-testers-amd_gpu_testerpy--nvidia_gpu_testerpy) | AMD Radeon GPU diagnostic with amdgpu telemetry & Vulkan/OpenGL testing | ❌ |
| [`nvidia_gpu_tester.py`](#vendor-gpu-testers-amd_gpu_testerpy--nvidia_gpu_testerpy) | NVIDIA GPU diagnostic with nvidia-smi telemetry & Vulkan/OpenGL testing | ❌ |
| [`standalone_ram_tester.py`](#standalone_ram_testerpy-v30) | RAM-only - DIMM inventory, bandwidth (sysbench), parallel memtester, optional verified VM load | ✅ |
| [`cpu_deep_tester.py`](#cpu_deep_testerpy-v10) | **CPU deep tests** - per-core cycling, load swings, vector math, caches, same-answer check, speed history, power limits, torture | ✅ |
| [`ram_deep_tester.py`](#ram_deep_testerpy-v10) | **RAM deep tests** - SPD readout, channel check, `stressapptest`, pattern sweep, retention, hot memory, memory controller | ✅ |
| [`gpu_fan_test.py`](#gpu_fan_testpy-v10---max-fan-comparison) | **GPU max fan test** - same load on automatic fan, then max fan, to show whether a GPU fault is heat-related (NVIDIA) | ✅ |
| [`stress_soak.py`](#stress_soakpy-v14) | Reliability burn-in - simultaneous CPU+RAM+storage+GPU stress with continuous thermal logging | ✅ |

> **GPU-only scripts run as your normal desktop user - not `sudo`.** Launching the GUI benchmarks (`glmark2`, `vkmark`) under `sudo` can block access to the display server. Their kernel-fault scan needs read access to the kernel journal, so run as a user in the `systemd-journal` group (or as root in a session where the display is reachable); otherwise that one check is reported as **REVIEW** rather than PASS. The full-suite, RAM, and soak scripts do need `sudo` and internally route the GPU workload back to the desktop user.

> **Quick rule of thumb:** Run the diagnostic scripts first to establish a baseline and catch obvious failures. Run `stress_soak.py` before returning hardware to a client to validate long-term reliability.

![Hardware testing workflow from system inventory and temperature baseline through bounded CPU, RAM and GPU load, independently approved storage testing and evidence-based result reporting](../../assets/diagrams/hardware-bench-inventory-stress-storage-safety.svg)

*Use this as a planning aid, not a call graph for these Python scripts. Check each script's prerequisites, options, temporary-file behavior and stop limits before running it.*

<a id="prerequisites"></a>
## 🧰 Prerequisites

### Step 1 - Core Tools (Official Manjaro/Arch Repos)

```bash
sudo pacman -Syu --needed \
  base-devel git python \
  stress-ng fio memtester sysbench libaio 7zip openssl \
  inxi dmidecode smartmontools nvme-cli pciutils usbutils \
  lm_sensors intel-gpu-tools \
  vulkan-tools mesa-utils vkmark glmark2 \
  nvidia-utils cuda mesa vulkan-radeon \
  amdsmi amdgpu_top radeontop
```

Notes:
- `nvidia-smi` is **not** a separate package - it ships with `nvidia-utils`. (Installing `nvidia-smi` directly will fail with "target not found".)
- `cuda` is large (~3 GB) and is only needed if you plan to run CUDA/`gpu-burn` compute stress. Drop it on AMD/Intel-only benches.
- Install the cross-vendor set above only on a universal bench. Otherwise install just the GPU tools that match your hardware (see Step 3).

### Or Install Everything At Once

You can install the full AMD + NVIDIA + Intel tool set in one shot using the [`install_testbench_tools.sh`](../install_testbench_tools.sh) script.

`stressapptest` (RAM deep tests) is not in the official repos; the script builds it from a pinned commit. `mprime` (CPU deep tests, burn-in) comes from the AUR package `mprime-bin`. Tests that need a missing tool say so, or use `stress-ng` instead.

### Step 2 - Sensor Detection (Run Once After Install)

```bash
sudo sensors-detect --auto
```

Without this, `sensors` returns no data and post-load thermal snapshots will be empty.

### Step 3 - GPU Tools (Install What Matches Your Hardware)

**Intel iGPU** (all Z790/i9 systems - already covered by `intel-gpu-tools` above)

**AMD Radeon:**
```bash
sudo pacman -S --needed mesa vulkan-radeon amdsmi amdgpu_top radeontop
```

**NVIDIA:**
```bash
sudo pacman -S --needed nvidia-utils cuda
```
Verify the NVIDIA tools are present:
```bash
nvidia-smi --version
```

### Step 4 - Verify Everything Is On Path

```bash
for bin in inxi dmidecode sysbench memtester fio stress-ng \
           smartctl nvme sensors glmark2 vkmark intel_gpu_top \
           vulkaninfo glxinfo; do
  printf "%-20s %s\n" "$bin" "$(command -v $bin || echo '❌ NOT FOUND')"
done
```

Any `❌ NOT FOUND` line means that tool needs to be installed before running the relevant script. *(Note: `glmark2` and `vkmark` are natively packaged in Manjaro/Arch.)*

<a id="bench_menupy-v13---menu-console"></a>
## 🖥️ `bench_menu.py` (V1.3) - Menu Console

Menu-driven front end for everything below. Start it, enter the job details (client, ticket, device, technician), then pick what to run:

| Menu option | What it does |
| :--- | :--- |
| Run a single test | One of: inventory, drive health (SMART), CPU, 8 CPU deep tests, RAM, 7 RAM deep tests, GPU full test, GPU VRAM test only, GPU CUDA stress only, GPU max fan test, whole-system stress |
| Run tests in sequence | Any tests in the order you type them; asks before continuing after a failed part |
| Run tests at the same time | For example RAM + GPU, or CPU + GPU, with a live temperature line; one GPU test at a time |
| Whole-system stress test | `stress_soak.py`: a `memtester` pass, then CPU + RAM + storage + GPU loaded together |
| Quick full check | Every main test in order with the current profile |
| Test groups | Ready-made sets such as **CPU deep test** or **Random crash hunt**, plus your own (see [Test Groups](#test-groups)) |
| RAM fault finder | Works out which stick, slot or setting causes RAM errors (see [RAM Fault Finder](#ram-fault-finder)) |
| memtest86+ boot test | Steps for the boot test, and a form to add its result to the report |
| Export findings report | `FINDINGS_REPORT.md` and a printable `FINDINGS_REPORT.html` |
| Email the report | Emails the session: summary in the message, reports and a session zip attached (see [Emailing Reports](#emailing-reports)) |

```bash
sudo python3 bench_menu.py                                  # asks for the job details first
sudo python3 bench_menu.py --client "Client Name" --profile quick
sudo python3 bench_menu.py --session ~/Documents/bench_sessions/20260101_120000_client-name   # reopen a job
```

Sessions are saved in `~/Documents/bench_sessions/<timestamp>_<client>/` in the same format as `bench_run.py`, so `--resume` and `SUMMARY.md` work on them too. **Settings** sets the profile (quick, standard or burn-in), the VRAM and CUDA test lengths, and the whole-system stress length (15 min to 24 h). **Open a previous session** reopens an earlier job to add tests or re-export.

The findings report holds the job details, an overall result, a table of results by test, every FAIL and REVIEW item with its evidence and a recommended action, technician notes, the system tested (board, BIOS, CPU, memory, graphics, drives) and every check of every test. To make a PDF, open the HTML file in the browser and use **Print > Save as PDF**.

### Test Groups

Pick **G** in the main menu. Each test keeps its own result, so a failure names the test that found it. Times are estimates for a 16-core i9-12900K with 16 GB of RAM; more cores or RAM take longer.

| Group | Tests | Quick | Standard | Burn-in |
| :--- | :--- | ---: | ---: | ---: |
| CPU quick screen | Same-answer check, per-core cycling, speed | 10 min | 32 min | 2 h |
| CPU deep test | The main CPU test and all 8 deep tests | 40 min | 2 h | 7 h 45 m |
| 13th/14th Gen instability check | Same-answer check, per-core cycling, load swings, vector math, main CPU test (includes microcode) | 29 min | 1 h 15 m | 5 h |
| RAM quick screen | SPD readout, bandwidth, controller traffic | 4 min | 17 min | 1 h 30 m |
| RAM deep test | The main RAM test and all 7 deep tests | 24 min | 1 h 25 m | 6 h |
| XMP / overclock stability | SPD, bandwidth, controller traffic, memory controller, vector math, caches, load swings | 25 min | 1 h 10 m | 5 h 20 m |
| Random crash hunt | Inventory, SMART, same-answer check, per-core cycling, load swings, SPD, controller traffic, retention | 17 min | 1 h | 4 h 35 m |
| Used parts intake | Inventory, SMART, SPD, bandwidth, same-answer check, speed, power | 7 min | 11 min | 29 min |
| CPU + RAM deep test | Every CPU and RAM deep test | 52 min | 2 h 45 m | 11 h 45 m |
| CPU cache + RAM traffic together | Both at the same time | 2 min | 15 min | 1 h 30 m |
| RAM traffic + GPU VRAM together | Both at the same time | 5 min | 20 min | 1 h 30 m |

**Create a group** saves your own set in `~/.config/pnwc-bench/groups.json`. When tests run at the same time, the console leaves out tests that a second load would spoil (speed, bandwidth, per-core clocks, load swings, power, hot memory) and allows only one test that fills the RAM.

### RAM Fault Finder

Pick **F** in the main menu. Each round tests the sticks installed at that moment and records the slots, the XMP/EXPO setting and the result, then says what to change next. The evidence is saved in the session, so shut down, unplug the PC, move the sticks, and reopen the job with **Open a previous session**. It can end with a faulty stick, a faulty slot, an unstable XMP/EXPO profile, sticks that do not work together, or a fault in the CPU or board. After a repair, clear the runs and test again.

### `gpu_fan_test.py` (V1.0) - Max Fan Comparison

**GPU max fan test** in the menu runs the same load twice, first on automatic fan control and then with every fan at maximum, to show whether a GPU fault depends on heat. Each run is a VRAM test (up to 5 min) followed by `gpu-burn` for the CUDA stress length from **Settings** (`glmark2` if `gpu-burn` is not installed). The card cools down between the runs.

| Result at max fan | Likely meaning |
| :--- | :--- |
| Fault clears and the card runs cooler | Heat-related: fan curve, dust, or worn paste or pads |
| Card is still hot | Clogged fins, poor heatsink contact, or dried paste |
| Card is cool but still fails | Probably not core heat: VRAM, power delivery, PSU or driver |
| Fan does not speed up | Bad fan, fan connector or fan controller |

A card that passes only at max fan does **not** pass, because the client will use it on automatic. Only the GPU core temperature is measured, so a cool core does not rule out hot VRAM or VRMs.

The fans go back to automatic when the test ends or is stopped, and a guard process restores them if the script is killed. The test replaces any manual fan setting; close tools such as LACT first, because they can take the fan back during the test. NVIDIA only (Maxwell or newer).

```bash
sudo python3 gpu_fan_test.py --client "Client Name" --duration 300   # on its own, 5 min main load per run
sudo python3 gpu_fan_test.py --restore                               # put the fans back on automatic
```

### Live Progress And Stats

While a test runs, the console prints a block every 15 seconds with a progress bar for the current test and for the whole run (estimated from the test's settings), the phase the test is in, and live CPU (temperature, load, clocks, throttling), RAM, GPU (temperature, load, clocks, power, VRAM, fan) and drive throughput. `bench_run.py` prints the same block.

For a full-screen view, `bench_monitor.py` refreshes every 2 seconds with per-core temperatures, GPU power against its limit, and peak values. The menu opens it in its own window when tests start (**Settings > Live monitor window**, or **M** in the main menu). It can also run on its own:

```bash
python3 bench_monitor.py            # follows the newest session
```

Only root can read CPU package power, and the monitor window runs as the desktop user. It therefore shows the figure the running test publishes about every 2 seconds, and "shown during tests" when nothing is running. Run the monitor as root to see CPU power at any time.

Tests run at the same time share heat and power, so CPU clock and temperature checks are stricter in that mode; the report lists which tests ran together.

### PSU Power Meter (ElmorLabs PMD2)

If an [ElmorLabs PMD2](https://elmorlabs.com/product/elmorlabs-pmd2/) sits between the PSU and the system, connect its USB-C port to this PC with a data cable. `bench_menu.py` and `bench_run.py` then find it by themselves and, for every test except the inventory and drive health checks:

- show total, CPU cable, GPU cable and 24-pin watts in the live block and the monitor window
- log one row per second to `power_<test>.csv` in the session folder, built from about 50 readings a second
- add average and peak watts and the lowest voltages to `SUMMARY.md` and the findings report

- split those figures by test phase, such as idle, single-core and all-core load
- keep the readings from the 10 seconds before any error a tool or the kernel reports, with the phase it happened in

Without a meter, everything runs as before.

A normal user needs access to the serial port. On Manjaro or Arch run this once, then log out and back in (on Debian or Ubuntu the group is `dialout`):

```bash
sudo usermod -aG uucp "$USER"
```

To check the meter on its own:

```bash
python3 bench_power.py                  # live readings, Ctrl+C prints a summary
python3 bench_power.py --seconds 30 --csv power.csv
```

How to read the figures:

- **Watts are measured at the cables**, so CPU cable power includes losses in the motherboard's voltage regulators and reads higher than the CPU's own figure.
- **A graphics card also draws power through its slot**, which is counted under the 24-pin. Its GPU cable figure is therefore lower than the power `nvidia-smi` reports.
- **Anything with its own PSU cable** that bypasses the meter, such as SATA drives or fans, is not counted.
- **"Not in use"** means an input never passed 0.05 A.
- A voltage outside the ATX ±5 % range is listed as a warning. It **does not change a test's PASS, REVIEW or FAIL result**: these are quick readings from a bench meter, so confirm a suspect rail with a multimeter or oscilloscope before condemning a PSU.

How to use the error snapshots:

- They are taken when `memtester`, `stressapptest`, `memtest_vulkan`, `gpu-burn`, `mprime` or `stress-ng` prints a real error, or when the kernel logs a hardware error, crash or NVIDIA Xid. Repeats within 10 seconds count as one event.
- **A voltage out of range** just before the error points to the PSU or its cables. Check those first.
- **Voltages in range** make a PSU fault less likely but do not rule it out: about 50 readings a second can miss very short dips.
- The time shown is when the error was **reported**. Some tools report late, so look at the rows around it in `power_<test>.csv` too.
- Failures that are only worked out at the end of a test, such as a score or temperature limit, get no snapshot. Use the phase table for those.
- If the PC switches off suddenly there is no report, but the CSV is saved to disk every 5 seconds, so its last rows show the power draw shortly before.
- When tests run together, the phase column lists what each test was doing. One meter cannot split the power between them.

The script only sends read commands and never changes the meter's calibration or settings. The PMD2X uses a different data format and is not supported.

### Emailing Reports

`bench_mail.py` sends a finished session by email. The message body holds the job details, the overall verdict and the findings report (or `SUMMARY.md` if no findings report was exported). The `SUMMARY`, `FINDINGS_REPORT` and per-test reports are attached, plus a zip of the whole session folder (logs and telemetry CSVs) when everything fits under 20 MB.

When email is set up, the menu emails the session after every run (single, sequence, together, whole-system and quick full check), offers to send it after **Export findings report**, and **E** sends it on demand. Turn the automatic email off in **Settings > Email reports**. A failed send only prints a warning; the bench keeps going.

**Sending from a Proton Mail address** needs Proton Mail Bridge (paid Proton plans), which gives local IMAP and SMTP servers on this PC:

```bash
sudo pacman -S protonmail-bridge     # Arch / Manjaro (extra repository)
protonmail-bridge &                  # sign in, then turn on "Open on startup" in Settings
```

In Bridge, open the account and copy the **Bridge password** from the mailbox details. Then set up the mailer as your normal user:

```bash
python3 bench_mail.py --setup        # from: your Proton address; host 127.0.0.1, port 1025, starttls; Bridge password
python3 bench_mail.py --test         # sends a test message
python3 bench_mail.py --send-latest  # emails the newest session
python3 bench_mail.py --send ~/Documents/bench_sessions/<folder> --note "Ready for pickup"
```

Bridge must be running and signed in when a report is sent. The connection to Bridge stays on `127.0.0.1`, so the mailer accepts Bridge's self-signed certificate there only; any other host gets full certificate checks. Settings are saved in `~/.config/pnwc-bench/mail.json` with mode 600 (the Bridge password works only against the local Bridge). Any other provider works too: give its SMTP host, port 587 with `starttls` or 465 with `ssl`, and an app password.

### Desktop Shortcut

A launcher that opens the console in a terminal and asks for the `sudo` password:

```bash
mkdir -p ~/.local/bin ~/.local/share/applications
cat > ~/.local/bin/pnwc-bench <<'LAUNCHER'
#!/usr/bin/env bash
MENU="$HOME/Projects/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/HardwareTesting/py/bench_menu.py"
cd "$HOME/Documents" || exit 1
sudo python3 "$MENU" "$@"
read -rp "Bench console closed. Press Enter to close this window..." _
LAUNCHER
chmod 755 ~/.local/bin/pnwc-bench
cat > ~/.local/share/applications/pnwc-bench.desktop <<DESKTOP
[Desktop Entry]
Type=Application
Name=PNWC Bench Console
Exec=xfce4-terminal --title="PNWC Bench Console" --maximize -x $HOME/.local/bin/pnwc-bench
Icon=utilities-system-monitor
Terminal=false
Categories=System;Monitor;
DESKTOP
cp ~/.local/share/applications/pnwc-bench.desktop ~/Desktop/ && chmod 755 ~/Desktop/pnwc-bench.desktop
```

Change `MENU` if the repository is cloned somewhere else, and `xfce4-terminal` if the desktop is not Xfce (for example `konsole -e` or `gnome-terminal --`). Xfce asks once whether to trust a new desktop launcher.

### Retesting VRAM

From the menu use **GPU VRAM test only** and set its length in **Settings**. From the command line:

```bash
# VRAM only, 30 minutes (memtest_vulkan); benchmarks skipped
python3 nvidia_gpu_tester.py --skip-vkmark --skip-glmark2 --memtest-duration 1800 --client "Client Name"

# CUDA compute + VRAM compare under full load (gpu-burn), 15 minutes
python3 nvidia_gpu_tester.py --skip-memtest --skip-vkmark --skip-glmark2 --gpu-burn --gpu-burn-duration 900

# memtest_vulkan on its own: runs until Ctrl+C, prints NO ERRORS or the failing addresses
memtest_vulkan
```

A VRAM fault is worth confirming twice: once cold and once after 10-15 minutes of load, because some faults appear only when the memory is hot. On a desktop session, the kernel log fills with `NV_ERR_NO_MEMORY` messages while `memtest_vulkan` deliberately fills VRAM; those are expected and the script ignores them.

With Resizable BAR on, an unpatched `memtest_vulkan` tests only about 4 GB of a larger NVIDIA card. `install_testbench_tools.sh` applies [a small patch](../patches/memtest_vulkan-full-vram.patch) that lets it use all free VRAM. The `VRAM Coverage` line in the report shows how much was in use.

<a id="bench_runpy-v12---staged-runner"></a>
## ▶️ `bench_run.py` (V1.2) - Staged Runner

Runs the bench scripts as one unattended, gated sequence and collects everything in a single session folder. This is the normal way to test a machine; the individual scripts remain available for targeted reruns.

```bash
# Standard acceptance test (~1.5-2 h)
sudo python3 bench_run.py --client "Client Name"

# Quick smoke test (~20 min)
sudo python3 bench_run.py --profile quick --client "Client Name"

# Burn-in before returning hardware (~8 h, includes a 4 h combined soak)
sudo python3 bench_run.py --profile burnin --client "Client Name"

# Only some stages, or continue a session after fixing a failed part
sudo python3 bench_run.py --stages cpu,ram --client "Client Name"
sudo python3 bench_run.py --resume bench_sessions/20260101_120000_client-name
```

| Stage | What runs | Stops the run on FAIL |
| :--- | :--- | :---: |
| `inventory` | Board/BIOS, `inxi`, drives, GPU list, and a check that each stage's tools are installed | ❌ |
| `storage` | Read-only SMART health of every fixed drive (media errors, reallocated/pending sectors, spare, wear) | ❌ |
| `cpu` | `intel_cpu_tester.py` | ✅ |
| `ram` | `standalone_ram_tester.py` | ✅ |
| `gpu` | `nvidia_gpu_tester.py` when an NVIDIA GPU is present, otherwise `standalone_gpu_tester.py` | ✅ |
| `soak` | `stress_soak.py` (standard and burn-in profiles) | - |

| Profile | CPU | RAM | NVIDIA GPU | Soak |
| :--- | :--- | :--- | :--- | :--- |
| `quick` | quick stages | 2G x 1 pass | 2 min VRAM test, short vkmark/glmark2 | none |
| `standard` | standard stages | most free RAM x 1 pass + 5 min verified VM load | full defaults + 5 min `gpu-burn` + power swing | quick (15 min) |
| `burnin` | extended stages + 15 min `mprime` | most free RAM x 2 passes + 15 min VM load | 15 min VRAM test, 15 min glmark2 loop, 15 min `gpu-burn` + power swing | standard (4 h) |

- A FAIL in `cpu`, `ram` or `gpu` stops the run so a faulty part is not pushed into longer combined-load stages. `--keep-going` runs everything regardless.
- Run it with `sudo` from a desktop terminal. The GPU stage is handed back to the desktop user so `vkmark`/`glmark2` can reach the display.
- `--soak-mode` overrides the soak length (`none` disables it); `--skip` leaves stages out.
- The system is held awake for the duration (`systemd-inhibit`).

**Output:** `bench_sessions/<timestamp>_<client>/` containing every stage report, telemetry CSV, `log_<stage>.txt`, `result_<stage>.json`, `session.json`, and a combined **`SUMMARY.md`** with the overall verdict and every FAIL/REVIEW finding. Exit code: 0 PASS, 1 FAIL, 2 REVIEW/INCOMPLETE, 3 could not run.

### Result Files And Exit Codes

`intel_cpu_tester.py`, `standalone_ram_tester.py`, `nvidia_gpu_tester.py` and `stress_soak.py` each accept `--non-interactive` (never prompt) and `--json-out PATH`, write a JSON result (`pnwc-bench-result/1`: verdict, checks, metrics, artifact paths), and exit 0 PASS, 1 FAIL, 2 REVIEW/INCOMPLETE, 3 could not run. `bench_common.py` holds the helpers shared by the runner, CPU and RAM scripts. Scripts without a JSON result are read by the runner through the `Overall Verdict` line of their report.

<a id="intel_cpu_testerpy-v10"></a>
## ⚙️ `intel_cpu_tester.py` (V1.0)

Staged Intel CPU diagnostic with per-stage telemetry and a PASS / FAIL / REVIEW verdict.

```bash
sudo python3 intel_cpu_tester.py --client "Client Name"
sudo python3 intel_cpu_tester.py --profile extended --mprime 900 --client "Client Name"
```

| Stage | Purpose |
| :--- | :--- |
| Idle baseline | Reference temperature and clocks |
| Single-thread boost | One P-core under load: does it reach its rated turbo clock? |
| All-core mixed load | `stress-ng --cpu N --cpu-method all --verify` |
| All-core matrix/FPU load | `stress-ng --matrix N --verify`, the highest sustained power draw |
| P-cores only / E-cores only | Hybrid CPUs: each cluster loaded separately with `taskset` |
| `mprime` torture test | Optional, `--mprime SECONDS` |
| Cooldown | Recovery after load |

Every load stage uses `stress-ng --verify`, so a failure is a wrong computation result rather than only a crash. Package and core temperature, per-cluster clock, package power (RAPL) and the thermal-throttle counters are sampled every 2 seconds to `cpu_telemetry_*.csv`, and the kernel log is scanned for machine-check and hardware-error events.

| Check | FAIL | REVIEW |
| :--- | :--- | :--- |
| Computation Stability | A verified stage returned an error | No load stage completed |
| Kernel Hardware Errors | MCE / hardware error logged | Journal not readable |
| Peak Temperature | Held at the limit and the stage was stopped | Reached TjMax, or within 5 C of it |
| Thermal Throttling | With `--throttle-fail` | Throttle counters increased |
| Single-Thread Boost | - | Peak clock below 90% of the rated maximum |
| All-Core Sustained Clock | - | P-core average below base frequency under load |
| Microcode | - | Raptor Lake-S desktop CPU older than `0x12F` |

Reaching TjMax is reported as REVIEW by default because it usually points at cooling or BIOS power limits, not a defective CPU. Use `--throttle-fail` when the unit must not throttle. Without `sudo` the test still runs, but package power is not recorded.

**Output:** `CPU_Report_*.md`, `cpu_telemetry_*.csv` and a JSON result in the current working directory.

<a id="cpu_deep_testerpy-v10"></a>
## ⚙️ `cpu_deep_tester.py` (V1.0)

Targeted CPU tests for faults that an all-core load can miss. The console runs them one at a time or in groups; the script also runs on its own.

```bash
sudo python3 cpu_deep_tester.py --tests cores --level quick
sudo python3 cpu_deep_tester.py --tests cores,swing,verify --client "Client Name"
sudo python3 cpu_deep_tester.py --tests all --level burnin
```

| Test | What it does | What it finds |
| :--- | :--- | :--- |
| `cores` | Loads each physical core alone (`stress-ng`, plus `mprime` on standard and burn-in) and records its peak clock | One weak core that only fails at full boost |
| `swing` | Pauses and resumes an all-core load every 0.5, 2 and 5 s, then runs short bursts on random cores | Voltage faults: VRM, PSU, undervolt, degraded CPU |
| `vector` | `mprime` at FFT sizes for L1, L2, L3 and memory, with and without AVX, then `stress-ng` vector stages | Vector unit and data path errors |
| `cache` | L1, L2, L3, core-to-core coherency, shared memory contention, TLB | Cache and ring errors |
| `verify` | Same hashes, compression, AES and math on every CPU, alone and together; answers are compared | Silent wrong results, with the CPU number |
| `bench` | 7-Zip, `sysbench` and OpenSSL speed against earlier results | A stable but slow CPU (REVIEW below 90% of the median) |
| `power` | Power limits, average load power, and time in sleep states | Whether heat or a power limit holds the clocks back |
| `torture` | `mprime` blend on every thread and about 60% of free RAM | Long-run instability |

On standard, slower E-cores may not finish an `mprime` self-test in their slot. The report shows the count per core; burn-in gives each core 6 minutes.

Speed results are stored per CPU model in `~/.config/pnwc-bench/baselines.json`. The first result only sets the reference, and results flagged REVIEW are not stored. Clear an entry after changing the cooler or BIOS power limits, because old results may have been slowed by heat.

<a id="ram_deep_testerpy-v10"></a>
## 🧠 `ram_deep_tester.py` (V1.0)

Targeted memory tests beyond the `memtester` pass in `standalone_ram_tester.py`.

```bash
sudo python3 ram_deep_tester.py --tests spd,bandwidth
sudo python3 ram_deep_tester.py --tests all --level burnin --client "Client Name"
```

| Test | What it does | What it finds |
| :--- | :--- | :--- |
| `spd` | Reads each stick's SPD: chips, ranks, timings, XMP/EXPO, serial, checksum | Mixed kits, relabeled or cloned sticks |
| `bandwidth` | Compares measured bandwidth with what the sticks allow | Single-channel operation, wrong slots |
| `sat` | `stressapptest` copy traffic on most of the RAM (`stress-ng` if not installed) | Memory controller, bus and timing errors |
| `patterns` | 17 `stress-ng` patterns one by one, Row Hammer judged separately | Names the failing pattern |
| `retention` | Fills RAM five ways, waits, then reads it back | Weak cells, with physical addresses for comparing retests |
| `hot` | Same check cold, then with GPU and memory heat | Faults that only appear warm |
| `imc` | `mprime` large FFTs across most of the free RAM | CPU memory controller and XMP margin |

DDR4 SPD data is decoded in full, including XMP 2.0. For DDR5 the JEDEC data is decoded and XMP 3.0 or EXPO is only reported as present. SPD reading needs the kernel driver (`ee1004` or `spd5118`) to find the stick; some boards block it, which is reported as INFO.

No test inside Linux can reach memory the kernel is using. Boot `memtest86+` for full coverage.

<a id="full_hw_suitepy-v20"></a>
## 🧪 `full_hw_suite.py` (V2.0)

Runs a sequential system, CPU, RAM, storage, and `glmark2` GPU diagnostic and writes a Markdown report. The source identifies this script as v2.0; its behavior should not be confused with the separate standalone GPU, RAM, or stress-soak testers.

**Run from the mount point of the drive you want to test.**

```bash
sudo python3 full_hw_suite.py --client "Client Name"
```

**Output:** `Full_Hardware_Report_YYYYMMDD_HHMMSS.md` in the current working directory. When a report already exists at that timestamp, the new file gets a numbered suffix. Omit `--client` to enter the name interactively.

**Behavior confirmed in the v2.0 source:**
- Uses process-group cleanup for timed subprocesses.
- Runs `fio` in a temporary directory under the current working directory; choose a working directory on the intended test drive.
- Collects NVMe/SATA SMART output with `nvme smart-log` and `smartctl` where available.
- Runs `glmark2` and gathers supported vendor snapshots; it does not validate Vulkan or snapshot kernel-journal faults.
- Records diagnostics and errors in the Markdown report, but does not calculate an overall PASS/FAIL verdict. Use the dedicated GPU/RAM/stress scripts for their additional checks and verdicts.

<a id="standalone_gpu_testerpy-v21"></a>
## 🎮 `standalone_gpu_tester.py` (V2.1)

Tests the GPU in isolation. This is an excellent **general first-pass GPU script** for any vendor (Intel, AMD, NVIDIA). For a serious suspected AMD or NVIDIA card failure, run the vendor-specific AMD/NVIDIA script afterward - those collect richer per-second telemetry.

No `sudo` required. Run from a desktop terminal session (X11 or Wayland - **not SSH**).

**Features:**
- Keeps the PNWC ASCII banner branding.
- Checks GPU hardware with `inxi` and `lspci`.
- Validates Vulkan (`vulkaninfo --summary`) and OpenGL (`glxinfo -B`).
- Warns/fails if it detects software rendering (e.g., llvmpipe, lavapipe, softpipe, or software rasterizer).
- Optionally runs `memtest_vulkan` for VRAM stability if installed.
- Optionally runs `vkmark` for Vulkan load testing if installed.
- Keeps `glmark2` as the core OpenGL benchmark/load test.
- Watches kernel logs during the run for NVIDIA Xid/NVRM events, amdgpu resets/ring timeouts/VM faults, Intel i915 hangs, DRM errors, and PCIe AER errors.
- Uses process-group timeout cleanup so hung GPU tests are killed more reliably.

**Example runs:**

```bash
# Standard run:
python3 standalone_gpu_tester.py --client "Client Name"

# Quick smoke test:
python3 standalone_gpu_tester.py --quick --client "Client Name"

# Longer OpenGL timed soak:
python3 standalone_gpu_tester.py --glmark2-run-forever --glmark2-timeout 900 --client "Client Name"

# Skip optional tests if needed:
python3 standalone_gpu_tester.py --no-memtest --no-vkmark --client "Client Name"
```

**Output:** `GPU_Report_YYYYMMDD_HHMMSS.md` in the current working directory.

<a id="vendor-gpu-testers-amd_gpu_testerpy--nvidia_gpu_testerpy"></a>
## 🎮 Vendor GPU Testers: `amd_gpu_tester.py` & `nvidia_gpu_tester.py`

Dedicated, vendor-specific diagnostic paths for deep GPU telemetry.

- **AMD** - `amd_gpu_tester.py` (**v1.0.0**): reads the `amdgpu` kernel driver's sysfs/hwmon interface directly (edge/junction/memory temps, power, clocks, fan, VRAM, PCIe link), with optional `rocm-smi`/`amdgpu_top` for richer product/VBIOS context. The script calls `rocm-smi`, not `amd-smi`; ROCm SMI is deprecated by AMD in favor of AMD SMI and as of ROCm 10.0 is no longer included in TheRock builds (it can still be built from source), but Arch/Manjaro still ship it as `rocm-smi-lib` (the `amdsmi` package installed above provides `amd-smi` only).
- **NVIDIA** - `nvidia_gpu_tester.py` (**v2.5.0**): dynamic `nvidia-smi` field probing for per-second telemetry, with the `clocks_throttle_reasons.*` → `clocks_event_reasons.*` throttle-field rename (already present in R535-branch drivers) handled, hardened `gpu-burn` result parsing (`gpu-burn` is run from a directory containing its `compare.fatbin` kernel, e.g. `/usr/local/share/gpu-burn` as installed by `install_testbench_tools.sh`), a kernel-journal access probe, and hybrid/Optimus OpenGL routing.

Run from a desktop session as your normal user (see the sudo note near the top):

```bash
# AMD run:
python3 amd_gpu_tester.py --client "Client Name"

# NVIDIA run:
python3 nvidia_gpu_tester.py --client "Client Name"

# List detected AMD cards first (handy on multi-GPU benches):
python3 amd_gpu_tester.py --list-gpus
```

**Output (written to the current working directory):**
`AMD_GPU_Report_YYYYMMDD_HHMMSS.md` or `NVIDIA_GPU_Report_YYYYMMDD_HHMMSS.md`, plus the matching per-second telemetry CSV (`amd_load_*.csv` / `nvidia_load_*.csv`).

**Features:**
- Leverages `memtest_vulkan` for thorough VRAM stability testing (default 360 seconds).
- Standardized load testing using both `vkmark` (Vulkan) and `glmark2` (OpenGL/ES).
- Collects continuous vendor telemetry - `amdgpu` sysfs/hwmon (plus optional `rocm-smi`/`amdgpu_top`) on AMD, or dynamic `nvidia-smi` field probing on NVIDIA - once per second during all tests.
- Scans kernel logs specifically for GPU/PCIe faults (Xid/NVRM, amdgpu resets/ring timeouts/VM faults, PCIe AER).
- Tri-state verdicts (**PASS / FAIL / REVIEW**) so an unmeasured check is never silently reported as a pass.
- NVIDIA v2.5.0 also marks these REVIEW: a requested test that did not run or gave no result, a VRAM test that reached only part of the card, and a card that stayed well below its power limit during `gpu-burn`.
- NVIDIA v2.5.0 adds a power swing test (six 10-second `gpu-burn` bursts; runs with `--gpu-burn`, skip with `--skip-power-swing`) and an NVENC/NVDEC check that compares hardware and CPU decoding frame by frame (needs `ffmpeg`; skip with `--skip-video`).
- NVIDIA v2.5.0 runs `glmark2` off-screen at 3840x2160. Its scores are not comparable with reports from v2.4.1 and older.
- Optional aggressive stress modes (`--glmark2-run-forever --glmark2-timeout 900`), optional CUDA/compute stress (`--gpu-burn` on NVIDIA, `--compute-stress` on AMD), and optional legacy torture mode (`--furmark`).

<a id="standalone_ram_testerpy-v30"></a>
## 🧠 `standalone_ram_tester.py` (V3.0)

Tests RAM only, with a PASS / FAIL / REVIEW verdict.

```bash
sudo python3 standalone_ram_tester.py --client "Client Name"                     # 1G x 1 pass
sudo python3 standalone_ram_tester.py --size auto --passes 2 --vm-stress 600     # full validation
```

1. **DIMM inventory** from `dmidecode`: slot, size, manufacturer, part number, and rated versus running speed. Mixed modules are flagged for review, and the report states whether the XMP/EXPO profile appears active.
2. **Bandwidth** with `sysbench memory`.
3. **Pattern test** with `memtester`. `--size auto` tests most of the free RAM (leaving headroom for the OS) split across up to four parallel `memtester` jobs, so a large test finishes in reasonable time. `--size 2G`, `--passes N` and `--jobs N` set it explicitly.
4. **Optional verified load**: `--vm-stress SECONDS` runs `stress-ng --vm ... --verify` on 70% of RAM.
5. **Kernel log scan** for machine-check, EDAC and out-of-memory events during the run.

The verdict is based on the memory `memtester` actually locked and tested, not the amount requested: if it had to shrink the allocation, the check is REVIEW. Any `FAILURE` line is a FAIL.

**Output:** `RAM_Report_YYYYMMDD_HHMMSS.md` and a JSON result in the current working directory. An in-OS test cannot reach memory the kernel itself is using; run `memtest86+` from the boot menu for full coverage.

<a id="stress_soakpy-v14"></a>
## 🔥 `stress_soak.py` (V1.4)

Reliability burn-in tester. Fundamentally different from the diagnostic scripts - it exists to answer the question *"will this machine hold up under real sustained load?"* not just *"is this machine functional right now?"*

### Why The Diagnostic Scripts Aren't Enough For Reliability Testing

The diagnostic scripts run each subsystem **sequentially** and for **seconds at a time**. A machine can pass all of them and still fail 45 minutes into a real workload when:

- Thermals soak through a marginal cooler mount.
- XMP/EXPO instability surfaces under sustained memory pressure.
- A PSU with marginal capacity can't sustain simultaneous CPU + GPU + storage load.
- A VRM thermal limit kicks in that only appears under combined load.

`stress_soak.py` addresses this by:

- Running CPU, RAM, storage, and GPU stressors **simultaneously** for hours.
- Logging every thermal reading to CSV throughout the entire run.
- Watching the kernel ring buffer continuously for throttle events and hardware errors.
- Running `memtester` before the combined load so RAM errors surface early.
- Producing a **PASS / FAIL verdict** with one row per check.

### Usage

```bash
# Quick smoke test (~15 min) - good for first run on new hardware
sudo python3 stress_soak.py --mode quick --client "Client Name"

# Standard burn-in before returning hardware to a client (~4 hrs)
sudo python3 stress_soak.py --mode standard --client "Client Name"

# Overnight burn-in for rebuilt, re-pasted, or overclocked systems
sudo python3 stress_soak.py --mode overnight --client "Client Name"

# Skip GPU stress (headless, or CPU/RAM focus only)
sudo python3 stress_soak.py --mode standard --client "Client Name" --skip-gpu

# Choose the GPU load: auto (gpu-burn on NVIDIA, else glmark2), gpu-burn, glmark2 or none
sudo python3 stress_soak.py --mode short --client "Client Name" --gpu-load gpu-burn

# Put the storage load on a specific drive
sudo python3 stress_soak.py --mode standard --client "Client Name" --fio-dir /mnt/target/tmp
```

> **v1.2:** the `fio` storage load now runs in `/var/tmp` (or `--fio-dir DIR`) instead of `/tmp`. On distributions where `/tmp` is a RAM-backed tmpfs, including Manjaro, the old location loaded memory rather than a drive. The script warns if the chosen directory is RAM-backed. v1.2 also adds `--non-interactive`, `--json-out` and a verdict-based exit code.
>
> **v1.3:** throttle events are now counted from the CPU's own sysfs counters as well as the kernel log; current kernels rarely log each throttle event, so v1.2 could report 0 on a CPU that was throttling hard. Workloads stopped by the thermal cutoff are reported as INFO instead of as separate failures, because the CPU Temperature check already carries the FAIL. The `memtester` progress spinner is stripped from the report.
>
> v1.3 also adds `--gpu-load`. On NVIDIA cards with `gpu-burn` installed the GPU is now loaded with CUDA compute, which needs no display and checks every result for errors, instead of `glmark2`. A `glmark2` run that produced too few scene scores to judge is reported as INFO instead of a pass.
>
> **v1.4:** fan speed is recorded with every temperature sample. The report shows each fan's range, and its average speed and drive level while the CPU was near its peak, so a fan curve that holds back can be told apart from a cooler at its limit. It is INFO only and never changes the verdict. Boards that expose no fan readings to Linux say so.

### Duration Modes

| Mode | Total | memtester | Stress | Cooldown |
| :--- | :--- | :--- | :--- | :--- |
| `quick` | ~15 min | 2G × 1 pass | 9 min | 3 min |
| `short` | ~1 hr | 4G × 2 passes | 45 min | 5 min |
| `standard` | ~4 hr | 8G × 3 passes | 3 hr | 15 min |
| `extended` | ~8 hr | 16G × 5 passes | 7 hr | 30 min |
| `overnight` | ~24 hr | 16G × 10 passes | 23 hr | 60 min |

<a id="what-it-tests-and-how-v11-improvements"></a>
### What IT Tests & How (V1.1 Improvements)

**Phase 1 - RAM validation (memtester)**
Runs first with dedicated RAM. Any `FAILURE` line is flagged immediately. If `memtester` finds errors, you know within the first few minutes rather than at the end of a 4-hour run.

**Phase 2 - Combined stress soak (stress-ng + fio + glmark2)**
- `stress-ng --cpu N --cpu-method all` - cycles every stressor method across all threads.
- `stress-ng --vm 2 --vm-bytes 60%` - two RAM workers running bit-flip patterns simultaneously.
- `fio` - 4K random read/write on storage, running alongside CPU/RAM stress.
- `glmark2 --run-forever` - continuous GPU render loop. It is launched by the same (root) process and inherits its `DISPLAY`/`WAYLAND_DISPLAY`; it is skipped when no display variable is set or with `--skip-gpu`.
- **v1.1:** The report requires both bounded workloads to exit with code 0; a process that only launched, failed, or was stopped early does not pass. The report includes separate `stress-ng` and `fio` results.
- A tool that is still running 60 seconds after the full load ended is reported as **REVIEW**: it was stuck, usually behind a slow or failing drive, so its final result is missing. Errors it already logged still fail the test. The tools' own logs are kept in RAM (`/dev/shm`), away from the drive under test.

**Phase 3 - Cooldown monitoring**
Post-stress thermal monitoring. Compare cooldown with the idle baseline and
check for background load, fan behavior, and ambient changes before diagnosing
cooler contact. The [thermal evidence timeline](../Manjaro_Intel_TestBench.md#3-thermal-monitoring-and-power-management)
shows how to correlate temperature with clock and workload observations.

**Continuous throughout all phases:**
- `SensorPoller` - polls `sensors` every 5 seconds (auto-detecting the CPU package sensor label), writing every reading to a timestamped CSV. Fan RPM and drive level (from `/sys/class/hwmon`) are logged in the same rows.
- `KernelWatcher` - polls `journalctl -k` every 30 seconds for tighter kernel fault patterns (throttle events, MCE, GPU hangs).
- GPU FPS degradation check (first vs. last glmark2 scenes) to catch thermal throttling.

### Output

```text
./Soak_Report_YYYYMMDD_HHMMSS.md   - full report with PASS/REVIEW/FAIL verdict (current working directory)
./soak_temps_YYYYMMDD_HHMMSS.csv   - complete thermal and fan log, one row per 5-second sample
```

### Report Verdict Table

The report opens with a verdict table - one row per check. A single ❌ flags the machine as unreliable for client deployment.

| Result | Check | Detail |
| :--- | :--- | :--- |
| ✅ | RAM (memtester) | No FAILURE lines detected |
| ✅ | CPU Temperature | Peak 74.2°C (limit 100°C) |
| ℹ️ | Fan Speed | nct6687/fan1: 1850 RPM (100% drive) near the CPU's 74°C peak, range 770-1860 RPM |
| ❌ | CPU Throttle Events | 12 events detected (threshold: 5) |
| ✅ | Hardware Errors | None detected |
| ✅ | stress-ng Stability | Completed full duration (exit 0) |
| ✅ | fio Storage Workload | Completed full duration (exit 0) |
| ✅ | GPU Stability (glmark2) | FPS stable (max drop: 3.1%) |

### Interrupt Handling

`Ctrl+C` at any point terminates all stress child processes, stops monitoring threads, and writes a partial report marked `⚠️ INCOMPLETE`. Thermal CSV data collected up to the interrupt point is preserved.

<a id="thresholds-configurable-at-top-of-stress_soakpy"></a>
## 📏 Thresholds (Configurable At Top Of `stress_soak.py`)

| Constant | Default | Meaning |
| :--- | :--- | :--- |
| `CPU_TEMP_WARN` | `90°C` | Warning flag in report (non-fatal) |
| `CPU_TEMP_FAIL` | `100°C` | Verdict FAIL - sustained throttle territory |
| `THROTTLE_FAIL` | `5` | Max kernel throttle events before FAIL |
| `HW_ERROR_FAIL` | `1` | Any kernel hardware error = FAIL |
| `GPU_FPS_DEGRADE_PCT` | `25%` | FPS drop from first→last 3 scenes = GPU throttle flag |
| `SENSOR_POLL_S` | `5` | Seconds between sensor readings |
| `FAN_HOT_BAND_C` | `5°C` | Fan speed is averaged while the CPU is this close to its peak |
| `VM_BYTES_PCT` | `60` | % of RAM stress-ng vm workers consume |
| `EXIT_GRACE_S` | `60` | Seconds `stress-ng` and `fio` get to finish after the load ends before REVIEW |

<a id="reference---cheat-sheet"></a>
## ⚡ Reference - Cheat Sheet

For manual commands, package manager reference, sensor detection, turbostat, Phoronix Test Suite, fio deep-dives, and BIOS/kernel best practices, see the [Manjaro_TestBench.md](../Manjaro_Intel_TestBench.md) cheat sheet in the parent directory.

---

*Pacific Northwest Computers · [pnwcomputers.com](https://pnwcomputers.com) · Vancouver, WA*
*Last updated: 06-11-2026*

<a id="related-files"></a>
## 📎 See Also

- [../README.md](../README.md) - HardwareTesting section index
- [../Manjaro_Intel_TestBench.md](../Manjaro_Intel_TestBench.md) - Manual test procedures these scripts automate

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
