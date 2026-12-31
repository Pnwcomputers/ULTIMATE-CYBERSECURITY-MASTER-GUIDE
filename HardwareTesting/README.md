# 🖥️ Hardware Testing & Benchmarking

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Diagnostic, benchmarking, and reliability stress testing guides and scripts for PC test benches**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Hardware Testing](https://img.shields.io/badge/Hardware-Diagnostics%20%26%20Stress%20Testing-blue?style=for-the-badge)
![Manjaro](https://img.shields.io/badge/OS-Manjaro%20Linux-35BF5D?style=for-the-badge&logo=manjaro)
![Intel](https://img.shields.io/badge/CPU%20Platform-Intel%20i9%20%2F%20Z790-0071C5?style=for-the-badge&logo=intel)

</div>

---

> [!IMPORTANT]
> For evidence media and unstable originals, start with [Drive Assessment & Forensic Write Blocking](../IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) before running repair or stress tests.

## 🎯 Purpose

Index for hardware testing, diagnostics, and benchmarking tools on Manjaro Linux - covering stress testing, reliability validation, and performance benchmarking for dedicated test bench systems.

## ⚙️ Function

Indexes the HardwareTesting section: the dedicated Intel test bench setup guide (Manjaro), Python orchestration scripts for automated diagnostic runs, and hardware-specific testing procedures for CPU, memory, storage, and GPU.

## 🏆 Goal

Provide a complete reference for hardware qualification testing on Linux, enabling repeatable diagnostics and benchmarks for system validation before production deployment.

## 📋 When To Use

- Qualifying hardware for a dedicated security lab or test bench system
- Running reliability stress tests on a new Linux system
- Diagnosing intermittent hardware failures with structured testing

## 📑 Table Of Contents

- [Overview](#-overview)
- [Bench & Client Quick References](#-bench--client-quick-references)
- [Guides In This Section](#-guides-in-this-section)
- [Manjaro Linux - Intel ✅](#-manjaro-linux---intel-)
- [Python Scripts - `py/`](#-python-scripts---py)
- [Quick Start](#-quick-start)
- [GPU Tooling](#-gpu-tooling)
- [Optional GUI / Deep Benchmark Tools](#-optional-gui--deep-benchmark-tools)
- [Source-Built GPU Diagnostic Tools](#-source-built-gpu-diagnostic-tools)
- [Verify Required & Optional Tools](#-verify-required--optional-tools)
- [Run The Scripts](#️-run-the-scripts)
- [Manjaro Linux - AMD CPU Platform 🔜](#-manjaro-linux---amd-cpu-platform-)
- [Debian - Intel CPU Platform 🔜](#-debian---intel-cpu-platform-)
- [Debian - AMD CPU Platform 🔜](#-debian---amd-cpu-platform-)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [See Also](#-see-also)

<a id="overview"></a>
## 🧭 Overview

![Board-level hardware fault diagnosis workflow](../assets/hardware_diagnostics.png)

*Reference fault-isolation sequence for hardware repair and test benches. Perform only measurements and rework within your training, equipment and electrical-safety limits; this is not a required step sequence for every device.*

This section contains platform-specific cheat sheets and Python automation scripts for hardware diagnostics, benchmarking, stress testing, and reliability validation on dedicated PC test benches.

While hardware testing is often treated as a general repair or homelab task, it directly applies to cybersecurity work in several important ways. Security labs, forensic workstations, password-cracking rigs, virtualization hosts, local AI systems, network monitoring boxes, and incident-response machines all depend on stable, trusted, and properly matched hardware. A system that is unstable, overheating, misconfigured, underpowered, or using unreliable used parts can create false positives, failed workloads, corrupted data, inaccurate benchmarks, or wasted investigation time.

This process is especially useful for verifying functionality and performance of used, refurbished, repurposed, or donated hardware before trusting it in a work environment, home lab, cybersecurity lab, or production-adjacent role. It helps answer questions such as:

* Is this CPU, RAM, GPU, SSD, NIC, or motherboard actually stable under load?
* Is the hardware performing as expected for its generation and specifications?
* Are there signs of overheating, throttling, failing storage, memory instability, PCIe issues, driver problems, or firmware-related problems?
* Is this machine appropriate for general operations, virtualization, password hashing, packet capture, local AI, malware analysis, security monitoring, or backup/recovery tasks?
* Is the hardware worth using, reselling, repairing, upgrading, or retiring?

For cybersecurity specifically, choosing the right hardware for the task matters. A password-cracking system may prioritize GPU performance and cooling. A Security Onion, Zeek, Suricata, or packet-capture box may depend heavily on NIC compatibility, storage throughput, and sustained uptime. A virtualization or malware-analysis host needs stable RAM, CPU virtualization support, disk I/O, and safe isolation. A local AI or log-analysis workstation may need GPU VRAM, system memory, and fast NVMe storage. A forensic workstation needs reliability, data integrity, and predictable behavior more than raw benchmark numbers.

These tests also help establish a baseline of trust before hardware is used for sensitive work. Used systems can have failing drives, unstable memory, outdated firmware, unsupported chipsets, poor thermal performance, or unknown configuration problems. Testing does not magically make hardware “secure,” but it does reduce uncertainty and helps confirm that the equipment is reliable enough for the role it is being assigned.

Each platform combination, such as Manjaro + Intel or Debian + AMD, gets its own reference document for package management, driver setup, kernel notes, firmware considerations, GPU tooling, sensor support, stress-testing tools, and hardware-specific behavior.

The Python scripts in `py/` are Linux-focused and designed to be portable where possible. The orchestration logic is shared across systems, but install commands, driver packages, kernel behavior, GPU tooling, sensor detection, and package availability can vary by distribution and hardware platform. The cheat sheets document those platform-specific differences so the same general testing workflow can be adapted across multiple Linux environments.

The overall goal of this section is to make hardware validation repeatable, practical, and useful for real-world repair work, homelab builds, cybersecurity labs, infrastructure planning, and choosing the best hardware for a specific technical role.

<a id="bench--client-quick-references"></a>
## ⚡ Bench & Client Quick References

Printable one-page references for intake, triage and client hand-off. They summarize procedures; confirm the exact model, firmware and vendor documentation before acting on any single line.

### Charging & Power Diagnostics

For cable markings, USB-C power and data capability, and loss across longer copper, fiber, or RF paths, see [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md).

![Charging diagnostics and power reference: USB and mobile charging standards, laptop USB-C and DC barrel voltages and wattages, and meter readings mapped to probable faults](../assets/charging-diagnostics-power-reference.jpg)

*Typical voltage, current and wattage ranges for USB-PD, Qualcomm QC and common laptop barrel adapters, plus USB-meter readings mapped to likely faults. Values are typical ranges, not a specification: always match the adapter rating printed on the device or its label, and use a current-limited supply for any powered test.*

### Mac Startup & Reset

![Mac startup and reset cheat sheet: Apple silicon and Intel startup keys, Recovery and First Aid, NVRAM/PRAM and SMC resets by model type, T2 model list, PowerPC keys and firmware revive/restore](../assets/mac-startup-reset-cheatsheet.png)

*Identify the chip first (Apple menu → About This Mac). NVRAM and SMC key sequences apply only to Intel Macs; Apple silicon resets these automatically. Each panel cites its Apple Support source in the footer. A firmware **Restore** erases the Mac; **Revive** preserves data.*

### PC & Mac Everyday Maintenance

![PC and Mac maintenance guide: updates, cleaning and cooling, storage targets, startup programs, security tools, 3-2-1 backups and a weekly to six-month maintenance schedule](../assets/pc-mac-maintenance-guide.jpg)

*Client hand-out covering updates, cleaning, storage headroom, startup items, malware protection and the 3-2-1 backup rule. Product names are examples, not endorsements. Menu paths reflect Windows 11 and current macOS releases and may move in later versions; Windows 10 support ended October 14, 2025.*

<a id="contents"></a>
## 📂 Guides In This Section

### ✅ Available Now

| Platform                                                         | Cheat Sheet                                                | Scripts      |
| :--------------------------------------------------------------- | :--------------------------------------------------------- | :----------- |
| **Manjaro Linux - Intel CPU Platform (Z790 / 13th–14th Gen i9)** | [Manjaro_Intel_TestBench.md](./Manjaro_Intel_TestBench.md) | [py/](./py/) |
| **Manjaro bench PC - customer drive data recovery** | [PNWC Recovery Console](./recovery/README.md) | [recovery/](./recovery/) |

### Windows Deployment & Recovery Companion

[PNWC WinPE Builder](https://github.com/Pnwcomputers/PNWC-WinPE-Builder) provides a
separate source project for customized Windows deployment and recovery media.
See the [recovery & triage integration](../IncidentResponse/Digital-Forensics/pnwc-winpe-recovery-triage.md)
for evidence-preservation decisions and build-input handling. Microsoft limits
WinPE to deployment and recovery and says it should not be used for hardware
validation; use the full-OS test-bench procedures in this section for stress tests,
qualification and benchmarking. See [Microsoft's WinPE overview](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-intro?view=windows-11).

### 🔜 Planned

| Platform                                                  | Status  |
| :-------------------------------------------------------- | :------ |
| **Manjaro Linux - AMD CPU Platform (X670 / Ryzen 7000)**  | Planned |
| **Debian - Intel CPU Platform (Z790 / 13th–14th Gen i9)** | Planned |
| **Debian - AMD CPU Platform (X670 / Ryzen 7000)**         | Planned |

<a id="manjaro-linux---intel-"></a>
## 🐧 Manjaro Linux - Intel ✅

**Reference:** [`Manjaro_Intel_TestBench.md`](./Manjaro_Intel_TestBench.md)

Covers Z790 motherboards with 13th/14th Gen Core i9 processors running Manjaro Linux. The guide is written for an Intel CPU test bench, but the GPU testing workflow also supports AMD Radeon and NVIDIA GPUs when the correct GPU tools are installed.

Includes:

* `pacman`, `pamac`, and AUR package management for diagnostic tools.
* Hardware diagnostics and system info with `inxi`, `dmidecode`, `lscpu`, `lspci`, `lsusb`, `lshw`, and `hwinfo`.
* Thermal monitoring with `lm_sensors` / `sensors`.
* Intel-focused monitoring notes for tools such as `intel-gpu-tools`, `turbostat`, and `s-tui` where applicable.
* CPU and system stress testing with `stress-ng`, `sysbench`, and optional Prime95 / `mprime`.
* Memory and storage diagnostics with `memtester`, `nvme-cli`, `smartmontools`, `fio`, and optional `kdiskmark`.
* Fresh install provisioning one-liners for the test-bench tool stack.
* Optional Phoronix Test Suite workflows for standardized benchmark runs.
* Modern GPU testing paths using `memtest_vulkan`, `vkmark`, `glmark2`, vendor telemetry, and kernel PCIe/GPU fault scanning.
* Python automation scripts that generate client-facing Markdown reports.

<a id="python-scripts---py"></a>
## 🐍 Python Scripts - [`py/`](./py/)

Modular Python scripts that orchestrate CLI tools, stream output live, and compile results into clean Markdown reports.

| Script                     | What it does                                                                                       | Sudo |
| :------------------------- | :------------------------------------------------------------------------------------------------- | :--: |
| `full_hw_suite.py`         | Full sequential diagnostic - system info, CPU, RAM, storage, GPU                                   |   ✅  |
| `standalone_gpu_tester.py` | Universal GPU first-pass benchmark - Vulkan/OpenGL validation, VRAM testing, kernel fault scanning |   ❌  |
| `amd_gpu_tester.py`        | Dedicated AMD Radeon GPU diagnostic with amdgpu telemetry and rigorous load testing                |   ❌  |
| `nvidia_gpu_tester.py`     | Dedicated NVIDIA GPU diagnostic with `nvidia-smi` telemetry and rigorous load testing              |   ❌  |
| `gpu_fan_test.py`          | NVIDIA automatic-vs-max fan comparison - shows whether a GPU fault is heat-related                 |   ✅  |
| `standalone_ram_tester.py` | RAM inventory, bandwidth and parallel multi-pass stability testing with a verdict                  |   ✅  |
| `bench_power.py`           | PSU power meter - logs voltage, current and power on every PSU cable from an ElmorLabs PMD2 on USB |   ❌  |
| `cpu_deep_tester.py`       | CPU deep tests - per-core cycling, load swings, vector math, caches, same-answer check, speed, power |   ✅  |
| `ram_deep_tester.py`       | RAM deep tests - SPD readout, channel check, `stressapptest`, patterns, retention, hot memory      |   ✅  |
| `intel_cpu_tester.py`      | Intel CPU staged diagnostic - verified load, boost check, P/E-core clusters, thermal telemetry     |   ✅  |
| `bench_menu.py`            | Menu console - run tests singly, in groups or together, RAM fault finder, findings report          |   ✅  |
| `bench_run.py`             | Staged runner - inventory, SMART, CPU, RAM, GPU and soak in one gated, unattended session          |   ✅  |
| `stress_soak.py`           | Reliability burn-in - simultaneous CPU/RAM/storage/GPU load with continuous thermal logging        |   ✅  |

See [`py/README.md`](./py/README.md) for full installation instructions, usage, and per-script documentation.

> If the vendor-specific GPU scripts are renamed in the repo, keep the table and examples aligned with the actual filenames in `py/`.

<a id="quick-start"></a>
## ⚡ Quick Start

<a id="1-install-base-diagnostics-and-system-tools"></a>
### 1. Install Base Diagnostics & System Tools

Run this on every Manjaro / Arch-based test bench:

```bash
sudo pacman -Syu --needed

sudo pacman -S --needed \
  base-devel git make gcc cmake ninja pkgconf rust cargo \
  python python-pip curl unzip jq \
  inxi dmidecode pciutils usbutils lshw hwinfo \
  lm_sensors smartmontools nvme-cli \
  sysbench memtester stress-ng fio \
  vulkan-tools mesa-utils \
  vkmark glmark2 \
  intel-gpu-tools nvtop
```

### 2. Detect Motherboard Sensors

Run once after installing the base tools:

```bash
sudo sensors-detect --auto
sensors
```

Without sensor detection, thermal reporting may be incomplete or empty.

<a id="gpu-tooling"></a>
## 🎮 GPU Tooling

Install the GPU block that matches the hardware being tested.

### AMD Radeon Test Environments

```bash
sudo pacman -S --needed \
  mesa vulkan-radeon \
  amdsmi amdgpu_top radeontop
```

Useful AMD validation commands:

```bash
inxi -G -c0
lspci -nnk | grep -A4 -E "VGA|3D|Display"
vulkaninfo --summary
glxinfo -B
amd-smi list
amd-smi static --gpu 0
amd-smi metric --gpu 0
amdgpu_top --dump
```

### NVIDIA Test Environments

```bash
sudo pacman -S --needed \
  nvidia-utils cuda opencl-nvidia
```

Useful NVIDIA validation commands:

```bash
nvidia-smi
nvidia-smi -q
nvcc --version
vulkaninfo --summary
glxinfo -B
```

<a id="optional-gui--deep-benchmark-tools"></a>
## 📊 Optional GUI / Deep Benchmark Tools

These are useful for manual benchmarking, client demonstrations, or deeper comparative testing. Availability can vary by Manjaro repository/AUR status, so verify with `pamac search` if any package fails.

```bash
pamac build mprime-bin unigine-superposition phoronix-test-suite
sudo pacman -S --needed kdiskmark   # in the official extra repository, not the AUR
```

If `phoronix-test-suite` is available from your configured Manjaro repositories, it may also be installed with:

```bash
pamac install phoronix-test-suite
```

<a id="source-built-gpu-diagnostic-tools"></a>
## 🎮 Source-Built GPU Diagnostic Tools

`memtest_vulkan` supports VRAM testing through Vulkan; `gpu-burn` is an
optional NVIDIA/CUDA stress test. Building either project from source and
installing it under `/usr/local/bin` runs a locally compiled binary with
system-wide effect. Use a dedicated test bench, review the exact source revision,
and avoid building from a moving default branch.

The repository's [optional installer](./install_testbench_tools.sh) pins exact
upstream commits, checks the configured remote and a clean checkout, builds as
the normal user, and uses administrator privileges only for installation.
**A commit pin is not a signature or safety proof:** the upstream commits are
unsigned and still require source review. The installer also skips `gpu-burn`
if the installed CUDA/host-compiler combination is incompatible; it does not
disable NVIDIA's compatibility check.

```mermaid
flowchart LR
    A[Confirm test bench and tool need] --> B[Review exact upstream source and pinned commit]
    B --> C[Build as an unprivileged user with a supported toolchain]
    C --> D[Inspect the output and validate it on a dedicated bench]
    D --> E[Install the reviewed binary with administrator approval]
```

*This is a review workflow, not a reproducible-build guarantee. Avoid prolonged
GPU stress on customer or production systems; monitor temperatures and stop on
instability or unsafe operating conditions.*

<a id="verify-required-and-optional-tools"></a>
<a id="verify-required--optional-tools"></a>
## ✅ Verify Required & Optional Tools

Run this after installing the base tools, GPU tools, optional benchmark tools, `memtest_vulkan`, and `gpu-burn`.

```bash
echo "== Core script tools =="
for bin in \
  python git make gcc cmake ninja cargo rustc \
  inxi dmidecode lspci lsusb lshw hwinfo \
  sysbench memtester fio stress-ng \
  smartctl nvme sensors \
  glmark2 vkmark vulkaninfo glxinfo \
  intel_gpu_top nvtop; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo '❌ NOT FOUND')"
done

echo
echo "== AMD tools =="
for bin in amd-smi amdgpu_top radeontop; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done

echo
echo "== NVIDIA tools =="
for bin in nvidia-smi nvcc gpu-burn gpu_burn; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done

echo
echo "== GPU VRAM test =="
for bin in memtest_vulkan; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo '❌ NOT FOUND')"
done
```

<a id="run-the-scripts"></a>
## ▶️ Run The Scripts

### Universal GPU Diagnostic - First Pass

```bash
python3 py/standalone_gpu_tester.py --client "Client Name"
```

### Dedicated AMD GPU Diagnostic

```bash
python3 py/amd_gpu_tester.py --client "Client Name"
```

### Dedicated NVIDIA GPU Diagnostic

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name"
```

Optional NVIDIA CUDA stress path:

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name" --gpu-burn
```

### Menu Console

```bash
sudo python3 py/bench_menu.py
```

Pick tests from menus, run them one at a time, in sequence or together, run the whole-system stress, and export a findings report (Markdown and printable HTML). See [`py/README.md`](./py/README.md#bench_menupy-v13---menu-console) for the desktop shortcut.

### Data Recovery Console

```bash
bash recovery/install_recovery_tools.sh      # once
sudo python3 recovery/recovery_menu.py
```

Separate console for recovering data from customer drives: write-protects and images the drive, then recovers files from the image. See [`recovery/README.md`](./recovery/README.md).

### Staged Bench Run (Unattended)

```bash
sudo python3 py/bench_run.py --profile quick --client "Client Name"     # ~20 min
sudo python3 py/bench_run.py --client "Client Name"                     # standard, ~1.5-2 h
sudo python3 py/bench_run.py --profile burnin --client "Client Name"    # ~8 h
```

Stops at the first failed CPU, RAM or GPU stage and writes every report plus a combined `SUMMARY.md` to `bench_sessions/<timestamp>_<client>/`.

### Full System Diagnostic

```bash
sudo python3 py/full_hw_suite.py --client "Client Name"
```

### RAM-only Diagnostic

```bash
sudo python3 py/standalone_ram_tester.py --size auto --passes 2 --client "Client Name"
```

### Intel CPU Diagnostic

```bash
sudo python3 py/intel_cpu_tester.py --client "Client Name"
```

### Reliability Soak Before Returning Hardware To A Client

```bash
sudo python3 py/stress_soak.py --mode standard --client "Client Name"
```

Quick smoke-test soak:

```bash
sudo python3 py/stress_soak.py --mode quick --client "Client Name"
```

<a id="manjaro-linux---amd-cpu-platform-"></a>
## 🐧 Manjaro Linux - AMD CPU Platform 🔜

> **Status:** Planned

Will cover X670/X670E motherboards with Ryzen 7000 series processors. Key differences from the Intel guide will include:

* AMD CPU platform monitoring and validation.
* `amd_pstate` vs `intel_pstate` CPU frequency scaling.
* `k10temp` / optional `zenpower` temperature and voltage reporting.
* Optional Ryzen tuning tools such as `ryzenadj`, where appropriate.
* EXPO vs XMP memory profile validation.
* AMD chipset, IOMMU, and kernel parameter notes.
* AMD integrated/discrete graphics considerations where relevant.

<a id="debian---intel-cpu-platform-"></a>
## 🐧 Debian - Intel CPU Platform 🔜

> **Status:** Planned

Will cover Z790/i9 hardware running Debian stable. Key differences from the Manjaro guide will include:

* `apt` package management.
* Backports or manual installation for newer kernels, Mesa, Vulkan, and hardware diagnostics.
* Mesa/OpenGL stack differences affecting `glmark2`, `vkmark`, and Vulkan behavior.
* `systemd` service configuration for persistent sensor monitoring.
* Kernel version availability and hardware support timelines.

<a id="debian---amd-cpu-platform-"></a>
## 🐧 Debian - AMD CPU Platform 🔜

> **Status:** Planned

Will cover X670/Ryzen 7000 hardware on Debian stable. It will combine the AMD-specific platform notes and Debian packaging differences from the planned guides above.

## ⚠️ Security & Legal Disclaimer

### Authorized Use Only

These hardware testing guides and scripts are provided for:

```text
✅ AUTHORIZED USES:
   • Qualifying hardware you own or have explicit permission to test
   • Reliability testing for security labs, forensic workstations, and pentest rigs
   • Benchmarking and stress testing in controlled environments
   • Supporting authorized security operations and incident response

🚫 STRICTLY PROHIBITED:
   • Running diagnostic or stress tools on hardware you do not own or control
   • Using hardware-level access techniques without authorization
   • Any activities violating applicable laws or regulations
```

**Warranty Disclaimer**: These guides are provided "AS IS" without warranty of any kind. The authors are not responsible for hardware damage, data loss, or other outcomes from running stress tests, diagnostic tools, or configuration changes on any system.

<a id="contributing"></a>
## 🤝 Contributing

If adding a new platform guide, follow the naming convention:

```text
Hardware Testing/
├── {Distro}_{CPUPlatform}_TestBench.md    # cheat sheet
└── py/                                    # shared Python scripts
```

Where `{Distro}` is `Manjaro`, `Debian`, etc. and `{CPUPlatform}` is `Intel`, `AMD`, or another hardware platform label.

Examples:

```text
Manjaro_Intel_TestBench.md
Manjaro_AMD_TestBench.md
Debian_Intel_TestBench.md
Debian_AMD_TestBench.md
```

## 📚 Resources

### Diagnostic & Benchmarking Tools
- **stress-ng**: https://github.com/ColinIanKing/stress-ng
- **sysbench**: https://github.com/akopytov/sysbench
- **Phoronix Test Suite**: https://www.phoronix-test-suite.com/
- **memtest86+**: https://www.memtest.org/
- [smartmontools project documentation](https://github.com/smartmontools/smartmontools)

### Manufacturer Tools
- **Intel GPU Tools**: https://drm.pages.freedesktop.org/igt-gpu-tools/
- **AMD SMI**: https://github.com/ROCm/amdsmi
- **NVIDIA SMI**: Included with NVIDIA drivers

### Manjaro / Arch References
- **Arch Wiki**: https://wiki.archlinux.org/
- **Manjaro Forum**: https://forum.manjaro.org/

<a id="related-files"></a>
## 📎 See Also

- [Manjaro_Intel_TestBench.md](Manjaro_Intel_TestBench.md) - Dedicated Intel test bench guide
- [py/README.md](py/README.md) - Python orchestration scripts for automated testing
- [../Homelab/HomeLab_Setup.md](../Homelab/HomeLab_Setup.md) - Homelab context for test bench
- [../CAD/OpenSCAD/07-mechanical-movements.md](../CAD/OpenSCAD/07-mechanical-movements.md) - Printable test fixtures: a crank-driven button-press rig and a toggle clamp for pogo-pin beds (software-verified models)
- **Developer handbook:** [Software Engineering & Developer Productivity Handbook](../Programming/Handbook/README.md) · [Applied reference](../Programming/Handbook/project-playbooks.md).

---

*Pacific Northwest Computers · [pnwcomputers.com](https://pnwcomputers.com) · Vancouver, WA*
*Last updated: 11-23-2026*

---

<div align="center">

**📖 Use These Guides Responsibly: Test Only Hardware You Own or Control**

*Hardware diagnostics and stress testing - use them ethically and with proper authorization.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate law, contract, or policy depending on conduct, authorization, and jurisdiction. Obtain the authorization required for your activity and follow the agreed scope.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
