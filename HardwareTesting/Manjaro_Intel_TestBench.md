# 🖥️ Manjaro Linux Dedicated Hardware Testing & Benchmarking PC (Intel CPU)

## 🎯 Purpose

Quick reference for hardware diagnostics, stress testing, benchmarking, and reliability validation on a dedicated Manjaro Linux test bench with Intel CPU.

## ⚙️ Function

Covers: CPU stress testing (stress-ng, Prime95), memory testing (memtest86+, memtester), storage diagnostics (smartctl, badblocks, fio), GPU testing (glmark2, GPU-Burn), thermal monitoring, system profiling (sysbench, Phoronix Test Suite), and interpreting results.

## 🏆 Goal

Enable systematic hardware qualification testing on a dedicated Manjaro/Intel bench system with consistent test procedures and pass/fail criteria for each component.

## 📋 When To Use

- Running hardware acceptance testing on a new system
- Diagnosing thermal or stability issues under load
- Benchmarking for performance baseline before lab deployment
- Stress testing before RMA decision on suspected faulty hardware

This document is a quick reference for hardware diagnostics, stress testing, benchmarking, and reliability validation on a dedicated Manjaro Linux test bench.

It is specifically tailored for modern Intel CPU test benches, especially **Z790 motherboards and 13th/14th Gen Core i9 processors**, but many of the tools and workflows apply broadly to modern PC hardware diagnostics.

## 📑 Table Of Contents

- [1. Package Management (`pacman`, `pamac` & AUR)](#-1-package-management-pacman-pamac--aur)
- [2. Hardware Diagnostics & System Info](#-2-hardware-diagnostics--system-info)
- [3. Thermal Monitoring & Power Management](#-3-thermal-monitoring--power-management)
- [4. CPU & System Stress Testing](#-4-cpu--system-stress-testing)
- [5. Memory & Storage Diagnostics](#-5-memory--storage-diagnostics)
- [6. Fresh Install: Z790/i9 Manjaro Test Bench Toolkit](#-6-fresh-install-z790i9-manjaro-test-bench-toolkit)
- [7. Source-Built GPU Diagnostic Tools](#-7-source-built-gpu-diagnostic-tools)
- [8. Optional AUR / GUI / Deep Benchmark Tools](#️-8-optional-aur--gui--deep-benchmark-tools)
- [9. Post-Install Setup](#-9-post-install-setup)
- [10. Storage Benchmarking With `fio`](#️-10-storage-benchmarking-with-fio)
- [11. Phoronix Test Suite](#-11-phoronix-test-suite)
- [12. Dedicated GPU Testing](#-12-dedicated-gpu-testing)
- [13. Automated Hardware Testing & Reporting Scripts](#-13-automated-hardware-testing--reporting-scripts)
- [14. Test Bench Best Practices](#️-14-test-bench-best-practices)
- [See Also](#-see-also)

<a id="1-package-management-pacman-pamac-and-aur"></a>
## 📌 1. Package Management (`pacman`, `pamac` & AUR)

Manjaro is based on Arch Linux. Instead of Debian/Ubuntu’s `apt`, Manjaro primarily uses `pacman` for official repository packages and `pamac` for Manjaro’s package-management frontend, including optional AUR support.

The Arch User Repository (AUR) is a community-maintained collection of package build scripts. It is extremely useful for diagnostics and benchmarking tools that are not available in the official repositories, but AUR packages should always be reviewed with care before installation.

| Command                         | Purpose                    | Explanation                                                                                                                  |
| :------------------------------ | :------------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| `sudo pacman -Syu`              | System update              | Synchronizes repositories and updates all installed packages. Run this before installing tools or beginning a test baseline. |
| `sudo pacman -S [pkg]`          | Install package            | Installs a package from the official Manjaro/Arch repositories.                                                              |
| `sudo pacman -S --needed [pkg]` | Install only if needed     | Installs missing packages without reinstalling packages already present.                                                     |
| `sudo pacman -Rns [pkg]`        | Remove package cleanly     | Removes the package, unused dependencies, and related configuration where appropriate.                                       |
| `pacman -Qdt`                   | List orphaned dependencies | Lists packages installed as dependencies that are no longer required.                                                        |
| `sudo pacman -Sc`               | Clean package cache        | Removes old cached package files. Use carefully if you want to preserve downgrade options.                                   |
| `pamac build [pkg]`             | Build from AUR             | Builds and installs an AUR package, such as optional proprietary or third-party benchmark tools.                             |

<a id="2-hardware-diagnostics-and-system-info"></a>
## 🩹 2. Hardware Diagnostics & System Info

![Hardware testing workflow from system inventory and temperature baseline through bounded CPU, RAM and GPU load, independently approved storage testing and evidence-based result reporting](../assets/diagrams/hardware-bench-inventory-stress-storage-safety.svg)

*Conceptual diagnostic workflow.* [fio's official documentation](https://fio.readthedocs.io/en/latest/fio_doc.html) distinguishes job I/O direction, target paths and destructive write operations. `fio` and especially `badblocks -w` can overwrite client data when configured against the wrong block device. Confirm the target, back up data, use read-only methods where sufficient and obtain explicit approval before any write-intensive or destructive test. Temperature and performance limits depend on the specific hardware and firmware.

These commands are useful before running any benchmark. They establish the hardware baseline, firmware/BIOS details, RAM layout, PCIe topology, and obvious kernel-level hardware errors.

| Command                                                                | Purpose                  | Explanation                                                                                      |
| :--------------------------------------------------------------------- | :----------------------- | :----------------------------------------------------------------------------------------------- |
| `inxi -Fzx -c0`                                                        | Full system specs        | Provides a readable summary of CPU, RAM, motherboard, GPU, storage, network, and drivers.        |
| `sudo dmidecode -t memory`                                             | RAM topology             | Reads DMI data to show installed RAM modules, slots, speeds, manufacturer, and part numbers.     |
| `sudo dmidecode -t baseboard`                                          | Motherboard info         | Displays motherboard vendor, model, serial, and board revision.                                  |
| `sudo dmidecode -t bios`                                               | BIOS/UEFI info           | Shows BIOS vendor, version, and release date. Important for Z790/13th/14th Gen stability checks. |
| `lscpu`                                                                | CPU architecture         | Shows CPU topology, P-core/E-core layout, threads, cache, and CPU feature flags.                 |
| `lspci -nnk`                                                           | PCIe devices and drivers | Shows PCIe devices and the kernel driver currently bound to each device.                         |
| `sudo lspci -vv`                                                       | Detailed PCIe state      | Shows PCIe link capabilities, negotiated speed, negotiated width, ASPM, and device details.      |
| `journalctl -k -p warning..alert --no-pager`                           | Kernel warnings/errors   | Reviews kernel warnings and hardware-related errors.                                             |
| `journalctl -k --since "1 hour ago" --no-pager`                        | Recent kernel log        | Useful after a stress test to check for MCE, PCIe AER, GPU reset, storage, or thermal events.    |
| `dmesg \| grep -Ei "throttl\|thermal\|mce\|hardware error\|pcie\|aer"` | Quick fault scan         | Quick grep for common thermal, CPU, PCIe, and hardware error messages.                           |

<a id="3-thermal-monitoring-and-power-management"></a>
## 🚨 3. Thermal Monitoring & Power Management

Compare telemetry across idle, a bounded workload, and cooldown. Record the
workload, CPU model, ambient temperature, and cooling settings. Match temperature
and clock changes to timestamps from the same run.

![An illustrative timeline aligns CPU package temperature and busy frequency during idle, sustained load, and cooldown, with a checklist for investigating a clock drop](../assets/diagrams/hardware-thermal-soak-evidence.svg)

*Conceptual traces.* A drop in busy frequency can reflect temperature, power or
current limits, or a change in the workload. Check package power, workload
utilization, and available throttle evidence before attributing the drop.
Use the unit's model-specific limits and stop criteria.
[Linux turbostat fields](https://github.com/torvalds/linux/blob/master/tools/power/x86/turbostat/turbostat.8) ·
[Linux Intel thermal throttle reporting](https://cdn.kernel.org/doc/html/latest/admin-guide/thermal/intel_thermal_throttle.html) ·
[Intel processor temperature guidance](https://www.intel.com/content/www/us/en/support/articles/000005597/processors.html)

| Command                      | Purpose             | Explanation                                                                                                                                                                 |
| :--------------------------- | :------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo sensors-detect --auto` | Sensor setup        | Detects supported motherboard and CPU sensors. Run once after installing `lm_sensors`.                                                                                      |
| `watch -n 1 sensors`         | Basic thermal watch | Refreshes available sensor readings about once per second.                                                                                                                   |
| `s-tui`                      | Terminal UI monitor | Visual terminal monitor for CPU frequency, utilization, temperature, and power. Package availability can vary; install from repo or AUR depending on Manjaro branch.        |
| `sudo turbostat`             | Intel CPU telemetry | Reports available fields including `Busy%`, `Bzy_MHz`, `PkgTmp`, and `PkgWatt`. Field availability depends on CPU, kernel, and tool version. |
| `sudo modprobe msr`          | Enable MSR access   | May be required before some Intel telemetry tools can read power/frequency data.                                                                                            |
| `sudo intel_gpu_top`         | Intel iGPU monitor  | Monitors Intel integrated graphics utilization. Requires `intel-gpu-tools`.                                                                                                 |
| `nvtop`                      | GPU monitor         | TUI GPU monitor that can support Intel, AMD, and NVIDIA depending on installed drivers/libraries.                                                                           |

<a id="4-cpu-and-system-stress-testing"></a>
## 🧪 4. CPU & System Stress Testing

Use CPU tests to validate cooling, boost behavior, BIOS power limits, and basic CPU stability. For a staged acceptance test, choose bounded CPU, memory, GPU and **separately approved** storage workloads appropriate to the specific unit. Review the Python `stress_soak.py` script's actual operations and resource limits before executing; simultaneous heavy load is **not** automatically the safest final test, especially on a customer system containing data.

| Command                                                            | Purpose                     | Explanation                                                                           |
| :----------------------------------------------------------------- | :-------------------------- | :------------------------------------------------------------------------------------ |
| `stress-ng --cpu 0 --timeout 10m --metrics-brief`                  | General CPU stress          | Uses all detected CPU threads. Good for basic cooling and stability checks.           |
| `stress-ng --matrix 0 --timeout 5m --metrics-brief`                | FPU/matrix stress           | High-power floating-point workload that can quickly expose cooling limits.            |
| `stress-ng --cpu 0 --cpu-method all --timeout 10m --metrics-brief` | Broad CPU stress            | Cycles through multiple CPU stress methods for wider instruction coverage.            |
| `sysbench cpu --cpu-max-prime=20000 --threads="$(nproc)" run`      | CPU benchmark               | CPU arithmetic benchmark useful for repeatable comparison.                            |
| `mprime -t`                                                        | Prime95/mprime torture test | Commonly used for CPU/RAM stability validation, especially overclock/XMP/EXPO checks. |

> **Note on P-cores and E-cores:** Modern Linux kernels support Intel hybrid CPU scheduling much better than older kernels. However, workload placement can still vary by kernel, desktop environment, BIOS settings, and scheduler behavior. For repeatable testing, keep kernel version, BIOS settings, power profile, and background load consistent.

<a id="5-memory-and-storage-diagnostics"></a>
## 🩹 5. Memory & Storage Diagnostics

![Educational CPU RAM and persistent storage comparison](../assets/ram_vs_storage.png)

*Conceptual comparison: CPU performs computation; RAM holds actively used data; persistent storage retains files across power loss. Actual cache, memory, swap and storage behavior is more nuanced.*

Memory and storage problems can mimic CPU, GPU, or OS instability. Validate RAM and storage before blaming drivers or software.

| Command                                                                                                                                                           | Purpose                | Explanation                                                                                        |
| :---------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------- | :------------------------------------------------------------------------------------------------- |
| `sudo python3 py/standalone_ram_tester.py`                                                                         | Automated RAM report   | Records DIMM inventory, `sysbench` bandwidth, and a `memtester` run with a PASS/FAIL/REVIEW verdict. Defaults to 1G × 1 pass; `--size auto --passes 2` tests most of the free RAM in parallel jobs while leaving headroom for the OS. |
| `sudo nvme smart-log /dev/nvme0n1`                                                                                                                                | NVMe health            | Shows NVMe temperature, media errors, percentage used, unsafe shutdowns, and data written/read.    |
| `sudo smartctl -a /dev/sda`                                                                                                                                       | SATA SMART data        | SMART report for SATA SSDs and HDDs.                                                               |
| `sudo smartctl -a /dev/nvme0n1`                                                                                                                                   | SMART via smartctl     | Alternate SMART view for NVMe devices through `smartmontools`.                                     |
| [File-backed `fio` example](#10-storage-benchmarking-with-fio) | 4 KiB random storage test | Measures a defined workload on an approved test filesystem. |
| `kdiskmark`                                                                                                                                                       | GUI storage benchmark  | CrystalDiskMark-style GUI benchmark for Linux. Useful for quick client-facing storage comparisons. |

<a id="6-fresh-install-z790i9-manjaro-test-bench-toolkit"></a>
## 🧪 6. Fresh Install: Z790/i9 Manjaro Test Bench Toolkit

Run these commands on a fresh Manjaro installation to provision the system with the core diagnostic, benchmarking, monitoring, GPU, and reliability tools used by the PNWC scripts.

### 6.1 Update The System

```bash
sudo pacman -Syu --needed
```

### 6.2 Standard Repository Tools

Installs core build tools, Python, system info utilities, sensor tools, storage diagnostics, CPU/RAM/storage stress tools, Vulkan/OpenGL tooling, Intel GPU tools, and terminal GPU monitors.

```bash
sudo pacman -S --needed \
  base-devel git make gcc cmake ninja pkgconf rust cargo \
  python python-pip curl unzip jq \
  inxi dmidecode pciutils usbutils lshw hwinfo \
  lm_sensors smartmontools nvme-cli \
  sysbench memtester stress-ng fio \
  vulkan-tools mesa-utils \
  vkmark glmark2 \
  intel-gpu-tools nvtop \
  intel-ucode
```

### 6.3 AMD GPU Test Environments

Install this block if the bench may test AMD Radeon GPUs.

```bash
sudo pacman -S --needed \
  mesa vulkan-radeon \
  amdsmi amdgpu_top radeontop
```

Useful AMD checks:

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

### 6.4 NVIDIA GPU Test Environments

Install this block if the bench may test NVIDIA GPUs.

```bash
sudo pacman -S --needed \
  nvidia-utils cuda opencl-nvidia
```

Useful NVIDIA checks:

```bash
nvidia-smi
nvidia-smi -q
nvcc --version
vulkaninfo --summary
glxinfo -B
```

> **Driver note:** On Manjaro, NVIDIA driver installation may also involve Manjaro Hardware Detection (`mhwd`) or the Manjaro Settings Manager. `nvidia-utils` provides tools such as `nvidia-smi`, but the correct driver stack must also be installed and loaded.

<a id="7-source-built-gpu-diagnostic-tools"></a>
## 🩹 7. Source-Built GPU Diagnostic Tools

> [!TIP]
> [`install_testbench_tools.sh`](./install_testbench_tools.sh) builds both tools from reviewed, pinned commits. Prefer it on a customer bench. The manual steps below use whatever is on each project's main branch that day.

### 7.1 `memtest_vulkan` - Cross-Vendor Vulkan VRAM Stability Test

`memtest_vulkan` is used by the GPU scripts for VRAM stability testing. It is useful for AMD, NVIDIA, and Intel GPUs as long as the system exposes a working Vulkan device.

```bash
mkdir -p ~/src
cd ~/src

if [ ! -d memtest_vulkan ]; then
  git clone https://github.com/GpuZelenograd/memtest_vulkan.git
fi

cd memtest_vulkan
git pull
cargo build --release
sudo install -m 755 target/release/memtest_vulkan /usr/local/bin/memtest_vulkan
```

Verify:

```bash
command -v memtest_vulkan
memtest_vulkan
```

Stop the test with `Ctrl+C` after confirming it starts and detects the correct GPU.

> This manual build is unpatched. With Resizable BAR on, it tests only about 4 GB of a larger NVIDIA card. [`install_testbench_tools.sh`](./install_testbench_tools.sh) applies [the fix](./patches/memtest_vulkan-full-vram.patch).

### 7.2 `gpu-burn` - NVIDIA CUDA Stress Test

`gpu-burn` is NVIDIA/CUDA-specific. It is only needed for NVIDIA diagnostic runs that use the `--gpu-burn` option.

```bash
mkdir -p ~/src
cd ~/src

if command -v nvcc >/dev/null 2>&1; then
  if [ ! -d gpu-burn ]; then
    git clone https://github.com/wilicc/gpu-burn.git
  fi

  cd gpu-burn
  git pull
  make

  sudo install -m 755 gpu_burn /usr/local/bin/gpu-burn
  sudo ln -sf /usr/local/bin/gpu-burn /usr/local/bin/gpu_burn
  sudo install -D -m 644 compare.fatbin /usr/local/share/gpu-burn/compare.fatbin
else
  echo "nvcc was not found. Skipping gpu-burn build."
  echo "Install/repair CUDA first if this bench needs NVIDIA gpu-burn testing."
fi
```

Verify:

```bash
cd ~/src/gpu-burn
gpu-burn -l
gpu-burn 60
```

> `gpu_burn` loads its CUDA kernel from `compare.fatbin` in the **current working directory** by default (override with `-c /path/to/compare.fatbin`). Installing only the binary into `/usr/local/bin` is not enough: run it from the build directory or pass `-c`. `nvidia_gpu_tester.py --gpu-burn` runs `gpu-burn` from the first of `/usr/local/share/gpu-burn`, the resolved `gpu-burn` binary's directory, or `~/src/gpu-burn` that contains `compare.fatbin`, and skips the test with a warning if none does.

<a id="8-optional-aur--gui--deep-benchmark-tools"></a>
## ⚙️ 8. Optional AUR / GUI / Deep Benchmark Tools

Some specialized tools are not always available in the official repositories or may be easier to install through `pamac`.

```bash
pamac build \
  mprime-bin \
  unigine-superposition \
  phoronix-test-suite \
  gputest

# kdiskmark is in the official Arch/Manjaro "extra" repository (not the AUR):
sudo pacman -S --needed kdiskmark
```

> **Optional FurMark/GpuTest note:** GpuTest/FurMark is retained as a legacy thermal torture path only. The modern GPU validation path should prioritize `memtest_vulkan`, `vkmark`, `glmark2`, vendor telemetry, and kernel fault scanning.

> **Linpack note:** Standalone Linpack packages can be inconsistent depending on source availability and packaging. Prefer Phoronix Test Suite for standardized Linpack runs when needed.

<a id="9-post-install-setup"></a>
## 📦 9. Post-Install Setup

### 9.1 Detect Motherboard Sensors

Run once after installing `lm_sensors`.

```bash
sudo sensors-detect --auto
sensors
```

This is required for `sensors`, many thermal snapshots, and the thermal logging used by `stress_soak.py`.

### 9.2 Confirm Intel Microcode

Install Intel microcode and make sure the bootloader/initramfs configuration is applying it correctly for your Manjaro setup.

```bash
sudo pacman -S --needed intel-ucode
```

<a id="93-verify-required-and-optional-tools"></a>
### 9.3 Verify Required & Optional Tools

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

echo
echo "== Optional/manual tools =="
for bin in mprime kdiskmark phoronix-test-suite GpuTest s-tui turbostat; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done
```

### 9.4 All-in-One Installer

If this repository includes the helper installer script, it can be used after reviewing its contents:

```bash
bash install_testbench_tools.sh
```

Review the script before running it, especially the AUR and source-build sections.

<a id="10-storage-benchmarking-with-fio"></a>
## 🛠️ 10. Storage Benchmarking With `fio`

Use `fio` to measure a specific storage workload. If an in-service drive shows
new I/O errors or appears to be failing, stop write-intensive tests and prioritize
recovering important data. A benchmark reports behavior under the selected load.
[GNU ddrescue safety guidance](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)

![The storage benchmark workflow checks for possible failure, verifies the target mount, runs fio inside a fresh test directory, and records results with the workload parameters](../assets/diagrams/hardware-storage-benchmark-target-evidence.svg)

### Verify The Target Filesystem

Change into a directory on an approved test filesystem and confirm its mounted
source and available space. The mixed workload below makes writes and allocates
about 4 GiB, plus filesystem overhead.

```bash
findmnt -T "$PWD" -o SOURCE,TARGET,FSTYPE
df -h -- "$PWD"
```

### Random 4K Read/Write Test

```bash
(
  bench_dir=$(mktemp -d -- "$PWD/fio-bench.XXXXXXXX") || exit 1
  printf 'Benchmark files: %s\n' "$bench_dir"
  fio --name=randrw-4k \
    --ioengine=libaio --direct=1 --iodepth=64 \
    --rw=randrw --rwmixread=50 --bs=4k \
    --size=1G --numjobs=4 \
    --time_based --runtime=60 --group_reporting \
    --directory="$bench_dir" --unlink=1 || exit "$?"
  rmdir -- "$bench_dir"
)
```

`fio` generates a separate file for each job. The timed workload runs for
60 seconds after setup and requests deletion of its own job files on
completion. If the run fails or is interrupted, inspect the printed test
directory before removing anything left there. Record the filesystem,
engine, read/write mix, job count, requested and achieved queue depths, IOPS,
and latency before comparing results.
[fio job options](https://fio.readthedocs.io/en/latest/fio_doc.html)

<a id="11-phoronix-test-suite"></a>
## 🧪 11. Phoronix Test Suite

Phoronix Test Suite is useful for standardized benchmark runs and repeatable comparative testing. It can be especially helpful when you want more formal benchmark result organization than the repair-bench scripts provide.

| Task                  | Command                                     |
| :-------------------- | :------------------------------------------ |
| List available tests  | `phoronix-test-suite list-available-tests`  |
| System info summary   | `phoronix-test-suite system-info`           |
| Run CPU benchmarks    | `phoronix-test-suite benchmark cpu`         |
| Run memory benchmarks | `phoronix-test-suite benchmark memory`      |
| Run Linpack benchmark | `phoronix-test-suite benchmark pts/linpack` |
| List installed tests  | `phoronix-test-suite list-installed-tests`  |

<a id="12-dedicated-gpu-testing"></a>
## 🧪 12. Dedicated GPU Testing

### 12.1 Modern GPU Diagnostic Methodology

The modern GPU testing path treats **FurMark/GpuTest as optional**, not as the main diagnostic engine.

The standard validation path is:

1. Confirm GPU hardware and driver binding with `inxi`, `lspci`, and vendor tools.
2. Confirm Vulkan device visibility with `vulkaninfo --summary`.
3. Confirm OpenGL renderer with `glxinfo -B`.
4. Run `memtest_vulkan` for VRAM stability.
5. Run `vkmark` for Vulkan rendering/load testing.
6. Run `glmark2` for OpenGL rendering/load testing.
7. Track vendor telemetry during load.
8. Scan kernel logs for GPU resets, PCIe AER, Xid/NVRM, amdgpu ring timeouts, i915 hangs, DRM faults, and VM faults.
9. Generate a Markdown report and retain CSV telemetry logs where available.

### 12.2 Universal GPU Tools

| Command                 | Purpose                | Explanation                                                                      |
| :---------------------- | :--------------------- | :------------------------------------------------------------------------------- |
| `vulkaninfo --summary`  | Vulkan validation      | Confirms Vulkan sees the expected physical GPU and not only a software renderer. |
| `glxinfo -B`            | OpenGL validation      | Confirms the OpenGL renderer and driver path.                                    |
| `memtest_vulkan`        | VRAM stability         | Cross-vendor Vulkan memory stress test.                                          |
| `vkmark`                | Vulkan benchmark       | Standardized Vulkan rendering benchmark.                                         |
| `glmark2`               | OpenGL benchmark       | Standardized OpenGL/OpenGL ES rendering benchmark.                               |
| `nvtop`                 | GPU monitor            | Visual terminal GPU monitor for supported Intel, AMD, and NVIDIA setups.         |
| `unigine-superposition` | 3D benchmark           | Optional visually demanding benchmark for manual GPU load testing.               |
| `GpuTest`               | Legacy FurMark/GpuTest | Optional legacy thermal torture test; not the primary validation path.           |

### 12.3 NVIDIA-specific Tools

NVIDIA diagnostics rely on a properly installed NVIDIA driver stack and `nvidia-utils`.

| Command                 | Purpose        | Explanation                                                                  |
| :---------------------- | :------------- | :--------------------------------------------------------------------------- |
| `nvidia-smi`            | GPU snapshot   | Driver/CUDA status, VRAM usage, temperature, power, clocks, and utilization. |
| `watch -n 1 nvidia-smi` | Live monitor   | Refreshes `nvidia-smi` every second during load.                             |
| `nvidia-smi dmon`       | Device monitor | Compact telemetry stream useful for logging.                                 |
| `nvidia-smi -q`         | Detailed query | Full detailed NVIDIA device query.                                           |
| `gpu-burn 300`          | CUDA stress    | NVIDIA CUDA compute stress test. Use carefully on known-good cooling.        |
| `nvidia-settings`       | GUI panel      | Optional GUI for NVIDIA display/settings when installed and available.       |

### 12.4 AMD-specific Tools

Modern AMD Radeon cards use the `amdgpu` kernel driver. Many useful telemetry values are exposed through sysfs and AMD tooling.

| Command                                       | Purpose               | Explanation                                                                 |
| :-------------------------------------------- | :-------------------- | :-------------------------------------------------------------------------- |
| `amd-smi list`                                | AMD GPU list          | Lists AMD GPUs detected by AMD SMI.                                         |
| `amd-smi static --gpu 0`                      | Static info           | Static device properties for GPU 0.                                         |
| `amd-smi metric --gpu 0`                      | Live metrics          | Temperature, clocks, power, utilization, and other metrics where supported. |
| `amdgpu_top --dump`                           | Detailed AMD snapshot | Detailed AMD GPU utilization/clock/VRAM snapshot.                           |
| `radeontop`                                   | Graphics pipe monitor | TUI showing Radeon hardware block utilization.                              |
| `cat /sys/class/drm/card*/device/pp_dpm_sclk` | DPM clocks            | Shows available and active core clock DPM states.                           |
| `cat /sys/class/drm/card*/device/pp_dpm_mclk` | Memory clocks         | Shows available and active memory clock DPM states.                         |
| `cat /sys/class/drm/card*/device/pp_dpm_pcie` | PCIe state            | Shows available and active PCIe speed/width states where exposed.           |

> **AMD debugfs note:** Some older commands such as `/sys/kernel/debug/dri/0/amdgpu_pm_info` require debugfs access, root permissions, and the correct DRI card index. Prefer sysfs and `amd-smi`/`amdgpu_top` where possible.

<a id="13-automated-hardware-testing-and-reporting-scripts"></a>
## 🧪 13. Automated Hardware Testing & Reporting Scripts

The Python scripts are located in the [`py/`](./py/) subdirectory. They orchestrate proven CLI tools, stream output live, watch for kernel faults, and generate client-facing Markdown reports.

Run the following commands from the repository’s `Hardware Testing` directory unless otherwise noted.

### 13.0 Menu Console (`bench_menu.py`)

For hands-on work, `bench_menu.py` puts every test behind a menu: run one test, several in sequence or several at the same time, run the whole-system stress (CPU, RAM, storage and GPU loaded together), then export a findings report with recommended actions as Markdown and printable HTML. Instructions for a desktop shortcut are in [`py/README.md`](./py/README.md#desktop-shortcut).

```bash
sudo python3 py/bench_menu.py
```

It also has ready-made test groups (CPU deep, RAM deep, crash hunt, XMP stability and more), your own saved groups, and a RAM fault finder that tracks stick and slot swaps. See [Test Groups](./py/README.md#test-groups).

The unattended runner below covers the main tests and writes the same session format. The CPU and RAM deep tests run from the console or their own scripts.

### 13.1 Staged Bench Runner (`bench_run.py`)

The recommended entry point. It runs inventory → SMART health → CPU → RAM → GPU → combined soak as one unattended session, stops at the first failed CPU, RAM or GPU stage, and writes every report plus a combined `SUMMARY.md` into `bench_sessions/<timestamp>_<client>/`.

```bash
sudo python3 py/bench_run.py --profile quick --client "Client Name"     # ~20 min smoke test
sudo python3 py/bench_run.py --client "Client Name"                     # standard, ~1.5-2 h
sudo python3 py/bench_run.py --profile burnin --client "Client Name"    # ~8 h burn-in
```

Run it with `sudo` from a desktop terminal; the GPU stage is handed back to the desktop user so the benchmarks can reach the display. Useful options: `--stages cpu,ram`, `--skip soak`, `--keep-going`, and `--resume <session folder>` to rerun only the stages that did not pass. The SMART stage is read-only and never writes to a drive.

The Intel CPU stage is `intel_cpu_tester.py`, which can also be run on its own:

```bash
sudo python3 py/intel_cpu_tester.py --client "Client Name"
```

It runs verified `stress-ng` loads (all-core mixed, all-core matrix/FPU, then P-cores and E-cores separately on hybrid CPUs), checks that a single P-core reaches its rated turbo clock, and logs temperature, per-cluster clock, package power and thermal-throttle counters. Reaching TjMax is reported as REVIEW unless `--throttle-fail` is given.

---

### 13.2 Unified Hardware Test Suite (`full_hw_suite.py`)

Runs a full sequential diagnostic pass:

System info → CPU benchmark → RAM bandwidth/stability → storage SMART/IOPS → GPU benchmark.

Requires `sudo` because `memtester` and `dmidecode` need elevated privileges.

```bash
sudo python3 py/full_hw_suite.py --client "Client Name"
```

> For storage testing, run from the mount point of the drive you want to test, or confirm where the script creates its temporary `fio` test file.

---

### 13.3 Universal Standalone GPU Tester (`standalone_gpu_tester.py`)

General first-pass GPU validation for Intel, AMD, and NVIDIA GPUs.

It checks hardware with `inxi`/`lspci`, validates Vulkan/OpenGL renderers, warns on software rendering, optionally runs `memtest_vulkan` and `vkmark`, runs `glmark2`, and scans kernel logs for GPU/PCIe faults.

For a serious suspected AMD or NVIDIA card failure, run the vendor-specific scripts afterward for richer per-second telemetry.

```bash
python3 py/standalone_gpu_tester.py --client "Client Name"
```

Quick smoke test:

```bash
python3 py/standalone_gpu_tester.py --quick --client "Client Name"
```

Longer OpenGL timed soak:

```bash
python3 py/standalone_gpu_tester.py --glmark2-run-forever --glmark2-timeout 900 --client "Client Name"
```

Skip optional tests:

```bash
python3 py/standalone_gpu_tester.py --no-memtest --no-vkmark --client "Client Name"
```

---

### 13.4 AMD GPU Diagnostic Script (`amd_gpu_tester.py`)

Dedicated diagnostic path for Radeon GPUs.

The AMD script uses amdgpu sysfs as the baseline telemetry path and collects `rocm-smi` / `amdgpu_top` snapshots when available (it does not call `amd-smi`; note that AMD has deprecated ROCm SMI in favor of AMD SMI, and on Arch/Manjaro `rocm-smi` comes from the `rocm-smi-lib` package, not `amdsmi`). It should not fail a consumer Radeon card just because ROCm/SMI support is incomplete.

Features include:

* `--gpu-index` support (index into detected AMD cards; see `--list-gpus`).
* PCIe current/max sysfs checks.
* `rocm-smi` and `amdgpu_top` snapshots.
* `memtest_vulkan`, `vkmark`, and `glmark2`.
* Optional FurMark/GpuTest mode.
* Kernel GPU/PCIe fault scanning.
* Markdown report with stricter verdict logic.

```bash
python3 py/amd_gpu_tester.py --client "Client Name"
```

More aggressive OpenGL stress mode:

```bash
python3 py/amd_gpu_tester.py --client "Client Name" --glmark2-run-forever --glmark2-timeout 900
```

Optional FurMark/GpuTest mode:

```bash
python3 py/amd_gpu_tester.py --client "Client Name" --furmark
```

---

### 13.5 NVIDIA GPU Diagnostic Script (`nvidia_gpu_tester.py`)

Dedicated diagnostic path for GeForce, Quadro, RTX, and other NVIDIA GPUs.

Features include:

* `--gpu-index` support.
* Dynamic `nvidia-smi` field probing.
* PCIe link tracking during load.
* Throttle tracking.
* ECC checks where supported.
* `memtest_vulkan`, `vkmark`, and `glmark2`.
* Optional `gpu-burn`.
* Optional FurMark/GpuTest mode.
* Kernel GPU/PCIe fault scanning.
* Markdown report with complete verdict logic.

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name"
```

More aggressive OpenGL stress mode:

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name" --glmark2-run-forever --glmark2-timeout 900
```

Optional NVIDIA CUDA stress:

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name" --gpu-burn
```

Optional FurMark/GpuTest mode:

```bash
python3 py/nvidia_gpu_tester.py --client "Client Name" --furmark
```

---

### 13.6 Standalone RAM Tester (`standalone_ram_tester.py`)

Tests RAM in isolation and produces a PASS/FAIL/REVIEW verdict.

Reads the DIMM inventory from `dmidecode` (including rated versus running speed, so an inactive XMP/EXPO profile is visible), runs `sysbench` memory bandwidth, then runs `memtester` for bit-pattern stability and scans the kernel log for machine-check, EDAC and out-of-memory events. Output streams live.

Requires `sudo`.

```bash
sudo python3 py/standalone_ram_tester.py --client "Client Name"
sudo python3 py/standalone_ram_tester.py --size auto --passes 2 --vm-stress 600 --client "Client Name"
```

The default is `1G`, 1 pass. `--size auto` tests most of the free RAM, leaving headroom for the OS, split across parallel `memtester` jobs. `--vm-stress SECONDS` adds a verified `stress-ng --vm` load. An in-OS test cannot reach memory the kernel is using; boot `memtest86+` for full coverage.

---

### 13.7 Stress Soak Reliability Tester (`stress_soak.py`)

Purpose-built for reliability validation.

Unlike the diagnostic scripts, this runs CPU, RAM, storage, and GPU load simultaneously for longer periods. It is designed to expose issues that quick sequential tests can miss, such as thermal soak, marginal cooler mounts, combined-load PSU issues, VRM thermal limits, and XMP/EXPO instability.

Requires `sudo`. On NVIDIA cards with `gpu-burn` installed the GPU load is CUDA and needs no display; otherwise run it from a desktop terminal for the `glmark2` load, or use `--skip-gpu` for headless testing.

```bash
sudo python3 py/stress_soak.py --mode standard --client "Client Name"
```

Available modes:

```text
quick      ~15 minutes
short      ~1 hour
standard   ~4 hours
extended   ~8 hours
overnight  ~24 hours
```

Skip GPU stress:

```bash
sudo python3 py/stress_soak.py --mode standard --client "Client Name" --skip-gpu
```

<a id="14-test-bench-best-practices"></a>
## 🏋️ 14. Test Bench Best Practices

<a id="bios-and-firmware"></a>
### BIOS & Firmware

Z790 platforms and 13th/14th Gen Intel CPUs have received many BIOS updates affecting microcode, power limits, voltage behavior, and stability defaults. Update BIOS/UEFI before establishing a benchmark baseline or declaring a CPU/motherboard unstable.

<a id="intel-baseline-and-power-profiles"></a>
### Intel Baseline & Power Profiles

Document the BIOS power profile before testing. Results can differ dramatically between unrestricted motherboard defaults, Intel baseline/default profiles, undervolts, XMP profiles, and vendor “enhancement” options.

### Kernel Versions

Manjaro offers multiple kernels. Test on a current stable or LTS kernel supported by Manjaro and appropriate for the hardware. Avoid writing benchmark baselines against an old kernel unless the client system must remain on that kernel.

### Microcode

Install and apply Intel microcode updates. Re-test after BIOS or microcode changes because boost behavior, voltage behavior, and stability can change.

### XMP/EXPO

Always test RAM at both default JEDEC and XMP/EXPO settings when diagnosing instability. A system that fails only with XMP/EXPO enabled may have a memory-controller, motherboard, BIOS, or RAM timing issue rather than a fully bad RAM module.

<a id="cooling-and-mounting-pressure"></a>
### Cooling & Mounting Pressure

If the CPU immediately hits thermal limits under `stress-ng`, `mprime`, or `turbostat` observation, physically inspect cooler mounting pressure, paste spread, pump/fan behavior, and case airflow before assuming the CPU is defective.

### Storage Testing Location

Run storage benchmarks from the mount point of the drive being tested. Otherwise, you may accidentally benchmark the OS drive or the wrong filesystem.

### GPU Testing

Do not rely on benchmark score alone. Combine VRAM testing, Vulkan/OpenGL validation, vendor telemetry, thermals, PCIe link state, and kernel logs before calling a GPU good or bad.

---

*Last Updated: 06-11-2026*

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - HardwareTesting section index
- [py/README.md](py/README.md) - Python scripts that automate these test procedures
- [../Homelab/HomeLab_Setup.md](../Homelab/HomeLab_Setup.md) - Homelab where test bench lives

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
