# 🐧 Linux Command Cheat Sheet & Reference _(Debian Based)_

**Reference index and audit status:** [Reviewed cheat sheets and references](../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md). For `find`, `grep`, `curl`, `rsync`, GnuPG and Docker quick commands, see the [CLI Field Cheat Sheet](./devhints-cli-field-reference.md).

**⚡ Jump to:** [Arch Linux Quick Reference:](#-arch-linux-quick-reference)

> [!IMPORTANT]
> **Reviewed October 31, 2026.** These commands depend on the distribution version, actual hardware, privileges and package availability; do not paste large installation blocks without checking their changes. Debian 12+/recent Ubuntu often implement [externally managed Python environments](https://pipx.pypa.io/latest/how-to/install-pipx.html): prefer system packages, `pipx` for applications or `python3 -m venv` for projects, not global `pip3 install`. See [Arch reference](./ArchLinux_CheatSheet.md), [network reference](./references.md), and [Wireshark capture and filter reference](./wireshark.md).

## 🎯 Purpose

General-purpose Linux command reference spanning package management (Arch/pacman and Debian/apt), diagnostics, wireless adapter setup, fresh-install tool bundles, and a full bare-metal-vs-WSL2 comparison for hardware hacking work. Distinct from [blackarch.md](blackarch.md) and/or [ArchLinux_CheatSheet.md](ArchLinux_CheatSheet.md) (BlackArch/Arch-specific first-boot sequences) in that this file is a general [Debian](https://distrowatch.com/search.php?ostype=Linux&category=All&origin=All&basedon=Debian&notbasedon=None&desktop=All&architecture=All&package=All&rolling=All&isosize=All&netinstall=All&language=All&defaultinit=All&status=Active#simpleresults) reference, not a single distro's post-install checklist.

This document serves as a quick reference for common system administration, networking, security auditing, and hardware hacking commands on Debian/Ubuntu-based systems. It covers both **bare-metal/VM Linux** and **WSL2 (Windows Subsystem for Linux)** environments, including the differences between them.

## 📋 When To Use

- Provisioning a new Linux VM, bare-metal box, or WSL2 distro for security/hardware work
- Deciding whether a given hardware-hacking task needs bare-metal Linux instead of WSL2 (Section 12.1's capability table)
- Quick command lookup for package management, wireless adapter setup, or the OSINT tool quick-reference (Section 15)

## 📑 Table Of Contents

- [Arch Linux Quick Reference:](#-arch-linux-quick-reference)
- [Debian/General Linux Reference Guide:](#️-debiangeneral-linux-reference-guide)
- [Function](#️-function)
- [Goal](#-goal)
- [See Also](#-see-also)

<a id="arch-linux-quick-reference"></a>
## ⚡ Arch Linux Quick Reference:

[Arch](https://archlinux.org/) Linux uses [`pacman`](https://wiki.archlinux.org/title/Pacman) for its official repositories; Manjaro also provides [`pamac`](https://github.com/manjaro/pamac), which can access the [Arch User Repository (AUR)](https://aur.archlinux.org/). The AUR is a community-maintained collection of build descriptions (`PKGBUILD`s), not an official repository or a guarantee that every Linux program is available. AUR helpers such as [yay](https://aur.archlinux.org/packages/yay) and [paru](https://github.com/Morganamilo/paru) automate package preparation, but they do not make build scripts trustworthy. Inspect the `PKGBUILD` and referenced files before building, and use official distribution packages when suitable.

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo pacman -Syu` | **System Update** | Synchronizes repositories and updates all installed packages. Always do this before testing. |
| `sudo pacman -S [pkg]` | **Install Package** | Basic command to install a software package from the official Manjaro repos. |
| `sudo pacman -Rns [pkg]` | **Remove Package Cleanly** | Removes the package, its configuration files, and any unneeded dependencies. |
| `pacman -Qdt` | **List Orphans** | Lists packages installed as dependencies that are no longer needed. |
| `sudo pacman -Sc` | **Clean Cache** | Clears out the local cache of downloaded package files. |
| `pamac build [pkg]` | **Install from AUR** | Builds and installs a community package from the Arch User Repository (e.g., proprietary benchmarks). |

<a id="debiangeneral-linux-reference-guide"></a>
## 🖥️ Debian/General Linux Reference Guide:

[Debian](https://www.debian.org/) Linux maintains massive, heavily vetted official [repositories](https://github.com/InfoSecWarrior/Linux-Essentials/blob/main/Package-Management/Understanding-Repositories.md). If a piece of software isn't in the official repos (short for repositories), check package availability and distribution support before adding any third-party repositories or PPAs [(Personal Package Archives)](https://documentation.ubuntu.com/launchpad/user/reference/packaging/ppas/ppa/). Debian Linux uses [`apt`](https://linuxize.com/post/how-to-use-apt-command/) for its package installation and management. For a graphical interface, users can also use the [Synaptic Package Manager](https://www.nongnu.org/synaptic/) to easily find and install applications on their system.

<a id="1-ssh-and-file-permissions"></a>
### 1. SSH & File Permissions

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `ssh-keygen -R 192.168.0.1` | **Remove SSH Key** | Removes the host key for the specified IP from your `known_hosts` file. Do this only after independently confirming the changed remote SSH host-key fingerprint. |
| `sudo chmod u+x my_script.sh` | **Allow Execution** | Adds the **e**xecute permission (`+x`) for the **u**ser (`u+`) who owns the file, making a script runnable. |
| `chmod 644 path/to/file` | **File Permissions** | Owner can read/write; Group/Others can only read (standard file permission). |
| `chmod 755 path/to/script-or-dir` | **Script/Directory Permissions** | Owner can read/write/execute; Group/Others can read/execute (standard directory/script permission). |

---

### 2. Package Management (`apt`) Repairs

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo apt --fix-broken install` | **Fix Broken Dependencies** | Attempts to correct a system where packages have unmet dependencies. |
| `sudo apt remove [package_name]` | **Remove Package** | Basic command to uninstall a specified package (requires a package name). |
| `sudo apt autoremove` | **Review removable dependencies** | Examine the proposed removals and confirm before proceeding; avoid automatic confirmation in a recovery scenario. |
| `sudo apt clean` | **Clean Package Cache** | Clears out the local repository of retrieved package files. |

---

<a id="3-diagnostics-and-system-info"></a>
### 3. Diagnostics & System Info

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `ls -la /usr/folder1/folder2/` | **Check Files/Folders** | **L**i**s**ts all (`-a`) files in the path with long format details (`-l`). |
| `lsblk` | **List Disks** | Lists all block devices (drives and partitions) on the system. |
| `lsusb` | **List USB Devices** | Lists USB devices connected to the system. |
| `lspci` | **List PCI Devices** | Lists PCI buses and devices. |
| `lshw` | **Hardware Info** | Lists detailed hardware configuration of the machine. |
| `dmesg \| tail -n 50` | **Kernel Messages** | Shows the last 50 kernel ring buffer messages (great for USB/hardware issues). |
| `free -h` | **Memory Usage** | Displays free, used, and total system memory and swap space in a **h**uman-readable format. |
| `sudo iftop` | **Network Traffic (General)** | Displays network bandwidth usage on an interface in real-time. |
| `sudo nethogs` | **Network Traffic (Per Process)** | Displays which process/program is using the most network bandwidth. |
| `ncdu` | **Disk Usage** | An interactive ncurses utility for visualizing disk space usage. |
| `htop` | **Process Viewer** | An interactive, improved version of the `top` command for monitoring processes and resources. |
| `btop` | **Modern Monitor** | A feature-rich, visually appealing resource monitor. |

---

<a id="4-storage-and-file-system-management"></a>
### 4. Storage & File System Management

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo mount -t exfat /dev/sdXN /mnt/your_mount_point` | **Mount ExFAT Drive** | Mounts an ExFAT-formatted drive to the specified mount point. Replace `sdXN` with actual device (e.g., `sdb1`). |
| `sudo umount /mnt/your_mount_point` | **Unmount Drive** | Safely unmounts the drive at the specified mount point. |
| `lsblk -f` | **Filesystem Info** | Lists block devices with filesystem type, label, and UUID. |
| `sudo blkid` | **Get Drive UUIDs** | Locates and prints block device attributes (used for `/etc/fstab` entries). |

---

<a id="5-network-configuration-and-scanning"></a>
### 5. Network Configuration & Scanning

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `ip a` | **View IP Addresses** | Displays address information for all network interfaces (modern replacement for `ifconfig`). |
| `ifconfig` | **Network Config (Legacy)** | Older command to display/configure network interfaces. |
| `iw dev` | **Wireless Info** | Shows detailed information about wireless devices. |
| `sudo iwconfig` | **Wireless Config** | Displays/sets basic wireless interface parameters. |
| `sudo ip link set wlan1 down` | **Disable Interface** | Brings down the specified wireless interface. |
| `sudo ip link set wlan1 name wlan1mon` | **Rename Interface only** | Changing an interface name does **not** enable monitor mode. Monitor mode requires a supported driver and explicit interface-type configuration. |
| `airmon-ng` | **Monitor Mode** | Puts a wireless card into monitor mode for security auditing. |
| `sudo arp-scan -l` | **ARP Scan** | Scans the local network segment using ARP packets to discover active hosts. |

**ARP Scan Usage Example:**
```bash
cd /tmp/
sudo arp-scan -l
```

> **Note:** Wireless monitor mode and packet injection require **bare-metal Linux** or a passed-through USB Wi-Fi adapter - they do **not** work natively in WSL (no kernel Wi-Fi stack access).

---

### 6. Wireless Adapter (Alfa/Realtek) Setup

This covers installing the `rtl88xxau` or `rtl8812au` driver, often needed for high-power Wi-Fi adapters.

**Option 1 (Kali only): Kali Repository (DKMS)** - not available in the Debian/Ubuntu repositories.
```bash
sudo apt install realtek-rtl88xxau-dkms
```

> [!NOTE]
> **Kernel 6.13 and newer already include drivers for RTL8812AU and RTL8821AU (`rtw88`).** Plug the adapter in and try it before you install anything. The aircrack-ng `rtl8812au` project is marked deprecated in favor of the in-kernel driver. Use the options here only on an older kernel, or if the built-in driver does not work for you.

**Option 2: Compile from Source (for `rtl8812au`)**
```bash
sudo apt install git dkms build-essential
git clone https://github.com/aircrack-ng/rtl8812au.git
cd rtl8812au
sudo make dkms_install
```

> **WSL Note:** DKMS drivers do not install into the WSL kernel. For Wi-Fi adapter work, use bare-metal Linux or boot from a Kali/Parrot live USB.

---

<a id="7-system-services-and-control"></a>
### 7. System Services & Control

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo systemctl reboot` | **Reboot System** | Requests an orderly reboot. Save work first; ignoring inhibitors should be a deliberate, separately justified action. |
| `sudo systemctl [command] [service]` | **Manage Services** | Standard format to control system services (e.g., start, stop, status, enable, disable). |
| `sudo systemctl disable hciuart.service` | **Disable Bluetooth Console** | Stops the service managing serial communications for the onboard Bluetooth chip (common on Raspberry Pi). |
| `sudo systemctl disable avahi-daemon.socket avahi-daemon.service` | **Disable Avahi** | Disables the Zeroconf/mDNS daemon used for local network discovery. |
| `sudo journalctl -u [service] -f` | **Follow Service Logs** | Tail the systemd journal for a specific service in real-time. |

---

### 8. Samba (Network File Sharing)

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `udisksctl mount -b /dev/sdXN` | **Mount USB (udisks2)** | Mounts a removable drive as the logged-in user via `udisks2`. The old `usbmount` package was removed from Debian and is not in current Debian/Kali repositories. |
| `sudo apt install -y samba samba-common-bin` | **Install Samba** | Installs the core components for Windows/Linux file sharing. |
| `sudo tail -f /var/log/samba/log.smbd` | **Monitor Samba Log** | Displays the log file and follows it (`-f`) for real-time troubleshooting. |
| `smbclient -L //hostname -U user` | **List Shares** | Lists available SMB shares on a remote host. |

---

### 9. Application Removal

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo apt remove -y triggerhappy dphys-swapfile plymouth` | **Remove Apps** | Uninstalls the specified packages. Often used to remove resource-intensive or unnecessary components: `triggerhappy` (hotkey daemon), `dphys-swapfile` (swap management), and `plymouth` (boot splash screen). |

---

<a id="10-system-stress-and-temperature-monitoring"></a>
### 10. System Stress & Temperature Monitoring

| Command | Purpose | Explanation |
| :--- | :--- | :--- |
| `sudo apt install stress-ng sysbench` | **Install Stress Tools** | Installs utilities to generate system load for testing stability. |
| `stress-ng --cpu 4 --timeout 300s` | **CPU Stress Test** | Puts a high load on 4 CPU cores for 300 seconds (5 minutes). |
| `watch -n 1 vcgencmd measure_temp` | **Monitor Temperature (Pi)** | Runs the temperature command every 1 second (`-n 1`) to monitor heat output in real-time (Raspberry Pi). |
| `sensors` | **Monitor Temperature (x86)** | Reads on-board temp sensors via `lm-sensors` (run `sudo sensors-detect` first). |

---

### 11. Fresh Install - Bare-Metal / VM / Container Linux

This section is for **standard Linux installs** - desktops, servers, VMs, LXC containers, Raspberry Pi, etc. - *not* WSL. For WSL, see Section 12.

#### 11.1 Base System Tools (One-Liner)

This script installs a comprehensive suite of development, network, and security tools.

`apt` installs nothing if one name is unknown. The list below is for Debian and Kali; on Ubuntu, replace `linux-cpupower` with `linux-tools-generic`.

```bash
sudo apt update && sudo apt upgrade -y && \
sudo apt install -y \
linux-cpupower screen tmux git git-lfs nano vim python3 python3-pip python3-venv \
python3-requests python3-yaml python3-tk python3-psutil pipx \
wget curl jq unzip zip rsync tree expect build-essential pkg-config cmake \
dnsutils net-tools arp-scan iftop iotop lm-sensors sysstat smartmontools \
nmap mtr traceroute whois iperf3 tcpdump ncat netcat-traditional ethtool \
aircrack-ng reaver hashcat hydra netdiscover wifite \
samba cifs-utils smbclient nfs-common sshfs rclone \
vnstat glances fail2ban logrotate \
ncdu htop btop lshw lsof parted \
psmisc moreutils figlet lolcat screenfetch \
avahi-daemon
```

**Alternative minimal install for screen/tmux:**
```bash
sudo apt-get install screen tmux
```

#### 11.2 Hardware Hacking & Programming Add-On (Bare-Metal)

This adds USB serial tools, microcontroller flashers, SDR utilities, reverse engineering tools, logic analyzers, and Bluetooth hardware support. Bare-metal Linux has full access to USB devices, kernel modules, and Wi-Fi monitor mode - none of the WSL workarounds in Section 12 are needed.

The list below is for Debian and Kali. On Ubuntu, replace `usbip` with `linux-tools-generic`.

```bash
sudo apt update && \
sudo apt install -y \
build-essential cmake ninja-build pkg-config autoconf automake libtool \
clang gdb \
ripgrep fd-find fzf bat eza zoxide direnv \
tio minicom picocom usbutils pciutils setserial socat usbip \
avrdude dfu-util stm32flash openocd flashrom \
hackrf libhackrf-dev rtl-sdr librtlsdr-dev \
gnuradio gr-osmosdr gqrx-sdr inspectrum multimon-ng \
libfftw3-dev \
binwalk radare2 squashfs-tools cpio cabextract \
qemu-user-static binfmt-support \
sigrok-cli pulseview wireshark tshark \
ubertooth bluez bluez-tools \
xxd p7zip-full \
gh pandoc imagemagick ffmpeg
```

**Add yourself to device groups (one-time, then log out and back in):**
```bash
# Creates the wireshark group: answer Yes to letting non-superusers capture packets
sudo dpkg-reconfigure wireshark-common

# Add only the groups that exist here (uucp is Arch's serial group; usermod adds nothing if one is missing)
for g in plugdev dialout wireshark tty uucp; do getent group "$g" >/dev/null && sudo usermod -aG "$g" "$USER"; done
```

#### 11.3 Python Tools Via pipx (Bare-Metal)

These tools are not in apt or are too out-of-date there. Install in user space:

```bash
pipx ensurepath
pipx install platformio
pipx install esptool
pipx install urh
pipx install meshtastic
pipx install rns
pipx install nomadnet
pipx install lxmf
pipx install unblob
pipx install rfcat
```

#### 11.4 Build-from-Source Tools (Bare-Metal)

**`kalibrate-hackrf`** - clock calibration for HackRF (not packaged):
```bash
mkdir -p ~/tools && cd ~/tools
git clone https://github.com/scateu/kalibrate-hackrf
cd kalibrate-hackrf && ./bootstrap && ./configure && make && sudo make install
```

**`arduino-cli`** - official installer:
```bash
# Consult https://arduino.github.io/arduino-cli/latest/installation/ and verify the installer/version before executing
```

**`Ghidra`** - NSA's current public release (12.2, checked 2026-11-24) requires a 64-bit JDK 25.
Follow [Adoptium's signed Linux package instructions](https://adoptium.net/installation/linux/) or another supported vendor, then verify `java -version` and `javac -version`. Download only the official `PUBLIC` archive from [NSA's release page](https://github.com/NationalSecurityAgency/ghidra/releases) and check its bundled `GettingStarted.md`.

---

### 12. Fresh Install - WSL2 (Windows Subsystem For Linux)

WSL2 has some critical differences from bare-metal Linux that affect hardware hacking workflows. This section covers the Windows-side prerequisites, WSL configuration changes, and the corrected install commands that account for what does and doesn't work under WSL.

#### 12.1 What's Different Under WSL

| Capability | Bare-Metal Linux | WSL2 |
| :--- | :--- | :--- |
| USB device access | Native | Requires `usbipd-win` passthrough |
| Wi-Fi monitor mode / injection | ✅ Works | ❌ Not supported |
| Bluetooth (built-in) | ✅ Works | ❌ Use Ubertooth via usbipd |
| `linux-cpupower` | ✅ Works | ❌ No CPU freq interface in WSL kernel |
| DKMS Wi-Fi drivers (rtl8812au) | ✅ Works | ❌ WSL kernel is custom |
| systemd | ✅ Default | ⚠️ Must enable in `/etc/wsl.conf` |
| GUI apps (PulseView, Gqrx) | ✅ Native | ✅ Via WSLg (Win11/recent Win10) |
| GPU passthrough (hashcat) | ✅ Native | ⚠️ Limited - use Windows-native hashcat |

#### 12.2 Windows-Side Prerequisites

**Install `usbipd-win` from an admin PowerShell:**
```powershell
winget install --interactive --exact dorssel.usbipd-win
```

Use [Microsoft's USB passthrough instructions](https://learn.microsoft.com/en-us/windows/wsl/connect-usb) for a supported WSL 2 setup. Device passthrough and Linux driver support are separate checks.

Keep a WSL 2 shell open. In PowerShell, replace the example bus ID with the ID from `usbipd list` for your device. Sharing with `bind` requires elevation. Attaching and detaching can run from a regular PowerShell session.

```powershell
usbipd list
$usbBusId = '4-4'  # Replace with the selected device's bus ID.
usbipd bind --busid $usbBusId
usbipd attach --wsl --busid $usbBusId
```

When finished, release the device with `usbipd detach --busid $usbBusId`.

#### 12.3 Enable systemd In WSL

systemd is required for `udev` rules to fire properly - without it, HackRF, Ubertooth, RTL-SDR, and most USB tools demand `sudo` for everything.

```bash
sudo tee /etc/wsl.conf > /dev/null <<'EOF'
[boot]
systemd=true

[interop]
appendWindowsPath=true
EOF
```

Then from PowerShell: `wsl --shutdown`, and reopen your WSL terminal.

#### 12.4 Base System Tools For WSL (One-Liner)

This is the bare-metal one-liner from Section 11.1, **adjusted for WSL**:
- `linux-cpupower` removed (no kernel support)
- `wifite` removed (no Wi-Fi monitor mode)

```bash
sudo apt update && sudo apt upgrade -y && \
sudo apt install -y \
screen tmux git git-lfs nano vim python3 python3-pip python3-venv \
python3-requests python3-yaml python3-tk python3-psutil pipx \
wget curl jq unzip zip rsync tree expect build-essential pkg-config cmake \
dnsutils net-tools arp-scan iftop iotop sysstat smartmontools \
nmap mtr traceroute whois iperf3 tcpdump ncat netcat-traditional ethtool \
aircrack-ng reaver hashcat hydra netdiscover \
samba cifs-utils smbclient nfs-common sshfs rclone \
vnstat glances fail2ban logrotate \
ncdu htop btop lshw lsof parted \
psmisc moreutils figlet lolcat screenfetch
```

> **Note:** `aircrack-ng` and `hashcat` install fine and are useful for working with capture files (`.pcap`, `.pcapng`, `.hc22000`) - they just can't capture live traffic without a passed-through Wi-Fi adapter.

#### 12.5 Hardware Hacking & Programming Add-On (WSL)

This is the bare-metal hardware add-on from Section 11.2, **adjusted for WSL**:
- `usbip` replaced with `linux-tools-generic` (the userspace client ships there on **Ubuntu**; on Debian/Kali WSL keep the `usbip` package instead - `linux-tools-generic` does not exist there)
- `rfcat` and `kalibrate-hackrf` moved to pipx/source builds: `rfcat` has an apt package only in Kali's own repository (`rfcat` 1:3.0.0-0kali1, checked with `apt-cache policy rfcat` on 2026-11-28), not in Debian or Ubuntu; `kalibrate-hackrf` has no apt package on Kali, Debian or Ubuntu

```bash
sudo apt update && \
sudo apt install -y \
build-essential cmake ninja-build pkg-config autoconf automake libtool \
clang gdb \
ripgrep fd-find fzf bat eza zoxide direnv \
tio minicom picocom usbutils pciutils setserial socat \
avrdude dfu-util stm32flash openocd flashrom \
hackrf libhackrf-dev rtl-sdr librtlsdr-dev \
gnuradio gr-osmosdr gqrx-sdr inspectrum multimon-ng \
libfftw3-dev \
binwalk radare2 squashfs-tools cpio cabextract \
qemu-user-static binfmt-support \
sigrok-cli pulseview wireshark tshark \
ubertooth bluez bluez-tools \
xxd p7zip-full \
gh pandoc imagemagick ffmpeg \
linux-tools-generic hwdata
```

**Add yourself to device groups:**
```bash
# Creates the wireshark group: answer Yes to letting non-superusers capture packets
sudo dpkg-reconfigure wireshark-common

# Add only the groups that exist here (uucp is Arch's serial group; usermod adds nothing if one is missing)
for g in plugdev dialout wireshark tty uucp; do getent group "$g" >/dev/null && sudo usermod -aG "$g" "$USER"; done
```

#### 12.6 Register The WSL `usbip` Client

The `usbip` binary lives in a kernel-version-specific path. Register it as an alternative:

```bash
sudo update-alternatives --install /usr/local/bin/usbip usbip \
  $(ls /usr/lib/linux-tools/*/usbip | tail -n1) 20
```

> Most of the time you won't need this - `usbipd attach --wsl` from the Windows side handles the Linux end automatically. Only needed if attaching to a remote `usbipd` host manually.

#### 12.7 Python Tools Via pipx (WSL)

Same as bare-metal - these are user-space and work identically:

```bash
pipx ensurepath
pipx install platformio
pipx install esptool
pipx install urh
pipx install meshtastic
pipx install rns
pipx install nomadnet
pipx install lxmf
pipx install unblob
pipx install rfcat
```

#### 12.8 Build-from-Source For WSL

**`kalibrate-hackrf`** (not packaged):
```bash
mkdir -p ~/tools && cd ~/tools
git clone https://github.com/scateu/kalibrate-hackrf
cd kalibrate-hackrf && ./bootstrap && ./configure && make && sudo make install
```

`arduino-cli` and `Ghidra` install identically to the bare-metal instructions in Section 11.4.

---

### 13. Hardware Hacking Toolkit Reference

Quick descriptions of what each tool does, organized by category.

#### 13.1 Serial / USB Console

| Tool | Purpose |
| :--- | :--- |
| `tio` | Modern serial terminal - autoconnect, logging, hex mode, dead simple. **Recommended default.** |
| `minicom` | Classic serial terminal, menu-driven config. |
| `picocom` | Lightweight terminal, scriptable. |
| `screen` | Doubles as a serial terminal: `screen /dev/ttyUSB0 115200`. |
| `socat` | Tunnel serial over network, create virtual serial pairs, bridge protocols. |
| `usbutils` | Provides `lsusb` for enumerating USB devices. |
| `setserial` | Configure serial port parameters (latency, baud rate aliases). |

#### 13.2 Microcontroller Flashing & Debugging

| Tool | Purpose |
| :--- | :--- |
| `platformio` | All-in-one toolchain: ESP32, ESP8266, AVR, STM32, RP2040, nRF, etc. Integrates with VSCode. |
| `arduino-cli` | Official Arduino CLI - sketches, libraries, board management. |
| `esptool` | ESP32 / ESP8266 flashing, fuse reading, security operations. esptool v5+ installs the command as `esptool`; `esptool.py` is a deprecated alias. |
| `avrdude` | AVR / ATmega / ATtiny flashing with USBasp, AVRISP, Arduino-as-ISP. |
| `dfu-util` | USB DFU mode flashing (STM32, many bootloaders). |
| `stm32flash` | STM32 UART/I2C bootloader flashing. |
| `openocd` | JTAG / SWD debugging - works with ST-Link, J-Link, CMSIS-DAP, FT2232. |
| `flashrom` | SPI flash chip read/write - BIOS dumps, router firmware extraction (CH341A, Bus Pirate, FT2232). |
| `picotool` | RP2040 (Pico) inspection and flashing utility. |

#### 13.3 SDR / RF

| Tool | Purpose |
| :--- | :--- |
| `hackrf` | HackRF One control - `hackrf_info`, `hackrf_transfer`, `hackrf_sweep`. |
| `rtl-sdr` | RTL2832U-based dongles - `rtl_sdr`, `rtl_fm`, `rtl_tcp`, `rtl_test`, `rtl_power`. (`rtl_433` is a separate package: `sudo apt install rtl-433`.) |
| `gnuradio` | Visual signal processing flowgraphs (GNU Radio Companion). |
| `gr-osmosdr` | GNU Radio source/sink for HackRF, RTL-SDR, BladeRF, etc. |
| `gqrx-sdr` | GUI spectrum analyzer / receiver. Needs WSLg under WSL. |
| `inspectrum` | Burst analysis and demodulation visualization. |
| `urh` | Universal Radio Hacker - sub-GHz protocol reverse engineering, OOK/FSK decoding. |
| `rfcat` | Yard Stick One / IM-Me control library. |
| `multimon-ng` | Decode POCSAG, FLEX, AFSK, DTMF, AX.25 from audio streams. |
| `kalibrate-hackrf` | GSM-based clock calibration for HackRF. |

#### 13.4 Reverse Engineering & Firmware

| Tool | Purpose |
| :--- | :--- |
| `binwalk` | Firmware signature scanning and extraction. |
| `unblob` | Modern firmware unpacker - generally faster and more accurate than binwalk. |
| `radare2` | Reverse engineering framework - disassembly, debugging, patching. |
| `cutter` | GUI for radare2/rizin (needs WSLg under WSL). |
| `Ghidra` | NSA's reverse engineering suite. Current public release 12.2 needs a 64-bit JDK 25; confirm requirements in the bundled guide. |
| `qemu-user-static` | Run foreign-architecture binaries directly (MIPS/ARM router firmware on x86). |
| `squashfs-tools` | Mount and extract SquashFS filesystems (common in router firmware). |
| `cpio` / `cabextract` | Extract initramfs and Microsoft cabinet archives. |

#### 13.5 Logic Analysis & Protocol Decoding

| Tool | Purpose |
| :--- | :--- |
| `sigrok-cli` | CLI for logic analyzers - Saleae clones, FX2, DSLogic, etc. |
| `pulseview` | GUI sigrok front-end with protocol decoders (I²C, SPI, UART, 1-Wire, CAN, etc.). |
| `wireshark` / `tshark` | Network packet analysis. Also reads Ubertooth and SDR captures. |
| `tcpdump` | CLI packet capture. |

#### 13.6 Bluetooth / RF Sniffing

| Tool | Purpose |
| :--- | :--- |
| `ubertooth` | Ubertooth One BT classic / BLE sniffing (`ubertooth-rx`, `ubertooth-btle`). |
| `bluez` / `bluez-tools` | Linux Bluetooth stack - `bluetoothctl`, `btmgmt`. Legacy `hcitool`/`hciconfig` are deprecated upstream; current Debian/Kali `bluez` (5.88) no longer ships `gatttool`. |

#### 13.7 Mesh Networking (LoRa / Reticulum)

| Tool | Purpose |
| :--- | :--- |
| `rns` | Reticulum Network Stack - `rnsd`, `rnsh`, `rnstatus`, `rnodeconf`. |
| `nomadnet` | Reticulum chat / pages / files application. |
| `lxmf` | Lightweight Extensible Messaging Format library. |
| `meshtastic` | Meshtastic CLI - flash, configure, message LoRa nodes. |

#### 13.8 Quality-of-Life Shell Tools

| Tool | Purpose |
| :--- | :--- |
| `ripgrep` (`rg`) | Fast recursive grep. |
| `fd-find` (`fd`) | Fast user-friendly `find` replacement. |
| `fzf` | Fuzzy finder - fuzzy history search, file picker, command palette. |
| `bat` | `cat` with syntax highlighting and git integration. Binary is `batcat` on Debian/Ubuntu (including 24.04; add `alias bat=batcat` or symlink it); it is `bat` on Arch/Manjaro. |
| `eza` | Modern `ls` replacement (Ubuntu 23.10+, Arch/Manjaro; requires a PPA on Ubuntu 22.04). |
| `zoxide` | Smarter `cd` that learns from your habits. |
| `direnv` | Per-directory environment variables. |
| `gh` | GitHub CLI - issues, PRs, repo management. |
| `pandoc` | Convert between markup formats (Markdown ↔ DOCX ↔ PDF ↔ HTML). |

---

### 14. WSL-Specific Daily Workflow Cheats

| Task | Command |
| :--- | :--- |
| Shutdown WSL completely | `wsl --shutdown` (from PowerShell) |
| List running distros | `wsl -l -v` (from PowerShell) |
| Open Windows Explorer at current path | `explorer.exe .` |
| Open VSCode at current path | `code .` |
| Copy to Windows clipboard | `cat file.txt \| clip.exe` |
| Paste from Windows clipboard | `powershell.exe Get-Clipboard` |
| Access Windows files | `/mnt/c/Users/<user>/...` |
| List USB devices ready to attach | `usbipd list` (from PowerShell) |
| Attach USB to WSL | `usbipd attach --wsl --busid X-Y` (from PowerShell admin) |

---

### 15. OSINT (Open Source Intelligence)

Quick-reference for Linux-based OSINT tooling. For full methodology, workflows, and tool documentation see [`OSINT/OSINT_GUIDE.md`](../OSINT/OSINT_GUIDE.md) and [`OSINT/OSINT_CHEATSHEET.md`](../OSINT/OSINT_CHEATSHEET.md).

 > **OPSEC:** Choose network routing and account use based on scope, target sensitivity, service rules, and threat model. A VPN or Tor is not universally appropriate; do not use alternate routing or identities to bypass access controls or service restrictions. Isolate research data where practical.

---

#### 15.1 Phase 1 - Identity & Social Hunting

*Start when you have a username, real name, or email address.*

| Tool             | Command                                  | Purpose                                            |
| ---------------- | ---------------------------------------- | -------------------------------------------------- |
| `sherlock`       | `sherlock <username>`                    | Username search across 400+ social platforms.      |
| `maigret`        | `maigret <username>`                     | Advanced username enum with extra data extraction. |
| `holehe`         | `holehe <email>`                         | Checks which services an email is registered on.   |
| `h8mail`         | `h8mail -t <email>`                      | Breach hunting - finds passwords linked to email.  |
| `theHarvester`   | `theHarvester -d <domain> -b crtsh,duckduckgo` | Collects emails, names, subdomains from public sources (`google` is no longer a valid source; run `theHarvester -h` for the current list). |

---

#### 15.2 Phase 2 - Infrastructure & Domain Recon

*Start when you have a domain, IP, or URL.*

| Tool          | Command                            | Purpose                                                   |
| ------------- | ---------------------------------- | --------------------------------------------------------- |
| `amass`       | `amass enum -d <domain>`           | DNS enumeration and subdomain mapping. Passive is the default in Amass v5. |
| `amass`       | `amass enum -active -d <domain>`   | Adds zone-transfer attempts and certificate name grabs (active; in-scope targets only). `-passive` is deprecated in v5. |
| `subfinder`   | `subfinder -d <domain>`            | Fast subdomain discovery from passive sources.            |
| `photon`      | `python photon.py -u <url> -l 3`   | Crawls for endpoints, keys, emails, JS files.             |
| `whatweb`     | `whatweb <target>`                 | Fingerprint web technologies and CMS.                     |
| `whois`       | `whois <domain>`                   | Registrar, owner, nameserver lookup.                      |
| `dig`         | `dig <domain> A`                   | Query one DNS type. Repeat with `AAAA`, `MX`, `NS`, `TXT`, or `SOA` as needed; `ANY` is not a reliable way to retrieve every record. |
| `shodan`      | `shodan host <IP>`                 | Open ports and running services on a target IP.           |

**Google Dorking Quick Reference:**
```bash
site:example.test filetype:pdf
site:example.test inurl:admin
site:example.test intitle:"index of"
"@example.test" site:pastebin.com
site:*.example.test -www
```

---

#### 15.3 Phase 3 - Communication Intelligence

*Start when you have a phone number.*

| Tool            | Command                           | Purpose                                      |
| --------------- | --------------------------------- | -------------------------------------------- |
| `phoneinfoga`   | `phoneinfoga scan -n +1XXXXXXXXXX` | Carrier lookup, number validation, OSINT.    |

---

#### 15.4 Phase 4 - Analysis & Automation

*Automate collection and visualize relationships.*

| Tool         | Command / Usage                  | Purpose                                                    |
| ------------ | -------------------------------- | ---------------------------------------------------------- |
| `spiderfoot` | `spiderfoot -s <target>`         | Runs 100+ automated modules against a single target.       |
| `recon-ng`   | `recon-ng` (interactive)         | Framework with workspace management and module marketplace. |
| Maltego      | GUI - drag-and-drop              | Visual link analysis and entity relationship mapping.      |

**Recon-ng Quick Start:**
```text
recon-ng
[recon-ng][default] > workspaces create <case_name>
[recon-ng][case_name]  (review selected modules before adding them)
[recon-ng][case_name] > modules search
```

---

#### 15.5 File & Metadata Analysis

| Command                                              | Purpose                                         |
| ---------------------------------------------------- | ----------------------------------------------- |
| `exiftool image.jpg`                                 | Extract EXIF metadata (GPS, timestamps, device). |
| `exiftool -gpslatitude -gpslongitude image.jpg`      | Pull GPS coords only.                           |
| `metagoofil -d <domain> -t pdf,doc -l 100 -o output` | Harvest metadata from public documents.         |
| `grep -r "regex" ./raw_data/`                        | Search collected data for patterns.             |
| `strings file.bin \| grep -i "http"`                 | Pull URLs/strings from binary files.            |

---

#### 15.6 OSINT Tool Installation (Quick Setup)

**Python CLI installs:**

Use `pipx` only for packages that publish supported command-line entry points, or create a virtual environment for project-specific dependencies. Debian/Ubuntu may mark the system Python as externally managed; do not use system-wide `pip3 install`.

To install uv, follow the [official instructions](https://docs.astral.sh/uv/getting-started/installation/) and review any installer before execution.

**pipx installs:**
```bash
pipx install sherlock-project
pipx install maigret
pipx install h8mail && pipx install holehe
```

**Git-based installs:**
```bash
mkdir -p ~/osint-tools && cd ~/osint-tools

git clone https://github.com/laramies/theHarvester
cd theHarvester
# Current upstream is a uv project (no requirements.txt); uv fetches the pinned Python
uv sync
uv run theHarvester -h
cd ..

git clone https://github.com/smicallef/spiderfoot
cd spiderfoot
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cd ..

git clone https://github.com/s0md3v/Photon
cd Photon
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cd ..
```

**Go-based installs:**
```bash
go install -v github.com/owasp-amass/amass/v5/cmd/amass@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

---

#### 15.7 OSINT Reference - Key Web Services

| Service                  | URL                          | Use Case                                  |
| ------------------------ | ---------------------------- | ----------------------------------------- |
| Shodan                   | https://shodan.io            | Internet-connected device search          |
| Censys                   | https://censys.com            | Internet-wide scanning and certificate data|
| Have I Been Pwned        | https://haveibeenpwned.com   | Email breach notification                 |
| Hunter.io                | https://hunter.io            | Email finder and domain email patterns    |
| GreyNoise                | https://greynoise.io         | Background noise / IP reputation          |
| OSINT Framework          | https://osintframework.com   | Tool directory organized by target type   |
| Wayback Machine          | https://archive.org          | Historical snapshots of web pages         |
| Archive.today            | https://archive.is           | On-demand page archiving                  |
| IntelX                   | https://intelx.io            | Breach data and dark web search           |
| VirusTotal               | https://virustotal.com       | IOC enrichment - IPs, domains, hashes     |

---

#### 15.8 OSINT OPSEC Checklist

![Scope-based OSINT operational security decision flow](../assets/diagrams/osint-opsec-scope-decision.svg)

```text
✅ Choose routing and account use from approved scope, service rules, and threat model
✅ Use an isolated research environment where appropriate
✅ Use only accounts and contact details authorized for the investigation; do not impersonate or evade platform controls
✅ Preserve local evidence with timestamps and provenance
✅ Submit material to public archives only when scope permits and public disclosure is appropriate
✅ Log all commands, queries, and sources
✅ Cross-reference findings from at least two independent sources
✅ Respect ToS - unauthorized scraping can have legal consequences
```

---

<a id="security-and-ethical-considerations-️"></a>
### Security & Ethical Considerations ⚠️

**IMPORTANT**: Use these tools within applicable authority and scope. Before active testing, confirm target ownership/authorization, permitted methods, data handling, and stop conditions; document the scope where law, policy, contract, or engagement requirements call for it.
- Only test networks you own or have explicit authorization to test
- Follow responsible disclosure practices
- Comply with local laws and regulations
- Use for educational purposes in controlled environments

**Legal Use Cases:**
- Penetration testing with client authorization
- Security research in isolated lab environments
- Testing your own network security
- Educational purposes with proper supervision
- CTF (Capture The Flag) competitions

---

### Related Files
- [README.md](README.md) - Documentation section index: all guides and cheat sheets in this directory
- [python.md](python.md) - Python scripting for security: socket programming, Scapy, ctypes/WinAPI automation
- [wireshark.md](wireshark.md) - Wireshark filter reference for the network traffic you'll be capturing on Linux
- [../HardwareHacking/Chapter2.md](../HardwareHacking/Chapter2.md) - Hardware interface fundamentals (UART, SPI, I2C, JTAG) accessed via Linux serial tools
- [../Scripts/pnwc_install_tools.sh](../Scripts/pnwc_install_tools.sh) - Automated installer for cybersecurity tools on Kali/Debian and Arch/Manjaro

*Last Updated: 06-08-2026*

## ⚙️ Function

Fifteen numbered sections moving from basic sysadmin commands through package repair, storage, networking/wireless, fresh-install one-liners, and a dedicated WSL2 section (12) that flags exactly what does and doesn't work under WSL (monitor mode, DKMS drivers, GPU passthrough) versus bare-metal Linux. Section 13 doubles as a tool-purpose glossary for everything installed in Section 11's one-liners. Section 15 is a condensed OSINT tool quick-reference - for full methodology see [OSINT/OSINT_GUIDE.md](../OSINT/OSINT_GUIDE.md) and [OSINT/OSINT_CHEATSHEET.md](../OSINT/OSINT_CHEATSHEET.md).

## 🏆 Goal

Get a fresh Debian/Ubuntu, Arch, or WSL2 environment fully provisioned for security/hardware-hacking work in one pass, and know in advance which hardware-hacking capabilities (monitor mode, DKMS, live USB device access) will or won't work under WSL2 before wasting time troubleshooting.

## 📎 See Also

- [CLI Field Cheat Sheet: Devhints-Informed Quick Reference](devhints-cli-field-reference.md)
- [Arch Linux Command Cheat Sheet & Reference](ArchLinux_CheatSheet.md)
- [Security & Networking Reference Guide](references.md)
- [Wireshark Advanced Capture & Protocol Reference](wireshark.md)
- [BlackArch Linux Reference](blackarch.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
