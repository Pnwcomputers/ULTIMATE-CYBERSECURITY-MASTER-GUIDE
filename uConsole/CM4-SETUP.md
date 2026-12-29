# 📦 uConsole Setup Guide: CM4 Configuration

**⚡ Jump to:** [aiov2_ctl: Full Command Reference](#️-aiov2_ctl-full-command-reference) · [Troubleshooting](#-troubleshooting)

> [!CAUTION]
> **CM4 setup safety review — October 31, 2026.** The original CM4 instructions mixed Kali Rolling into Debian Trixie, forced package overwrites, deleted Python's `EXTERNALLY-MANAGED` marker and launched unchecked online installers. Those steps are **retired**, not recommended. The [CM4 v2.0 setup script](./scripts/uconsole-cm4-setup.sh) now performs **read-only checks by default**; optional installation requires explicit flags and a private configuration snapshot. Make a separate full SD/eMMC/NVMe image backup first. See the [uConsole safety review](./CM4-SAFETY-REVIEW.md), [CM5 guide](./CM5-SETUP.md) and [root uConsole index](./README.md).

## 🎯 Purpose

Step-by-step build instructions for the CM4 variant of the uConsole + AIO v2 platform specifically - GPIO pin numbers, `config.txt` overlays, package names, and known failure modes here are CM4-specific and will not match the CM5. Use this file (not [CM5-SETUP.md](./CM5-SETUP.md)) when your board is a Raspberry Pi Compute Module 4.

## ⚙️ Function

Organized as 14 staged sections (flash OS → preserve image → review updates → distro-native tools → `aiov2_ctl` install → AIO v2 board package → GPS/LoRa/RTC/SDR configuration → GPIO power control → WiFi/LAN pentesting setup → NVMe battery board), followed by reference tables (hardware pinout, `aiov2_ctl` command reference), a Troubleshooting section with 10+ named failure modes and fixes, and a Resources/Links section. Differs from [CM5-SETUP.md](./CM5-SETUP.md) in package names, device-tree overlays, and the CM4-only NVMe/battery board step; differs from [README.md](./README.md), which is the folder-level index and hardware overview rather than a build walkthrough. The [CM4 v2.0 script](./scripts/uconsole-cm4-setup.sh) implements only read-only preflight and opt-in package steps; manual hardware and boot tasks remain documented here (see [scripts/README.md](./scripts/README.md)).

## 🏆 Goal

A working CM4-based uConsole with the AIO v2 board fully configured - RTL-SDR, LoRa/Meshtastic, GPS, and RTC all functioning, GPIO power control operational, and WiFi/LAN pentesting tooling installed - without bricking the board or fighting the dependency issues this guide's troubleshooting section already documents.

## 📋 When To Use

When building or repairing a CM4-based uConsole from scratch, or when a specific step (e.g., Meshtastic not starting, GPS not getting a fix, `aiov2_ctl` failing) needs a manual fix outside of running the automation script.

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Rex's Kali Or Trixie + HackerGadgets AIO v2 Board + HackerGadgets Battery & NVMe Board*](#️-rexs-kali-or-trixie--hackergadgets-aio-v2-board--hackergadgets-battery--nvme-board)
- [Hardware Overview](#-hardware-overview)
- [Choosing Your OS: Kali vs Trixie](#-choosing-your-os-kali-vs-trixie)
- [Step 1: Flash The OS](#-step-1-flash-the-os)
- [Step 2: First Boot — Preserve & Audit The Working Image](#-step-2-first-boot--preserve--audit-the-working-image)
- [Step 3: System Update & Initial Configuration](#️-step-3-system-update--initial-configuration)
- [Step 4: Security Tools For Your Distribution](#️-step-4-security-tools-for-your-distribution)
- [Step 5: Install aiov2_ctl (GPIO Control Tool)](#️-step-5-install-aiov2_ctl-gpio-control-tool)
- [Step 6: Install The AIO v2 Board Package (Optional, Hardware Fitted)](#-step-6-install-the-aio-v2-board-package-optional-hardware-fitted)
- [Step 7: Configure GPS (CM4)](#️-step-7-configure-gps-cm4)
- [Step 8: Configure LoRa / Meshtastic](#️-step-8-configure-lora--meshtastic)
- [Step 9: Configure RTC](#️-step-9-configure-rtc)
- [Step 10: Configure SDR](#️-step-10-configure-sdr)
- [Step 11: GPIO Power Control](#️-step-11-gpio-power-control)
- [Step 12: WiFi Pentesting Setup](#-step-12-wifi-pentesting-setup)
- [Step 13: LAN Pentesting Via RJ45](#-step-13-lan-pentesting-via-rj45)
- [Step 14: NVMe Battery Board Setup](#-step-14-nvme-battery-board-setup)
- [CM4-Specific Notes & Limitations](#️-cm4-specific-notes--limitations)
- [AIO v2 Board: Hardware Reference](#-aio-v2-board-hardware-reference)
- [aiov2_ctl: Full Command Reference](#️-aiov2_ctl-full-command-reference)
- [Meshtastic Web Interface](#-meshtastic-web-interface)
- [Boot Automation](#-boot-automation)
- [Troubleshooting](#-troubleshooting)
- [Resources & Links](#-resources--links)
- [See Also](#-see-also)

<a id="rexs-kali-or-trixie--hackergadgets-aio-v2-board--hackergadgets-battery--nvme-board"></a>
## 🗄️ *Rex's Kali Or Trixie + HackerGadgets AIO v2 Board + HackerGadgets Battery & NVMe Board*

A complete setup guide for building a field-deployable hacking and SIGINT platform using the ClockworkPi uConsole with a Raspberry Pi CM4, Rex's community images (Kali Linux or Debian Trixie), and the HackerGadgets AIO v2 extension board.

> **Want a safe preflight?** The [CM4 v2.0 script](./scripts/uconsole-cm4-setup.sh) now only **audits by default** and optionally installs *reviewed* packages when explicitly selected. It **does not** automate all 14 hardware steps, modify boot configuration, or reboot. Review its [usage and limits](./scripts/README.md).
> ```bash
> Download or clone the **current reviewed repository branch**, inspect the script, then start without sudo:
> `bash uConsole/scripts/uconsole-cm4-setup.sh --help`
> `bash uConsole/scripts/uconsole-cm4-setup.sh --status`
> ```
> See [`scripts/README.md`](./scripts/README.md) for flags and options.

> **Revision note (CM4 v2.0):** Previous v1.2 setup behavior was retired after review. The recommended sequence is **capture baseline → full backup → read-only preflight → simulate any optional changes → perform only approved installation steps → test and document**. A firmware/kernel/desktop update is deliberately not automated.

<a id="hardware-overview"></a>
## 🔌 Hardware Overview

This guide assumes the following hardware stack:

| Component | Detail |
|---|---|
| **Handheld** | ClockworkPi uConsole |
| **Compute Module** | Raspberry Pi CM4 (with HackerGadgets CM4 adapter board) |
| **Extension Board** | HackerGadgets AIO v2 (RTL-SDR / LoRa / GPS / RTC / USB Hub) |
| **OS** | Rex's Kali Linux or Rex's Debian Trixie (current threads ship 7.1.y kernels; record `uname -r`) |
| **WiFi Adapter** | External monitor-mode capable adapter (CM4 onboard WiFi does NOT support monitor mode with the stock driver; Kali's Nexmon packages are untested on the uConsole CM4) |

### What The AIO v2 Provides

| Feature | Chip / Spec |
|---|---|
| **RTL-SDR** | R828D + TCXO, 100 kHz–1.74 GHz, 5V bias tee for active antennas/LNAs |
| **LoRa** | SX1262, 860–960 MHz, 22 dBm max output, TCXO, Meshtastic-ready |
| **GPS** | Multi-mode (GPS/BDS/GNSS), active and passive antenna support |
| **RTC** | PCF85063A + CR1220 battery backup |
| **USB Hub** | External USB-C port + internal USB-C + pin header |
| **RJ45 Ethernet** | Gigabit (requires HackerGadgets adapter board from Upgrade Kit) |

> **Critical Assembly Note:** When installing the AIO v2 board, ensure the ribbon cable is oriented correctly as shown in the HackerGadgets documentation. **Never plug in the charger if the ribbon cable is installed the wrong way** - incorrect installation will damage the uConsole mainboard.

### AIO v2 GPIO Map (Verified Against HackerGadgets Official Docs)

These are the **AIO v2** control GPIOs. (AIO v1 used different pins for LoRa and Internal USB - make sure you're working with v2 hardware.)

| Peripheral | GPIO | Notes |
|---|---|---|
| **GPS** | 27 | Pull HIGH to enable |
| **LoRa** | 16 | Pull HIGH to enable |
| **SDR** (RTL-SDR) | 7 | Pull HIGH to enable. On CM5, this defaults HIGH at boot. On CM4, it defaults OFF. |
| **Internal USB** (USB-C + pin header) | 23 | Pull HIGH to enable |
| **GPS PPS** (output) | 6 | Optional, for microsecond-accurate NTP timing |

<a id="choosing-your-os-kali-vs-trixie"></a>
## 🔀 Choosing Your OS: Kali vs Trixie

Rex maintains community images for the uConsole that include a custom kernel (current Kali and Trixie threads use the rpi-7.1.y branch) with all necessary hardware patches for the uConsole display, keyboard, and trackball. His images also include a custom APT repository required for the `hackergadgets-uconsole-aio-board` package - that package is not available on stock ClockworkPi or upstream Kali images.

Rex's images include several conveniences that this guide relies on:
- Auto-expanding root filesystem on first boot (no `raspi-config` needed)
- `linux-headers` shipped with the kernel (no separate DKMS headers install)
- A dedicated "drivers" block at the bottom of `/boot/firmware/config.txt` with instructions for enabling overlays

### Path A: Rex's Kali Image (Pentesting Out Of The Box)

The full Kali toolchain comes pre-installed: aircrack-ng, bettercap, responder, impacket, crackmapexec, nmap, Wireshark, Metasploit, Burp, etc.
**Pros:** Everything pre-installed, familiar to pentesters.
**Cons:** Rolling updates can affect the uConsole-specific desktop/kernel stack. Back up the known-good image and follow the image maintainer's guidance; the safe setup script never changes the desktop or updates core packages.

### Path B: Rex's Trixie Image + Kali Tools (Recommended)

Debian 13 (Trixie) base with packages from **the image's compatible Debian/Raspberry Pi repositories only**. Install compatible security tools from those repositories, trusted virtual environments or isolated native Kali systems.
**Pros:** Newest packages, cleaner base, better trackball behavior, fewer initramfs/package conflicts.
**Cons:** Some Kali-specific tools/metapackages are unavailable natively. Do **not** add Kali Rolling repositories to Debian; APT pinning cannot guarantee cross-distribution ABI compatibility.

### Other Rex Images

| Image | Best For |
|---|---|
| **Bookworm 6.12.y** | Maximum stability, daily driver, most community-tested |
| **DragonOS** | Dedicated SDR/RF analysis (now based on Debian Trixie) |

> **Tip:** Consider keeping Rex's DragonOS on a second SD card for dedicated SDR/RF analysis sessions. It ships with GNU Radio, SDR++, and a broader RF toolkit than the AIO board package alone.

<a id="step-1-flash-the-os"></a>
## 💾 Step 1: Flash The OS

### Download Your Image
**Kali:**
- **Thread:** [Kali 7.1.y for the uConsole and DevTerm](https://forum.clockworkpi.com/t/kali-7-1-y-for-the-uconsole-and-devterm/14463)
- Look for the MEGA or Google Drive link in the first post
- Use the image labeled with kernel **6.12.67** or later (required for the new uConsole screens)
- Default credentials: `kali` / `kali`

**Trixie:**
- **Thread:** [Trixie 7.1.y for the uConsole and DevTerm](https://forum.clockworkpi.com/t/trixie-7-1-y-for-the-uconsole-and-devterm/19457)
- MEGA / Google Drive link in the first post
- Same kernel requirement (6.12.67+)
- Default credentials: `pi` / `clockworkpi`

### Flash The Image

Rex's specific guidance from the forum threads: **use Raspberry Pi Imager directly on the compressed `.xz` file, and do not apply any custom settings.** Custom settings (hostname, WiFi, SSH) from Pi Imager will cause Rex's images to fail to boot.
1. Install [Raspberry Pi Imager](https://github.com/raspberrypi/rpi-imager#raspberry-pi-imager) on your host machine.
2. In Pi Imager:
   - **Operating System:** "Use Custom" → select the downloaded `.xz` file directly (do **not** decompress first)
   - **Storage:** your microSD card (16 GB minimum, 32+ GB recommended)
   - Click **Write**. When prompted about custom settings, choose **No** / **Skip**.
3. Insert the microSD card into the uConsole and boot.

> [!CAUTION]
> Pi Imager is preferred. Writing to the wrong device irreversibly destroys its data. Before running `dd`, verify the image source and checksum where published, inspect the target with `lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS`, confirm its model/capacity and whole-device path, unmount its partitions, and confirm it is not the host system disk. Replace `/dev/sdX` only after identifying the exact card. Stop if the identity is uncertain.
>
> ```bash
> xz -d <image>.xz
> sudo dd if=<image>.img of=/dev/sdX bs=4M status=progress conv=fsync
> sync
> ```

### First Boot

Power on. Rex's images auto-expand the root filesystem on first boot and then reboot once — let that complete. Keep the device offline during first setup. After the second boot:
- Verify the downloaded image's provenance and checksum/signature when the maintainer publishes one.
- Log in with the listed image default credentials and immediately change the password with `passwd` before enabling Wi-Fi, Ethernet, SSH, or other remote access.
- Open a terminal. If you cannot change or disable the default account, keep the device isolated.
**Do NOT run `apt update` or `apt full-upgrade` yet.** Proceed directly to Step 2.

<a id="step-2-first-boot--preserve-and-audit-the-working-image"></a>
## 📜 Step 2: First Boot — Preserve & Audit The Working Image

![CM4 setup separates a recoverable whole-device image, read-only preflight, and the configuration archive made for optional installs](../assets/diagrams/uconsole-cm4-preserve-working-image.svg)

Record the module model, kernel, operating system, desktop session, boot configuration and battery board before installing anything. Run the relative script paths below from the `uConsole/` directory in a local checkout:

```bash
cat /etc/os-release
uname -a
cat /proc/device-tree/model
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS,MODEL
findmnt /
dpkg -l lightdm labwc raspberrypi-sys-mods 2>/dev/null || true
grep -nE '^(enable_uart|dtoverlay|dtparam)' /boot/firmware/config.txt
bash ./scripts/uconsole-cm4-setup.sh --status
```

Commands above are read-only. A working desktop is an asset worth preserving. Do **not** replace LightDM greeters, remove `raspberrypi-sys-mods`, disable cryptsetup-initramfs or delete the Python `EXTERNALLY-MANAGED` marker as generic preflight steps. Preserve the image's existing UART/RTC/SPI configuration until hardware-specific evidence shows a change is needed.

Before any package action, **image the whole storage device** and record a recovery path. A configuration snapshot (below) is supplementary, not a recovery image.

```bash
bash ./scripts/uconsole-cm4-setup.sh --help
bash ./scripts/uconsole-cm4-setup.sh --dry-run --with-aio
sudo bash ./scripts/uconsole-cm4-setup.sh --snapshot
```

The script's `--dry-run` checks the supported hardware, OS and option combination without running
the APT resolver. The package simulation is separate. Use the next section to inspect proposed
upgrades, and review the script's displayed install plan for an optional package installation.
The `--snapshot` operation writes a private archive of selected configuration files.

If `--status` reports wrong/unknown hardware or mixed Kali sources on Debian, **stop**. Do not bypass the check or run the old installer.

<a id="step-3-system-update-and-initial-configuration"></a>
## ⚙️ Step 3: System Update & Initial Configuration

Check the image vendor's exact update notes, repository origins and package resolver plan **before** deciding on upgrades:

```bash
apt-cache policy
sudo apt-get update
apt-get -s upgrade
```

`apt-get update` refreshes package metadata; `apt-get -s upgrade` is a **simulation**, not an upgrade. Inspect proposed kernel, firmware, session, desktop and AIO changes. The v2.0 CM4 setup script deliberately **does not perform an upgrade**, force overwrites, reboot or change the hostname. Do not add Kali Rolling APT sources to Debian, and do not rely on a global `Dpkg::Options::=--force-overwrite` workaround.

Use `sudo dpkg-reconfigure tzdata` when needed. The initial account password must already have been changed while the device was offline in Step 1. If update simulations suggest removing critical dependencies, correct the repository situation first. [Kali official repository warning](https://www.kali.org/docs/general-use/kali-apt-sources/) · [Debian repository mixing warning](https://wiki.debian.org/DontBreakDebian).

<a id="step-4-security-tools-for-your-distribution"></a>
## 🛡️ Step 4: Security Tools For Your Distribution

**Debian / Rex Trixie:** install only compatible Debian or Rex-provided tools. A Kali metapackage is not a safe way to add tools to Debian. For a full Kali environment, use a native Kali-supported uConsole image or an isolated Kali virtual/lab host.

**Native Kali image only:** preview an optional metapackage using the v2.0 script; changes require a separate explicit invocation and confirmation:

```bash
bash ./scripts/uconsole-cm4-setup.sh --kali-tools --dry-run
sudo bash ./scripts/uconsole-cm4-setup.sh --kali-tools
```

The script checks the CM4 model, OS family and APT sources and refuses package removals in its simulation. Package maintainer scripts and compatible dependency updates can still modify the system; keep a full backup. Nothing here guarantees that every package is available for the image's architecture.

<a id="step-5-install-aiov2_ctl-gpio-control-tool"></a>
## 🛡️ Step 5: Install aiov2_ctl (GPIO Control Tool)

`aiov2_ctl` is HackerGadgets' official control tool for the AIO v2 board. It can be installed and verified independently; verify the currently documented vendor sequence for optional companion packages.

```bash
# Install build/runtime dependencies
sudo apt update
sudo apt install -y python3 python3-pyqt6 git

# Clone and install
git clone https://github.com/hackergadgets/aiov2_ctl.git
cd aiov2_ctl
sudo python3 ./aiov2_ctl.py --install

# Verify (installed to /usr/local/bin)
command -v aiov2_ctl && aiov2_ctl --status
```
`--install` copies the tool to `/usr/local/bin/aiov2_ctl` and enables `aiov2-rails-boot.service` so boot-rail settings persist across reboots. It does not create a Python virtual environment; the GUI uses system `python3` with `python3-pyqt6`. If the GUI fails, run `sudo apt-get install -y python3-pyqt6 libxcb-cursor0` and start `aiov2_ctl --gui` as the desktop user.

**Enable the system tray GUI on login (optional)**
```bash
aiov2_ctl --autostart
```

> **Note:** `aiov2_ctl --gui` requires a physical display. Running it over SSH (with no `DISPLAY`) will fail. Use `--autostart` and reboot to launch the tray icon natively from the desktop.

<a id="step-6-install-the-aio-v2-board-package-optional-hardware-fitted"></a>
## 📦 Step 6: Install The AIO v2 Board Package (Optional, Hardware Fitted)

Only install the HackerGadgets board package if your **actual uConsole has the AIO v2 hardware**, and its package candidate is present in the image's compatible Debian/Rex sources. Current official vendor instructions recommend `hackergadgets-uconsole-aio-board` and optionally `aiov2_ctl` companion apps. The control utility can be used independently; do not presume your chosen image requires a particular install order.

```bash
apt-cache policy hackergadgets-uconsole-aio-board
bash ./scripts/uconsole-cm4-setup.sh --with-aio --dry-run
sudo bash ./scripts/uconsole-cm4-setup.sh --with-aio
```

The script backs up selected configuration and simulates APT first; it does not install an unchecked script, fetch incompatible Bookworm `.deb` files over HTTP, purge/retry packages automatically or reconfigure boot overlays. Review any APT result before confirming the proposed installation. The package **may** add services and runtime dependencies; inspect the final desktop and board operation after installation. For additional apps, follow the [current HackerGadgets control utility instructions](https://github.com/hackergadgets/aiov2_ctl) and [official AIO v2 board setup](https://hackergadgets.com/pages/hackergadgets-uconsole-rtl-sdr-lora-gps-rtc-usb-hub-all-in-one-extension-board-setup-guide) instead of executing moving GitHub installer scripts from a shell pipeline.

Do not perform vendor/boot/RTC changes if using an unmodified stock board, a different AIO revision, or unknown image.

<a id="step-7-configure-gps-cm4"></a>
## ⚙️ Step 7: Configure GPS (CM4)

The AIO board package already installed `pygpsclient` and configured Meshtasticd's GPS section. This step covers the kernel-side serial port setup that the package doesn't do for you.

### CM4-Specific GPS Path
On CM4, the GPS serial port is `/dev/ttyS0` (CM5 uses `/dev/ttyAMA0`).

### Enable The UART In config.txt
Per HackerGadgets' official setup guide, add the following to `/boot/firmware/config.txt`:

```ini
enable_uart=1
```

### Free The Serial Port From The Console
The serial console must be disabled or GPS will be intermittently overwritten by kernel messages. Edit `/boot/firmware/cmdline.txt` and remove `console=serial0,115200`:

```bash
sudo nano /boot/firmware/cmdline.txt
```
Find and delete `console=serial0,115200` from the line. Save and exit. Keep all the other parameters on a single line - `cmdline.txt` is whitespace-sensitive.

### Add Your User To The dialout Group
To read from `/dev/ttyS0` without sudo (required for GUI tools like pygpsclient):

```bash
sudo usermod -a -G dialout $USER
```
Log out and back in (or reboot) for the group change to take effect.

### Power On The GPS Module & Verify
Connect a GPS antenna to the IPEX connector labeled "GPS" on the AIO v2 board.

```bash
aiov2_ctl GPS on
sudo minicom -D /dev/ttyS0 -b 9600
```
You should see `$GNGGA` / `$GNRMC` sentences streaming.

<a id="step-8-configure-lora--meshtastic"></a>
## ⚙️ Step 8: Configure LoRa / Meshtastic

The AIO board package already installed Meshtasticd, wrote `/etc/meshtasticd/config.yaml` with the SX1262 pin mappings, and enabled the service.

### Enable SPI1 In config.txt
Add to `/boot/firmware/config.txt`:

```ini
dtparam=spi=on
dtoverlay=spi1-1cs
```

### Disable The Conflicting devterm-printer Service
The DevTerm printer service uses the same SPI1 GPIO range as the LoRa module:

```bash
sudo systemctl stop devterm-printer.service
sudo systemctl disable devterm-printer.service
```

### Power On The LoRa Module
```bash
aiov2_ctl LORA on
```

### Verify The Meshtasticd Config
Confirm `/etc/meshtasticd/config.yaml` matches the SX1262 pinout for AIO v2:

```yaml
Lora:
  Module: sx1262
  DIO2_AS_RF_SWITCH: true
  DIO3_TCXO_VOLTAGE: true
  IRQ: 26
  Busy: 24
  Reset: 25
  spidev: spidev1.0
```

### Connect The Antenna
Connect an 868 MHz (EU) or 915 MHz (US) antenna, matching your region, to the IPEX connector labeled "LoRa" on the AIO v2 board. The AIO v2 radio covers 860–960 MHz, so 433 MHz antennas do not apply.
**Never transmit without an antenna connected - the SX1262's PA can be damaged by reflected power.**

### First-Time Meshtastic Setup (Web UI)
1. Restart the daemon (`sudo systemctl restart meshtasticd`), then open a browser on the uConsole and navigate to `https://localhost`.
2. **Config → LoRa → Region:** Set your region (e.g. US for 915 MHz).
3. **Config → LoRa → Modem Preset:** Set the channel preset. For US LongFast, the standard frequency slot is slot 20.

<a id="step-9-configure-rtc"></a>
## ⚙️ Step 9: Configure RTC

### Enable The RTC Overlay (CM4)
Add to `/boot/firmware/config.txt`:

```ini
dtparam=i2c_arm=on
dtoverlay=i2c-rtc,pcf85063a
```
Reboot, then verify:

```bash
sudo hwclock -r
```

### Sync The RTC To System Time
After confirming system time is correct:

```bash
sudo aiov2_ctl --sync-rtc
```
From now on, the RTC will keep time across power-off periods using the CR1220 backup battery.

<a id="step-10-configure-sdr"></a>
## ⚙️ Step 10: Configure SDR

### Power On The SDR
```bash
aiov2_ctl SDR on
```

### Blacklist The DVB-T Kernel Driver
The Linux kernel will try to claim the RTL2832U/R828D chip as a DVB-T television tuner, which blocks user-space SDR software from using it. Blacklist the default driver:

```bash
echo "blacklist dvb_usb_rtl28xxu" | sudo tee /etc/modprobe.d/blacklist-rtl.conf
sudo rmmod dvb_usb_rtl28xxu 2>/dev/null
```

### Launch SDR++
Connect a wideband antenna to the IPEX connector labeled "SDR".

```bash
sdrpp
```
In the SDR++ UI:
* **Source dropdown:** select RTL-SDR, then pick the device's serial number from the second dropdown.

### ADS-B Tracking (tar1090)
tar1090 is installed and configured by the AIO board package. Access the web UI at `http://localhost/tar1090` once running. The menu launcher starts `readsb` only while tar1090 is open and stops it on exit.

<a id="step-11-gpio-power-control"></a>
## 🛡️ Step 11: GPIO Power Control

### AIO v2 Control Pin Map (CM4)

| Peripheral | GPIO | CM4 Default at Boot |
|---|---|---|
| GPS | 27 | OFF |
| LoRa | 16 | OFF |
| SDR (RTL-SDR) | 7 | OFF (on CM5, defaults ON) |
| Internal USB (USB-C + pin header) | 23 | OFF |

### Configure Boot Defaults
Set peripherals to auto-enable at boot:

```bash
aiov2_ctl --boot-rail GPS on
aiov2_ctl --boot-rail LORA on
aiov2_ctl --boot-rail SDR on

# Verify
aiov2_ctl --boot-rails-status
```

<a id="step-12-wifi-pentesting-setup"></a>
## 🧪 Step 12: WiFi Pentesting Setup

The CM4's onboard Broadcom/Cypress WiFi does not support monitor mode with the stock driver. Kali's Nexmon packages support it on tested Raspberry Pi 4 configurations, but this uConsole CM4 combination is unverified. An external USB WiFi adapter is the dependable choice.

### Install The DKMS Driver
Driver support is **chipset, USB ID, kernel and distro-specific**. First inspect `lsusb`, `uname -r`, `modinfo` and the candidate package; do not assume every CM4/Rex image has compatible headers, or every adapter uses the same DKMS module:

```bash
# Only if a compatible package exists and the adapter really needs it:
# sudo apt install realtek-rtl88xxau-dkms
sudo dkms status | grep rtl88
```
Plug in the adapter - `iwconfig` should now list it.

### Verify Monitor Mode

Interface names depend on the installed image and connected adapters. Identify
the adapter and interface first; do not assume the external adapter is
wlan1 or that monitor mode will create wlan1mon.

```bash
# Inspect actual wireless interfaces before making changes.
iw dev
lsusb

# Set this to the verified interface reported by iw dev.
WIFI_IFACE='REPLACE_WITH_VERIFIED_INTERFACE'
sudo airmon-ng start "$WIFI_IFACE"

# Inspect the resulting interface name and type.
iw dev
```

<a id="step-13-lan-pentesting-via-rj45"></a>
## 🧪 Step 13: LAN Pentesting Via RJ45

The AIO v2 provides Gigabit Ethernet via the RJ45 port. This requires the
HackerGadgets adapter board from the Upgrade Kit.

> [!CAUTION]
> DHCP and Responder can disrupt networks and capture authentication material.
> Use these steps only on an isolated, owned lab network with synthetic
> accounts and written authorization for the connected systems. Never connect
> this exercise to a production, customer, public, or shared network.

```bash
# Connect only to the isolated lab switch, then request DHCP if that lab uses it.
sudo dhclient eth0

# Verify the interface and assigned address.
ip addr show eth0

# Credential-capture demonstration with synthetic lab accounts only.
# Start in passive analyze mode (no poisoning) and review the output first.
sudo responder -I eth0 -A

# Lab-only poisoning demonstration. Current Responder releases no longer accept
# the old -r/-f flags; check `responder -h`.
# sudo responder -I eth0 -w
```

<a id="step-14-nvme-battery-board-setup"></a>
## 📦 Step 14: NVMe Battery Board Setup

The HackerGadgets NVMe Battery Board replaces the stock uConsole battery board.

### NVMe Software Configuration (CM4)
No `config.txt` change is normally needed: on the CM4 (BCM2711) the PCIe interface is enabled by default (`dtparam=pcie`, default `on`). The `dtparam=pciex1` / `dtparam=pciex1_gen` parameters are BCM2712-only (Pi 5 / CM5) and do not apply to a CM4. Check that no existing `dtparam=pcie=off` line is present.

Verify:

```bash
lspci                          # Should show the NVMe controller
lsblk                          # Should show nvme0n1
sudo fdisk -l /dev/nvme0n1     # Full partition info
```

<a id="nvme-boot-and-backups-check-eeprom-capability-first"></a>
### NVMe Boot & Backups: Check EEPROM Capability First

**Detection is not bootability.** A visible `/dev/nvme0n1` indicates a PCIe/NVMe device, not that the Compute Module's boot EEPROM is configured to try it. CM4 Lite/microSD and eMMC variants also have different boot arrangements. Do not assume an SD-to-NVMe fall-through boot order and do not run `rpi-clone nvme0n1` without validating the clone utility, exact source/target device and a recoverable bootloader configuration.

Read-only assessment:

```bash
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINTS
lspci
sudo rpi-eeprom-config  # if installed on your image; inspect BOOT_ORDER
```

Consult [Raspberry Pi's official Compute Module boot/EEPROM documentation](https://github.com/raspberrypi/documentation/blob/97485d9742bcd15765f208d8c01735d74d542650/documentation/asciidoc/computers/raspberry-pi/eeprom-bootloader.adoc) for the **specific CM4 carrier board** and boot order. Updating EEPROM, enabling PCIe and cloning a root filesystem are **separate procedures** with data-loss/brick risks. Image and test a spare storage device first; retain the original boot media until a full power-cycle boot and restore are proven.

<a id="cm4-specific-notes-and-limitations"></a>
## ⚠️ CM4-Specific Notes & Limitations

| Item | CM4 Detail |
|---|---|
| GPS Serial Port | `/dev/ttyS0` (CM5 uses `/dev/ttyAMA0`) |
| GPS UART Config | Requires `enable_uart=1` in `config.txt` (CM5 uses `dtparam=uart0`) |
| USB Speed | USB 2.0 only (USB 3.0 requires CM5 + Upgrade Kit) |
| GPIO Boot State | All AIO peripherals start OFF (CM5 has GPIO 7/SDR on by default) |
| Stability | Most mature and community-tested configuration |
| Serial Console | Must remove `console=serial0,115200` from `cmdline.txt` for GPS |

<a id="aio-v2-board-hardware-reference"></a>
## 🔌 AIO v2 Board: Hardware Reference

### Antenna Connectors
| Label | Purpose | Antenna Type |
|---|---|---|
| SDR | RTL-SDR receiver | Wideband, or frequency-specific |
| LoRa | SX1262 transceiver | 868 MHz (EU) or 915 MHz (US) to match your region. The AIO v2 radio covers 860–960 MHz, so 433 MHz antennas do not apply |
| GPS | GPS/BDS/GNSS receiver | Active or passive GPS antenna |

*The antenna mounting kit (sold with some variants) supports up to 7 antennas.*

### RTL-SDR Specs
| Spec | Value |
|---|---|
| Tuner Chip | R828D |
| Frequency Range | 100 kHz – 1.74 GHz |
| Clock | TCXO (temperature-compensated, near-zero drift) |
| Bias Tee | 5V (for active antennas / LNAs) |

### LoRa / SX1262 Specs
| Spec | Value |
|---|---|
| Chip | SX1262 |
| Frequency Band | 860–960 MHz |
| Max Output Power | 22 dBm |
| Clock | TCXO |
| SPI Bus | SPI1 (`spidev1.0`) |

<a id="aiov2_ctl-full-command-reference"></a>
## ⌨️ aiov2_ctl: Full Command Reference

```text
aiov2_ctl                           # Show current GPIO state
aiov2_ctl --status                  # Detailed status (GPIO + battery + power)
aiov2_ctl <FEATURE> <on|off>        # Toggle: GPS, LORA, SDR, USB
aiov2_ctl --power                   # Live power monitor (Ctrl+C to exit)
aiov2_ctl --watch                   # Compact live GPIO + power line
aiov2_ctl --gui                     # Launch system tray GUI
aiov2_ctl --autostart               # Enable GUI autostart on login
aiov2_ctl --boot-rail <FEAT> on     # Set peripheral to enable at boot
aiov2_ctl --boot-rails-status       # Show all boot rail configurations
aiov2_ctl --sync-rtc                # Write system time to hardware RTC
```

### Debug Mode
```bash
AIOV2_CTL_DEBUG=1 aiov2_ctl --status
```
Shows state source labels: `(pinctrl)` for direct hi/lo, `(boot_default)` for fallback, `(unknown)` for unparseable reads.

<a id="meshtastic-web-interface"></a>
## 🌐 Meshtastic Web Interface

Meshtasticd's web server is enabled by the AIO board package's default config (Meshtastic 2.3.0+ ships it).

Confirm webserver section in `/etc/meshtasticd/config.yaml`:

```yaml
Webserver:
  Port: 443
  RootPath: /usr/share/meshtasticd/web
```

1. Browse to `https://localhost` on the uConsole.
2. Accept the self-signed cert ("Proceed to localhost (unsafe)").
3. In the connection dialog, enter `localhost` (not `meshtastic.local`) and click **Connect**.
4. **Config → LoRa → Region:** set your region (US for 915 MHz). Different regions cannot communicate.
5. **Messages menu:** send/receive on public channels or between individual nodes.
6. Offline map packs go in `/home/$USER/.portduino/default/maps/`.

<a id="boot-automation"></a>
## 🤖 Boot Automation

### Recommended Boot Configuration (Field-Ready Profile)
```bash
# Set boot rails
aiov2_ctl --boot-rail GPS on
aiov2_ctl --boot-rail LORA on
aiov2_ctl --boot-rail SDR on

# Tray GUI on login
aiov2_ctl --autostart

# Meshtasticd on boot
sudo systemctl enable meshtasticd.service

# Verify
aiov2_ctl --boot-rails-status
```

### Complete `/boot/firmware/config.txt` Additions
These are the overlay/parameter lines this guide adds to the bottom of Rex's `config.txt` (in the "follow the instructions" driver section). Existing lines from Rex's image stay untouched.

```ini
# === AIO v2 Board Configuration (CM4) ===

# Enable UART0 for GPS on /dev/ttyS0
enable_uart=1

# SPI for LoRa (SX1262)
dtparam=spi=on
dtoverlay=spi1-1cs

# I2C and RTC (PCF85063A)
dtparam=i2c_arm=on
dtoverlay=i2c-rtc,pcf85063a

# PCIe for NVMe: nothing to add on CM4 - PCIe is enabled by default on BCM2711.
# (dtparam=pciex1 / pciex1_gen are BCM2712 / CM5-only and are ignored on CM4.)
```
And in `/boot/firmware/cmdline.txt`:
* Remove `console=serial0,115200` to free `/dev/ttyS0` for GPS.

---

> [!WARNING]
> **Historical troubleshooting recipes below require individual review.** In particular, do not use forced-overwrite APT recovery, unverified cross-release `.deb` downloads, or Kali repositories on Debian. See the [uConsole safety review](./CM4-SAFETY-REVIEW.md) and [CM5 display recovery approach](./CM5-DISPLAY-RECOVERY.md) for evidence-first diagnostics.

<a id="troubleshooting"></a>
## 🩹 Troubleshooting

### "Failed to start session" At LightDM Login
If you hit this on a system that didn't run the pre-flight hardening:

> [!WARNING]
> **Try the login screen's session menu first.** Plain `labwc` is a window manager without the panels and desktop, so this switch can leave a blank screen with only a cursor. Use it only if the `rpd-labwc` session file is really missing, and keep the backup so you can undo it. See [CM5 display recovery](./CM5-DISPLAY-RECOVERY.md#2-separate-session-failure-from-rotation) for the safer order.

```bash
# Check what LightDM is configured to launch, and which sessions are installed
grep -i "session" /etc/lightdm/lightdm.conf
ls /usr/share/wayland-sessions/ /usr/share/xsessions/
# If rpd-labwc.desktop is listed, stop here: the session exists and the fault is elsewhere.

# Back up first
sudo cp -a /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.bak
sudo cp -a /var/lib/AccountsService/users /var/lib/AccountsService/users.bak

# Switch user-session and autologin-session to labwc
sudo sed -i \
  -e 's/^user-session=rpd-labwc/user-session=labwc/' \
  -e 's/^autologin-session=rpd-labwc/autologin-session=labwc/' \
  -e 's/^greeter-session=pi-greeter-labwc/greeter-session=lightdm-gtk-greeter/' \
  /etc/lightdm/lightdm.conf

# Fix AccountsService entries
sudo find /var/lib/AccountsService/users -type f -exec sed -i 's/rpd-labwc/labwc/g' {} +

# Make sure the fallback packages are installed
# Preserve working desktop sessions; install only proven missing dependencies.

# Restart LightDM
sudo systemctl restart lightdm

# To undo (from a text console, Ctrl+Alt+F2, or SSH):
# sudo cp -a /etc/lightdm/lightdm.conf.bak /etc/lightdm/lightdm.conf
# sudo cp -a /var/lib/AccountsService/users.bak/. /var/lib/AccountsService/users/
# sudo systemctl restart lightdm
```

### AIO Board Package Fails With `/tmp` Script Errors
Symptoms - postinst script can't find `/tmp/readsb-install.sh` or `/tmp/config.yaml`. Fix:

```bash
# Do not purge the AIO package as a blind recovery step; inspect package logs.
sudo apt update
# See Step 6 for opt-in, simulated, reviewed vendor package installation.
# Verify Meshtastic compatibility and vendor-supported package before install.
```

### GPS Shows No Data On `/dev/ttyS0`
* Confirm `enable_uart=1` is in `/boot/firmware/config.txt` and you've rebooted
* Confirm `console=serial0,115200` is removed from `/boot/firmware/cmdline.txt`
* Confirm GPS power rail is enabled: `aiov2_ctl GPS on`

### LoRa / Meshtasticd Fails To Start
* Verify devterm-printer.service is disabled: `sudo systemctl status devterm-printer.service`
* Confirm SPI overlays in `config.txt`: `dtparam=spi=on` and `dtoverlay=spi1-1cs`
* Check LoRa power rail: `aiov2_ctl LORA on`
* Review logs: `sudo journalctl -u meshtasticd.service -b`
* Verify `/etc/meshtasticd/config.yaml` has the SX1262 pin mappings

### SDR Not Detected
* Power: `aiov2_ctl SDR on`
* DVB-T driver blacklisted: `cat /etc/modprobe.d/blacklist-rtl.conf`
* USB device visible: `lsusb | grep -i rtl`

### RTL8812AU Adapter Not Visible
* DKMS module built for your running kernel: `sudo dkms status | grep rtl88`
* If status shows "added" but not "installed" - kernel headers aren't matching. Install the matching `linux-headers-$(uname -r)` and run `sudo dkms autoinstall`.

### uConsole Won't Boot After AIO v2 Installation
* Check the ribbon cable orientation - most common cause
* Refer to the HackerGadgets installation photos for correct orientation
* Never plug in the charger if the ribbon cable is wrong - it will damage the mainboard

### "Unsatisfied dependencies" Or Version Mismatches On Trixie + Kali
Install affected packages from Kali explicitly:

```bash
# Retired: do not install Kali repository packages into Debian.
```
Retired: do not add Kali sources or APT pins to Debian. Use a native Kali image or resolve dependencies from the image's own repositories.

### Meshtasticd Dependency Errors On Trixie (`libgpiod2`/`libyaml-cpp0.7`)
If you skipped Step 6 and are trying to install manually:

```bash
# Retired: do not inject cross-release libgpiod2 package from HTTP.
# Retired: do not inject cross-release libyaml-cpp0.7 package from HTTP.
# Unsafe cross-release installation retired. Resolve dependencies using
# supported packages built for this OS/image; do not dpkg -i old Bookworm .debs.
# First inspect APT simulation and package conflicts; do not force an automatic repair.
```

### `aiov2_ctl --gui` Fails: "PyQt6 is not installed"

`aiov2_ctl --install` does not create a Python virtual environment; the GUI uses system `python3` with `python3-pyqt6`. Install the packages and start the GUI as your desktop user (not with sudo):

```bash
sudo apt-get install -y python3-pyqt6 libxcb-cursor0
aiov2_ctl --gui
```

`libxcb-cursor0` is required by the Qt 6 XCB platform plugin.

### `aiov2_ctl --gui` Errors Over SSH

The GUI requires a live display server (`$DISPLAY` / Wayland socket). Running it from an SSH session fails because there is no display. Use `--autostart` instead and reboot - the tray icon will launch natively from the desktop:

```bash
aiov2_ctl --autostart
sudo reboot
```

### GDBus Error: polkit-mate Agent Conflict On Labwc

Symptom: `GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: An authentication agent already exists for the given subject` in journalctl at login.

Kali metapackages install `polkit-mate-authentication-agent-1`, which conflicts with `lxpolkit` on Labwc. Suppress it with an XDG per-user override (do **not** remove the package - other Kali tools depend on it):

```bash
mkdir -p ~/.config/autostart
cp /etc/xdg/autostart/polkit-mate-authentication-agent-1.desktop ~/.config/autostart/
echo "Hidden=true" >> ~/.config/autostart/polkit-mate-authentication-agent-1.desktop
```

Log out and back in to confirm the error is gone.

<a id="resources-and-links"></a>
## 📚 Resources & Links

### Forum Threads
| Resource | URL |
|---|---|
| Rex's Kali Image | `https://forum.clockworkpi.com/t/kali-7-1-y-for-the-uconsole-and-devterm/14463` |
| Rex's Bookworm Image | `https://forum.clockworkpi.com/t/bookworm-6-12-y-for-the-uconsole-and-devterm/15847` |
| Rex's Trixie Image | `https://forum.clockworkpi.com/t/trixie-7-1-y-for-the-uconsole-and-devterm/19457` |
| Rex's AIO Board Package Thread | `https://forum.clockworkpi.com/t/hackergadgets-aio-board-package/17875` |
| Updated Images (New Screens) | `https://forum.clockworkpi.com/t/updated-images-for-new-uconsole-screens/21666` |
| AIO v2 Discussion | `https://forum.clockworkpi.com/t/uconsole-aio-v2-rtl-sdr-lora-gps-rtc-usb-hub-usb-3-0-rj45-ethernet/20800` |

<a id="documentation-and-guides"></a>
### Documentation & Guides
| Resource | URL |
|---|---|
| HackerGadgets AIO V1/V2 Setup Guide | `https://hackergadgets.com/pages/hackergadgets-uconsole-rtl-sdr-lora-gps-rtc-usb-hub-all-in-one-extension-board-setup-guide` |
| aiov2_ctl GitHub Repo | `https://github.com/hackergadgets/aiov2_ctl` |
| uConsole GitHub (Official) | `https://github.com/clockworkpi/uConsole` |
| Rex's GitHub (kernel + APT repo) | `https://github.com/ak-rex` |
| Meshtastic Firmware Releases | `https://github.com/meshtastic/firmware/releases` |

### Products
| Product | URL |
|---|---|
| AIO v2 Board | `https://hackergadgets.com/products/uconsole-aio-v2` |
| uConsole Upgrade Kit | `https://hackergadgets.com/products/uconsole-upgrade-kit` |
| NVMe Battery Board | `https://hackergadgets.com/products/nvme` |

### Community Threads
| Resource | URL |
|---|---|
| Upgrade Kit Discussion | `https://forum.clockworkpi.com/t/hackergadgets-uconsole-upgrade-kit-adding-nvme-ssd-pcie-rj45-ethernet-and-usb-3-0-to-your-uconsole/20019` |
| Power Switch Mod for NVMe Board | `https://forum.clockworkpi.com/t/power-switch-for-hackergadgets-nvme-battery-board/21553` |

### License
This guide is provided as-is for personal reference and community use. Hardware documentation and software referenced herein belong to their respective authors (ClockworkPi, HackerGadgets, Rex, Meshtastic project).

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - uConsole section index
- [CM5-SETUP.md](CM5-SETUP.md) - CM5 module variant of this guide
- [scripts/README.md](scripts/README.md) - Automated scripts to run after following this guide
- [../SDR/sdr.md](../SDR/sdr.md) - Using the RTL-SDR built into the uConsole

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
