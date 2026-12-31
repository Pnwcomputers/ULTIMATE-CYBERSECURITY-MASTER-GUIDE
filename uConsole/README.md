# 🛠️ uConsole: Setup & Deployment Guides

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Complete build guides for the ClockworkPi uConsole with HackerGadgets AIO v2 board - SDR, LoRa, GPS, and pentesting in your pocket**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![CM4](https://img.shields.io/badge/CM4-Conservative_Review-blue?style=for-the-badge)
![CM5](https://img.shields.io/badge/CM5-Validation_Pending-yellow?style=for-the-badge)
![AIO v2](https://img.shields.io/badge/AIO_v2-RTL--SDR_%7C_LoRa_%7C_GPS_%7C_RTC-red?style=for-the-badge)

</div>

---

> [!IMPORTANT]
> CM5 screen rotated or desktop blank after setup? See [CM5 display recovery](./CM5-DISPLAY-RECOVERY.md). Earlier setup scripts can alter the desktop and mix Kali packages into Debian. The current CM5 v1.5 workflow preserves the working desktop by default; device testing is pending. **CM4 legacy automation was replaced with the v2.0 read-only-by-default script** and **the repair utility now requires explicit `--apply`**, and its dangerous cross-distribution/forced-overwrite behavior has been retired. See [CM4 safety review](./CM4-SAFETY-REVIEW.md). Physical CM4/CM5 hardware validation remains necessary.

## 🎯 Purpose

Complete build and configuration guides for the ClockworkPi uConsole with HackerGadgets AIO v2 board - a
pocket-sized Linux handheld optimized for SDR, LoRa, GPS, and field pentesting use.

## ⚙️ Function

Documents CM4 and CM5 module configurations, HackerGadgets AIO v2 + Battery/NVMe board setup, Kali Linux and Debian
Trixie post-flash configuration, driver installation (WiFi, Bluetooth, audio, display), and automated setup scripts
for reproducible deployments.

## 🏆 Goal

A fully configured, field-ready uConsole running on Kali or Trixie with all hardware working: RTL-SDR, LoRa, GPS,
external WiFi adapter, NVMe storage, and the HackerGadgets power board.

## 📋 When To Use

- Initial uConsole build after flashing Kali or Trixie to the CM4/CM5 module
- Rebuilding a uConsole after a failed update or storage wipe
- Configuring a new HackerGadgets AIO v2 board with battery and NVMe expansion
- Reference for driver troubleshooting (WiFi chipset, audio, display brightness)

## 📑 Table Of Contents

- [Overview](#-overview)
- [Setup Guides](#-setup-guides)
- [External Wi-Fi, BLE, GPS, HATs & LAN Capture](#-external-wi-fi-ble-gps-hats--lan-capture)
- [Hardware Stack](#️-hardware-stack)
- [CM4 vs CM5 - Quick Reference](#️-cm4-vs-cm5---quick-reference)
- [Kali OS Options](#-kali-os-options)
  - [ParrotOS Guide](./PARROT-CM5.md) (work in progress; use at your own risk)
- [AIO V2 Board Capabilities](#-aio-v2-board-capabilities)
- [CM4 Review & Safest Starting Point](#️-cm4-review--safest-starting-point)
- [Common Setup Sequence (The 6-Phase Approach)](#-common-setup-sequence-the-6-phase-approach)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [Repository Statistics](#-repository-statistics)
- [See Also](#-see-also)

## 🧭 Overview

This directory contains **complete, step-by-step build guides and automated deployment scripts** for turning a
ClockworkPi uConsole into a field-deployable hacking and SIGINT platform using the HackerGadgets AIO v2 extension
board.

**What This Covers:**
- ⚙️ **Automated setup scripts** (`uconsole-cm4-setup.sh`, `uconsole-cm5-setup.sh`) with image-specific prerequisites and recovery guidance
- 📡 **RTL-SDR** setup and configuration (100 kHz – 1.74 GHz)
- 📻 **LoRa / Meshtastic** mesh networking (SX1262)
- 🛰️ **GPS** receiver configuration and PPS timing
- ⏰ **Hardware RTC** with battery backup (PCF85063A)
- 🔌 **NVMe storage** via the HackerGadgets NVMe Battery Board
- 🌐 **Gigabit Ethernet** via RJ45 (on the AIO v2 or the Upgrade Kit RJ45 & USB 3.0 expansion board; either needs the Upgrade Kit adapter board)
- 📶 **WiFi pentesting** with external monitor-mode adapters
- 🔧 **GPIO power control** via `aiov2_ctl`
- 🐧 **OS setup** for both Kali Linux and Debian Trixie (Rex's images)
- ⚠️ **Known package conflicts and recovery guidance** (cryptsetup, LightDM, Trixie dependency drift, `libfm` ABI mismatch, `libxcb-cursor0` for the Qt6 GUI, PolKit agent conflict on Labwc)
- 🩺 **Read-only CM5 hardware check** (`uconsole-cm5-setup.sh --hw-check`) for AIO v2 overlays, NVMe/PCIe, RTC, SDR, battery telemetry and EEPROM boot order

## 📂 Setup Guides

| Guide | Compute Module | Description |
|-------|---------------|-------------|
| **[CM4-SETUP.md](./CM4-SETUP.md)** | Raspberry Pi CM4 | Safer staged CM4 setup. [v2.0 setup script](./scripts/uconsole-cm4-setup.sh) is read-only by default; AIO and native Kali installs are opt-in. |
| **[CM5-SETUP.md](./CM5-SETUP.md)** | Raspberry Pi CM5 | Complete CM5 setup - Features the `uconsole-cm5-setup.sh` automated installer, USB 3.0, and native PCIe configurations. |
| **[ParrotOS Guide](./PARROT-CM5.md)** | Raspberry Pi CM5 | Guide for installation on ParrotOS vs Kali; use at your own risk! _*This is a work in progress*_ |

> **Which guide should I follow?** If you already have your hardware, follow the guide matching your compute module. If you're buying new, see the [comparison table](#️-cm4-vs-cm5---quick-reference) below.

<a id="external-wi-fi-ble-gps-hats--lan-capture"></a>
## 📡 External Wi-Fi, BLE, GPS, HATs & LAN Capture

| Accessory | uConsole CM4/CM5 Compatibility Gate |
|---|---|
| ALFA/Atheros/MediaTek USB Wi-Fi | Kernel, driver, host USB/hub current, monitor/injection test & enclosure clearance |
| Nordic BLE sniffer / Ubertooth | Dedicated sniffer firmware and supported capture host, not generic HCI assumptions |
| GNSS / AIO v2 receiver | Serial port, gpio/overlays, correct NMEA/gpsd configuration & outdoor fix |
| CC1101, nRF24, PN532 | Correct 3.3 V SPI/I²C/UART and Linux software; **not** an ESP32 firmware menu |
| Pi HAT / M.2 / USB power add-ons | Specific CM carrier, PCIe availability, stacking, thermal and power budgets |
| Wired TAP | Throwing Star for isolated 10/100 labs or rated active 1G+ TAP/switch SPAN for production |
| Wardriving app | [Quartermaster Lite](https://github.com/valleytechsolutions/quartermaster-lite) publishes a preview desktop ZIP for a uConsole CM4 with a working 64-bit desktop. Upstream lists no CM5 uConsole build, and its HackberryPi CM5 image must not be flashed to a uConsole. Preview status; not installed here |

See [SBC & Radio Add-On Compatibility](../Documentation/sbc-radio-addon-compatibility.md), [BLE Scanning & Sniffing](../Documentation/bluetooth-passive-scanning-sniffing.md) and [LAN TAPs & SPAN](../Documentation/network-taps-and-packet-visibility.md).

## 🖥️ Hardware Stack

![uConsole hardware and operating-system preflight separating CM4/CM5 revisions, native OS packages, optional peripherals and actual device checks](../assets/diagrams/uconsole-hardware-os-preflight-paths.svg)

*Conceptual selection and verification path, not a wiring diagram or tested CM4/CM5 deployment.* Check the board revision and vendor documentation before enabling radio hardware or changing a working image.


### Core Components

| Component | Detail |
|---|---|
| **Handheld** | ClockworkPi uConsole |
| **Compute Module** | Raspberry Pi CM4 or CM5 (with HackerGadgets adapter board) |
| **Extension Board** | HackerGadgets AIO v2 |
| **OS** | Rex's Kali Linux or Rex's Debian Trixie (current threads ship 7.1.y kernels; record `uname -r`), *ParrotOS *work in progress* |
| **WiFi Adapter** | External monitor-mode capable adapter (RTL8812AU recommended) |

### Optional Components

| Component | Detail |
|---|---|
| **NVMe Battery Board** | HackerGadgets NVMe Battery Board (2230–2280 NVMe; 2× 18650 or LiPo variant) |
| **Upgrade Kit** | HackerGadgets Upgrade Kit (required for RJ45, USB 3.0, NVMe) |
| **AC1200 WiFi Card** | HackerGadgets AC1200 USB-C WiFi Card (sold separately) |

## ⚖️ CM4 vs CM5 - Quick Reference

| Feature | CM4 | CM5 |
|---|---|---|
| **GPS Serial Port** | `/dev/ttyS0` | `/dev/ttyAMA0` |
| **USB Speed** | USB 2.0 only | USB 3.0 (with Upgrade Kit) |
| **GPIO Boot State** | All peripherals OFF | GPIO 7 (SDR) ON by default |
| **RTC Config** | `dtoverlay=i2c-rtc,pcf85063a` | `dtparam=rtc=off` + `dtoverlay=i2c-rtc,pcf85063a,i2c_csi_dsi0` |
| **Serial Console** | Remove `console=serial0,115200` from cmdline.txt | No change needed (`serial0` is the debug UART); remove only `console=ttyAMA0` if present |
| **SPI Conflict** | Disable `devterm-printer.service` | Disable `devterm-printer.service` |
| **Onboard Wi-Fi** | Depends on image/driver; CM4 uConsole support unverified | Depends on image/driver; CM5 uConsole support unverified |
| **Compatibility check** | Confirm support for the exact module, board revision, image, and peripherals | Confirm support for the exact module, board revision, image, and peripherals |
| **PCIe** | Gen 2 (via adapter board) | Gen 2 default via adapter board; `dtparam=pciex1` required (edit any existing `=off`) |
| **NVMe Boot** | Depends on carrier, EEPROM boot order and bootable media | Needs `BOOT_ORDER` with NVMe (e.g. `0xf416`). Set `PCIE_PROBE=1` for a non-HAT+ board |
| **Internal RTC** | None (uses AIO v2's PCF85063A) | Has internal RTC (must disable for AIO v2's RTC) |

### Which Should I Buy?

**Choose CM4 if:** The exact uConsole board and OS image support that module, and USB 2.0 performance meets your needs.

**Choose CM5 if:** The exact board revision and OS image support it, and you need the Upgrade Kit's USB 3.0 or the available PCIe/NVMe path. Check current maintainer notes and peripheral compatibility before buying; this guide has not physically validated these combinations.

## 🐧 Kali OS Options

These guides cover **two distinct operating-system families**, not two flavors of Kali. Avoid cross-distribution APT source mixing:

### Path A: Rex's Kali Image

Use a native Kali image for Kali metapackages. Check the image release's actual included tools and update guidance; preserve its desktop configuration.

### Path B: Rex's Trixie Image

Use Debian 13 Trixie with the repositories intended for that image. Do not add Kali rolling to Debian. The old tool
allowlist did not block all Kali system packages. [Kali repository
guidance](https://www.kali.org/docs/general-use/kali-apt-sources/)

### Other Rex Images

| Image | Best For |
|---|---|
| **Bookworm 6.12.y** | Maximum stability, daily driver |
| **DragonOS** | Dedicated SDR/RF analysis (GNU Radio, full RF toolkit) |

## 📡 AIO V2 Board Capabilities

### Integrated Peripherals

| Peripheral | Chip / Spec | GPIO Control |
|---|---|---|
| **RTL-SDR** | R828D + TCXO, 100 kHz – 1.74 GHz, 5V bias tee | GPIO 7 |
| **LoRa** | SX1262, 860–960 MHz, 22 dBm, TCXO, Meshtastic-ready | GPIO 16 |
| **GPS** | Multi-mode GPS/BDS/GNSS, active + passive antenna | GPIO 27 |
| **RTC** | PCF85063A + CR1220 battery backup | I2C (always on) |
| **Internal USB** | USB-C + pin header hub | GPIO 23 |
| **RJ45 Ethernet** | Gigabit (requires Upgrade Kit adapter board) | Always on |

### Antenna Connectors

| Label | Purpose | Antenna Type |
|---|---|---|
| **SDR** | RTL-SDR receiver | Wideband or frequency-specific |
| **LoRa** | SX1262 transceiver | 868 MHz (EU) or 915 MHz (US) to match your region; the AIO v2 radio covers 860–960 MHz, so 433 MHz antennas do not apply |
| **GPS** | GPS/BDS/GNSS receiver | Active or passive GPS antenna |

### GPIO Control Tool - aiov2_ctl

All peripherals are controlled via GPIO using `aiov2_ctl` ([GitHub](https://github.com/hackergadgets/aiov2_ctl)):

```text
aiov2_ctl                           # Show current GPIO state
aiov2_ctl <FEATURE> <on|off>        # Toggle: GPS, LORA, SDR, USB
aiov2_ctl --status                  # Detailed status (GPIO + battery + power)
aiov2_ctl --gui                     # Launch system tray GUI
aiov2_ctl --boot-rail <FEAT> on     # Auto-enable at boot
aiov2_ctl --sync-rtc                # Write system time to hardware RTC
```

<a id="️-cm4-review-and-safest-starting-point"></a>
## 🛡️ CM4 Review & Safest Starting Point

The [CM4 safety and migration review](./CM4-SAFETY-REVIEW.md) explains why the old CM4 installer was retired. For an existing CM4, start with:

```bash
bash uConsole/scripts/uconsole-cm4-setup.sh --help
bash uConsole/scripts/uconsole-cm4-setup.sh --status
```

These actions do not change package sources, the display manager, EEPROM, storage or radio power. When adding actual AIO hardware, follow the [CM4 setup guide](./CM4-SETUP.md) and confirm with the [vendor's AIO v2 documentation](https://hackergadgets.com/pages/hackergadgets-uconsole-rtl-sdr-lora-gps-rtc-usb-hub-all-in-one-extension-board-setup-guide).

## 🔧 Common Setup Sequence (The 6-Phase Approach)

![uConsole CM5 six phase safe optional installation workflow](../assets/diagrams/uconsole-six-phase-setup.svg)

*Conceptual CM5 setup summary; CM4 and different boards require their own preflight and documentation.*

For CM5 v1.5, the defaults preserve the working image and optional installations require flags. See [script
usage](./scripts/README.md) and [recovery instructions](./CM5-DISPLAY-RECOVERY.md). The CM4 v2.0 procedure is **different**: read-only preflight by default with optional reviewed package installations. See the [CM4 script reference](./scripts/README.md).

| Phase | CM5 v1.5 behavior |
|---|---|
| Preflight | Validate OS/hardware/source configuration and back up configuration |
| Update | Skip system upgrades; optional hostname change |
| Kali tools | Opt-in, native Kali only |
| AIO | Opt-in Rex package installation for fitted hardware |
| Peripherals | Preserve boot settings; optional chipset-appropriate DKMS package |
| Finalize | Package audit; manual reboot/desktop/hardware verification |

Default setup does not install the complete AIO ecosystem. Follow the current board vendor instructions for
additional hardware configuration. Software tests are not proof of a working CM5 desktop.

## ⚠️ Security & Legal Disclaimer

### 🔴 Authorized Use Only

```text
⚠️ LEGAL AND ETHICAL USE ONLY ⚠️

This platform includes tools and capabilities for:

✅ AUTHORIZED USES:
   • Penetration testing with explicit written authorization
   • Red team operations with organizational approval
   • Security assessments with client permission
   • RF monitoring and analysis on authorized frequencies
   • Mesh networking on licensed or unlicensed bands
   • Security research in isolated lab environments
   • Educational purposes with proper supervision
   • CTF competitions and authorized challenges

🚫 STRICTLY PROHIBITED:
   • Unauthorized penetration testing or network access
   • Intercepting communications without authorization
   • Transmitting on frequencies without proper licensing
   • WiFi deauthentication attacks on networks you don't own
   • Any use violating the Computer Fraud and Abuse Act (CFAA)
   • Any illegal or unethical activities
```

<a id="rf-and-radio-compliance"></a>
### RF & Radio Compliance

Radio rules depend on the jurisdiction, device authorization, firmware/region settings, antenna, frequency, power, and transmission pattern. A band described as “license-exempt” does not mean every transmitter or configuration may operate there.

- **LoRa / Meshtastic**: Select the regional plan supported where the device is operating; see [Meshtastic regional parameters](https://meshtastic.org/docs/configuration/region-by-country/). In the United States, some devices may operate without an individual operator license under applicable FCC Part 15 rules, but the device and actual configuration must meet the relevant requirements. The 902–928 MHz rules in [47 CFR § 15.247](https://www.ecfr.gov/current/title-47/section-15.247) are conditional; Part 15 operation also must accept interference and stop if FCC staff require it to address harmful interference ([47 CFR § 15.5](https://www.ecfr.gov/current/title-47/section-15.5)). Confirm the product's authorization and supported antenna, channel, power, and firmware settings before transmitting.
- **RTL-SDR**: The listed device is receive-only, but receiving, recording, using, or sharing communications can raise privacy or interception issues under the law that applies. Do not assume every signal is lawful to monitor.
- **Wi-Fi**: Monitor mode is a receive function; privacy and interception rules can still apply to captured traffic. Packet injection and deauthentication actively transmit. Perform active testing only within a clearly authorized scope, and ensure the adapter, power, channel, and location comply with local radio rules. Network ownership alone does not authorize interference with other users or systems.

Use this as a starting point, not a jurisdiction-specific legal conclusion. Check current regulator and vendor guidance for the device and location.

![Radio compliance preflight: confirm jurisdiction, regional plan, device and antenna configuration, transmission limits, and test authorization before transmitting](../assets/diagrams/uconsole-radio-compliance-preflight.svg)

*Conceptual compliance preflight, not legal advice or a substitute for the applicable radio rules.*

### Warranty Disclaimer

```text
These guides are provided "AS IS" without warranty of any kind.

THE AUTHORS:
• Are not responsible for damages from guide use
• Do not warrant techniques will work in all environments
• Are not liable for legal consequences of misuse
• May update content without notice

USERS ACKNOWLEDGE:
• They use these guides at their own risk
• They are responsible for obtaining authorization
• They must comply with all applicable laws
• They are liable for their testing activities
```

## 🤝 Contributing

To contribute to the uConsole section:

1. Follow the 4-header standard: `## 🎯 Purpose`, `## ⚙️ Function`, `## 🏆 Goal`, `## 📋 When to Use` after every H1
2. Add a `## Related Files` section at the bottom with bidirectional links
3. Use hyphens (-) not em-dashes
4. Verify all commands against the current hardware/firmware version before adding
5. Include RF compliance notes for any SDR or radio transmission guidance
6. Note the exact hardware revision and OS version tested against

## 📚 Resources

### Forum Threads

| Resource | URL |
|---|---|
| Rex's Kali Image | [https://forum.clockworkpi.com/t/kali-7-1-y-for-the-uconsole-and-devterm/14463](https://forum.clockworkpi.com/t/kali-7-1-y-for-the-uconsole-and-devterm/14463) |
| Rex's Trixie Image | [https://forum.clockworkpi.com/t/trixie-7-1-y-for-the-uconsole-and-devterm/19457](https://forum.clockworkpi.com/t/trixie-7-1-y-for-the-uconsole-and-devterm/19457) |
| Rex's Bookworm Image | [https://forum.clockworkpi.com/t/bookworm-6-12-y-for-the-uconsole-and-devterm/15847](https://forum.clockworkpi.com/t/bookworm-6-12-y-for-the-uconsole-and-devterm/15847) |
| AIO Board Package | [https://forum.clockworkpi.com/t/hackergadgets-aio-board-package/17875](https://forum.clockworkpi.com/t/hackergadgets-aio-board-package/17875) |
| Updated Images (New Screens) | [https://forum.clockworkpi.com/t/updated-images-for-new-uconsole-screens/21666](https://forum.clockworkpi.com/t/updated-images-for-new-uconsole-screens/21666) |

### Documentation & Guides

| Resource | URL |
|---|---|
| AIO v2 Setup Guide | [https://hackergadgets.com/pages/hackergadgets-uconsole-rtl-sdr-lora-gps-rtc-usb-hub-all-in-one-extension-board-setup-guide](https://hackergadgets.com/pages/hackergadgets-uconsole-rtl-sdr-lora-gps-rtc-usb-hub-all-in-one-extension-board-setup-guide) |
| aiov2_ctl GitHub | [https://github.com/hackergadgets/aiov2_ctl](https://github.com/hackergadgets/aiov2_ctl) |
| uConsole GitHub (Official) | [https://github.com/clockworkpi/uConsole](https://github.com/clockworkpi/uConsole) |
| Meshtastic Firmware Releases | [https://github.com/meshtastic/firmware/releases](https://github.com/meshtastic/firmware/releases) |

### Products

| Product | URL |
|---|---|
| AIO v2 Board | [https://hackergadgets.com/products/uconsole-aio-v2](https://hackergadgets.com/products/uconsole-aio-v2) |
| uConsole Upgrade Kit | [https://hackergadgets.com/products/uconsole-upgrade-kit](https://hackergadgets.com/products/uconsole-upgrade-kit) |
| NVMe Battery Board | [https://hackergadgets.com/products/nvme](https://hackergadgets.com/products/nvme) |

## 🔗 Quick Links

### Internal Links
- [🏠 Main Repository](../README.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)
- [✅ Security Checklists](../Checklists/README.md)
- [🔍 OSINT Resources](../OSINT/README.md)
- [📚 Documentation](../Documentation/README.md)
- [🔒 OPSEC Guidelines](../OPSEC/README.md)

## 📊 Repository Statistics

```text
📁 Setup Guides: CM4, CM5, CM5 recovery and experimental Parrot + multiple setup/repair scripts
📖 Covers: OS setup, AIO v2 board, NVMe, WiFi, LoRa, GPS, SDR, RTC
🔄 Section reviewed: October 31, 2026 (physical deployment validation outstanding)
👥 Maintained by: Pacific Northwest Computers (PNWC)
📝 Status: Active & Growing
```

<a id="related-files"></a>
## 📎 See Also

- [CM4-SETUP.md](CM4-SETUP.md) - Full setup guide for CM4 module configuration
- [CM5-SETUP.md](CM5-SETUP.md) - Full setup guide for CM5 module configuration
- [scripts/README.md](scripts/README.md) - Automated post-flash setup scripts for CM4 and CM5
- [../SDR/sdr.md](../SDR/sdr.md) - SDR fundamentals for the RTL-SDR built into the uConsole
- [../Documentation/blackarch.md](../Documentation/blackarch.md) - BlackArch repo for additional pentesting tools on the uConsole
- [../CAD/README.md](../CAD/README.md) - CAD & 3D printing: design printed mounts, antenna brackets, port covers and carry accessories for the uConsole; [mechanical movements](../CAD/OpenSCAD/07-mechanical-movements.md) for sliding covers, latches and antenna positioners

---

<div align="center">

**📖 Build Responsibly: Authorization is MANDATORY for Pentesting**

*A pocket-sized SIGINT and pentesting platform - use it ethically and legally.*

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
