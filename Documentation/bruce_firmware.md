# ⚔️ Bruce Firmware: A Multi-Radio Offensive Platform For ESP32 Hardware

**⚡ Jump to:** [11. Troubleshooting](#-11-troubleshooting) · [Appendix C - Pre-Flight Compliance Checklist (Bruce-Specific)](#️-appendix-c---pre-flight-compliance-checklist-bruce-specific)

[Portable Device Checkouts](./portable-device-checkouts.md#other-listed-platforms) · [SD Card Data & Resources](./portable-device-sd-data.md)

**PNWC Cyberdeck field operations:** [Bruce & M5StickC Plus2 wireless assessment workflow](../Cyberdeck/docs/PORTABLE_WIRELESS_FIELD_DEVICES.md#6-m5stickc-plus2-with-bruce-or-an-alternative-firmware) covers non-disruptive observations, firmware selection, exports and evidence. Hardware-hacking bench operations are outside that Cyberdeck guide.

## 🎯 Purpose

Operational guide to Bruce firmware - the multi-radio ESP32 platform covering sub-GHz (CC1101), NFC/RFID (PN532), IR, FM, NRF24, BLE/HID, and WiFi attack capabilities across M5Cardputer, LilyGo, and Bruce open-hardware boards.

## ⚙️ Function

Covers Bruce’s differences from Evil-M5, a U.S.-focused overview of radio rules and authorization boundaries, per-module operational guidance, supported hardware, flashing, pre-engagement checks, and further resources.

## 🏆 Goal

Help authorized security practitioners understand Bruce’s additional interfaces and capabilities, and check applicable radio rules, device requirements, collection limits, and engagement scope before use.

## 📋 When To Use

- Physical and wireless red-team engagements requiring sub-GHz replay (garage doors, gate openers), NFC/RFID badge cloning, IR control injection, or BLE HID attacks
- When an engagement needs capabilities beyond what Evil-M5 WiFi-only provides
- Amateur-radio activities only when the specific mode, frequency, purpose, equipment, and operator comply with Part 97; a ham license does not authorize every Bruce feature
- Security research on ISM-band protocols in a lab environment with proper authorization

> **Reader prerequisites.** This chapter assumes the foundational material from the previous chapter on the M5Cardputer and Evil-M5Project. Bruce runs on the same Cardputer hardware (and many others), targets the same broad threat-modeling space, but goes much wider - into Sub-GHz, NFC/RFID, IR, FM, and 2.4 GHz NRF24 - which substantially expands the legal and regulatory surface. Working familiarity with FCC Part 15 unlicensed operation, basic ISM-band concepts, ham radio rules where applicable, and the wireless attack primitives covered in the Evil-M5 chapter are assumed.

## 📑 Table Of Contents

- [Current Installation & Alternative Firmware](#-current-installation--alternative-firmware)
- [Firmware Catalog & Installers](#-firmware-catalog--installers)
- [1. What Bruce Is & Where It Sits](#-1-what-bruce-is--where-it-sits)
- [2. Legal & Regulatory Framework - Read Before You Flash](#️-2-legal--regulatory-framework---read-before-you-flash)
- [3. The Hardware](#-3-the-hardware)
- [4. The Software, In Brief](#-4-the-software-in-brief)
- [5. Installation](#-5-installation)
- [6. UI Orientation & Navigation Conventions](#️-6-ui-orientation--navigation-conventions)
- [7. A Note On Web Access - WebUI, WireGuard, TCP Listener](#-7-a-note-on-web-access---webui-wireguard-tcp-listener)
- [8. Module Deep-Dives](#-8-module-deep-dives)
- [9. Playbook - Laboratory Exercises](#️-9-playbook---laboratory-exercises)
- [10. Blue Team - Defenses Against Bruce Capabilities](#-10-blue-team---defenses-against-bruce-capabilities)
- [11. Troubleshooting](#-11-troubleshooting)
- [12. Appendix A - Bruce vs Evil-M5: When To Use Which](#-12-appendix-a---bruce-vs-evil-m5-when-to-use-which)
- [Appendix B - Cardputer Key Bindings (Bruce Build)](#-appendix-b---cardputer-key-bindings-bruce-build)
- [Appendix C - Pre-Flight Compliance Checklist (Bruce-Specific)](#️-appendix-c---pre-flight-compliance-checklist-bruce-specific)
- [Appendix D - Further Reading & Resources](#-appendix-d---further-reading--resources)
- [See Also](#-see-also)

<a id="current-installation--alternative-firmware"></a>
## 📦 Current Installation & Alternative Firmware

For an initial Bruce install, use the [official flasher](https://bruce.computer/flasher)
and the exact board target from [upstream](https://github.com/BruceDevices/firmware).
Review erase behavior and SD assets before switching firmware families. A matching
chip alone does not validate display pins, USB HID or an attached radio module.

| Resource | Role & Compatibility Boundary |
|---|---|
| [GhostESP Revival](./ghostesp-revival.md) | Wi-Fi/BLE observation and capture workflow; distinct ESP-IDF targets and supported interfaces. |
| [NEMO](./nemo-firmware.md) | Compact M5Stack observation/IR alternative; its SD and USB behavior differs by board. |
| [ESP32 Bit Pirate](../HardwareHacking/esp32-bit-pirate.md) | Wired UART/SPI/I2C protocol bench work on supported S3 targets, with separate radio-module requirements. |
| [Evil Crow RF V2](../SDR/evil-crow-rf-v2.md) | Dedicated dual-CC1101/NRF hardware and matched web assets; not an interchangeable Bruce image. |

<a id="firmware-catalog--installers"></a>
## 📦 Firmware Catalog & Installers

| Resource | Description |
|---|---|
| [ESP32 & Related Firmware Catalog](./esp32-security-firmware-catalog.md) | Primary upstream projects, supported targets, use-cases & dated activity notes |
| [Firmware Web Flashers](./firmware-web-flashers.md) | Dedicated installers plus a separate multi-device/multi-firmware reference |

<a id="1-what-bruce-is-and-where-it-sits"></a>
## 📌 1. What Bruce Is & Where It Sits

If Evil-M5Project is the Wi-Fi specialist, **Bruce** is the multi-radio swiss army knife. The same Cardputer that runs Evil-M5 can be reflashed with Bruce and gain - among other things - sub-GHz transmit and replay (with a CC1101), 13.56 MHz NFC read/clone (with a PN532), 125 kHz RFID, IR transmit/receive, FM broadcast, NRF24-based 2.4 GHz operations, BLE spoofing and HID, and a JavaScript interpreter for automating attack sequences.

Bruce is open source under the **AGPL-3.0**, maintained by pr3y with extensive contributions from bmorcelli (cross-device porting and core), IncursioHack (RF/RFID), and a wide contributor base. The project's official home is `https://bruce.computer` and the canonical repository is `github.com/BruceDevices/firmware` (previously `github.com/pr3y/Bruce` - that path now permanently redirects to BruceDevices). As checked on 2026-11-25, the latest published release is **Bruce 1.17**, released on 2026-11-12. Check the [upstream releases](https://github.com/BruceDevices/firmware/releases) before installation because this project changes frequently.

Release 1.17's notes include fixes for unintended continuous 2.4 GHz transmissions and unauthenticated ESP-NOW command execution. Use a current upstream build and review its security-relevant release notes before connecting a device to a network or enabling radio features.

Where Evil-M5 is wiki-driven and feature-stable, Bruce is release-driven, ships a polished **official Web Flasher** (`https://bruce.computer/flasher`), maintains an active Discord, and has its own ecosystem of open-hardware boards (Smoochiee V2, Bruce RF Reaper). For the practicing security professional, the practical implication is:

- **Use Evil-M5 when the engagement is Wi-Fi-focused.** The captive-portal flow and KARMA tooling are mature and the wiki documents them in operational detail.
- **Use Bruce when you need anything beyond Wi-Fi** - IR for testing a kiosk's remote control, 13.56 MHz cloning of an access badge, CC1101 sub-GHz replay against a garage door or rolling-code target, or BLE HID injection. Bruce's WiFi feature set overlaps with Evil-M5 (Evil Portal, deauth, beacon spam, wardriving, Responder) but is less feature-rich on that one axis.

The two firmwares are not mutually exclusive - flashing back and forth takes a couple of minutes. Many practitioners keep both binaries handy.

<a id="2-legal-and-regulatory-framework---read-before-you-flash"></a>
## ⚖️ 2. Legal & Regulatory Framework - Read Before You Flash

The Evil-M5 chapter discusses computer-access and interference law. Bruce also includes transmit-capable features across additional interfaces. Which rules apply depends on the frequency, service, device, technique, conduct, and jurisdiction; a feature being present in firmware does not establish that its use is authorized. The references below are a U.S.-focused starting point, not a determination that a particular use is lawful:

- **47 U.S.C. § 301** - Establishes the general federal licensing framework for radio transmission. FCC rules also provide limited paths for operation without an individual license, including compliant Part 15 devices; a radio's ability to transmit on a frequency does not itself authorize operation. See [47 U.S.C. § 301](https://uscode.house.gov/us/usc/119-120/t47/s301/) and [47 CFR § 15.1](https://www.ecfr.gov/current/title-47/section-15.1).
- **47 U.S.C. § 302a** - Authorizes FCC rules on devices capable of causing harmful interference; subsection (b) restricts specified dealings in and use of devices that do not comply with applicable FCC rules. It is not a blanket statutory ban on every unlicensed transmitter. See [47 U.S.C. § 302a](https://uscode.house.gov/us/usc/119-120/t47/s302a/).
- **47 U.S.C. § 333** - Prohibits willful or malicious interference with radio communications of a station licensed or authorized under Title 47, or operated by the U.S. Government. The rule's application depends on the facts; FCC has pursued intentional Wi-Fi blocking in particular cases, but Wi-Fi deauthentication frames should not be conflated with RF power jamming. Forfeiture ceilings vary by violation and are adjusted over time; see [47 U.S.C. § 333](https://uscode.house.gov/us/usc/119-120/t47/s333/) and [47 CFR § 1.80](https://www.ecfr.gov/current/title-47/section-1.80).
- **18 U.S.C. § 1030** (CFAA), Wiretap Act, and ECPA - Same considerations as Evil-M5 for credential capture and intercepted traffic.
- **47 CFR Part 15** - Provides specific paths to operate certain compliant devices without an individual license, subject to technical and operational conditions. 902-928 MHz and 2.4 GHz have rules for specified device types; 433 MHz is not one of the U.S. Part 18 ISM bands and any transmission there must meet a specific applicable rule. A CC1101's frequency range alone does not authorize transmission. Part 15 operation must not cause harmful interference and must accept interference. See [§ 15.5](https://www.ecfr.gov/current/title-47/section-15.5), [§ 15.231](https://www.ecfr.gov/current/title-47/section-15.231), [§ 15.247](https://www.ecfr.gov/current/title-47/section-15.247), and [§ 18.301](https://www.ecfr.gov/current/title-47/section-18.301).
- **47 CFR Part 95 / Part 97** - Personal radio services (FRS, GMRS, MURS, CB) and Amateur Radio, respectively. Some sub-GHz frequencies a CC1101 can hit overlap with these allocations; transmitting on them without the required license or service authorization is a violation.
- **47 CFR Part 73 / Part 15** - FM broadcast stations operate under Part 73 authorization. Separately, [§ 15.239](https://www.ecfr.gov/current/title-47/section-15.239) provides a narrow low-power path in 88-108 MHz for compliant intentional radiators meeting its 200 kHz bandwidth, field-strength, out-of-band, and other applicable requirements. Do not assume a Bruce-compatible module or build meets those conditions or has required equipment authorization.
- **State analogues** - Washington's RCW chapter 9A.90 (Washington Cybercrime Act, including 9A.90.060 Electronic Data Service Interference) and Oregon's ORS 164.377 (computer crime) cover the digital-side attacks just as for Evil-M5.

![Decision flow for checking radio authorization, equipment rules, target permission, and engagement scope before using Bruce transmit features.](../assets/diagrams/bruce-radio-authorization-check.svg)

A practical check before any transmission: identify the exact frequency and service, confirm a rule or license authorizes that device and mode, verify equipment authorization and technical limits, and confirm the engagement permits the target-system activity. Permission from a system owner does not replace radio authorization; a shielded room or private property is not a general FCC exemption. If a requirement is uncertain, do not transmit until it is resolved. For the United States, the FCC says consumers may not operate signal jammers; do not use Bruce’s jammer functions. See the [FCC consumer enforcement advisory](https://docs.fcc.gov/public/attachments/DA-12-1642A1.pdf).

The following contexts may reduce some risks, but do not by themselves establish that an operation is lawful:

1. **For receive-only work**, limit collection to communications you are permitted to receive, and handle, use, and disclose captured data lawfully. Receiving does not itself authorize retransmission; interception restrictions can still apply. For transmission, separately verify a valid FCC rule or service authorization, equipment compliance, and permission to test the target system. See [18 U.S.C. § 2511](https://uscode.house.gov/us/usc/t18/s2511/).
2. **Under a signed ROE that explicitly enumerates the radio bands and techniques** - many ROE templates address WiFi but say nothing about sub-GHz or NFC. If you intend to clone a 125 kHz badge or replay a 433 MHz rolling code, the ROE must say so.
3. **In a shielded or attenuated lab**, containment can reduce unintended emissions and exposure, but it is not automatically an FCC exemption or a substitute for required authority, compliant equipment, and target authorization. Validate the setup and applicable rules before any transmission.

A practical control: leave transmit-capable modules disconnected unless the planned operation has passed the radio-rule, equipment, target authorization, and scope checks. For receive-only collection, separately assess whether interception, recording, use, or disclosure is permitted.

The Bruce authors publish the firmware for legal red-team and educational use under the AGPL and disclaim responsibility for misuse. So do I. So should you in any deliverable you produce.

A compliance checklist tailored to Bruce's broader regulatory surface appears in Appendix C.

<a id="3-the-hardware"></a>
## 🔌 3. The Hardware

### 3.1 Compatible Devices

Bruce runs on a substantially wider set of hardware than Evil-M5. The compatibility snapshot below is based on release 1.15; it is not a guarantee that every listed feature is unchanged or supported in 1.17. Verify the exact board and peripheral against the current [upstream release notes](https://github.com/BruceDevices/firmware/releases) and compatibility docs before buying or flashing hardware:

| Device | CC1101 (Sub-GHz) | NRF24 (2.4 GHz) | FM Radio | PN532 (NFC) | Mic | BadUSB | RGB | Speaker | Notes |
|---|---|---|---|---|---|---|---|---|---|
| M5Cardputer (and Adv) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | NS4168 | Most feature-complete M5 target |
| M5StickC PLUS / PLUS2 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓¹ | - | Tone | StickCPlus is the budget option |
| M5Core BASIC / Core2 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓¹ | - | varies | The "stack" form factor |
| M5CoreS3 / CoreS3 SE | ✓ | ✓ | ✓ | ✓ | - | ✓ | - | - | ESP32-S3 successor to Core2 |
| JCZN CYD-2432S028 | ✓ | ✓ | ✓ | ✓ | - | ✓¹ | - | - | "Cheap Yellow Display"; LITE_VERSION for launchers |
| Lilygo T-Embed CC1101 | ✓ (integrated) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Best out-of-box sub-GHz support |
| Lilygo T-Embed | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | T-Embed without integrated CC1101 |
| Lilygo T-Display-S3 | ✓ | ✓ | - | - | - | ✓ | - | - | Bare display board |
| Lilygo T-Deck / T-Deck Plus | ✓ | - | - | - | - | ✓ | - | - | QWERTY trackball form |
| Lilygo T-Watch-S3 | - | - | - | - | - | ✓ | - | - | Wearable form factor |
| Lilygo T-LoRa Pager | - | - | - | - | - | ✓ | - | - | LoRa-equipped pager form |
| Smoochiee V2 | ✓ | ✓ | - | ✓ | - | ✓ | - | - | Community open-hardware PCB |
| Bruce RF Reaper | ✓ | ✓ | - | ST25R3916 | - | ✓ | ✓ | - | NFC reader is different IC |
| Generic ESP32-C5 | ✓ | ✓ | - | ✓ | - | - | - | - | New-generation Espressif silicon |

¹ Core, CYD, and StickC BadUSB require additional configuration documented in the Bruce wiki.

The headline implication for your kit: **the Cardputer (especially the Adv revision with the better antenna) is the most feature-complete handheld for Bruce.** If you want the best out-of-box sub-GHz experience and don't already own a Cardputer, the **Lilygo T-Embed CC1101** is the purpose-built choice - its integrated CC1101 + battery + display make it the closest thing to a "Bruce Flipper Zero" on the market.

<a id="32-required-and-optional-accessories"></a>
### 3.2 Required & Optional Accessories

For the Cardputer running Bruce, beyond the items already needed for Evil-M5:

- **CC1101 module (for sub-GHz).** The M5Stack RF433 T/R unit plugs into the Grove port and gives 433 MHz transmit/receive. For the full 300-348 / 387-464 / 779-928 MHz range, an external CC1101 board, which is an SPI device: the two Grove signal pins carry only GDO0 and CSN, and SCK, MOSI, MISO, 3.3 V and ground come from the microSD bus (through a microSD breakout board). On the Cardputer-Adv, the [M5Stack Cap CC1101](https://docs.m5stack.com/en/arduino/projects/cap/cap_cc1101) plugs in without wiring. Check the [Bruce wiki](https://wiki.bruce.computer/) for your board. Bruce supports configurable TX/RX pins in the Config menu.
- **PN532 module (for 13.56 MHz NFC).** M5Stack sells a PN532 unit; the firmware also supports PN532Killer variants. Required for any NFC/RFID read, write, or clone operation.
- **NRF24L01+ module (for 2.4 GHz NRF24 features).** Off-the-shelf NRF24 modules wire to the Grove port. Used for the NRF24 jammer and 2.4 GHz spectrum visualizer. Power-sensitive - many cheap NRF24 modules need a decoupling cap or a dedicated regulator to behave.
- **Faraday bag / shielded enclosure.** More important for Bruce than for Evil-M5 because sub-GHz signals propagate much farther than 2.4 GHz. A properly attenuated bench setup is strongly preferred over "I'll just do this in my office."

The Lilygo T-Embed CC1101 includes the CC1101 on the same PCB as the ESP32-S3, eliminating the wiring step. No separate module needed. For a printed sleeve that adds a GPS module and SMA antenna to this handset, see the [T-Embed + GPS cradle tutorial](../CAD/OpenSCAD/04-tutorial-gps-cradle.md).

<a id="4-the-software-in-brief"></a>
## ⚡ 4. The Software, In Brief

**M5StickC Plus2 source companion:** [HackStarterPack reviewed lab](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) covers model-specific external CC1101/CH9329 and safe use of IR/BLE/portal references. The upstream repo is not a Bruce firmware distribution.

### 4.1 Feature Inventory (Cardputer + Full Module Set)

Bruce organizes features into top-level radio domains, plus utility categories. The inventory below is a release 1.15 snapshot, not a complete 1.17 feature list; check the [current upstream release notes](https://github.com/BruceDevices/firmware/releases) and project docs before relying on a particular feature:

**WiFi (overlaps significantly with Evil-M5)**
- Connect to WiFi / WiFi AP / Disconnect
- WiFi attacks: Beacon Spam, Target Attack (info, target deauth, EvilPortal + deauth), Deauth Flood (multi-target)
- Wardriving (Wigle-format CSV output)
- TelNet, SSH clients
- Raw Sniffer
- TCP Client / TCP Listener
- Evil Portal (captive portal with on-device admin)
- Host scan with TCP port scanning
- Responder (LLMNR/NBT-NS/MDNS poisoner)
- ARP Spoofing / ARP Poisoning
- WireGuard tunneling (operate the device through a remote WireGuard endpoint)
- Brucegotchi (Pwnagotchi-friend + Pwngrid spam: name flooding and "doscreen" of nearby Pwnagotchi devices)

**BLE**
- BLE Scan
- Bad BLE (Ducky scripts delivered over BLE HID)
- BLE Keyboard (Cardputer and T-Deck only - acts as a Bluetooth keyboard for a paired host)
- iOS Spam (the "Apple Juice" advertisement-flood DoS)
- Windows Spam
- Samsung Spam
- Android Spam
- Spam All (cycles through all four)

**Sub-GHz RF (requires CC1101 or compatible module)**
- Scan / Copy (capture an OOK / ASK signal)
- Custom SubGhz replay (Flipper-Zero-style stored-signal replay)
- Spectrum analyzer
- Jammer (Full - continuous square wave; Intermittent - PWM-modulated jam)
- Replay (re-transmit a captured signal)
- Configurable TX pin, RX pin, module type, and frequency

**RFID / NFC**
- Read tag (13.56 MHz via PN532)
- Read 125 kHz (low-frequency RFID)
- Clone tag
- Write NDEF records
- Amiibolink integration (write Amiibo dumps)
- Chameleon integration
- Write / Erase / Save / Load arbitrary data
- (Tag emulation is not yet supported on Cardputer; planned)

**IR**
- TV-B-Gone (cycles power codes for thousands of TV models)
- IR Receiver (capture remote codes)
- Custom IR: NEC, NEC-extended, SIRC, SIRC15, SIRC20, Samsung32, RC5, RC5X, RC6
- Configurable TX/RX pins

**FM**
- Broadcast standard (transmit on the 88-108 MHz commercial FM band - see legal section)
- Broadcast reserved (transmit on the FCC-reserved sub-band)
- Broadcast stop
- (FM spectrum, traffic-announcement hijack, and full config are planned but not yet shipped)

**NRF24 (requires NRF24L01+ module)**
- NRF24 Jammer
- 2.4 GHz spectrum visualizer
- (Mousejack not yet implemented)

**Scripts**
- JavaScript Interpreter (project: Doolittle, by justinknight93). Bruce can execute JS programs from SD card or LittleFS, with access to most of the firmware's offensive primitives. This is the major differentiator vs Evil-M5: you can scripted attack chains in JS instead of menu-driven sequences.

**Connect (ESPNOW)**
- Bruce-to-Bruce file send / receive
- Send / receive commands between paired Bruce devices

**Others**
- Microphone spectrum visualizer
- QR codes (custom, and Brazil PIX-format bank-transfer codes)
- SD Card Manager (image viewer, file info, Wigle uploader, audio player, text viewer)
- LittleFS Manager (browse the internal filesystem)
- WebUI (browser-based control panel: SDCard manager, SPIFFS/LittleFS manager, HTML serving)
- Megalodon (additional Wi-Fi attack mode)
- BadUSB with LittleFS and SDCard payload sources
- USB Keyboard (Cardputer and T-Deck - pass-through HID)
- iButton (1-Wire key emulation/reading)
- LED Control

**Clock**
- RTC support
- NTP-based time adjust (over Wi-Fi)
- Manual time adjust

**Config**
- Brightness, dim time, orientation, UI color, boot sound, restart, sleep

A note on "LITE_VERSION": some devices (particularly CYD-2432S028 and M5StickC PLUS) ship a stripped build for compatibility with the M5Launcher loader. TelNet, SSH, WireGuard, ScanHosts, RawSniffer, Brucegotchi, BLEBacon, BLEScan, and the JS interpreter are excluded from those builds. Cardputer runs the full build by default.

<a id="5-installation"></a>
## 📦 5. Installation

Bruce ships polished install tooling. There are four supported paths, in order of ease:

### 5.1 Path A - Official Web Flasher (Recommended)

The simplest install, no software needed beyond a Chromium-based browser with WebSerial support (Chrome, Edge, Brave, Opera - Firefox and Safari do not implement WebSerial).

1. Navigate to `https://bruce.computer/flasher`.
2. Select your device from the picker (M5Stack / Lilygo / CYD / ESP32 / Custom Boards / Launcher).
3. Put the device into download mode:
   - **Cardputer:** Turn off and unplug from USB. Hold the G0 button (upper-right corner). With G0 still held, connect via USB. Release G0.
   - **M5StickC / PLUS:** Turn off. Connect one end of a jumper wire to GND and the other to G0. Plug in USB. Remove the jumper.
   - **T-Embed / T-Embed CC1101:** Hold the encoder center button while pressing RST. On the CC1101 variant, the RST button is on the board beside the ESP32-S3.
   - **T-Deck:** Hold the trackball/trackpad center while pressing RST (left side).
4. Click **Connect** in the flasher; select the device's serial port.
5. Click **Flash**. The web flasher streams the binary over WebSerial and verifies.
6. On Linux, if the port permissions block you, run: `sudo setfacl -m u:$USER:rw /dev/ttyACM0` (temporary until the device is re-plugged), or add yourself to the `dialout` group (`uucp` on Arch) and log in again.

The web flasher is the path the Bruce team recommends because it always ships the latest release and handles the device-specific binary selection automatically.

### 5.2 Path B - M5Burner (M5Stack Devices Only)

For Cardputer, StickC, Core, etc., M5Burner works the same as for Evil-M5:

1. Download M5Burner from `https://docs.m5stack.com/en/download`.
2. Navigate to your device family. Search "Bruce" in the firmware list.
3. **Verify the listing is uploaded by "owner" and has photos** - third-party uploads exist and should be avoided.
4. Click Download → Burn → select port → confirm.

### 5.3 Path C - esptool (Any Supported Device, Any OS)

The most flexible path. Useful when scripting, when working with custom boards, or when you want a known-state install:

1. Install `esptool`: `pipx install esptool` (or `pip install esptool` in a venv; esptool 5.x needs Python 3.10+). Since v5 the command is `esptool` and `esptool.py` is a deprecated alias.
2. Download the binary matching your device from the Releases page at `https://github.com/BruceDevices/firmware/releases`. Filenames follow the pattern `Bruce-<board>.bin` (e.g. `Bruce-m5stack-cardputer.bin` in release 1.17); the version is the release tag, not part of the filename.
3. Put the device into download mode (Cardputer: hold G0 while plugging in USB).
4. Flash:
   ```bash
   esptool --port /dev/ttyACM0 write-flash 0x00000 Bruce-m5stack-cardputer.bin
   ```
   Adjust port and filename as needed. On Windows, the port looks like `COM3`.
5. Disconnect and reconnect; the device boots into Bruce.

### 5.4 Path D - Build From Source (PlatformIO)

Build from source when you need to track unreleased commits, add a custom payload, or target an unsupported board. Bruce uses PlatformIO, not Arduino IDE:

1. Install Python 3, then VS Code with the PlatformIO IDE extension (or PlatformIO Core CLI).
2. Clone the repository:
   ```bash
   git clone https://github.com/BruceDevices/firmware.git Bruce
   cd Bruce
   ```
3. Open the folder in VS Code. PlatformIO auto-detects `platformio.ini` and configures the build environments.
4. In the PlatformIO sidebar, expand the environment matching your device (e.g., `m5stack-cardputer`, `m5stack-cardputer-adv`, `lilygo-t-embed-cc1101`).
5. Click **Build** to compile, then **Upload** with the device in download mode.
6. The project includes Docker support (`docker-compose.yml`) for reproducible builds on isolated systems.

The partition layouts ship as `custom_4Mb.csv`, `custom_4Mb_full.csv`, `custom_8Mb.csv`, and `custom_16Mb.csv` - pick the one matching your flash size if you need to customize.

### 5.5 SD Card Preparation

Bruce uses the SD card differently from Evil-M5 - there is no required folder structure for the firmware to boot. SD card content is used by specific modules:

- BadUSB looks for Ducky Script payloads (default extension `.txt`) under a `BadUSB` folder
- Wardriving writes Wigle CSVs into a `wigle` folder
- Sub-GHz, IR, and RFID save/load operations create their own files
- The JS interpreter loads scripts from anywhere on the card or from LittleFS
- The WebUI's file manager can browse and serve from both filesystems

You can run Bruce productively with no SD card at all - most module storage falls back to internal LittleFS - but for wardriving, captured handshakes, and any meaningful operational use, an 8-32 GB FAT32 card is essential.

### 5.6 First Boot Verification

After flashing and re-powering, you should see:

1. The Bruce banner / boot logo
2. A boot tone (unless disabled)
3. The top-level menu: **WiFi / BLE / RF / RFID / IR / FM / NRF24 / Others / Clock / Connect / Config**
4. A status bar showing battery, time, and WiFi state

If the device boots to a blank screen, the most common cause on Cardputer is a flash-size mismatch - reflash with the correct partition layout.

<a id="6-ui-orientation-and-navigation-conventions"></a>
## 🗂️ 6. UI Orientation & Navigation Conventions

Bruce uses different per-device input conventions because it runs on radically different form factors. For the Cardputer specifically:

| Key | Action |
|---|---|
| `Fn` + `;` / `.` / `,` / `/` | Up / Down / Left / Right navigation |
| `Fn` + `` ` `` (backtick) | Escape / back |
| `Enter` | Select / confirm |
| `Backspace` | Clear / cancel input |
| Alphanumerics | Direct text entry where prompted |
| `G0` (top-right button) | Hardware menu shortcut on some firmware screens |

For other devices, the conventions adapt: M5Stick uses the three hardware buttons + power-button-as-back; T-Embed uses the rotary encoder; T-Deck uses its QWERTY keyboard and trackball; T-Watch uses touch. The Bruce UI is consistent in *layout* across devices but the *input mapping* changes - the wiki has per-device pages.

A practical orientation note: Bruce's main menu is wider than Evil-M5's - eight to ten top-level categories vs Evil-M5's flat list of attacks. Spend a few minutes navigating each menu before starting any operational use; muscle memory for "which submenu is the sub-GHz scanner under" matters when you're trying to run an exercise without looking down.

<a id="7-a-note-on-web-access---webui-wireguard-tcp-listener"></a>
## 🔑 7. A Note On Web Access - WebUI, WireGuard, TCP Listener

Three Bruce features deserve mention up front because, like Evil-M5's Admin WebUI and Reverse TCP Tunnel, they change the device's network posture:

- **WebUI.** Bruce's web interface is reachable from the device's SoftAP or, when joined to a network, on a LAN IP. Through it, you can browse the SD card and LittleFS, run BadUSB payloads, send IR signals, and access most other modules from a browser. Convenient for demos and headless deployments. **Secure it with a strong password.**
- **WireGuard tunneling.** Bruce can join a WireGuard mesh as a client. Combined with a VPS, this gives you out-of-band remote access without the inbound port-forward complexity of the Evil-M5 Reverse TCP Tunnel. Operationally equivalent - and equivalent in legal risk if deployed without authorization.
- **TCP Listener.** A simple TCP server you can run on the device for incoming connections. Used during engagements as a quick-and-dirty exfil endpoint or callback receiver. Easy to leave running by accident; remember to stop it before moving on.

All three are off by default. Leave them off until your use case justifies them.

<a id="8-module-deep-dives"></a>
## 💻 8. Module Deep-Dives

Bruce's feature list is too broad to cover exhaustively. The sections that follow are the modules a security practitioner is most likely to use, with cross-references to Evil-M5 where the technique is identical (e.g., WiFi deauth) and detail where Bruce introduces something Evil-M5 does not (sub-GHz, NFC, IR).

### 8.1 WiFi - The Basics, Briefly

Bruce's WiFi attack set overlaps almost entirely with Evil-M5: connect, AP mode, beacon spam, target deauth, deauth flood, evil portal (with optional concurrent deauth), wardriving, RAW sniffer, host/port scan, Responder (LLMNR/NBT-NS poisoning).

Procedurally these are near-identical to the Evil-M5 chapter's coverage. Two Bruce-specific notes:

- **Captive portal behavior.** A test device can imitate a sign-in page. Plaintext portal traffic and any retained submissions are sensitive. For a defensive assessment, document unexpected redirects and logins without entering real credentials, and verify the AP and client configuration against the approved inventory.
- **Brucegotchi** is a deliberate cousin to Evil-M5's PwnGridSpam: it can act as a friend to nearby Pwnagotchi devices, flood the local Pwngrid mesh with spurious peer identifiers, and "DoScreen" Pwnagotchi displays with long names and rendered faces. Niche, but the only tool I know of that does this specifically.

If your engagement is primarily a Wi-Fi assessment, Evil-M5 is the more developed tool. If you need WiFi attacks *alongside* sub-GHz or NFC operations, Bruce keeps everything under one menu.

<a id="82-ble---spoofing-hid-and-ble-spam"></a>
### 8.2 BLE - Spoofing, HID & BLE Spam

**BLE Scan.** Standard BLE advertisement listener. Useful for inventory and for verifying that a target BLE peripheral is in range.

**Bad BLE.** The BLE equivalent of BadUSB. Bruce advertises itself as a Bluetooth HID device; once a host pairs (or auto-connects), Bruce delivers a Ducky Script payload as keystrokes over BLE. Useful in environments where a USB HID device would be visible but a BLE keyboard would not. Same defensive caveats apply: device-control policies that block unknown HID devices defeat this.

**BLE Keyboard.** A more deliberate version of Bad BLE - Bruce acts as a regular BLE keyboard for an authorized host, useful for remote control of a paired laptop. Cardputer and T-Deck only.

**BLE Spam (iOS / Windows / Samsung / Android / All).** This is the consumer-visible "Apple Juice" attack family. Bruce broadcasts crafted BLE advertisements that trigger pairing prompts, AirPods popups, Nearby Share dialogs, or "set up new device" UI on nearby phones. The result is a denial-of-service: target devices become unusable while the spam runs.

**Important caveat on BLE Spam.** This is presumptively a § 333 willful-interference violation in the United States. Even though the BLE advertisements are within Part 15 ISM-band power limits, they are deliberately crafted to disrupt other devices' normal operation. Run it only in a fully isolated environment with no third-party BLE devices in range.

### 8.3 Sub-GHz RF (CC1101)

This is the marquee Bruce capability that Evil-M5 lacks. With a CC1101 attached (either via a Grove module on Cardputer or natively on the T-Embed CC1101), Bruce can scan, capture, replay, and transmit on roughly **300-348 MHz**, **387-464 MHz**, and **779-928 MHz** - encompassing most common garage-door, gate, alarm, weather-station, and ISM-band remote control frequencies. Frequency limits depend on the CC1101 variant.

**Procedure (capture and replay):**
1. Wire the CC1101 module as described in [3.2](#32-required-and-optional-accessories) (Grove for GDO0 and CSN, microSD bus for SPI and power), or plug an RF433 unit into Grove. Set TX pin, RX pin, and module type under **RF → Config**.
2. Set the frequency. For US 433 MHz remotes (garage doors, alarm sensors, weather stations), 433.92 MHz is the typical center. For 915 MHz remotes (some North American door locks, sensors), 915.00 MHz.
3. **RF → Scan/Copy.** The device listens on the configured frequency and shows incoming signals as raw modulation traces. Activate your target remote in the device's vicinity; Bruce captures the burst.
4. Save the capture to SD card or LittleFS if you want to keep it.
5. **RF → Replay.** Select the saved capture; Bruce retransmits it at the configured frequency. If the target device uses fixed-code OOK/ASK modulation, the replay re-triggers it.

**Procedure (jammer):**
1. Configure the frequency in the Config menu.
2. **RF → Jammer Full** transmits a continuous square wave at the configured frequency, blocking reception within the radio's effective range.
3. **RF → Jammer Intermittent** transmits a PWM-modulated jam that defeats some receivers that filter out continuous-carrier interference.

**Legal status.** Do not use jammer functions over the air. In the U.S. the [FCC says](https://www.fcc.gov/general/jammer-enforcement) that using a jammer violates federal law, with no exemption for a business, classroom, home or vehicle; only authorized federal law enforcement can be allowed to use one. A client's written permission or rules of engagement cannot authorize it, and physical shielding is not itself a legal safe harbor. Replaying a capture is a new transmission, so verify the applicable FCC rule or service authorization and target-system permission. Signal ownership alone is not the § 301 test. Receive-only spectrum observation does not transmit, but interception, use, or disclosure of captured communications may be restricted by [18 U.S.C. § 2511](https://uscode.house.gov/us/usc/t18/s2511/).

**Defenses.** Rolling-code receivers (KeeLoq, modern Z-Wave / Zigbee security, AES-encrypted protocols) defeat naive replay - the captured code is invalidated by the first replay attempt. Targets that are vulnerable to Bruce's basic replay are *fixed-code OOK/ASK remotes*, which include many cheap garage doors, gate remotes, and toy-grade door locks. The mitigation is: replace fixed-code hardware with rolling-code or encrypted alternatives. Customers running fixed-code access controls deserve to be told this in plain language during an engagement debrief.

<a id="84-nfc-and-rfid-pn532--125-khz"></a>
### 8.4 NFC & RFID (PN532 + 125 kHz)

With a PN532 attached, Bruce reads, writes, and clones 13.56 MHz MIFARE Classic tags (and other ISO 14443A variants). With a 125 kHz module, it handles the older low-frequency RFID standards common in legacy access control.

**Procedure (read and clone a MIFARE Classic):**
1. **RFID → Config → RFID Module → PN532**. The PN532 uses one fixed I²C address, 0x24 (7-bit; 0x48/0x49 in 8-bit read/write form). The board's jumpers or switches select HSU, I²C or SPI mode, not the address.
2. **RFID → Read tag**. Hold the tag against the PN532 antenna; Bruce reads UID, manufacturer block, and any readable sectors.
3. Note any sectors that come back as "auth failed" - those use non-default keys. Bruce can attempt the well-known key dictionary (default keys, MFOC-style attacks) depending on firmware version.
4. **RFID → Clone tag**. Place a writable MIFARE tag against the antenna; Bruce writes the captured data.

**125 kHz operations** are simpler - there is essentially no on-card security on low-frequency RFID, just an ID number. Bruce reads, stores, and replays the ID. Many corporate badge systems still use 125 kHz EM4100 cards, which are trivially cloneable; that's a finding in itself.

**NDEF write** is useful for testing NFC tag deployments - write a URL or contact record to a tag and verify the target device handles it as expected. Less an attack than a diagnostic tool.

**Tag emulation** is *not* currently supported on Cardputer. Some Bruce builds on specific hardware (T-Embed CC1101 with appropriate firmware revision) can emulate basic ISO 14443A. The Bruce team's wiki tracks this; check before relying on it.

**Defenses.** MIFARE Classic with the default keys is the canonical "this should not still be in production" finding in 2026. The fix is migration to MIFARE DESFire, iCLASS SE, or HID Seos. For 125 kHz, the fix is migration off 125 kHz entirely.

<a id="85-ir---tv-b-gone-and-custom-ir"></a>
### 8.5 IR - TV-B-Gone & Custom IR

The Cardputer has a built-in IR emitter, so no module is needed for IR transmission. Reception requires an external IR receiver wired to a GPIO.

**TV-B-Gone.** Cycles through a database of remote power codes for thousands of TV models. Originally a Mitch Altman invention; ported into Bruce via the HAKRWATCH code base. Press a key, point at a TV, watch it turn off. Useful for waiting-room remediation demonstrations, less useful operationally.

**IR Receiver.** Captures and stores incoming IR codes. Combined with **Custom IR** (which lets you specify NEC, NEC-extended, SIRC, SIRC15, SIRC20, Samsung32, RC5, RC5X, or RC6 encoding and a raw value), you can clone any remote into the Cardputer and use it as a universal replacement. Functional, not attack-focused - but if your engagement involves a target that uses IR-based access control (some legacy door systems do), this is the tool.

**Legal note.** IR is non-radio; no FCC issues. Acting on a target's hardware (e.g., powering off a kiosk you don't control) is a property/access issue, not an RF issue.

### 8.6 FM Broadcast

Bruce can transmit on the 88-108 MHz FM broadcast band when wired to a compatible KT0803-family module. Three modes ship: Broadcast Standard (the public FM band), Broadcast Reserved (the FCC-reserved sub-bands), and Broadcast Stop.

**Useful for:** Demonstrating how trivially an unauthorized transmitter can be set up. The "Mr. Robot demo," where a $20 module pulls live audio into a target environment, is a memorable awareness piece in client briefings.

**Legal status.** FM broadcast service requires the applicable FCC authorization. A separate, narrow Part 15 pathway exists under [47 CFR § 15.239](https://www.ecfr.gov/current/title-47/section-15.239) for compliant low-power intentional radiators in 88-108 MHz, subject to a 200 kHz bandwidth, field-strength, out-of-band-emission, and equipment-authorization requirements. Do not assume a KT0803 module or a Bruce build meets those conditions. Shielding can reduce unintended emissions but does not automatically create a legal exemption.

<a id="87-nrf24---24-ghz-jammer-and-spectrum"></a>
### 8.7 NRF24 - 2.4 GHz Jammer & Spectrum

With an NRF24L01+ module attached, Bruce offers:

- **NRF24 Jammer.** Blasts the 2.4 GHz band, disrupting Wi-Fi, Bluetooth, Zigbee, and other 2.4 GHz consumer protocols within range.
- **2.4 GHz Spectrum.** Receive-only spectrum visualization; useful for confirming a target's channel use.
- Mousejack is listed as planned but not yet implemented as of release 1.15.

**Legal status of the jammer:** Do not transmit with jammer functions. The [FCC says](https://www.fcc.gov/general/jammer-enforcement) that using a jammer violates federal law with no exemption for business, classroom, home or vehicle use, and client permission does not change that. §§ 301, 302a, and 333 cover different acts. Receive-only spectrum visualization does not itself transmit, but captured communications may still be subject to interception, use, or disclosure restrictions. See [18 U.S.C. § 2511](https://uscode.house.gov/us/usc/t18/s2511/).

### 8.8 BadUSB (and Bad BLE Recap)

Bruce's BadUSB implementation supports payloads from either the SD card or the internal LittleFS, with new HID engine refinements relative to early versions:

1. Place a Ducky Script payload (`.txt`) on SD or upload it via the WebUI's LittleFS manager.
2. **Others → BadUSB → Select payload → choose the file.**
3. Plug the Cardputer into the target host. The device enumerates as a USB HID keyboard.
4. **Run.** The payload executes at HID typing speed.

The WebUI exposes payload management in a browser - useful for rapid iteration without ejecting SD or re-uploading.

For Bad BLE, the same payload format works but delivery is over BLE HID instead of USB. The target host must allow pairing or already trust the device.

**Defenses.** Same as covered in the Evil-M5 chapter - USB device-control policy (Windows Device Installation Restrictions or Defender for Endpoint device control, macOS "Allow accessories to connect" on Apple silicon plus MDM, Linux usbguard), EDR rules on rapid-keystroke HID enumeration, and physical security on unattended workstations. For Bad BLE specifically, BLE pairing prompts on modern OSes (iOS, Android, Windows 11, macOS) require user confirmation - that confirmation is the defense, and user training is the mitigation.

### 8.9 JavaScript Interpreter

Bruce's standout differentiator from Evil-M5 is the built-in JavaScript runtime (project name: Doolittle). Scripts live on SD or LittleFS and have programmatic access to most of Bruce's offensive primitives - Wi-Fi scans, BLE operations, BadUSB delivery, IR transmission, screen drawing, and HTTP.

**Typical use cases:**
- **Automated attack chains.** Script a sequence that scans for a specific target SSID, waits until it appears, then triggers an evil portal automatically.
- **Custom payload delivery.** Write a JS wrapper that fingerprints the target host (via BadUSB-typed reconnaissance commands), then selects an appropriate follow-on payload based on the response.
- **Demonstrations.** Build a one-button demo that walks through a complete attack chain for a client briefing without manual menu navigation.

**Procedure:**
1. Place a `.js` file on SD card or in LittleFS.
2. **Others → Scripts → JavaScript Interpreter → select your file.**
3. The script runs; output (depending on what the script does) appears on screen or writes to files.

The Doolittle reference docs and example scripts are in the Bruce wiki's Interpreter page. Note that the JS interpreter is excluded from LITE_VERSION builds (M5Launcher-compatible variants).

### 8.10 WireGuard Tunneling

Bruce can join a WireGuard mesh as a peer. Configure with the standard endpoint, public key, allowed IPs, and DNS in the device's config; once connected, any Bruce module that uses the network (HTTP, TCP Listener, SSH client) routes through the tunnel.

**Operational use:** the same as Evil-M5's Reverse TCP Tunnel - out-of-band remote access for a device deployed on a target site during a long-running engagement. WireGuard is cleaner than the Reverse TCP approach because it's a real VPN: standard tooling on the listener side, encrypted by default, and harder to detect than an arbitrary outbound TCP connection.

**Legal status:** identical to Evil-M5's Reverse TCP Tunnel. Persistent remote-access implants require explicit ROE authorization. Don't deploy this without a signed scope.

### 8.11 Connect (ESPNOW)

Two Bruce devices on the same channel can exchange files and commands over ESPNOW (Espressif's proprietary 2.4 GHz peer-to-peer protocol). Niche but useful: a Bruce in a hard-to-reach location can be controlled by another Bruce at close range without joining any Wi-Fi network. The communication uses the Wi-Fi PHY but bypasses 802.11 association entirely.

Use cases are limited but real - covert local control during a physical-access engagement where you want to issue commands to a planted implant without lighting up the target's Wi-Fi.

<a id="9-playbook---laboratory-exercises"></a>
## 🏋️ 9. Playbook - Laboratory Exercises

These exercises assume the lab setup from the Evil-M5 chapter (target network you own, observer workstation with Wireshark, faraday space for sensitive tests) plus the following additions specific to Bruce's RF features:

- **A target 433 MHz remote** you own - an old garage-door remote, a $5 fixed-code RF kit from a hobby store, or a sacrificial alarm sensor. Confirm it's fixed-code, not rolling-code, before relying on it for replay exercises.
- **A target 125 kHz RFID card** you own - a blank EM4100 keyfob from any access-control supplier, or one you've explicitly been given for testing.
- **A target MIFARE Classic tag** you own - likewise.
- **An SDR receiver** (HackRF, RTL-SDR, or similar) on the observer side, to independently verify Bruce's transmissions.
- **A Faraday enclosure** rated for sub-GHz - most of the cheap Wi-Fi/cellular shielding bags are insufficient at 433 MHz. Verify with your SDR before trusting it.

Exercises 1-5 of the Evil-M5 chapter apply unchanged to Bruce (same Wi-Fi techniques). The exercises below add the Bruce-specific RF, NFC, and IR work.

<a id="exercise-b1---sub-ghz-scan-and-identification"></a>
### Exercise B1 - Sub-GHz Scan & Identification

**Objective.** Identify the frequency, modulation, and basic structure of a fixed-code 433 MHz remote you own.

**Setup.**
- Bruce device with CC1101 attached and configured.
- Your target remote within a few centimeters.
- Observer SDR running `rtl_433` or `urh` on a workstation, for cross-verification.

**Steps.**
1. Bruce: **RF → Config** → set frequency to 433.92 MHz, module to CC1101, TX/RX pins per your wiring.
2. **RF → Spectrum.** Watch the band; press the target remote a few times. Identify the peak frequency.
3. Adjust the configured frequency if the peak is off-center.
4. **RF → Scan/Copy.** Press the remote; Bruce captures the burst.
5. Verify with the SDR: `rtl_433` should print the decoded protocol if it's a known one (most cheap remotes are EV1527, PT2262, or similar).
6. Save the capture.

**Success criteria.** You can state the exact center frequency, the modulation type (OOK or ASK), and either the decoded protocol name or the raw burst length.

**Debrief.** What does the SDR's decoded output tell you that Bruce's capture does not? When would Bruce's raw capture be more useful than the SDR's protocol-aware decode?

### Exercise B2 - Replay Against Your Own Target

**Objective.** Confirm that a captured fixed-code remote signal replays successfully.

**Setup.**
- Same as B1.
- The receiver paired with your remote (the garage-door opener, the alarm panel, or whatever) within transmit range.

**Steps.**
1. Verify in B1 that the target uses fixed-code OOK/ASK. Rolling-code targets will not work here - *and that is a valid finding.*
2. **RF → Replay** → select your saved capture.
3. Transmit; observe the target receiver respond.

**Success criteria.** The receiver responds to Bruce's replay as if the original remote had been pressed.

**Debrief.** Now replace the receiver with a rolling-code variant (or simulate one with a script). Repeat. Document the failure mode. This is the conversation you have with a client whose access control depends on fixed codes.

### Exercise B3 - 125 kHz RFID Clone

**Objective.** Clone a 125 kHz EM4100 keyfob and demonstrate the cloned fob unlocks the target reader.

**Setup.**
- Bruce with a 125 kHz module attached, or a separate Proxmark / Chameleon if Bruce's 125 kHz support is limited for your build.
- A 125 kHz target reader you own.
- A blank rewritable 125 kHz fob (T5577 or compatible).

**Steps.**
1. **RFID → Read 125 kHz.** Place the original fob against the antenna; Bruce reads the ID.
2. Note the ID. (You will see it as a 10-digit decimal or 8-hex-digit value depending on display mode.)
3. Place the blank fob against the antenna.
4. **RFID → Clone tag.** Bruce writes the ID to the blank.
5. Test the clone against the target reader.

**Success criteria.** The cloned fob opens the lock.

**Debrief.** Document the time-to-clone (typically under 30 seconds). What client environments still use 125 kHz access control? What is the migration path?

<a id="exercise-b4---mifare-classic-read-and-key-recovery"></a>
### Exercise B4 - MIFARE Classic Read & Key Recovery

**Objective.** Read a MIFARE Classic tag, identify which sectors use default keys vs custom keys, and (optionally) recover non-default keys.

**Setup.**
- Bruce with PN532 attached.
- A MIFARE Classic tag you own (the cheapest hotel-key clones are good test material; some prepaid transit cards work, but check legality before using them).

**Steps.**
1. **RFID → Read tag.** Bruce reads the UID and attempts the default key list against each sector.
2. Note which sectors authenticate (probably most) and which fail.
3. For failed sectors, attempt a key-recovery procedure (the wiki documents the available attacks; some firmware versions include MFCUK / hardnested support).

**Success criteria.** You can state, sector-by-sector, which keys authenticate. If you ran a key recovery, you can read the previously-unreadable sectors.

**Debrief.** A typical corporate badge system using MIFARE Classic with default keys is full-readable in under a minute. Document the finding format you would use in a client report - including the specific MIFARE-DESFire or iCLASS-SE migration recommendation.

### Exercise B5 - Defensive Perspective From The Blue Team

**Objective.** Detect Exercise B1-B4 activity from a defensive posture.

**Setup.**
- Observer SDR running `rtl_433` and `gqrx` for 433 MHz, on a different machine than the operator.
- An NFC sniffer (a second PN532 in sniffer mode, a Proxmark, or a basic logic-analyzer on the target reader's antenna) for the NFC exercises.

**Steps.**
1. Repeat Exercises B1, B2, B3, B4 while the observer captures.
2. Document what the observer sees: timestamps of transmissions, signal characteristics, any leaked attribution.

**Success criteria.** The observer can independently reconstruct what Bruce did, when, on what frequency, and (for the NFC exercises) what data flowed.

**Debrief.** What sensors would a corporate defender need to detect this in production? What is the realistic cost of building it? In most environments, *nothing* detects RF replay against fixed-code controls because no one is listening - that absence is itself a finding.

### Exercise B6 - JS Interpreter Automation

**Objective.** Write a JavaScript that chains two Bruce capabilities - for example, scan for a specific SSID, then on first sight, transmit a known IR signal.

**Setup.**
- Bruce with default modules.
- An editor (any text editor; the WebUI lets you upload directly).

**Steps.**
1. Open the Bruce wiki's JS Interpreter page; identify the functions you need.
2. Write a script that loops on `wifi.scan()`, checks for your target SSID, and when found, calls `ir.transmit(...)` with a known code.
3. Upload to SD or LittleFS.
4. **Others → Scripts → JavaScript Interpreter → run.**

**Success criteria.** The chain executes: SSID appears → IR fires.

**Debrief.** How would you adapt this for a client engagement deliverable? What other chains would be operationally useful?

---

### Exercise B7 — Repeatable Bruce Board Qualification

Bruce is a **firmware family**, not proof that a given GPIO module, radio or USB interface exists on every supported board. See [upstream BruceDevices/firmware](https://github.com/BruceDevices/firmware) and [official flasher](https://bruce.computer/flasher). Record the device identity and actual available hardware rather than copying the Cardputer example to a M5StickC Plus2 or T-Embed.

1. Identify model and revision (for example M5StickC Plus2, Cardputer/ADV, T-Embed CC1101, supported CYD or RF Reaper), chip/flash/PSRAM, display, SD, battery and populated radio modules.
2. Verify whether the firmware target has a native USB peripheral capable of HID. USB-UART bridge hardware **alone** does not create a native USB keyboard.
3. Back up the existing configuration, SD content and any customized JavaScript apps. Download a build from the official target selector; confirm the image matches the board profile before erasing.
4. Flash using the upstream recommended workflow; use the board's documented bootloader/recovery controls and a stable data cable. Do not reuse generic ESP32-S3 flash offsets or a different board's filesystem layout.
5. After first boot, test display/buttons, battery, SD write/read, clock, Wi-Fi scan, BLE scan and *each physically present external module* separately.
6. Record an explicit **not installed**, **not supported**, **not tested** or **passed** for each feature. These outcomes are not interchangeable.

| Feature | Hardware prerequisite | Safe acceptance |
|---|---|---|
| 2.4 GHz Wi-Fi scan | Supported board and antenna | Owned lab AP observed and controller-confirmed |
| BLE advertising scan | Bluetooth-capable ESP32 + supported build | Owned beacon observed |
| Sub-GHz | Properly wired CC1101 or native supported module | Receive-only identification of owned sensor |
| nRF24 | Correct nRF24 module/wiring | Harmless owned beacon/telemetry observation where supported |
| RFID/NFC | Board/module specific (125 kHz coil, PN532 etc.) | Inventory only owned training tag |
| IR | Supported transmit/receive LED/receiver | Test-only remote command with owner present |
| BadUSB | Actual native USB HID capability & firmware support | Fixed marker in a blank text editor |
| JS apps | Correct firmware & storage/runtime support | Local-only, non-network exercise reviewed before run |

### Exercise B8 — Owned Wi-Fi Access Point Inventory

**Goal:** verify the board's scanning and Wi-Fi configuration observations.

1. Use an isolated AP with a dedicated synthetic SSID, and record its controller settings, BSSID, channel, WPA2/WPA3 and PMF configuration.
2. Open Bruce's supported Wi-Fi **scan** feature and record the actual menu/build. Confirm the selected mode does not perform disconnection, impersonation, unsolicited captive portal, or broad active probing beyond the ROE.
3. Capture the SSID/BSSID/channel/RSSI and compare to controller records. Retest after switching a test AP channel through its normal management UI.
4. Label missing 5 GHz results as possible board/radio limitation; classic ESP32 M5StickC and many S3 targets are not 5 GHz scanners. Verify supported bands per chip and board.
5. Retain a redacted screenshot and firmware version; do not publish neighbor BSSIDs or infer an exploitable issue from visibility alone.

### Exercise B9 — BLE Advertisement & False-Positive Review

1. Use two owned BLE advertising devices (or one beacon plus a second known test device); enable only ordinary BLE discovery.
2. Record device name, address *type* (public/random when reported), RSSI, advertised service/manufacturer data and scan duration **only if shown by the build**.
3. Turn off the test beacon and watch its observation age/absence. A rotating random address can prevent stable tracking; an OUI is not reliable identity for randomized BLE addresses.
4. Repeat at two distances and note multipath and signal variability. **Do not report RSSI as calibrated meters.**
5. Compare specialized privacy-detection workflows in the [OUI-SPY section](./microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs); Bruce's broad scanning is not a validated proprietary surveillance detector.

### Exercise B10 — IR & Sub-GHz Owned-Equipment Validation

1. Obtain permission to use a **noncritical** owned remote or test transmitter and receiver. Never select doors, alarms, emergency systems or vehicles for first tests.
2. For IR, record the original remote protocol and one benign command on a spare device. Test reception first; if transmitting, use only an authorized command that cannot cause injury/service interruption.
3. For a CC1101-equipped Bruce board, receive an owned fixed test transmitter signal; record center frequency, modulation *as actually reported* and region. Do not enable jamming or broad replay.
4. Correlate observation with the test device's expected action/log, then turn off the transmitter. RF signal reception alone does not establish a functional bypass.
5. Consult [Sub-GHz](../SDR/subghz.md) and [Flipper Zero](./flipper_zero_guide.md) for alternate hardware paths; they have different transceivers and recording formats.

### Exercise B11 — Authorized RFID/NFC Tag Identification

1. Choose a disposable test tag and document its frequency/type and permission to read. Do not use employee badges, building access cards, payment cards or production keys.
2. Connect a compatible, electrically safe reader module if the chosen Bruce board requires one.
3. Perform read-only tag detection, and capture only card type/capability information allowed by the exercise; redact any identifiers.
4. Verify the tag type using a separate trusted reader when possible. A tag read **does not mean** protected sectors, cryptographic keys, or access permissions were recovered.
5. Disconnect the module and record any wiring/peripheral limitations. Cross-reference [RFID & NFC](../SDR/rfid.md).

### Exercise B12 — Safe BadUSB Marker & Endpoint Device Controls

1. Confirm that the actual Bruce hardware supports **native USB HID** and the corresponding Bruce feature. An ESP32 board merely plugged in through USB-UART is not sufficient.
2. Connect a dedicated offline test host, open an empty text editor, and ensure no terminal/login field is focused.
3. Prepare a fixed, harmless text marker such as `PNWC-BRUCE-HID-TEST` using the firmware's documented syntax for **that** board. Do not copy a compiled Hak5 `inject.bin`, generic CircuitPython `payload.dd` or a Flipper BadUSB script without explicit compatibility checks.
4. Trigger once under direct observation, then compare USB HID device-control events, actual marker output and expected policy.
5. Remove the device, clear test data and record logs. A successfully typed marker is not an elevation or credential-access finding. See [USB Rubber Ducky guide](../Scripts/Ducky/README.md#authorized-hid-injection-field-exercises).

### Exercise B13 — JavaScript Runtime Without External Effects

1. Review Bruce's current [official firmware repository](https://github.com/BruceDevices/firmware) and JS runtime documentation for the exact installed release. Check whether JS APIs can access Wi-Fi, files, radios or network.
2. Create a **local-only** example that performs arithmetic and prints a fixed marker; do not import third-party packages or execute downloaded scripts without review.
3. Run from the supported local file/menu route, then verify output and memory use. Confirm it has not scanned, transmitted or written external data.
4. Test a bad/unsupported API call in an isolated disposable environment to verify graceful failure, without modifying firmware settings.
5. Save source and firmware version for reproducibility; compare with the existing JS automation Exercise B6, which may reference a different build.

### Exercise B14 — Multi-Sensor Correlation & Incident Report

1. Configure a unique owned Wi-Fi AP and BLE beacon, plus a noncritical IR/RF test item if the board includes the relevant peripherals.
2. Collect short, individually labeled Bruce observation sessions. Independently verify Wi-Fi with an AP controller/Kismet and BLE with a second receiver.
3. Correlate actual timestamps and sensor identifiers in the [wireless IDS/Wazuh lab](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md), where supported by an explicit log-export process. Do not invent built-in Wazuh integration.
4. Use a negative control (turn the test beacon off) to check stale UI entries and false alerts.
5. Record findings with source, exact board, installed firmware, missing peripherals, evidence hashes, risk, remediation and cleanup.

### Deployment Patterns, Safety Controls & Recovery

| Deployment | Legitimate goal | Stop condition |
|---|---|---|
| Technician bench | Qualify an ESP32 target and attached modules | Wrong display/partition, power issue or unknown image |
| Client wireless survey | Compare owned AP/beacon visibility to inventory | Out-of-scope identifiers persist in intended report |
| Physical-access training | Measure endpoint USB HID policy with a fixed marker | Text lands outside an empty training editor |
| RF/IR lab | Review owned signal behavior | Unexpected activation, interference or regulatory uncertainty |
| Incident triage | Correlate visibility with known WIDS telemetry | Unsupported attribution or accidental third-party collection |

**Firmware changes are a release/migration event:** changing Bruce to Marauder, GhostESP, NEMO or another project is **not an in-place profile switch**. Back up configuration and check both flash partitioning and physical peripherals before migrating. Restore only a matching known-good firmware image. For multiple boards, keep a per-board version/feature matrix.

<a id="10-blue-team---defenses-against-bruce-capabilities"></a>
## 👥 10. Blue Team - Defenses Against Bruce Capabilities

Building on the Evil-M5 defense matrix, the following addresses Bruce's expanded capability set:

| Attack class | Effective control(s) |
|---|---|
| WiFi (deauth, evil portal, beacon spam) | Same as Evil-M5 chapter: PMF, WPA2/3-Enterprise with EAP-TLS, long random PSK if PSK-only, WIDS. |
| BLE Spam (Apple Juice family) | Disable nearby-device popups on personal devices in sensitive environments. Modern iOS/Android have built-in mitigations as of 2024-2025 releases; keep client devices updated. |
| Bad BLE / BLE Keyboard | Block BLE HID device pairing via MDM policy. Disable BLE on workstations where it's not needed. |
| Sub-GHz replay (fixed-code) | Migrate to rolling-code or encrypted protocols. Audit access-control RF for fixed-code reliance. |
| Sub-GHz jammer | Detection requires RF spectrum monitoring (not standard in most environments). Practical mitigation: physical security and tamper detection on the receiver side. |
| NFC clone (MIFARE Classic, 125 kHz) | Migrate to MIFARE DESFire EV3 / iCLASS SE / HID Seos. Audit physical access systems for legacy card support. |
| FM broadcast | Inside-building shielding is overkill; the real control is property-owner awareness and physical access to the antenna location. |
| NRF24 jammer | Same as sub-GHz jammer - RF spectrum monitoring, physical security. |
| BadUSB / Bad BLE | USB and Bluetooth device-control policies (Windows device-installation restrictions, macOS "Allow accessories to connect", Linux usbguard). EDR rules on rapid-keystroke HID enumeration. |
| IR replay against IR access control | Audit any access control that relies on IR. Migrate to encrypted protocols (most IR access systems should not exist in 2026). |
| WireGuard implant | Egress filtering on WireGuard ports (default 51820/UDP). DNS monitoring for unusual outbound queries. Physical-presence audits on long-deployed engagements. |
| ESPNOW between devices | ESP-NOW sends 802.11 vendor-specific Action frames without association, so a monitor-mode sensor on the channel can see them (Wireshark: `wlan.fc.type_subtype == 0x000d`, Espressif OUI 18:FE:34). Physical security on the deployment area. |

The pattern from Evil-M5 holds: every individual attack has a known mitigation; the question is whether the target environment has actually deployed it.

<a id="11-troubleshooting"></a>
## 🩹 11. Troubleshooting

**Web Flasher won't connect.** Browser doesn't support WebSerial. Use Chrome/Edge/Brave/Opera. Firefox and Safari are not supported.

**Web Flasher connects but fails to flash.** Device not in download mode. For Cardputer, hold G0 while plugging USB; release after the device enumerates.

**M5Burner doesn't find Bruce.** Search for the exact string "Bruce" in your device category. Verify the listing is uploaded by "owner" with photos - community uploads of varying provenance exist.

**Sub-GHz transmit produces nothing.** CC1101 wiring or pin config. Verify TX/RX pins in **RF → Config** match your actual wiring. Test with the Spectrum visualizer first - if you can see signals, RX works; then test TX with an SDR receiver nearby.

**PN532 not detected.** Confirm the module's interface switches are set to I²C and the wiring is correct; the address is fixed at 0x24 (7-bit). Verify with an I²C scanner sketch if needed.

**BadUSB types nothing.** USB CDC mode wrong, or device enumerated as a different USB class. Reflash with the correct partition layout. When building from source, set Tools → USB Mode = "USB-OTG (TinyUSB)" (HID needs the OTG/TinyUSB stack); prebuilt Bruce images already set this. Confirm the host sees a HID keyboard and that the keyboard layout matches.

**JS interpreter rejects the script.** Doolittle is a subset of JS - not full ES2020. Check the wiki's Interpreter page for supported syntax. Common pitfalls: `async/await` not supported, no DOM, no Node-style filesystem API (use Bruce's exposed `sd.*` / `lfs.*` instead).

**WiFi attacks behave differently than they did in Evil-M5.** Bruce's WiFi code is a separate codebase from Evil-M5's, even though the techniques are identical. Frame timing, deauth rate, and beacon spam behavior all differ slightly. Treat the two firmwares as siblings, not as a single tool.

**Device boots, then resets repeatedly.** Brown-out: the CC1101 or NRF24 module is drawing more current than the Cardputer's regulator can supply on USB power alone. Use a powered USB hub, charge the battery first, or add a separate 3.3 V supply for the RF module.

<a id="12-appendix-a---bruce-vs-evil-m5-when-to-use-which"></a>
## 🔀 12. Appendix A - Bruce vs Evil-M5: When To Use Which

| Need | Pick |
|---|---|
| Wi-Fi captive-portal phishing (deepest template library) | Evil-M5 |
| Wi-Fi KARMA / probe-response | Evil-M5 |
| Wi-Fi handshake capture + on-device crack | Evil-M5 (Aircrack module) |
| Wi-Fi attack alongside other radios | Bruce |
| Sub-GHz scan / replay / jam | Bruce |
| 13.56 MHz NFC read / clone / write | Bruce |
| 125 kHz RFID | Bruce |
| IR (TV-B-Gone, custom IR replay) | Bruce |
| FM broadcast (legal caveats!) | Bruce |
| 2.4 GHz NRF24 jam / spectrum | Bruce |
| BLE HID keyboard injection | Bruce |
| BLE Spam (Apple/Windows/Samsung/Android) | Bruce |
| Scripted attack chains in JS | Bruce |
| WireGuard-based persistent remote | Bruce |
| Wardriving with Wigle CSV | Either (Bruce simpler; Evil-M5 supports master/slave for wider channel coverage) |
| BadUSB HID injection | Either |

Most practitioners I know keep both firmwares' binaries on hand and reflash for the day's task. Flashing the Cardputer is a 30-second operation through M5Burner or the Web Flasher; there's no reason to commit to one firmware permanently.

<a id="appendix-b---cardputer-key-bindings-bruce-build"></a>
## 🔑 Appendix B - Cardputer Key Bindings (Bruce Build)

Identical to the Evil-M5 chapter (the Cardputer hardware mapping is the same), with one Bruce-specific note: the G0 button at the upper right doubles as a context-sensitive shortcut in some Bruce menus.

| Context | Keys |
|---|---|
| Menu navigation | `Fn` + `;`/`.`/`,`/`/` for up/down/left/right; `Enter` confirms; `Backspace` cancels |
| Escape / back | `Fn` + `` ` `` |
| Text input | Standard QWERTY; `Shift` and `Fn` for symbols |
| Caps lock toggle | `Fn` + `Shift` |
| Context shortcut | `G0` (top-right hardware button), where supported |

<a id="appendix-c---pre-flight-compliance-checklist-bruce-specific"></a>
## ⚖️ Appendix C - Pre-Flight Compliance Checklist (Bruce-Specific)

In addition to the items from the Evil-M5 chapter's checklist:

- [ ] Written ROE explicitly enumerates every radio band you intend to operate on (e.g., "2.4 GHz Wi-Fi", "433 MHz CC1101", "13.56 MHz NFC", "125 kHz LF RFID", "IR", *not* "wireless attacks generally").
- [ ] ROE explicitly addresses whether any *transmit* operations are authorized (vs receive-only).
- [ ] Jammer features (RF Jammer Full, RF Jammer Intermittent, NRF24 Jammer) are **never used**. An ROE cannot authorize jamming: under U.S. law only authorized federal law enforcement may be permitted to use a jammer (see [8.3](#83-sub-ghz-rf-cc1101)).
- [ ] FM broadcast features are likewise off-limits without specific authorization and shielding.
- [ ] Sub-GHz operations are conducted in a verified-isolated location (SDR-confirmed no third-party signals on the target frequency within range).
- [ ] NFC and 125 kHz cloning operations involve only tags you own or that the client has provided for testing.
- [ ] Captured credentials, RF captures, and NFC dumps are stored encrypted and destroyed per ROE timeline.
- [ ] If WireGuard or TCP Listener will be deployed as a persistent implant, the location and removal date are inventoried.
- [ ] E&O / professional-liability insurance is current.

If any line is unchecked for the operations you intend to run, the affected modules stay off.

<a id="appendix-d---further-reading-and-resources"></a>
## 📚 Appendix D - Further Reading & Resources

- **Bruce project home:** `https://bruce.computer`
- **Bruce Web Flasher:** `https://bruce.computer/flasher`
- **GitHub repo:** `https://github.com/BruceDevices/firmware` (canonical; `github.com/pr3y/Bruce` permanently redirects here)
- **Bruce wiki (per-module documentation):** `https://github.com/BruceDevices/firmware/wiki`
- **Doolittle JS interpreter project:** `https://github.com/justinknight93/Doolittle`
- **Bruce open-hardware boards:** `https://bruce.computer/boards` (Smoochiee V2, Bruce RF Reaper PCBs)
- **FCC Enforcement Bureau:** `https://www.fcc.gov/enforcement-bureau` - read the actual jammer enforcement advisories before operating any transmit feature.
- **FCC Part 15 reference:** `47 CFR Part 15` (unlicensed operation rules)
- **FCC Part 73:** `47 CFR Part 73` (broadcast service rules - applies to FM)
- **47 USC §§ 301, 302a, 333:** the three statutes that bracket every transmit operation Bruce can perform.

---

*This chapter is for education and authorized security work. Laws and radio rules depend on jurisdiction and facts. In the United States, 47 U.S.C. § 301 establishes a licensing framework for radio transmissions, subject to authorizations and exceptions in FCC rules; § 333 addresses willful or malicious interference with specified radio communications. Computer-access and communications-interception laws have their own elements and exceptions. Do not infer legality from device ownership, a written engagement scope, or a lab enclosure alone. Confirm applicable requirements before collection or transmission, and obtain qualified legal advice for a specific operation. See [47 U.S.C. § 301](https://uscode.house.gov/us/usc/119-124/t47/s301/), [47 U.S.C. § 333](https://uscode.house.gov/us/usc/119-124/t47/s333/), [18 U.S.C. § 1030](https://uscode.house.gov/us/usc/119-136/t18/s1030/), and [18 U.S.C. § 2511](https://uscode.house.gov/us/usc/119-136/t18/s2511/).*

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Documentation section index: all guides and cheat sheets in this directory
- [evil_m5.md](evil_m5.md) - Evil-M5Project: the WiFi-specialist complement to Bruce on the same M5Cardputer hardware
- [flipper_zero_guide.md](flipper_zero_guide.md) - Flipper Zero: overlapping sub-GHz, NFC/RFID, IR, and BLE capabilities from a different hardware platform
- [arduinoIDE.md](arduinoIDE.md) - Arduino IDE + ESP32 board core: required for compiling and flashing Bruce from source
- [WifiMarauder_CheatSheet.md](WifiMarauder_CheatSheet.md) - WiFi Marauder: ESP32 WiFi attack firmware (different from Bruce's WiFi module, but same ESP32 ecosystem)
- [../SDR/](../SDR/) - Software Defined Radio guides: complement Bruce's sub-GHz capabilities with full-spectrum RF analysis

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
