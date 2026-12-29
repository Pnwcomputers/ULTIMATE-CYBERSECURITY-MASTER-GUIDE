# 📟 M5Stack CardputerZero Field Guide

**⚡ Jump to:** [Troubleshooting & Field Checklist](#️-troubleshooting--field-checklist)

[Portable Device Checkouts](../../Documentation/portable-device-checkouts.md) · [SD Card Data & Resources](../../Documentation/portable-device-sd-data.md)

[Main Repository](../../README.md) · [Cyberdeck Home](../README.md) · [Device & Firmware Catalog](../../Documentation/device-firmware-list.md) · [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md) · [Wireshark Filters](../../Documentation/wireshark-master-filters.md)

## 🎯 Purpose

Use the CardputerZero as a pocket Linux terminal for network troubleshooting, supervised administration, offline packet review and field notes. Procedures below target the M5Stack CardputerZero image and use an isolated lab or a known, authorized endpoint. Hardware controls were checked against M5Stack documentation. The labs require validation on your image and hardware before field deployment.

## 📑 Table Of Contents

- [Guide Contents](#️-guide-contents)
- [Hardware & Compatibility](#-hardware--compatibility)
- [Install & Recover The System](#️-install--recover-the-system)
- [Daily Controls & Preflight](#️-daily-controls--preflight)
- [Apps & Store](#-apps--store)
- [Recommended Apps & Software](#-recommended-apps--software)
- [Choose A Field Kit](#-choose-a-field-kit)
- [Lab 1 — Trace A Known Network Path](#-lab-1--trace-a-known-network-path)
- [Lab 2 — Use The Zero As An SSH Console](#-lab-2--use-the-zero-as-an-ssh-console)
- [Lab 3 — Review A Small Packet Capture Offline](#-lab-3--review-a-small-packet-capture-offline)
- [Troubleshooting & Field Checklist](#️-troubleshooting--field-checklist)
- [See Also & Sources](#-see-also--sources)

<a id="guide-contents"></a>
## 🗂️ Guide Contents

- [Hardware & Compatibility](#hardware--compatibility)
- [Install & Recover The System](#install--recover-the-system)
- [Daily Controls & Preflight](#daily-controls--preflight)
- [Apps & Store](#apps--store)
- [Recommended Apps & Software](#recommended-apps--software)
- [Choose A Field Kit](#choose-a-field-kit)
- [Lab 1 — Trace A Known Network Path](#lab-1--trace-a-known-network-path)
- [Lab 2 — Use The Zero As An SSH Console](#lab-2--use-the-zero-as-an-ssh-console)
- [Lab 3 — Review A Small Packet Capture Offline](#lab-3--review-a-small-packet-capture-offline)
- [Troubleshooting & Field Checklist](#troubleshooting--field-checklist)
- [See Also & Sources](#-see-also--sources)

<a id="hardware--compatibility"></a>
## 🔌 Hardware & Compatibility

| Component | What to expect |
| --- | --- |
| Compute | Raspberry Pi Compute Module 0, quad-core Cortex-A53 at 1 GHz, 512 MB RAM. Choose ARM packages that match the installed userspace. |
| Storage | Linux boots from microSD. Standard includes a 32 GB card. Lite requires a separate card. |
| Controls | 46-key keyboard and 320 × 170 display. Use the built-in CLI for short commands and a workstation for large output. |
| Network | Built-in 2.4 GHz 802.11 b/g/n Wi-Fi, Bluetooth 4.2/BLE and 10/100 Ethernet. Plan around the documented bands and shared USB 2.0 hub. |
| Power | 1,750 mAh internal battery. M5Stack recommends 5 V / 2 A. Charge through USB-C2. |
| Standard vs. Lite | The standard unit includes an 8 MP camera and 32 GB microSD. Lite omits the built-in camera and bundled microSD; the vendor also excludes Lite from its Compass app. Check the SKU/revision before relying on sensors. |
| Expansion & audio | Top 14-pin EXT bus (SPI/UART/I²C/USB/GPIO), switchable Grove I²C/UART, built-in IR transmit/receive, microphone, speaker and 3.5 mm TRRS. No built-in LoRa, Sub-GHz CC1101 or GNSS radio is specified. |
| Original Cardputer / ADV | ESP32-S3 devices with their own firmware targets. Use M5 Imager for CardputerZero Linux images. ESP32 binaries and Cardputer ADV accessory compatibility do not carry over. |

[M5Stack hardware specifications](https://docs.m5stack.com/en/CardputerZero) · [M5Stack model lineup](https://docs.m5stack.com/en/products)

### Choose The Correct Software Target

| Device | Software format | Installation route |
| --- | --- | --- |
| CardputerZero / Lite | Vendor Linux image, Zero-native Debian packages or compatible ARM Linux CLI programs | M5 Imager for the OS; Store or reviewed package for apps |
| Original Cardputer / ADV | Board-specific ESP32-S3 firmware | Exact upstream target and its documented flasher |
| External ESP32 attached to Zero | Firmware image for the **external** MCU, not the Zero | Compatible serial/USB flasher; validate the target separately |

Do not substitute an ordinary Raspberry Pi OS image for the vendor image without testing device-specific display, keyboard, power, USB and launcher integration. The physical EXT connector alone does not prove electrical or software compatibility. Check [SBC & Radio Add-On Compatibility](../../Documentation/sbc-radio-addon-compatibility.md) and [Firmware Hardware Compatibility](../../firmware-hardware-compatibility.md).

### USB Roles & Expansion

| Task | Mode | Connection |
| --- | --- | --- |
| USB peripherals or wired networking | Host, switch right/down | USB-A, USB-C1, supported top expansion USB or built-in Ethernet |
| ADB or USB recovery from a trusted computer | Device, labeled Slave in M5Stack docs, switch left/up | USB-C2 on the right side |
| Charging | Either | USB-C2 |

The switch changes where the CM0 USB connection goes. In device mode, expect the internal hub and its Ethernet path to be unavailable. For Cap modules, shut down and turn off the device before fitting or removing the module. Fit the matching accessory, then enable its supply via **Settings → ExtPort** if required. M5Stack documents the top EXT connector and a Grove connector with I²C/UART. Check the pinout and voltage before wiring bare hardware.

| Accessory | Benign checkout | Success criterion |
| --- | --- | --- |
| Cap LoRa-1262 | Open GPS outdoors and wait for a fix | Fix status and coordinates appear. Keep coordinates out of shared notes. |
| Cap CC1101 | Open NFC and present your own blank practice tag | Reader information appears and the tag details match your test inventory. |
| USB storage | In host mode, attach a spare drive containing a test text file. Run `lsblk -o NAME,SIZE,TRAN,MOUNTPOINTS` and open the file in Files once mounted. | Expected USB disk and file appear. Unmount before removing. |

[M5Stack usage and interface guide](https://docs.m5stack.com/en/compute/cardputerzero/usage)

```mermaid
flowchart TD
  Role{"What are you connecting?"}
  Role -->|"Peripheral or Ethernet"| Host["Host mode · switch right/down"]
  Role -->|"Workstation for recovery"| Device["Device mode · switch left/up"]
  Role -->|"Charger"| Charge["Either mode · USB-C2"]
  Host --> Hub["USB-A, USB-C1, expansion USB or Ethernet"]
  Device --> Cable["USB-C2 data cable"]
```

For the difference between a USB device connection, charge input and negotiated power, see [USB-C Data, Power & PD](../../HardwareHacking/CircuitDesign/README.md#usb-c-data-power--pd).

For recovery and accessory cables, see [Wiring, Network Connectors & Data Cables](../../HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables).

<a id="install--recover-the-system"></a>
## ♻️ Install & Recover The System

1. For a stock standard unit, first try its supplied card. For Lite or a clean installation, use a spare microSD and a reader on a trusted computer. Back up any existing data before writing.
2. Download [M5 Imager](https://github.com/CardputerZero/m5stack-imager/releases) for the workstation OS. Select **CardputerZero** and the corresponding vendor image. Record the selected version and verify a publisher-provided digest if available.
3. Match the storage target to the card's capacity and name. Writing the image overwrites the selected disk. Set a unique username and strong password, select an approved Wi-Fi network if needed and enable inbound SSH only if you plan to use it.
4. Start writing and let the imager complete verification if offered. Eject the card, insert it with the handheld powered off and turn the device on.
5. Allow extra time for first boot. Complete the first-run wizard if customization was skipped, then restart when prompted. Open **FactoryTest** and check the display, keyboard and hardware you intend to use.
6. Keep a known-good spare card. After software shutdown, move the physical power switch left to finish powering off before swapping cards. Back up logs and any local configuration before reinstalling on the same card.

**USB recovery if no card reader is available.** With a microSD inserted, set USB to device mode and connect a USB-C **data** cable from USB-C2 to a trusted workstation. Start the vendor-documented Raspberry Pi `rpiboot` build. Hold Boot, move the power switch to ON and hold Boot for more than five seconds before releasing. Once the card is exposed as a disk, write the image using M5 Imager and double-check the destination. If the workstation offers to format an unfamiliar partition, decline. If enumeration fails, use a card reader.

[M5Stack flashing guide and rpiboot version instructions](https://docs.m5stack.com/en/compute/cardputerzero/image)

### Preserve A Recovery Path

- Keep the original working card or a verified image backup plus a separate application-data backup; the microSD contains the OS, not just files.
- Use a second card for new packages or alternate OS experiments. Before installing, record the current image, launcher and package versions using Settings and `dpkg-query -W`.
- Copy only approved, non-secret notes and configuration to an encrypted workstation. Do not clone client credentials into a test image. See [Portable Device SD Card Data & Resources](../../Documentation/portable-device-sd-data.md).
- Verify the restored card boots, connects to the lab network, performs a clean shutdown and opens core apps before calling a backup usable.

<a id="daily-controls--preflight"></a>
## 🛡️ Daily Controls & Preflight

| Action | Control |
| --- | --- |
| Navigate and open an app | `fn + F/X/Z/C` for up/down/left/right, then `OK` / `ENTER` |
| Help and exit | `fn + H` in apps with help. Hold `ESC` for Home. |
| Symbols and modifiers | `sym` for blue symbols, `shift` for capitals and `fn` for orange functions. Tap once for the next keystroke, twice to latch, again to release. |
| Terminal wide output | `fn + 6` toggles the CLI viewport. Use `fn + 4/5/7/8` to pan. |
| Lock and wake | Hold `TAB` on Home. Wake with a key, then `TAB`, then `ENTER`. This launcher sequence provides no credential prompt. |
| File actions | Open **Files**, select an item, then press `TAB` for file operations. |

In **CLI**, take a small baseline before installing packages or changing network settings:

```bash
cat /etc/os-release
uname -r
dpkg --print-architecture
free -h
df -h /
ip -br address
ip route
timedatectl status
ss -lntu
```

Record the image build, installed architecture and kernel with your notes. Before collecting evidence, check time synchronization and free space. Keep vendor app updates (Settings → System → Software) and OS maintenance in the same maintenance window, but review Debian package changes with `apt list --upgradable` after `sudo apt update` before accepting them on the vendor image. Check the display, keyboard, networking and clean shutdown after changes. Retain the bootable spare until those checks pass.

<a id="apps--store"></a>
## 💰 Apps & Store

CardputerZero software is a set of Linux apps opened from the HOME launcher. Nothing here is flashed firmware, and ESP32 Cardputer binaries do not apply. Apps come from three places: the system image, the on-device **Store**, and `.deb` packages you install yourself. App details below were read from the upstream pages on 2026-12-26. None of these apps was installed or run for this guide.

### Built-In Apps

| Group | Apps | Notes |
| --- | --- | --- |
| System & development | Settings, Store, CLI, Python, ZClaw, SSH Client, IP Panel, Files | Python opens a Python 3 REPL. ZClaw is an AI assistant that talks to an AI service you configure with a URL and API key, kept in `~/.zeroclaw/zclaw_providers.tsv`. Treat that file as a credential and keep client data out of prompts. |
| Camera & audio | Camera, Rec, Music, Piano | Camera uses the built-in camera or a supported USB camera. Lite has no built-in camera. |
| Sensors, infrared & utilities | Compass, IR Remote, IR Chat, Calculator | Compass is not supported on Lite. IR Remote records and replays remote signals; use it on your own equipment. |
| Games & tests | Snake, Tank, Keyboard Guide, FactoryTest | FactoryTest is the hardware check used in [Install & Recover The System](#install--recover-the-system). |
| Needs Cap LoRa-1262 | GPS, LoRa | GPS shows fix status, coordinates and altitude. LoRa sends and receives text. |
| Needs Cap CC1101 | NFC, SubG Chat | NFC reads a tag held near the module. SubG Chat exchanges short messages between devices that each carry the Cap. |

Update the preinstalled apps under **Settings → System → Software**. Source for the built-in apps is in the [CardputerZero GitHub organization](https://github.com/CardputerZero#os-built-in-apps).

[M5Stack built-in app reference](https://docs.m5stack.com/en/compute/cardputerzero/usage)

### Store & Sideloaded Field Apps

Connect to a network, open **Store**, open an app's details page and follow the prompts. Installed apps appear on the HOME screen. Several projects publish a four-character share code for finding their Store entry. The apps below are the CardputerZero entries from the [Device-First Firmware List](../../Documentation/device-firmware-list.md#m5stack-devices).

| App | What it does | Extra hardware | Install | Limits to know |
| --- | --- | --- | --- | --- |
| [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) | Wi-Fi and Bluetooth wardriver that scans on every attached radio and writes WiGLE-format logs. Adds nodes, aircraft and LoRa mesh logging, Drive Alerts and Recon. | A GPS (USB, gpsd, Cap LoRa-1262 or Grove unit). RTL-SDR for aircraft. Cap LoRa-1262 for mesh. Optional ESP32-C5/C3/C6/S3 boards as scanning nodes. | Store, share code **WARD**, or the upstream CardputerZero `.deb`. | Restart once after the first install. Logs upload to WiGLE, WDGWars and Wardrift on their own once keys are set, so decide on uploads before any client work. The CardputerZero package is not for a Raspberry Pi. |
| [LORA Tunnel](https://github.com/valleytechsolutions/LORA-Tunnel/blob/main/cardputer-zero/README.md) | LoRa, Wi-Fi and BLE wardriver with Meshtastic and MeshCore decoding, Recon and channel messaging. | Cap LoRa-1262 (U214), or a LoRaPipe USB radio. | Store, press `5` and enter share code **LORA**, or the upstream `.deb`. | Transmit is off by default and needs an explicit opt-in. Sessions are saved under `~/LoRaTunnel/sessions/`. This is the Linux app, separate from the ESP32 binaries for the Cardputer ADV. |
| [RaspyJack](https://github.com/7h30th3r0n3/Raspyjack) | Offensive network toolkit with a payload launcher and WebUI. | Optional Cap and USB radios per payload. | Store, share code **RJAK**. | Runs as root through `sudo`. Upstream reports it can fail to launch after a reboot on images where the first user lacks passwordless sudo. Isolate it and follow the [RaspyJack checkout](../../Documentation/portable-device-checkouts.md#raspyjack-raspijack) first. |
| [PM0 (PM-Zero)](https://github.com/valleytechsolutions/PM0) | Interface for the Proxmark3 client: searchable command catalog, console, connection controls and guided firmware flashing. | A Proxmark3 on USB-A or USB-C1 with the USB switch in host mode. | Not in the Store. Upstream is a public source preview that you build into a `.deb`, and it has no released ARM64 client bundle yet. | Upstream states that firmware flashing, BlueShark, BWM and Proxmark 5 operation still need physical acceptance. Do not rely on it for a flash you cannot recover from. |

**Before installing a field app.**

1. Record the app version and the image build in your notes. Each project versions its CardputerZero package separately from its other platforms.
2. Prefer the Store or a release `.deb` with a published checksum, and verify the checksum when one is provided. Read an upstream install command before running it with `sudo`.
3. Fit a Cap only with the device powered off, then enable its supply under **Settings → ExtPort** if the app needs it.
4. Check what the app stores and sends: saved logs, upload keys and any automatic uploads. Apply the [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md) rules to wardriving and RFID output.
5. Passive logging and any transmit feature both require authorization for the site and the radio band. Read [LEGAL.md](../../LEGAL.md).

**Quartermaster Node firmware.** Quartermaster is the one app here that also flashes firmware, onto separate ESP32 boards and never onto the CardputerZero. **Node → Flash a node** writes the node firmware to a supported ESP32-C5, C3, C6 or S3 board over USB, and the board then scans Wi-Fi beside the Zero's own adapters. A C5 covers 2.4 and 5 GHz and the others 2.4 GHz only. One plugged-in node can act as a hub for battery-powered wireless nodes, and a Stamp-C5 can be wired to the top port, where it takes the UART that a Cap or Grove GPS would use. Supported boards and limits are in the [Quartermaster Node boards row](../../Documentation/device-firmware-list.md#quartermaster-node-boards) and the upstream [nodes guide](https://github.com/valleytechsolutions/Quartermaster/blob/main/docs/guide/nodes.md).

To publish your own app, see the [CardputerZero developer documents](https://cardputer.cc/#/documents) and [AppBuilder](https://github.com/CardputerZero/AppBuilder).

<a id="recommended-apps--software"></a>
## 💡 Recommended Apps & Software

The Zero has three distinct software layers: the Linux operating system, native launcher apps, and normal Linux command-line packages. A launcher app can invoke system tools under the hood, but a Store listing is **not** an independent security audit or evidence that a particular build runs on your image.

### Install, Update & Qualify Apps

1. Start from the working vendor image and finish the hardware checks above. Join a trusted network, open **Store**, locate the app by title or listed share code if your Store exposes the code-entry feature, review its details, then use its install prompt. Return to Home and open the app. Browse the [official app directory](https://cardputer.cc/#/apps) from a workstation as well.
2. Prefer the official Store workflow and a named publisher/source. Check requested permissions (network, microphone, camera, external hardware and background services), version, license, dependencies and whether it changes services or sudo policy. Avoid ad-hoc repositories that bypass package trust; the [package repository](https://github.com/CardputerZero/packages) describes the Store distribution process and checksum, which is not equivalent to a publisher signature or source audit.
3. For a manually obtained `.deb` from a trusted release, inspect it before installation. Compare the SHA-256 against a separately trusted publisher checksum when provided; review the package metadata and extracted control scripts before any privileged install. Match `dpkg --print-architecture` (including architecture-independent `all` packages); a compatible CPU is not proof of a compatible app.
4. After installation, record package version, check that it launches and exits normally, perform a harmless test with an owned fixture, inspect listeners/services, check memory and remaining storage, and verify the relevant data export. Do not accept permission changes or a new listener without a specific need.
5. Update the base image and bundled apps via the documented M5Stack process. Apply app updates individually and repeat the checks. For rollback, use the Store removal option if offered or the package manager after identifying the exact package, reviewing its removal plan and backing up necessary data. Never blindly remove shared dependencies or launcher packages. If the device becomes unstable, restore the known-good card.

For a manual package saved as `app.deb`, these commands only inspect metadata and simulate the dependency plan (run from its containing directory):

```bash
sha256sum -- app.deb
dpkg-deb --info app.deb
dpkg-deb --contents app.deb
dpkg --print-architecture
apt -s install ./app.deb
```

For a real installation, use the reviewed upstream instructions after all checks pass. The official [M5Stack usage guide](https://docs.m5stack.com/en/compute/cardputerzero/usage) describes Store and system updates.

For the stock software checklist, see [Built-In Apps](#built-in-apps) above. The app catalog below adds a prioritized selection beyond that stock image.

### Curated Native Store Apps

The following 18 apps were checked against the [M5Stack package-catalog snapshot](https://github.com/CardputerZero/packages/tree/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main) on 2026-12-26 (Pacific time). Each title links to its exact catalog entry, including the published permission declarations and share code. Source links are supplied by catalog publishers where available. Availability and codes can change; publisher claims are not independent hardware tests. Start with **First**, add **Optional** or **Bench** as needed, and keep **Lab** apps on a separate authorized test card.

| Priority | App / catalog evidence | Store code | Why use it / acceptance limit | Publisher source |
| --- | --- | --- | --- | --- |
| First | [Pocket Notes](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/pocket-notes/meta.json) | `NOTE` | Short typed bench notes; stores plain text in the home folder. Do not put client credentials in notes. | Catalog listing only |
| First | [PDF Viewer](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/czpdf/meta.json) | `PDFV` | Read offline manuals and checklists; test zoom and text mode with a small known document. | [Source](https://github.com/H4W9/CardputerZero_PDFViewer) |
| First | [SysMon](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/pocket-sysmon/meta.json) | `SMON` | CPU, RAM, battery and process status; avoid ending unknown processes. Its sound page accesses the microphone. | [Source](https://github.com/duanesweazy1/pocket-sysmon) |
| First | [Ethernet Tester](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/ethernet-tester/meta.json) | `eth0` | Link, duplex, address and gateway diagnostics; extra discovery is active and needs scope. Catalog says raw-network capability is granted. | [Source](https://github.com/LBreda/cp0-ethernet-tester) |
| Optional | [cardterm](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/cardterm/meta.json) | `TERM` | Multiple terminal sessions; background sessions may survive leaving the app. Close sessions and verify before handoff. | [Source](https://github.com/fsender/cardterm) |
| Optional | [NetTest](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/nettest/meta.json) | `NTST` | Compare link, DHCP and switch advertisements. Tests may send probes, including to an external address; validate targets first. LLDP/CDP data is advertised, not physical certification. | [Source](https://github.com/maximvd/NetTest) |
| Optional | [NetPulse](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/netpulse/meta.json) | `NPLS` | Network health and export reports; review destinations and disable broad discovery unless authorized. A score is not a diagnosis. | [Source](https://github.com/ChiefFowks/netpulse) |
| Optional | [WiFi USB](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/wifi-manager/meta.json) | `WFUB` | Manage interfaces; 5 GHz requires a supported external adapter; host mode required for USB. | [Source](https://github.com/adrianomoraes/CardputerZero-WiFiManager) |
| Bench | [UART](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/cardputer-uart/meta.json) | `UART` | Serial console for owned boards; confirm 3.3 V TTL, common ground and target pinout. No direct RS-232 or 5 V logic. | [Source](https://github.com/InnerFireZ/UART) |
| Bench | [Launcher ESP Flasher](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/launcherespflasher/meta.json) | `LESP` | Inspect and update compatible external ESP32 boards via USB; verify model, image, flash layout and backups. Not a Zero OS installer. | [Source](https://github.com/bmorcelli/LauncherESPFlasher) |
| Accessory | [GNSS Info](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/gnss-info/meta.json) | `GNSS` | Check an owned GNSS receiver (compatible Cap, Grove or USB); keep GPX tracks and coordinates private. | [Source](https://github.com/FoxKyong/gnss-info) |
| Accessory | [MeshTerm](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/meshterm/meta.json) | `MTRM` | MeshCore client for compatible Cap LoRa-1262 or companion; verify region, radio and authorized test network. | [Source](https://github.com/jpmartineau/MeshTerm) |
| Lab | [Quartermaster](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/quartermaster/meta.json) | `WARD` | Radio inventory on approved test assets. External radios and GNSS are optional per features; use Zero app, not DIY Pi image. Review auto-upload settings before recording. | [Source](https://github.com/valleytechsolutions/Quartermaster) |
| Lab | [LORA Tunnel](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/lora-tunnel/meta.json) | `LORA` | LoRa/Wi-Fi/BLE survey and logging with Cap LoRa-1262. Keep transmit and sharing off for observation-only work; validate local regulations. | [Source](https://github.com/valleytechsolutions/LORA-Tunnel) |
| Lab | [RaspyJack](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/raspyjack/meta.json) | `RJAK` | Dedicated Zero app, but privileged security toolkit with broad permissions. Use only an isolated lab and approved read-only checks; see the [RaspyJack checkout](../../Documentation/portable-device-checkouts.md#raspyjack-raspijack). | [Source](https://github.com/7h30th3r0n3/RaspyJack) |
| Lab | [Bruce CardputerZero](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/brucecardputerzero/meta.json) | `BRCE` | Separate Linux UI for security utilities; check underlying binaries and privileges. The ESP32 Bruce image does not run on the Zero. | [Source](https://github.com/BruceDevices/CardputerZero) |
| Lab | [kvxputerzero](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/kvxputerzero/meta.json) | `KVXP` | Zero-specific multitool port with optional modules and privileged functions. Review only required features and permissions on a spare image. | [Source](https://github.com/kvx17/kvxputer) |
| Optional | [ZeroKiwix](https://github.com/CardputerZero/packages/blob/58a4bd89e646de449936fe7d2feb239994dc5984/pool/main/zerokiwix/meta.json) | `ZKWX` | Offline ZIM reference library served to a browser. The catalog warns its optional AP and server are unauthenticated; use only an isolated trusted network and stop the server afterward. | [Source](https://github.com/sukoshi1507/zerokiwix) |

**Other Proxmark3 option:** [PM-Zero / PM0](https://github.com/valleytechsolutions/PM0) is a separate source preview for the upstream Proxmark3 client, not the similarly named PM3Zero Store listing. Its README records offline launch and RDV4.01 USB identity checks; other hardware and firmware flashing remain in qualification. Treat this as experimental and use owned test tags only.

### Recommended Linux CLI Packages

These are conventional Debian package names or standard base utilities; they are **not** Zero-native Store apps. Check the configured repositories, architecture and package candidates before installing. Most fit the stock terminal better than a heavy desktop suite.

| Category | Candidate packages / commands | Useful purpose |
| --- | --- | --- |
| Essential connectivity | `iproute2` (`ip`, `ss`), `iputils-ping`, `dnsutils`, `curl` | Inspect routes, listeners, known-endpoint connectivity and DNS |
| Remote administration | `openssh-client`, `rsync`, `tmux` | Authorized SSH, reviewed file transfer and persistent sessions |
| Offline packet review | `tshark` | Read a small approved trace offline, without live-capture privileges |
| Hardware and serial | `usbutils`, `ethtool`, `minicom` | Enumerate approved USB devices, read link status and use a compatible serial adapter |
| Notes & data | `nano`, `jq`, `git`, `python3` | Local edits, structured reports, versioned code and small scripts |
| Health & storage | `procps`, `coreutils`, `util-linux` | Memory/CPU, free space, storage identity and file hashes |

Example: refresh the existing authorized package indexes, then check candidates and simulate a small install before committing any change:

```bash
sudo apt update
apt-cache policy dnsutils curl openssh-client jq nano
apt -s install dnsutils curl openssh-client jq nano
```

Install only missing, reviewed packages; do not install an entire penetration-testing distribution or third-party driver bundle just to obtain a few utilities. On the 512 MB system, keep large captures, password audits, builds and heavyweight analysis on a workstation. See [Debian package search](https://packages.debian.org/) and the [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).

### Development & Offline References

For custom Zero-native apps, use the [official CardputerZero developer resources](https://github.com/CardputerZero), which link the app template, app packaging tools and developer guide. Start with a small keyboard-first app that reads a synthetic local text file, test on a workstation simulator if the template supports it, review any build dependencies and validate the arm64 package on a spare card. Design for the 320 × 170 screen and normal-user execution. ESP-IDF/Arduino projects for the original Cardputer or ADV require a separate Linux port, not just a new build flag.

<a id="choose-a-field-kit"></a>
## 🔀 Choose A Field Kit

| Scenario | Start with | Only add when justified |
| --- | --- | --- |
| PNWC-style onsite IT troubleshooting | IP Panel, CLI, SSH Client, Ethernet Tester, SysMon, Pocket Notes, PDF Viewer | NetTest/NetPulse for approved extra checks, USB Ethernet/Wi-Fi adapter only if qualified |
| Network evidence review | CLI, Files, TShark, hashes and a trusted workstation | Short copied PCAP; do not leave sensitive captures on boot media |
| Electronics bench | FactoryTest, PDF Viewer, UART and a matched serial adapter | Launcher ESP Flasher for compatible external hardware on a spare card |
| Wireless inventory / GNSS | Approved lab SSID and known fixtures, [Wardriving Guide](../../Wardriving/README.md) | Quartermaster, LORA Tunnel, GNSS Info or MeshTerm only for qualified radios, legal region and scoped work |
| Security tool evaluation | Separate lab microSD, [Portable Device Checkouts](../../Documentation/portable-device-checkouts.md) | RaspyJack, Bruce CardputerZero or kvxputerzero; avoid running unnecessary privileged features |

For each kit, record OS build, app/package versions, exact peripherals, authorization boundaries, expected network destinations, storage location, a safe test result, and rollback. Verify independently against a known endpoint or bench instrument; no marketplace listing or “working” status replaces physical acceptance.

<a id="lab-1--trace-a-known-network-path"></a>
## 🧪 Lab 1 — Trace A Known Network Path

1. In host mode, connect Ethernet to an approved lab port, or join an approved **2.4 GHz** SSID. Open **IP Panel** and record the address of the link you intend to test.
2. In CLI, inspect the route to a known lab server. These IPs and hostname are placeholders for your own lab. Use a service that you already know is running and approve a single connection to it.

   ```bash
   ip -br link
   ip -br address
   ip route get 192.0.2.10
   getent ahostsv4 lab.example.test
   curl --connect-timeout 5 --max-time 10 --head https://lab.example.test/
   ```

3. Check the route's `dev` and `src` against IP Panel. If the interface is down, check cabling, USB mode or the Wi-Fi association. If the interface is up but has no expected address, check DHCP and the access port or SSID. If route and IP are correct but name lookup fails, check the lab DNS configuration. If HTTPS fails after resolution, record the error and check time, certificate name, trust chain and server status. Keep certificate validation enabled.
4. Save the interface, UTC time and shortest useful output in the ticket. When both Ethernet and Wi-Fi are present, use the route result to document which path was actually tested. An HTTP response such as 405 can still confirm the network and TLS path when the endpoint rejects HEAD.

<a id="lab-2--use-the-zero-as-an-ssh-console"></a>
## 🧪 Lab 2 — Use The Zero As An SSH Console

1. Use a trusted admin network and an approved low-privilege account on a single known lab server. Obtain the server's host-key fingerprint by a trusted channel, such as its local console. For an Ed25519 host key, an admin can run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that server.
2. Open **SSH Client** on the CardputerZero, or use CLI. Save connection details only if your handling policy allows it. Compare any first-connect fingerprint prompt to the independently recorded fingerprint before accepting.

```bash
ssh -o ConnectTimeout=5 operator@lab.example.test
```

3. Run a read-only check such as `hostname` and `uptime`, document the outcome, then `exit`. Investigate unexpected host-key changes through the trusted channel before reconnecting.
4. Enable inbound SSH to the CardputerZero only for workstation management, with a trusted management network and key authentication. Check the listener with `ss -lnt` and test key login before tightening any server settings. Leave ADB disabled when unused. For local debugging, follow the vendor's Developer menu and use USB-C2 in device mode.

<a id="lab-3--review-a-small-packet-capture-offline"></a>
## 🧪 Lab 3 — Review A Small Packet Capture Offline

Use a short approved capture exported from your own sensor, or a synthetic capture from a classroom lab. Keep the original on the evidence workstation and copy only the necessary review sample to the Zero. For production monitoring, use a dedicated sensor with an approved mirror/TAP or compatible radio. The built-in wired connection on a normal switch port shows traffic at that port's vantage point. Listening to Wi-Fi as a client does not establish raw 802.11 monitor-mode support.

1. In the vendor image, check for `tshark --version`. If absent and the vendor image uses Debian package repositories, install via `sudo apt update` then `sudo apt install tshark`. Decline permission for regular users to capture packets if you only need offline analysis.
2. With your normal account, create a private case directory outside the repository and place a preapproved sample named `sample.pcapng` there. Work from that directory. If a digest came with the sample, verify it before review.

   ```bash
   umask 077
   TZ=UTC date -Is
   sha256sum -- sample.pcapng > SHA256SUMS
   tshark -n -r sample.pcapng -c 20
   tshark -n -r sample.pcapng -Y 'dns.flags.response == 1' -T fields \
     -e frame.number -e dns.qry.name -e dns.flags.rcode
   ```

3. Match frame numbers to your lab timeline. DNS response code 0 is NOERROR, 2 is SERVFAIL and 3 is NXDOMAIN. An empty result can mean the trace lacked matching DNS responses or contained only encrypted DNS traffic. Open the same file in workstation Wireshark and apply the same display filter to confirm.
4. Verify the digest with `sha256sum -c SHA256SUMS`. Label notes with the capture vantage point, tool version, time basis and source digest. A matching hash checks byte integrity relative to the recorded value. Move the report and necessary artifacts to approved encrypted storage. Follow the engagement retention policy for remaining copies.

[Wireshark filter reference](../../Documentation/wireshark-master-filters.md) · [Cyberdeck evidence handling](EVIDENCE_AND_PRIVACY.md)

<a id="troubleshooting--field-checklist"></a>
## ☑️ Troubleshooting & Field Checklist

| Symptom | Check in order |
| --- | --- |
| Blank display after imaging | Confirm charge, a verified vendor image and fully seated microSD. Allow time for first boot, then test the known-good card. |
| Internal Ethernet disappeared | Return USB switch to host mode. Inspect link LEDs if available and compare `ip -br link` before and after plugging in. Check switch port policy and cable. |
| Device absent in ADB or rpiboot | Set device mode, use USB-C2 and try a known data cable. Confirm the ADB setting for debugging or the Boot-button sequence for recovery. |
| Terminal output truncates | Use viewport mode, redirect to a local file, or review over SSH. |
| Offline review is slow | Check RAM and storage with `free -h` and `df -h /`. Restrict work to short approved samples and move heavy analysis to a workstation. |
| Cap missing in the app | Power down, confirm exact Cap model and orientation, reseat, boot, check ExtPort power and verify app/image support. |
| Time jumps or logs disagree | Check `timedatectl status` and compare to a trusted UTC clock. Record any known offset or uncertainty before correlating. |

Before leaving for a job, verify boot and shutdown, keyboard modifiers, the intended network path, a known SSH host key, one small offline trace and a valid export hash. Carry a known-good spare card, data cable and power source. Use minimal evidence on removable boot media and avoid storing client secrets there. The launcher lock is for casual screen access and provides no encryption at rest.

<a id="related-guides--upstream-documentation"></a>
## 📎 See Also & Sources

- [Cyberdeck assessment workflow](ASSESSMENT_WORKFLOW.md), [Hardware & Status](HARDWARE_AND_STATUS.md), [Portable Wireless & Field Device Operations](PORTABLE_WIRELESS_FIELD_DEVICES.md) and [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md)
- [Technical Documentation](../../Documentation/README.md), [Hardware Hacking](../../HardwareHacking/README.md), [SBC & Radio Add-On Compatibility](../../Documentation/sbc-radio-addon-compatibility.md), [Firmware Web Flashers](../../Documentation/firmware-web-flashers.md) and [Wardriving](../../Wardriving/README.md)
- [M5Stack ADB debugging](https://docs.m5stack.com/en/compute/cardputerzero/adb), [Zero app directory](https://cardputer.cc/#/apps) and [Zero package catalog](https://github.com/CardputerZero/packages)
- [Device & Hardware Firmware List](../../Documentation/device-firmware-list.md) and [Wireshark Master Filters](../../Documentation/wireshark-master-filters.md)
- [M5Stack CardputerZero specs](https://docs.m5stack.com/en/CardputerZero), [usage](https://docs.m5stack.com/en/compute/cardputerzero/usage) and [flashing](https://docs.m5stack.com/en/compute/cardputerzero/image)
- [CardputerZero community apps and development tools](https://github.com/CardputerZero) and [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
