# 📡 WiFi Marauder Guide

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Troubleshooting & Optimization](#-troubleshooting--optimization)

[Device Setup & Defensive Checkout](./portable-device-checkouts.md#marauder-v8) · [SD Card Data & Resources](./portable-device-sd-data.md)

**PNWC Cyberdeck field operations:** [Standalone/Flipper Marauder, Bruce & Pineapple integration](../Cyberdeck/docs/PORTABLE_WIRELESS_FIELD_DEVICES.md) distinguishes radios, FAP controllers, logs, scope and safe manual import.

## 🎯 Purpose

Comprehensive guide for ESP32 Marauder firmware covering hardware selection, installation, all core attack and detection features, integration with external tools (Hashcat, Wireshark, Kismet), and detection/defense strategies.

For identifying **legitimate versus spoofed** deauthentication/disassociation frames using passive captures, PMF analysis and corroborating wireless IDS logs, see the separate [Wi-Fi Deauthentication Detection Guide](./wifi-deauthentication-detection.md). Ordinary wireless surveys do not authorize disruptive testing.

> **Historical baseline:** The feature descriptions and menu examples in this legacy guide section were written for Marauder v1.8.9. They are retained as version-specific notes, not as confirmation that each item remains in current firmware. For current board compatibility and installation, use the upstream [release page](https://github.com/justcallmekoko/ESP32Marauder/releases), [Supported Hardware](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware), and installer linked above.

## ⚙️ Function

Organized as a reference guide from hardware selection through advanced attack scenarios: WiFi scanning, deauthentication, beacon spam, PMKID capture, evil twin, BLE operations, GPS wardriving, and post-capture Hashcat cracking. For the condensed on-device cheat sheet, see [WifiMarauder_CheatSheet.md](WifiMarauder_CheatSheet.md).

## 🏆 Goal

Enable security professionals to select the right Marauder hardware variant, flash and configure it, execute authorized WiFi security assessments, and integrate captures into a full cracking pipeline.

## 📋 When To Use

- Planning a Marauder deployment and need hardware/firmware selection guidance
- Executing a full WiFi security assessment including post-capture cracking
- Building detection rules for deauth floods, beacon spam, or rogue APs
- Wardriving with GPS-tagged AP discovery for site surveys

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Current Installer & Survey Alternatives](#-current-installer--survey-alternatives)
- [Firmware Catalog & Installers](#-firmware-catalog--installers)
- [Professional Wireless Security Testing With ESP32 Hardware](#-professional-wireless-security-testing-with-esp32-hardware)
- [Executive Overview](#️-executive-overview)
- [Hardware Options & Selection](#️-hardware-options--selection)
- [JustCallMeKoko Online Stores:](#-justcallmekoko-online-stores)
- [Firmware Installation & Setup](#-firmware-installation--setup)
- [Core Features & Capabilities](#-core-features--capabilities)
- [WiFi Attack Techniques](#️-wifi-attack-techniques)
- [Bluetooth & BLE Operations](#-bluetooth--ble-operations)
- [GPS & Wardriving Integration](#-gps--wardriving-integration)
- [Dedicated Standalone Marauder Deployment Playbook](#-dedicated-standalone-marauder-deployment-playbook)
- [Advanced Attack Scenarios](#️-advanced-attack-scenarios)
- [Integration With External Tools](#️-integration-with-external-tools)
- [Custom Payload Development](#-custom-payload-development)
- [Detection & Defense Strategies](#-detection--defense-strategies)
- [Legal Framework & OPSEC](#️-legal-framework--opsec)
- [Troubleshooting & Optimization](#-troubleshooting--optimization)
- [Community Resources & Development](#-community-resources--development)
- [Appendix A - Historical Menu Map (v1.8.9; Verify Against Installed Firmware)](#-appendix-a---historical-menu-map-v189-verify-against-installed-firmware)
- [Conclusion](#-conclusion)
- [Security & Ethical Considerations](#️-security--ethical-considerations)
- [See Also](#-see-also)

<a id="current-installer--survey-alternatives"></a>
## 📦 Current Installer & Survey Alternatives

Use the [upstream install/update wiki](https://github.com/justcallmekoko/ESP32Marauder/wiki/update-firmware)
and [JCMK installer](https://justcallmekoko.github.io/MarauderInstaller/) for the
exact hardware revision. The [upstream release page](https://github.com/justcallmekoko/ESP32Marauder/releases)
listed v1.21.0 when checked on 2026-11-24 (released 2026-11-20); the latest
release changes over time. Match the complete board name, firmware suffix,
chip, and flash layout before installing. A Flipper FAP is a separate artifact from
its accessory's ESP firmware. Do not infer supported bands or GPS/SD locations from
a family name.

![Marauder firmware selection flow: identify the exact board, match its release target and flash layout, install with the upstream tool, then verify supported features](../assets/diagrams/marauder-firmware-selection.svg)

| Resource | Role & Compatibility Boundary |
|---|---|
| [GhostESP Revival](./ghostesp-revival.md) | Alternative multi-function wireless platform; different configuration, capture and export paths. |
| [C5 Wardriver](../Wardriving/esp32-c5-wardriver.md) | Dedicated standalone/Node/Core survey firmware; separate installer and role-dependent logger. |
| [Piglet](../Wardriving/piglet.md) | Standalone and mesh collection with explicit boot/upload automation review. |
| [BLE Capture / Sniffle](./ble-capture-sniffle.md) | Choose advertisement inventory versus connection/PHY-aware BLE packet capture. |

<a id="firmware-catalog--installers"></a>
## 📦 Firmware Catalog & Installers

| Resource | Description |
|---|---|
| [ESP32 & Related Firmware Catalog](./esp32-security-firmware-catalog.md) | Primary upstream projects, supported targets, use-cases & dated activity notes |
| [Firmware Web Flashers](./firmware-web-flashers.md) | Dedicated installers plus a separate multi-device/multi-firmware reference |

<a id="professional-wireless-security-testing-with-esp32-hardware"></a>
## 🧪 Professional Wireless Security Testing With ESP32 Hardware

> **For:** Security professionals, wireless penetration testers, researchers, and enthusiasts  
> **Original guide baseline:** November 2025  
> **Companion project links checked:** October 26, 2026  
> **Version snapshot:** Upstream v1.21.0 was released on 2026-11-20 and checked on 2026-11-24. Release assets and board support change; verify the current upstream release and hardware matrix before installing.  
> **Skill Level:** Intermediate to Advanced wireless security

<a id="executive-overview"></a>
## 🖼️ Executive Overview

### What Is WiFi Marauder?

The **ESP32 Marauder** is an advanced wireless security testing platform built on ESP32 microcontrollers. Created by **justcallmekoko**, it transforms affordable hardware into a powerful toolkit for:

- 🔍 **WiFi reconnaissance** and network discovery  
- 📡 **Packet sniffing** and PCAP capture  
- ⚡ **Deauthentication attacks** for security testing  
- 📱 **Bluetooth/BLE** scanning and exploitation  
- 🗺️ **GPS-enabled wardriving** with location tracking  
- 💾 **SD card logging** for extended capture sessions  
- 🎯 **Targeted attacks** against specific devices

### How Marauder Fits Among Nearby Platforms

These devices are not direct substitutes: they use different radios, software
paths and hardware. Capabilities depend on the exact device, accessory,
firmware and release. Confirm those details before selecting a workflow.

| Platform | Wi-Fi radio path | Behavior and boundary |
|---|---|---|
| **ESP32 Marauder** | A supported ESP32 board running a matching Marauder firmware target | This guide covers receive-only capture as well as active test features. Menus and features vary by board and firmware release; use the [upstream supported-hardware matrix](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware). |
| **Wi-Fi Pineapple** | Dedicated Wi-Fi assessment hardware; the supported bands and modes vary by model and adapter | For example, Hak5 documents monitor mode and frame injection for Mark VII with supported adapters. See the [model-specific compatibility notes](https://docs.hak5.org/wifi-pineapple/faq/compatible-802.11ac-adapters). |
| **HackRF One** | General-purpose SDR covering 1 MHz–6 GHz, with a half-duplex transceiver | It is an RF tool, not a turnkey 802.11 adapter; Wi-Fi protocol work requires suitable host software and a compatible workflow. See [Great Scott Gadgets' specifications](https://greatscottgadgets.com/hackrf/one/). |
| **Flipper Zero** | The device has BLE, 802.15.4 and sub-GHz radios, but no built-in Wi-Fi radio; Wi-Fi Developer Board is a separate ESP32-S2 accessory | Wi-Fi functionality depends on the accessory and its firmware. See the [Flipper Zero hardware specifications](https://docs.flipper.net/zero/development/hardware/tech-specs) and [Developer Board documentation](https://docs.flipper.net/zero/development/hardware/devboard-schematics). |
| **Pwnagotchi** | Raspberry Pi/Linux system with a compatible monitor-mode Wi-Fi interface | Upstream behavior can include passive capture and active authentication, association or deauthentication; AI support and defaults depend on the project lineage and mode. See the [fork-aware Pwnagotchi guide](./pwnagotchi_cheatsheet.md) and [upstream project](https://github.com/evilsocket/pwnagotchi). |

### Core Capabilities

**Offensive Capabilities**  
- Deauthentication flooding (targeted & broadcast)  
- Beacon spam with custom SSIDs (incl. “Funny SSIDs”)  
- Probe request sniffing  
- PMKID capture for WPA2 cracking  
- Evil twin AP / captive portal  
- Bluetooth spam (SwiftPair, Sour Apple)  
- **Association Sleep Attack** (1.8.x)  

**Defensive/Analysis**  
- Signal strength mapping  
- Channel utilization analysis  
- Client device enumeration  
- Rogue AP detection  
- Packet capture to PCAP  
- GPS-tagged wardrive logs + **POI markers** (1.8.x)  

> **Historical v1.8.9 note:** AirTag Monitor (with Last-Seen timer) and on-device `.bin` selection were described in that release; check current release notes and target-specific support. As of December 2026 the latest release was [v1.21.0](https://github.com/justcallmekoko/ESP32Marauder/releases) (November 20, 2026).

### Legal & Ethical Framework

⚠️ **CRITICAL WARNING**  
- **ONLY** test networks you own or have **written authorization** to test.  
- Unauthorized attacks are **illegal** in most jurisdictions.  
- You are responsible for complying with all laws and contracts.  
- Use this guide for **educational and authorized** security testing only.

<a id="hardware-options--selection"></a>
## ⚙️ Hardware Options & Selection

### Official/Popular Marauder Hardware

**Option 1: Flipper Zero WiFi Dev Board ($50)**  
- ESP32-S2; 2.4 GHz WiFi; no BT; powered by Flipper.  
- Best for Flipper owners wanting WiFi capabilities.

**Option 2: ESP32 Marauder v6 / v6.1 / v7 ($80–$120)**  
- ESP32-WROOM-32; 2.4 GHz; Bluetooth Classic + BLE; TFT/OLED display; SD on some boards; integrated battery.  
- Best for standalone portable operations.

**Option 3: ESP32 Marauder Mini ($60–$80)**  
- Smaller form factor; OLED; typically no SD; smaller battery.  
- Best for covert testing and pocket carry.

**Option 4: ESP32 Marauder Kits ($100–$150+)**  
- Adds **GPS module**, external antenna connectors, larger battery, case.  
- To design your own case or antenna mount, see [CAD & 3D Printing](../CAD/README.md).  
- Best for wardriving and professional assessments.

**ESP32-C5 targets:** Some supported boards provide dual-band operation, but firmware targets and flash layouts are board-specific. Confirm the current release matrix and local radio rules; do not infer compatibility from the chip family.

### DIY Builds

**Budget Build (~$30)** and **Advanced Build (~$80)** options (ESP32 DevKit v1/WROVER, OLED/TFT, SD, GPS, charging circuit, external antenna).  
**Antenna Mod:** U.FL pigtail + external omni/panel/Yagi/cantenna for improved gain.

> **Tip:** Keep antenna keep-out clear, add ESD on USB, and proper battery protection.

<a id="justcallmekoko-online-stores"></a>
## 💰 JustCallMeKoko Online Stores:

- **[Main Online Store](https://justcallmekokollc.com/)**
- **[Tindie Store](https://www.tindie.com/stores/justcallmekoko/)**

---

### Related ESP32 Assessment Platforms (Separate Firmware)

The following starred upstream projects are useful when selecting a **different platform** for an isolated wireless-security lab:

- [GhostESP](https://github.com/GhostESP-Revival/GhostESP) — ESP-IDF-based ESP32 Wi-Fi/BLE research firmware.
- [projectZero](https://github.com/C5Lab/projectZero) — ESP32-C5/Flipper wireless testing with active assessment features; verify board-specific firmware.
- [Adversary](https://github.com/Isonimus/adversary) — ESP32-oriented multiradio/security research, with supported hardware determining which RF capabilities actually exist.
- [WiFiForge](https://github.com/blackhillsinfosec/WifiForge) — a wireless training environment for practicing and detecting Wi-Fi attacks in a controlled lab.

These are **not Marauder installation sources**: never cross-flash a binary without checking the exact board, flash layout, firmware documentation and recovery path. Keep transmission-based tests isolated and explicitly authorized. For inventory-only work, follow [Wardriving](../Wardriving/README.md).

<a id="firmware-installation--setup"></a>
## 📦 Firmware Installation & Setup

### Prerequisites

- Python 3.10+ for current `esptool` 5.x (`pyserial` is pulled in as a dependency), USB drivers (CH340/CP210x), and `git`.

### Getting The Firmware

Use the [current upstream release assets](https://github.com/justcallmekoko/ESP32Marauder/releases) and [Supported Hardware matrix](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware). The release page lists exact target suffixes; use the complete hardware name and matching flash layout. Do not select a binary by ESP32 family alone.

### Flashing Methods

Prefer the upstream [Marauder Installer](https://justcallmekoko.github.io/MarauderInstaller/) or follow the exact release instructions for the selected board. Manual flashing must use the board-specific bootloader, partition table, offsets, and application image; do not reuse a generic `0x10000` example. Keep an unmodified copy of logs and configuration before updating.

**Historical v1.8.9 note:** On-device `.bin` selection was documented for some targets. Confirm that the feature is present for the installed firmware and hardware before relying on it.

### Initial Configuration

- Serial @ 115200 for boot logs and menu.  
- Menu: WiFi (Scan/Attack/Sniff/AP/General), Bluetooth (Scan/Spam/**AirTag Monitor**), GPS (Data/**POI**), Settings/Device, Reboot.  
- AirTag Monitor and GPS menus appear only when supported by hardware.

<a id="core-features--capabilities"></a>
## 📌 Core Features & Capabilities

### WiFi Scanning & Sniffing

The following menu and feature descriptions are from the v1.8.9-era baseline and may differ by release and board.

- **AP Scan / Station Scan** (with **Select All** convenience in 1.8.x).  
- Sniffers: Beacons, Probes, PMKID, PCAP.  
- **Service Discovery & Quick Triage (1.8.x):** **ARP scan**, **SSH scan**, **Telnet scan**, and **new port-scan presets** help quickly profile targets before pivoting to full tools.

### Attacks

- **Deauth** (targeted/broadcast), **Beacon/Probe floods**, Evil Twin/Captive Portal, Rickroll/“Funny SSIDs”.  
- **Association Sleep Attack (1.8.x):** low-airtime association/roaming stress pattern for scoped testing.

### WiFi General / Utilities (1.8.x)

- **SoftAP toggle** to stand up a quick AP for demos/tests.  
- **Join with saved Wi-Fi credentials**.  
- Handy list management (APs/Stations/EP file selection).

### Bluetooth & BLE

- BLE and Classic scanning, spam (SwiftPair, Sour Apple), vendor/manufacturer data parsing.  
- **Historical AirTag Monitor (v1.8.9):** supported builds listed detected AirTag advertisements with a **Last-Seen** timer and signal strength. Treat these as limited BLE observations, not proof that a tracker is following someone.

### GPS (If Equipped)

- GPS status/data, wardrive logging, and **POI markers** (drop waypoints during surveys for later analysis/heat-mapping).  
- The **GPS menu only shows if a GPS is attached**.

<a id="wifi-attack-techniques"></a>
## ⚔️ WiFi Attack Techniques

The procedures below describe historical firmware menus; verify current behavior in the installed target and upstream documentation. Use active radio functions only within explicit authority and scope. See [WifiMarauder_CheatSheet.md](WifiMarauder_CheatSheet.md) for the condensed command-only reference.

### 1. Reconnaissance — Scan For APs

Before any attack, identify the target's BSSID (AP MAC) and channel.

**Menu (v1.21.0 label):** `WiFi → Sniffers → Scan AP/STA` (older builds: `Scan APs`)

- Populates the AP list with BSSID, SSID, channel, RSSI, and encryption type.
- Set the device to the target channel for best capture results. v1.21.0 has no on-device "Set Channel" menu item; use the serial CLI:
  `channel -s <channel>`

---

### 2. PMKID / EAPOL Capture

Menu names and capture formats vary by board and firmware. The current
[upstream Wi-Fi Sniffers guide](https://github.com/justcallmekoko/ESP32Marauder/wiki/wifi-sniffers)
calls this **EAPOL/PMKID Scan**; older releases may use different labels.

Capture behavior depends on device settings. Upstream documents
[`ForcePMKID`](https://github.com/justcallmekoko/ESP32Marauder/wiki/marauder-settings)
as disabled by default; when enabled, it sends deauthentication frames during
PMKID capture. A previously changed setting can persist, so check the actual
device rather than assuming the default. The diagram below describes this
setting only; other features may transmit independently.

```mermaid
flowchart LR
  A["Start EAPOL/PMKID scan"] --> B{"ForcePMKID enabled?"}
  B -->|"No"| C["This setting adds no deauth frames"]
  B -->|"Yes"| D["Deauthentication frames may be transmitted"]
  C --> E["Save compatible PCAP if enabled and supported storage is present"]
  D --> E
```

The upstream `SavePCAP` setting saves compatible captures as **PCAP** when
supported SD storage is available; do not assume a fixed filename or PCAPNG
output across hardware and versions. PMKID and EAPOL material is not guaranteed
just because an access point is in range: it depends on observing a compatible
authentication exchange. WPA3-SAE commit capture is a separate capture type;
do not label every WPA2/WPA3 capture as a crackable WPA-PSK record. See the
upstream [settings](https://github.com/justcallmekoko/ESP32Marauder/wiki/marauder-settings)
and [privacy guidance](https://github.com/justcallmekoko/ESP32Marauder/wiki/privacy-and-data-handling).
Treat PCAP files and identifiers as sensitive. For conversion, preservation
and offline analysis, follow the [hcxtools & Hashcat reference](./hcxtoolshashcat.md).

---

### 3. Active Capture Behavior

Some capture workflows can transmit deauthentication frames. That can interrupt
clients and affect devices beyond the one selected. Use active transmission only
on an isolated lab network or under explicit written authorization that names
the APs, clients, time window and stop conditions. A target-selection option
does not guarantee that only one device is affected.

Before a test, verify the selected release's current menu and radio settings;
afterward, stop the scan and return transmission-related settings to their
authorized baseline. Do not follow the legacy `Deauth All Clients` menu path
as a version-independent instruction.

---

### 4. Beacon Spam

Beacon spam is an **active transmission** feature: it broadcasts beacon
frames using SSIDs supplied to the firmware. Current upstream documentation
distinguishes list, random and scanned-AP modes; names and behavior vary by
target and release.

In list mode, the firmware can also observe probe requests directed to SSIDs
in the transmitted list. That is a limited response check, not a generic
collection of all client probe activity. For broader probe observation, use the
separate Probe Request Sniff feature and verify `ForceProbe` is disabled if
the exercise must remain receive-only; upstream documents that setting as an
active stimulus when enabled.

```mermaid
flowchart LR
  A["Selected SSID list"] --> B["Actively broadcast beacon frames"]
  B --> C["List mode can observe probes aimed at listed SSIDs"]
  D["Probe Request Sniff"] --> E{"ForceProbe enabled?"}
  E -->|"No"| F["Receive-only observation by this setting"]
  E -->|"Yes"| G["Active stimulus may be sent"]
```

Check the selected release's menu and stop controls before a lab. Every SSID
in the list may be transmitted over the air; do not use private names or
identifiers. Restrict transmission to an isolated lab or explicitly authorized
scope. Probe observations and captures can identify devices and networks, so
handle exported files as sensitive.

See the upstream [Beacon Spam List](https://github.com/justcallmekoko/ESP32Marauder/wiki/Beacon-Spam-List),
[Probe Request Sniff](https://github.com/justcallmekoko/ESP32Marauder/wiki/probe-request-sniff)
and [Marauder Settings](https://github.com/justcallmekoko/ESP32Marauder/wiki/marauder-settings)
for current target-specific behavior.

---

### 5. Rogue AP & Captive-Portal Training

An **Evil Twin** is a rogue access point that imitates a legitimate network
name. Use this workflow only in an isolated lab with owned test devices and
synthetic credentials; do not collect real users' passwords or direct clients
to an impersonating network without explicit authorization.

On supported Marauder targets, the upstream `evilportal` feature can create
the access point and host a local web page on the device. It needs a selected
network name and a portal HTML file; storage, menus and setup vary by hardware
and firmware. Follow the upstream [Evil Portal requirements](https://github.com/justcallmekoko/ESP32Marauder/wiki/evilportal)
for the exact target. An external host running `hostapd`/`dnsmasq` or a
Wi-Fi Pineapple is an alternative setup, not a required component for the
built-in Marauder feature.

```mermaid
flowchart LR
  C["Owned lab client"] --> A["Marauder AP"]
  A --> P["Local portal page"]
  P -->|"Synthetic test input only"| L["Marauder screen, serial output and logs"]
  S{"EPDeauth enabled?"} -->|"No"| N["Portal-only test"]
  S -->|"Yes"| D["Deauthentication may interrupt selected AP clients"]
  D -. "only when explicitly authorized" .-> A
```

The upstream `EPDeauth` setting is disabled by default. If enabled, selected
APs can be deauthenticated while the portal runs; a selected target does not
guarantee that only one client is affected. Leave it disabled for a portal-only
training demonstration. Portal submissions may appear on the screen, serial
output and logs, so use invented test values and protect or remove the resulting
artifacts after the exercise. See the upstream [settings](https://github.com/justcallmekoko/ESP32Marauder/wiki/marauder-settings)
and [privacy guidance](https://github.com/justcallmekoko/ESP32Marauder/wiki/privacy-and-data-handling).

PMF protects certain robust management frames in supported states; it does not
prevent every pre-association frame, a rogue access point, or radio jamming.
Do not describe PMF as a general defense against Evil Twin behavior.

<a id="bluetooth--ble-operations"></a>
## 📡 Bluetooth & BLE Operations

### AirTag Monitor (v1.8.9)

This is a historical, release-specific feature. The [upstream AirTag Monitor documentation](https://github.com/justcallmekoko/ESP32Marauder/wiki/Airtag-Monitor) describes a list of observed AirTag advertisements with signal strength and elapsed time since the last sighting. Availability and displayed fields depend on the board and firmware.

A Last-Seen timer records when this receiver last observed a matching advertisement. RSSI is affected by distance, obstacles, orientation, interference and receiver conditions; it is not a reliable distance meter. Repeated sightings or changing signal strength do **not** establish ownership, prove that a device is accompanying a person, or provide a route. Do not use these observations to attribute a tracker or follow a person.

```mermaid
flowchart LR
  A["Supported build observes a matching BLE advertisement"] --> B["Display may show RSSI and time since last sighting"]
  B --> C["Treat as a preliminary, non-attributed observation"]
  C --> D{"Purpose of follow-up?"}
  D -->|"Personal safety"| E["Use current platform unwanted-tracker alerts and official guidance"]
  D -->|"Authorized lab"| F["Repeat with an owned beacon and controlled positions"]
  E --> G["Do not infer identity, ownership, distance, or a person's route from Marauder output"]
  F --> G
```

For personal-safety concerns, follow [Apple's unwanted-tracker guidance](https://support.apple.com/en-us/119874) and the relevant Android safety guidance; a Marauder scan is not a substitute for those tools. In a lab, use an owned beacon, synthetic records, and a documented setup. Do not publish raw identifiers or location-linked observations.

<a id="gps--wardriving-integration"></a>
## 📡 GPS & Wardriving Integration

- GPS wiring (NEO-6M/8M/M9N), TinyGPS++ setup, and logging.  
- **POI Markers:** mark locations during wardrives (e.g., suspicious SSIDs, repeated trackers) for post-processing maps.  

**Data Formats:** KML, WiGLE CSV, and custom JSON.  
**Visualization:** Folium heatmaps; stats (open/WEP/WPA2/WPA3 counts, channel distribution, top OUIs).

<a id="dedicated-standalone-marauder-deployment-playbook"></a>
## 📦 Dedicated Standalone Marauder Deployment Playbook

_Last source review: November 2026. These are procedure designs, not a claim of hands-on firmware testing._

**Architecture:** standalone Marauder runs directly on a supported ESP32 board with a touch display, 5-way control, or USB serial CLI. The [Flipper Zero companion workflow](./flipper_zero_guide.md#flipper-marauder-companion-deployment-labs) uses **separate Flipper application firmware plus the Marauder ESP32 accessory**; the Flipper itself is not running Marauder or gaining an internal Wi-Fi radio. See also [Marauder GPS wardriving](../Wardriving/esp32-marauder.md).

### Hardware, Image & Installer Decision Table

| Owned device | Correct target / operational consideration |
|---|---|
| Marauder v4 | Legacy display variant; application image suffix `_old_hardware.bin` |
| Marauder v6 | Confirm printed PCB revision; suffix `_v6.bin` |
| Marauder v6.1/v6.2 | Revised hardware; suffix `_v6_1.bin` |
| Marauder v7 | Dedicated `_marauder_v7.bin` |
| Marauder v8 (ESP32-C5) | `_v8.bin`, dual-band capability with matching supported hardware |
| Marauder Mini and Mini v3 | Separate `_mini.bin` / `_mini_v3.bin` targets |
| DIY ESP32-C5 / XIAO C5 / T-Dongle C5 | Different build targets; no universal C5 binary |
| Flipper Zero WiFi Dev Board | Use the [Flipper procedure](./flipper_zero_guide.md#flipper-marauder-companion-deployment-labs), suffix `_flipper.bin`, not a display-target binary |

**Verification:** consult the live [Supported Hardware](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware), [Update Firmware](https://github.com/justcallmekoko/ESP32Marauder/wiki/Update-Firmware) and [release assets](https://github.com/justcallmekoko/ESP32Marauder/releases). The table is intentionally not a substitute for those pages. Some images, menus, storage interfaces, BLE support and 5 GHz functions are target-specific.

1. Record chip, complete board model/PCB revision, flash/PSRAM capacity, radio, display type, SD wiring, existing version, and backup of logs.
2. On a dedicated operator computer, launch the upstream [Marauder Installer](https://justcallmekoko.github.io/MarauderInstaller/) or follow that hardware's documented update path. Use a **data** USB cable and stable supply.
3. Select the complete, matching hardware profile. An application `.bin` alone may **not** include the bootloader, partitions and OTA data required for first installation or a partition migration. Never guess flash offsets.
4. Verify boot, menu/display/serial control, physical input, radio scan, SD write, and available GNSS **individually**. Failure to see 5 GHz on a classic ESP32 is not by itself a defect.
5. Keep active radio transmission modes disabled until the test-specific authorization is recorded. Do not infer an observation-only feature is radio silent merely because its name contains "scan".
6. Save a board profile with firmware release URL, binary hash, configuration backup, permitted channels, and operator notes.

### Lab M1 — Known-AP Inventory & Channel Coverage

**Objective:** discover an explicitly owned lab AP and independently confirm its configuration.

1. Record the lab AP's SSID, BSSID, channel and intended WPA2/WPA3 configuration from the controller.
2. Run Marauder's supported Wi-Fi AP scan, beginning with the default observe-only settings. Scan a bounded area and duration, noting if the selected mode sends probe requests.
3. Compare results to the AP controller. Distinguish BSSID from SSID: one SSID may be broadcast from many radios and bands.
4. Retest on a second channel/band **only when the board supports it**. Record missing-band capability rather than incorrectly reporting a missing AP.
5. Capture screenshots or exported logs, scan settings, time, antenna orientation and firmware. An unfamiliar BSSID is **unverified**, not automatically rogue.

**Acceptance:** at least one matching owned BSSID appears; results and exclusions are reproducible.

### Lab M2 — SD Logging & Artifact Integrity

1. Format/prepare the card as specified by the particular Marauder hardware; test the card on a non-client device first.
2. Conduct one short scan of an owned AP, then stop using the firmware's documented controls. Wait for media writes to complete before removing power or SD.
3. Enumerate actual files instead of assuming the board always uses a given directory. On a Linux evidence machine, calculate a digest for **the actual captured file**:

```bash
sha256sum /path/to/approved/scan-export.csv
file /path/to/approved/scan-export.csv
```

4. Preserve the unmodified original; create redacted analysis copies. Log evidence source, collection time, firmware, path, digest, and chain of custody.
5. If no output appears, check board SD support and scan-versus-save behavior before assuming collection failed.

### Lab M3 — GPS Wardrive & Local-Only Export

1. Verify that GPS is supported, wired and configured for the specific board; acquire an outdoor fix with plausible coordinates.
2. Read the [dedicated wardriving procedure](../Wardriving/esp32-marauder.md#start-a-wi-fi-ap-wardrive) for `wardrive` / `stopscan`, geofence caveats and `wardrive_` output.
3. Walk a short **authorized** route covering a known AP, then stop and verify the generated rows have timestamps, location and BSSID/channel information as expected.
4. Label rows recorded with poor GNSS accuracy; record missing fixes instead of inventing coordinates.
5. Keep sessions **local by default**. WiGLE/third-party upload is a separate data-disclosure authorization; check credentials and upload scope explicitly.

### Lab M4 — BLE Advertisement Awareness (Target-Supported)

1. Confirm the current ESP32 variant and firmware actually offer the BLE feature; an ESP32-S2 WiFi Dev Board is not interchangeable with BLE-capable ESP32 targets.
2. Place an owned BLE beacon near the device. Start an ordinary BLE discovery mode; record advertising name/address type, RSSI, and first/last-seen time **if available**.
3. Move the test beacon to multiple positions and compare RSSI trends, noting shielding and reflections. RSSI alone is not an accurate distance measurement.
4. Clear and preserve only permitted data. A discovered BLE advertisement is neither proof of an exploitable vulnerability nor reliable proof of device ownership.

### Lab M5 — Authorized Rogue-AP Recognition & WIDS Validation

1. Obtain approval for a separate **unique** training SSID such as `PNWC-MARAUDER-LAB-01`, broadcast by an independently controlled test AP. Do **not** clone the customer's SSID.
2. Record time, BSSID, band, channel and owner. Turn on the test AP without involving production clients.
3. Observe it with Marauder; cross-check with [Kismet + Wazuh](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) or [nzyme + Wazuh](../IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md) monitoring.
4. Compare actual WIDS alerts and AP-controller inventory. An absent alert may reflect sensor coverage, ingestion or rule configuration.
5. Turn off the test AP, verify disappearance and record cleanup.

### Lab M6 — Defensive Management-Frame Review

1. On an isolated lab AP under administrative control, compare controller settings for WPA2/WPA3, Protected Management Frames (PMF/802.11w) and WPS.
2. Observe security capabilities from Marauder where exposed; **verify settings in the controller** rather than inferring negotiated security from a scan alone.
3. Use controller audit logs and client configuration to evaluate PMF requirements; avoid disruptive deauth or handshake-forcing tests on production systems.
4. Document compatibility exceptions and recommend tested, appropriate controls.

### Standalone vs Flipper Result Matrix

| Question | Standalone Marauder | Flipper Companion + Marauder |
|---|---|---|
| What runs Marauder? | The device's ESP32 | The external ESP32 accessory |
| UI | Supported onboard display/joystick or serial CLI | Flipper app communicates with accessory over UART |
| Firmware artifact | Device-specific standalone image | Board-specific ESP32 image **plus** matching Flipper FAP |
| Logs | Board SD/serial paths depend on firmware | Board SD or Flipper SD depending on build/app feature |
| GNSS | Built-in or board-wired compatible receiver | Only if accessory/wiring/app support it |
| 5 GHz | ESP32-C5 and supported hardware only | Only if the particular attached module/radio supports it |

**Negative control:** scan an in-scope SSID that was deliberately disabled at the AP controller and compare with an enabled SSID. Do not report absence as definitive without coverage, timing and channel notes.

### Evidence, Troubleshooting & Report Criteria

| Symptom | First checks |
|---|---|
| Black/incorrect display after flash | Actual PCB revision, selected binary, display variant and flash layout |
| AP shows on another tool but not Marauder | Band/channel compatibility, scan dwell, antenna and firmware mode |
| BLE function absent | ESP32 chip support and build feature flags |
| Empty GPS file | Fix quality, board wiring, logging state, card presence |
| Flipper companion unavailable | Use the separate [Flipper guide](./flipper_zero_guide.md#flipper-marauder-companion-deployment-labs) |
| Scan results differ from AP controller | Multiple BSSIDs, hidden/roaming configurations, stale observations |

Every delivered finding must include test ID, written scope, exact board/firmware, capture method, timestamp/time zone, observed versus inferred result, evidence hash where applicable, source configuration comparison, mitigation, and retest procedure. Avoid sharing third-party device identifiers, geolocation, or raw personal traffic.

<a id="advanced-attack-scenarios"></a>
## ⚔️ Advanced Attack Scenarios

- **Corporate WiFi Assessment** - enumerate all SSIDs, identify open/WEP/WPA2-Personal networks, capture PMKIDs, assess 802.11w/PMF enforcement
- **Red Team Wireless Foothold** - evil twin + captive portal credential capture, then lateral movement on the authenticated network
- **IoT Security Testing** - identify IoT SSIDs and weak-PSK networks via PMKID capture; assess device isolation
- **WiFi Pineapple Emulation** - beacon spam + deauth + KARMA-style attacks replicating Pineapple PineAP behavior
- **Backdoor/Persistence Simulation (lab only)** - demonstrate persistent rogue AP detection gaps in WIDS

<a id="integration-with-external-tools"></a>
## 🛠️ Integration With External Tools

- **Wireshark:** live bridge or save PCAP.  
- **Hashcat:** PMKID/handshake cracking.  
- **Kismet:** drone feed mode.  
- **Pwnagotchi:** optional plugin for coordinated scans/deauth.  
- **Quick Network Triaging (1.8.x):** On-device **ARP/SSH/Telnet** scans + **port-scan presets** before deeper enumeration.

<a id="custom-payload-development"></a>
## 🦠 Custom Payload Development

- Extend menus and data exports for **AirTag Monitor** and **GPS POI** features.  
- Add API hooks for new bin picker or OTA updater.

<a id="detection--defense-strategies"></a>
## 🚨 Detection & Defense Strategies

- IDS rules for deauth/beacon floods.  
- Behavioral indicators (rapid channel hopping, many SSIDs per MAC, abnormal mgmt-frame rates).  
- Hardening (802.11w PMF, isolation).  
- Client protections (Windows/macOS/Linux).  
- Incident response and containment workflow.

**Historical BLE indicator (v1.8.9):** AirTag-pattern advertisements and Last-Seen timestamps may be used as limited sensor observations in an authorized exercise. They do not independently establish device identity, ownership, or tracking of a person; corroborate through approved procedures.

<a id="legal-framework--opsec"></a>
## ⚖️ Legal Framework & OPSEC

- **Authorization templates**, scope boundaries, data handling, chain of custody.  
- **OPSEC:** MAC randomization, hostname obfuscation, encrypted storage, secure deletion.  
- **5 GHz (ESP32-C5):** obey DFS/regional RF laws.

<a id="troubleshooting--optimization"></a>
## 🩹 Troubleshooting & Optimization

- Boot/flash/display/SD fixes, compilation errors, and SD mount issues.  
- Performance tuning (heap/PSRAM, power management).  
- **GPS Menu Visibility:** shows only when module attached (1.8.9).  
- **Self-Update Bin Picker:** select `.bin` file directly from SD (1.8.9).

<a id="community-resources--development"></a>
## 📚 Community Resources & Development

- **GitHub:** source, releases, issues, wiki.  
- **Discord:** community and beta testing.  
- **Contribution:** Arduino/CLI environment setup, PR style, code examples.

<a id="appendix-a---historical-menu-map-v189-verify-against-installed-firmware"></a>
## ✅ Appendix A - Historical Menu Map (v1.8.9; Verify Against Installed Firmware)

* **Main Menu**
    * **WiFi**
        * **Scan / Sniff**
            * Scan APs (Select All supported)
            * Scan Stations (Select All supported)
            * PMKID / PCAP / Probes / Beacons
            * ARP / SSH / Telnet scans
        * **Attack**
            * Deauth (targeted/broadcast)
            * Beacon Spam (incl. Funny SSIDs)
            * Probe Flood
            * Association Sleep Attack
        * **General**
            * SoftAP on/off
            * Join with saved creds
    * **Bluetooth**
        * Scan (Classic/BLE)
        * Spam (SwiftPair / Sour Apple)
        * AirTag Monitor (Last-Seen)
    * **GPS (if attached)**
        * Data
        * Add POI
    * **Settings / Device**
        * Display / Wi-Fi / MAC settings
        * Select .bin to flash
    * **Reboot**

<a id="conclusion"></a>
## 🏁 Conclusion

### Next Steps

1. **Identify the exact board and PCB revision** using the upstream supported-hardware matrix.  
2. **Select the matching release binary and flash layout**; prefer the upstream installer.  
3. **Practice** in a controlled lab or authorized environment.  
4. **Instrument** with Wireshark/Kismet/Hashcat for full workflows.  
5. **Contribute** fixes, docs, and features back to the community.

---

**Legacy guide baseline:** Marauder v1.8.9 feature notes; current release and board matrix checked 2026-11-19  
**Author:** Security Professional  
**Repository:** https://github.com/justcallmekoko/ESP32Marauder  

**Questions / Issues / Contributions**  
- Open a GitHub issue  
- Join the Discord community  
- Submit PRs for improvements

*****

<a id="security-and-ethical-considerations-️"></a>
## ⚠️ Security & Ethical Considerations

**IMPORTANT**: Use these tools only for authorized security testing. Activity outside
your authorization may violate applicable law, contracts, or policy; requirements
depend on jurisdiction and circumstances. Obtain written authorization, confirm
scope, and see [LEGAL.md](../LEGAL.md).

* **Marauder Use:** Get **written permission** before testing any network. Only test networks you own or have explicit authorization to test.
* **Cracking Use:** All cracking attempts (Hashcat) must be done in an **isolated lab environment** against hashes you are authorized to possess.
* **Legal Compliance:** Strictly comply with all local laws and regulations.

**Legal Use Cases:**
* Penetration testing with client authorization.
* Testing your own home or lab network security.
* Security research in isolated lab environments.

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Documentation section index: all guides and cheat sheets in this directory
- [WifiMarauder_CheatSheet.md](WifiMarauder_CheatSheet.md) - Quick-reference on-device commands and post-capture workflow
- [hcxtoolshashcat.md](hcxtoolshashcat.md) - hcxpcapngtool + Hashcat mode 22000 cracking workflow for Marauder captures
- [Aircrack-ng_Commands.md](Aircrack-ng_Commands.md) - Traditional deauth-forced handshake capture with aircrack-ng
- [flipper_zero_guide.md](flipper_zero_guide.md) - Flipper Zero + ESP32 Dev Board running Marauder firmware
- [evil_m5.md](evil_m5.md) - M5Cardputer Evil-M5Project: alternative ESP32 WiFi attack platform
- [pwnagotchi_cheatsheet.md](pwnagotchi_cheatsheet.md) - Pwnagotchi: autonomous passive WiFi capture on Pi

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
