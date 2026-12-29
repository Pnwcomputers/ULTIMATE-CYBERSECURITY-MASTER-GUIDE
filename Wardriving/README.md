<a id="wardriving-and-wireless-surveying"></a>
<a id="wardriving--wireless-surveying"></a>

# 📡 Wardriving & Wireless Surveying

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Authorized wireless surveying, radio visibility and device guidance**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Section](https://img.shields.io/badge/Section-Wardriving-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-19 (documentation and internal-link review; no field collection or firmware testing performed)_

> [!CAUTION]
> **Authorized surveying only.** Define the permitted area, types of collection, device owners, disclosure rules and any transmit-capable features *before* starting. Passive reception is not a blanket permission for active interference, interception or publishing location data. Read the [repository legal notice](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

Wardriving is the systematic observation and mapping of wireless infrastructure while moving (by foot, bicycle, vehicle or another safe route). A typical *wireless inventory* records access point identifiers, frequency/channel, received signal strength, observed security configuration, time and optional Global Navigation Satellite System (GNSS) coordinates. Bluetooth Low Energy (BLE) and cellular observations require source-specific capabilities.

This section focuses on **repeatable, minimally invasive Wi-Fi/BLE inventories**, GPS quality, hardware/firmware compatibility, log integrity, and authorized sharing. It does **not** require connecting to detected networks or attempting to access them.

## ⚙️ Function

Compares survey platforms by controller, radio, GPS source and log format, links a guide for each, and covers adapter selection, monitoring, collection principles and data handling.

## 🏆 Goal

Produce a repeatable wireless inventory with trustworthy positions and intact logs, collected and shared within the agreed scope.

## 📋 When To Use

- Planning an authorized Wi-Fi or BLE survey
- Choosing between Flipper, ESP32, phone, Kismet or WiFi Pineapple workflows
- Checking adapter, firmware or GPS compatibility before a field day
- Deciding whether survey data can be exported or uploaded

## 📑 Table Of Contents

- [Expanded Device & Firmware Coverage](#-expanded-device--firmware-coverage)
- [Additional Dedicated Survey Guides](#-additional-dedicated-survey-guides)
- [Wi-Fi & Bluetooth Adapter Selection](#-wi-fi--bluetooth-adapter-selection)
- [Radio Monitoring, Device Inventory & SIEM Correlation](#️-radio-monitoring-device-inventory--siem-correlation)
- [Firmware Catalog & Installers](#-firmware-catalog--installers)
- [Start Here](#-start-here)
- [Platform Guides](#-platform-guides)
- [Additional Starred Field-Survey Platforms](#-additional-starred-field-survey-platforms)
- [WiFi Pineapple Mark VII — Authorized Wireless Security Assessment](#-wifi-pineapple-mark-vii--authorized-wireless-security-assessment)
- [WiFi Pineapple Pager — Payloads, Sideloading & Defensive Labs](#-wifi-pineapple-pager--payloads-sideloading--defensive-labs)
- [Selecting A Workflow](#-selecting-a-workflow)
- [Collection Principles](#-collection-principles)
- [Suggested Documentation Layout](#️-suggested-documentation-layout)
- [Project & Format References](#-project--format-references)
- [See Also](#-see-also)

<a id="expanded-device--firmware-coverage"></a>
## 📟 Expanded Device & Firmware Coverage

| Resource | Description / Boundary |
|---|---|
| [CardputerZero Field Guide & Apps](../Cyberdeck/docs/CARDPUTERZERO.md) | Linux handheld survey app selection, optional radio/GNSS qualification and privacy-aware exports. |
| [Additional Survey Firmware](./additional-survey-firmware.md) | PORKCHOP, wardriver.uk Rev3 and historical wardriver3000. |
| [Biscuit Firmware Routes](./biscuit.md#current-firmware-distribution--recovery) | Vendor browser, raw release and product-specific desktop recovery paths. |

<a id="additional-dedicated-survey-guides"></a>
## 📂 Additional Dedicated Survey Guides

| Resource | Role & Compatibility Boundary |
|---|---|
| [C5 Wardriver](./esp32-c5-wardriver.md) | Official installer, board-specific power/wiring, Normal/Node/Core roles and SD log checks. |
| [Piglet](./piglet.md) | XIAO/T-Dongle builds, standalone versus node logs and opt-in upload configuration. |
| [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) (upstream) · [CardputerZero install notes](../Cyberdeck/docs/CARDPUTERZERO.md#apps--store) | Linux wardriving app for the M5Stack CardputerZero and DIY Raspberry Pi with a Waveshare LCD HAT, with separate ports listed in the [device list](../Documentation/device-firmware-list.md#raspberry-pi--usb-hid-devices). Its **Quartermaster Node** firmware turns ESP32-C5/C3/C6/S3 boards into scanning nodes for that host. WiGLE-format logs; uploads run on their own once keys are set, so leave keys out for client surveys. No repository validation guide yet. |

<a id="wi-fi--bluetooth-adapter-selection"></a>
## 📶 Wi-Fi & Bluetooth Adapter Selection

| Resource | Role & Compatibility Boundary |
|---|---|
| [Wi-Fi Adapter / Chipset Matrix](../Documentation/wifi-adapter-selection-guide.md) | Linux/Kali/Raspberry Pi hardware, 2.4/5/6 GHz, driver, monitor/injection and verification |
| [Bluetooth, BLE & Adjacent RF Hardware](../Documentation/bluetooth-radio-adapter-guide.md) | True BLE sniffers vs HCI adapters, Ubertooth, nRF52, YARD Stick One and ATtiny |
| [Wireless Security Tool Index](../Documentation/wireless-toolkit-reference.md) | Aircrack-ng, Fern, Wifite, Pixiewps and Bluetooth tools, distinct from receive-focused wardriving |

**Common adapter revision traps** (see the [chipset matrix](../Documentation/wifi-adapter-selection-guide.md#adapter-comparison-matrix) for driver status and test method):

- **TP-Link TL-WN722N:** only hardware **v1** uses the Atheros AR9271 (`ath9k_htc`) that monitor-mode guides refer to. **v2 and v3** use a Realtek RTL8188EUS with different driver support, so check the hardware-version label before buying or relying on v1 results ([kernel ath9k_htc device list](https://wireless.docs.kernel.org/en/latest/en/users/drivers/ath9k_htc/devices.html), [DeviWiki](https://deviwiki.com/wiki/TP-LINK_TL-WN722N)).
- **Panda PAU09:** a budget dual-band (2.4/5 GHz 802.11n) adapter built on the Ralink RT5572 (`rt2800usb`). It is an older chipset, so verify capture stability on the actual kernel.
- **Alfa AWUS036ACH:** a higher-power dual-band adapter built on the Realtek RTL8812AU. Driver support depends on the kernel and driver package, and it is not the same adapter as the MediaTek-based AWUS036ACHM.

<a id="radio-monitoring-device-inventory--siem-correlation"></a>
## 👁️ Radio Monitoring, Device Inventory & SIEM Correlation

| Tool | Best Use |
|---|---|
| [nzyme WIDS](../IncidentResponse/IDS%26IPS/nzyme_wids.md) | Distributed radio taps, SSID/BSSID changes, deauth detection |
| [Kismet + Wazuh](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) | Passive radio alerts, rule testing and dashboard integration |
| [NetAlertX](../Documentation/netalertx-device-discovery-monitoring.md) | Wired/DHCP/controller device presence **not** raw RF capture |
| [Unified WIDS / IDS / Inventory Architecture](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) | Correlate without guessing a human/device identity |
| [Wireshark Defense](../Documentation/wireshark-defensive-investigations.md) | Actual RF/packet evidence, coverage and false positives |

<a id="firmware-catalog--installers"></a>
## 💾 Firmware Catalog & Installers

| Resource | Description |
|---|---|
| [ESP32 & Related Firmware Catalog](../Documentation/esp32-security-firmware-catalog.md) | Primary upstream projects, supported targets, use-cases & dated activity notes |
| [Firmware Web Flashers](../Documentation/firmware-web-flashers.md) | Dedicated installers plus a separate multi-device/multi-firmware reference |

<a id="start-here"></a>
## 🚀 Start Here

**Portable Cyberdeck companion:** [PNWC Wireless Field Device Operations](../Cyberdeck/docs/PORTABLE_WIRELESS_FIELD_DEVICES.md) maps Flipper, Marauder, Bruce/M5StickC Plus2 and WiFi Pineapple to a staged, **manual** client assessment and evidence workflow. It is not a universal firmware driver or a hardware-hacking bench guide.

**Pocket platform companion:** [M5StickC Plus2 starter-pack integration](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) for Wi-Fi/BLE observation and external-GNSS requirements. This is not an onboard-GPS logger.


1. Learn [field planning, safe operation and verification](./field-workflow.md).
2. Select a platform by its **radio hardware, firmware, GPS source, controller and log location**—these are not interchangeable.
3. Follow exactly one [platform guide](#platform-guides).
4. Validate results against your own/authorized test AP and a known location before collecting in the field.
5. Read [data handling, privacy and WiGLE exports](./data-handling.md) before uploading or publishing.

<a id="platform-guides"></a>
## 📟 Platform Guides

| Guide | Controller / interface | Radio and positioning model | Primary record / transfer |
| --- | --- | --- | --- |
| [SigRoam + Scout Lite](./sigroam-scout-lite.md) | Flipper Zero app (FAP) + Scout Lite scanner | ESP32-C5, 2.4/5 GHz, Scout Lite onboard GNSS | Scout Lite microSD WiGLE CSV; optional SigRoam after-stop upload with **dedicated scanner firmware** |
| [ESP32 Marauder](../Documentation/WiFiMarauder_Guide.md#dedicated-standalone-marauder-deployment-playbook) · [GPS/WiGLE](./esp32-marauder.md) · [Flipper companion](../Documentation/flipper_zero_guide.md#flipper-marauder-companion-deployment-labs) | Board screen/CLI or Flipper companion | Hardware-dependent ESP32; GPS and 5 GHz **not universal** | Target-dependent SD or Flipper logging; separate Marauder upload actions |
| [Biscuit Ecosystem Labs](./biscuit.md#ecosystem-assessment-labs--deployment-examples) | Biscuit Manager phone app | ESP32-C5 variants; phone GPS in standard workflow | App session/map/export; firmware/hardware dependent |
| [AWOK Dual C5 + Biscuit](./awok-dual-c5-biscuit.md) | Dual-C5 board + phone app and/or Flipper | Two ESP32-C5 radios; select firmware **per USB port** | Biscuit Manager for Biscuit-side observations; other side independent |
| [Wardrive Go](./wardrive-go.md) | Android/iOS app | Phone scanning capabilities; optional RocketGod iosESP Wi-Fi boards | App-local sessions/exports, deliberate upload |
| [Kismet](./kismet.md) | Linux host, browser UI or remote sources | Compatible capture interfaces and GPS source (often gpsd) | KismetDB / optional WiGLE CSV / PCAP-NG according to mode |

**The Flipper Zero itself does not contain a Wi-Fi scanning radio.** It needs suitable external wireless hardware. ESP32-C5 can scan 2.4 and 5 GHz, but a *single* C5 Wi-Fi radio does not observe both bands simultaneously.

**Additional stationary/portable sensors:** [OUI-SPY Unified Blue](../Documentation/microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs) supports specialized receive-focused Wi-Fi/BLE detection (some management modes transmit AP beacons); [Bruce firmware](../Documentation/bruce_firmware.md#exercise-b7--repeatable-bruce-board-qualification) covers board-specific radio labs; and [RaspyJack](../Homelab/workflows/self-hosted_network_attacks.md#raspyjack--raspberry-pi-portable-assessment-workflow) is a Pi/Linux lab platform. None is a drop-in replacement for a GPS-validated wardrive logger.

**Companion research platforms:** [Evil-M5](../Documentation/evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs) provides M5Stack observation exercises; [LAB5 MonsterC5 / JanOS](../Documentation/microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) adds a separate ESP32-C5 radio and Cardputer/Tab5/Flipper controllers. JanOS's `/lab/wardrives/` storage, optional auto-upload and GNSS requirements **are not** Marauder/Biscuit/SigRoam defaults. Use original GPS and data-handling checks before public export.

<a id="additional-starred-field-survey-platforms"></a>
## ⭐ Additional Starred Field-Survey Platforms

These are **alternatives**, not interchangeable firmware images or extra steps required by the six workflows above. The dedicated ESP32-C5 projects (C5 Wardriver and Piglet) have their own rows under [Additional Dedicated Survey Guides](#additional-dedicated-survey-guides) above; evaluate them when an ESP32 with local log review suits a job better than a Flipper-driven workflow, remembering that dual-band support does not imply simultaneous scanning.

- [OUI Master Database](https://github.com/Ringmast4r/OUI-Master-Database) — optional **post-collection** manufacturer enrichment for MAC addresses observed in a permitted survey. OUI matches are estimates, not proof of a device maker or identity; randomized and locally administered MACs may not resolve.

Keep the [field workflow](./field-workflow.md) and [data-handling rules](./data-handling.md) in force regardless of platform. Do not activate transmit, deauthentication, credential-collection or captive-portal functions during a passive survey.

<a id="wifi-pineapple-mark-vii--authorized-wireless-security-assessment"></a>
## 🍍 WiFi Pineapple Mark VII — Authorized Wireless Security Assessment

This expands the existing wireless inventory and survey workflows to include the Hak5 **WiFi Pineapple Mark VII** for client-approved wireless security validation. It is a complementary assessment platform, **not a substitute** for a GPS-focused wardriving logger or continuous Kismet/nzyme WIDS. For detailed roaming surveys and data hygiene, follow the [field workflow](./field-workflow.md) and [data handling](./data-handling.md).

**Hardware boundary:** Hak5 lists the Mark VII with three role-based radios and native **2.4 GHz** capability; **5 GHz requires a compatible external 802.11ac adapter/module**. This is different from the WiFi Pineapple Enterprise and Pager. Confirm model, power, firmware, supported adapter and scan settings before deploying. Sources: [Hak5 WiFi Pineapple product specifications](https://shop.hak5.org/products/wifi-pineapple), [Mark VII firmware 2.0 notes](https://shop.hak5.org/pages/wifi-pineapple-mark-vii-2-0), [Mark VII features](https://shop.hak5.org/pages/wifi-pineapple-mark-vii-features).

### Authorization & RF Safety

1. Get written client permission for location, assets, SSIDs/BSSIDs, channels/bands, monitoring duration, expected impact, allowed active features, log contents, and stop contact.
2. Obtain the controller's authorized AP list and deployment map. An SSID alone is not unique, and a detected BSSID is **not automatically in scope**.
3. Record hardware revision, installed firmware, regional regulatory settings, power supply, external radio and management interface configuration.
4. Use a dedicated administrative password and restrict the management UI. Backup configuration; obtain updates only through official Hak5 distribution and verify integrity as documented.
5. Start with limited Recon observations. Confirm whether the specific scan action performs active probing or transmits; do not assume that every UI activity labelled Recon is passive.
6. Treat PineAP, access-point impersonation, association manipulation, deauthentication, handshake capture and other active features as **separate authorization gates**. Do not activate on live or adjacent third-party networks without explicit legal and operational approval. Avoid collecting credentials or personal traffic.

### Setup, Connectivity & Baseline

1. Power the Mark VII using the device's specified power arrangement and connect to its supported local management interface. Follow the **current Mark VII** initialization wizard, not Enterprise/Pager directions.
2. Set a strong admin credential, confirm management isolation, select the correct regulatory country and record the firmware build.
3. Verify clock/time synchronization. Choose the expected Recon radio and approved channel/band scope; an absent or unsupported 5 GHz adapter means **no valid 5 GHz coverage claim**.
4. Before scanning, record the approved SSID/BSSID list, site map, test ID, exact UTC start time and operator.
5. Run a brief baseline Recon scan using the firmware's supported workflow. Inspect observed SSID, BSSID, channel, frequency/band, advertised security and signal where available.
6. Export a report or save screenshots using the firmware's supported UI. Record whether the saved result is an actual export, screenshot or manually transcribed log rather than assuming a universal API/export format.

### Exercise 1 — Authorized AP Inventory (Beginner)

**Objective:** compare detected wireless infrastructure with the controller's intended configuration.

1. Select a permitted office/lab area and scan duration, with transmit features disabled unless separately authorized.
2. Run a short Recon survey, capturing timestamp, SSID, BSSID, channel, band, observed encryption indicators and signal.
3. Compare each BSSID to the approved controller inventory, accounting for multi-BSSID APs, mesh/repeaters and guest networks.
4. Mark unmatched devices **unverified** until owner, controller and physical-location evidence establishes whether they are rogue.
5. Confirm scope exclusions and redact neighboring networks from client-facing reports.

**Deliverable:** verified AP inventory, exceptions with independent evidence, and observed coverage limitations.

### Exercise 2 — WPA2/WPA3 Advertisements & Configuration (Beginner)

1. Configure two **client-owned** lab SSIDs with known WPA2-Personal and WPA3-Personal settings, if supported by the separate lab AP.
2. Survey each with the Pineapple. Record which advertised AKM/cipher/security indicators the firmware actually displays.
3. Compare results against the AP/controller's administrative configuration. Check whether WPA2/WPA3 transition mode exists and whether a guest/open network is deliberate.
4. Do **not** infer that a network is fully secure from a beacon or a UI badge; controller settings, authenticated client tests and patch state require separate verification.
5. Report actionable configuration differences and compatibility impact.

### Exercise 3 — Dedicated Rogue AP Detection Drill (Intermediate)

1. Obtain explicit approval to broadcast a **unique test SSID**, e.g. `PNWC-ROGUE-TRAINING-01`, from a separate controlled lab AP; do not copy the client's production SSID or lure unrelated clients.
2. Record the test AP's BSSID, channel, power and planned start/end times.
3. Turn on the test AP, observe it in Pineapple Recon, and simultaneously monitor with the existing [Kismet/Wazuh IDS lab](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) or [nzyme/Wazuh workflow](../IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md).
4. Compare detection and SIEM alert timestamps, sensor identity, AP inventory matching, classification and false positives.
5. Turn off the test AP and verify both the inventory and alert lifecycle. If the rule does not fire, diagnose sensor visibility and parsing before declaring the network unprotected.

### Exercise 4 — Coverage & Channel Survey (Intermediate)

1. Choose repeatable survey points, antenna orientation, height and scan intervals inside approved property boundaries.
2. At each point, record observed BSSIDs/channels and signal indicators, including whether the needed bands were actually scanned.
3. Compare repeated measurements with placement/coverage expectations and a dedicated survey tool if throughput, roaming or spectrum analysis is required.
4. Distinguish received signal indicators from measured throughput, noise floor, and actual RF interference. Do not claim a passive AP inventory is a full site survey.

### Exercise 5 — Client Isolation Verification (Intermediate)

1. On a **dedicated test SSID**, connect two client-owned laptops and configure the AP's client isolation control.
2. Test approved peer-to-peer reachability directly from these clients before and after enabling isolation; use only designated test IPs.
3. Use the Pineapple to document the wireless environment and identify the SSID/BSSID under test. The isolation verdict should come from the clients and AP/controller logs, **not just an advertisement**.
4. Restore the original AP configuration and attach before/after results to the assessment.

### Exercise 6 — WIDS, Alert Triage & SIEM Regression (Advanced)

1. Ensure Kismet or nzyme sensors and Wazuh ingestion are already operational. Establish real source log fields and synced clocks.
2. Create the unique synthetic test AP from Exercise 3. Collect baseline and test-period events.
3. Correlate `test_id`, sensor, BSSID, channel, SSID, first/last seen, Wazuh alert IDs **from actual logged events** and analyst disposition.
4. Compare positive detection and negative-control behavior (an authorized AP with a similar name). Measure whether a rule produces meaningful alerts without excessive noise.
5. Remove the test AP, archive limited evidence and update the client's detection playbook.

### Active PineAP Features — Separate Go/No-Go Review

Hak5 documents PineAP and rogue access point capabilities; their availability varies with firmware. For **any** active AP impersonation or client-interaction test, require a separately signed scenario defining exact lab devices, approved SSIDs/BSSIDs, permitted radio settings, management oversight, known collateral impact, stop triggers and rollback. The baseline exercises above do **not** require PineAP impersonation, WPA key collection, credential capture, client disruption or third-party packet interception.

### Troubleshooting & Verification

| Observation | Next Check |
|---|---|
| Missing 5 GHz APs | External compatible adapter present, radio selected, actual band/channel support |
| Recon returns little data | Scan duration, antenna, permitted channel set, channel hopping, power |
| Multiple BSSIDs for one SSID | Controller inventory, multi-radio/multi-BSSID and mesh configurations |
| Unknown AP flagged as rogue | Verify physical/controller ownership; adjacent APs may be out of scope |
| No Wazuh alert | Verify independent WIDS sensor saw the event, parser fields, rule and clock |
| Management or update issue | Mark VII-specific firmware docs, local management connectivity, supply stability |

### Evidence & Client Report Template

| Field | Example Content |
|---|---|
| Authorization | Case ID, client, permitted site, device scope, RF exclusions |
| Device & Firmware | Mark VII model, firmware build, external adapter, regulatory domain |
| Survey | Exact UTC times, scan settings, observed channel/band, test location |
| Observation | Redacted BSSID/SSID, advertised security, actual controller verification |
| Detection | Independent Kismet/nzyme event and SIEM correlation |
| Outcome | Observed versus inferred, out-of-scope exclusions, confidence |
| Closeout | Active test SSID disabled, settings restored, evidence access/retention |

### Optimized Mark VII Setup & Campaign Configuration

**Reference implementation:** [Hak5 Mark VII Settings](https://documentation.hak5.org/wifi-pineapple/ui-overview/settings), [Campaigns](https://documentation.hak5.org/wifi-pineapple/ui-overview/campaigns), [PineAP](https://documentation.hak5.org/wifi-pineapple/ui-overview/pineap), [Recon](https://documentation.hak5.org/wifi-pineapple/ui-overview/recon). Firmware UI names may change; record the installed version before using an option. These are **ready-to-configure wizard recipes**, not unverified raw campaign scripts.

> [!IMPORTANT]
> **Default to Reconnaissance – Monitor Only.** Hak5's `Client Device Assessment – Passive` is **not necessarily RF-silent**: it can answer a direct client request and allow association if Open/WPA/Enterprise networks are enabled. Do not confuse this with receive-only Recon. Never broadcast the SSID pool, enable automatic association, deauth, handshake-forcing, or credential portals in the default client survey.

#### Recommended Commissioning Profile

1. **Written scope:** list approved site, test hours, SSIDs and BSSIDs, owned test clients, channels/bands, excluded neighboring radio devices, reporting limits and an emergency stop operator. Name each engagement (`PNWC-MK7-2026-LAB-A`).
2. **Update and backup:** record exact Mark VII model, installed firmware and hash/source, antenna, power, storage and recovery procedure. Use [official Hak5 updates](https://documentation.hak5.org/wifi-pineapple/faq/wifi-pineapple-updates); backup local campaigns, original reports and settings before an update.
3. **Management:** configure unique strong admin credentials, correct timezone/UTC, and use a dedicated USB-C or protected Management Wi-Fi path. In **Settings → Advanced → Management Access**, disable management UI/SSH access via the Open/Evil WPA interfaces or non-administrative Ethernet/uplink interfaces. Hak5 documents USB-C and Management Wi-Fi as persistent administrative paths. Verify that a guest/client laptop **cannot** open admin UI.
4. **Radio roles:** preserve the management radio. Hak5's default Recon interface `wlan1` is built-in **2.4 GHz**. A supported MK7AC/802.11ac USB adapter may expose `wlan3` for **2.4/5 GHz**; inspect actual interface enumeration because names can change. No adapter means **no verified 5 GHz Recon**. One scan path cannot guarantee simultaneous all-channel capture.
5. **Region and antennas:** configure the correct regulatory domain and approved channels. Treat DFS/5 GHz transmission as separately restricted by local rules. Use a stable USB-C supply, avoid unneeded simultaneous services, and monitor free disk, CPU and thermal conditions during long surveys.
6. **PineAP safe state:** disable impersonation, SSID pool broadcasting, auto pool additions, the Open AP and Evil WPA/Enterprise, unless a separately approved campaign requires exactly one synthetic test SSID. Verify **allowlist** scope for both client MAC and SSID on a lab association drill; a broad denylist may permit unknown clients. Account for randomized client MAC addresses.
7. **First Recon:** start with **three five-minute** observation passes at a stationary point and note antenna orientation. Compare observed BSSIDs, channel, security and time with AP controller exports; an unknown BSSID is not necessarily a rogue AP.
8. **Reports:** Campaigns support **JSON/HTML** stored by default under `/root/loot/`, plus optional SMTP or Cloud C² delivery. Keep transmission off until specifically approved; HTML reports can contain embedded handshake data. Prefer a locally retained JSON original and sanitized HTML summary.
9. **Baseline controls:** verify one owned AP is seen; verify a disabled synthetic SSID is absent, and a normal guest SSID is not falsely flagged. Export report(s), record source hash, then disable the campaign and restore configuration.
10. **Avoid generic scripting:** Hak5 documents generated campaign files in `/etc/pineapple/campaigns/` with a `/etc/pineapple/campaign-template.sh` source. Prefer the supported wizard and report controls. Editing generated shell scripts without matching firmware/template verification is not an optimized default.

#### Operational Profiles

| Parameter | Client Baseline (Default) | Lab Client Association | RF-Isolated Active Drill |
|---|---|---|---|
| Campaign | **Reconnaissance – Monitor Only** | **Client Device Assessment – Passive** | **Client Device Assessment – Active** |
| SSIDs | Owned inventory for analysis; no broadcast | Single **synthetic** saved SSID | Single **synthetic** training SSID |
| Client filter | No client association test | One or two allowlisted test devices | One allowlisted test device |
| Impersonation/pool | **Off / Off** | Generic broadcast off; allow only test fixture | Only approved test SSID; no dynamic pool |
| Open/Evil WPA/EAP | Off | Only operator-approved synthetic fixture, no credentials | Synthetic-only test; no password capture |
| Deauth/handshake forcing | Off | Off | Off for baseline; separate ROE otherwise |
| Recon | 2.4 GHz; 5 GHz only with supported adapter | One verified test channel | Single approved lab channel |
| Reporting | Local JSON/HTML only | Local and redacted | Local, plus independent WIDS/AP log |
| Stop conditions | Unexpected collection/disclosure | Unknown client joins | Any non-test radio/association or interference |

#### Campaign MK7-01 — Repeatable AP Inventory

| Field | Value |
|---|---|
| Campaign name | `PNWC-MK7-01-AP-BASELINE` |
| Wizard type | **Reconnaissance – Monitor Only** |
| Duration | **15 minutes** (3 × 5 minute runs) |
| Bands | `wlan1` 2.4 GHz; if required, **separate** supported external 5 GHz scan |
| PineAP | No impersonation, Open/Evil WPA/Enterprise, or pool broadcast |
| Deliverable | Redacted JSON inventory + controller comparison table |

1. Export the authorized AP/controller inventory with BSSIDs, SSIDs, channels, band and configured WPA/PMF.
2. Observe in the same three documented positions (or repeat the identical position to evaluate time consistency), recording exact scan setting, clock and orientation.
3. Compare matched BSSIDs; account for multi-BSSID APs, mesh, guests and neighbor APs. Mark unknowns **unverified** until physical/controller evidence confirms ownership.
4. Review false negatives against the controller and the radio's actual band coverage; report only grounded deviations.

**Success:** all observed owned APs are correctly attributed and limits of detection are stated.

#### Campaign MK7-02 — WPA2/WPA3/PMF Configuration Comparison

| Field | Value |
|---|---|
| Campaign name | `PNWC-MK7-02-SECURITY-POSTURE` |
| Wizard type | **Reconnaissance – Monitor Only** |
| Duration | **10–20 minutes** |
| Test APs | Two **owned**, synthetically named WPA2-Personal/WPA3-Personal networks |
| Payload | No evil twin, client association, deauth or handshake forcing |
| Evidence | Recon security/tagged-parameter view and actual AP-controller settings |

1. Verify controller AKM/cipher, WPA2/WPA3 transition and PMF settings before observation.
2. Scan the permitted channels/bands and note advertised security fields and any missed frames.
3. Compare actual AP/controller settings and observed advertisements. **Advertised** WPA3/PMF is **not proof** of client negotiated protection, correct patching or a vulnerability.
4. Deliver observed/configuration differences, retest plan and impact of mode changes on legacy clients.

#### Campaign MK7-03 — Passive Client Auto-Join Check (Contained)

| Field | Value |
|---|---|
| Campaign name | `PNWC-MK7-03-CLIENT-PASSIVE` |
| Wizard type | **Client Device Assessment – Passive** |
| Time | **5–10 minutes**, operator present |
| Approved target | One owned phone with preconfigured synthetic open `PNWC-ROE-OPEN-01` test SSID |
| Filters | Explicitly **allow only** the test client and approved synthetic SSID |
| Exclusions | No production SSID copies, generic responder, portals or credentials |

1. Save the synthetic open test SSID on an owned phone using an independent controlled AP; confirm MAC/privacy behavior.
2. Configure the Mark VII to allow only that named SSID/client. Confirm pool broadcasting and unrelated associations are disabled; note that **passive PineAP can answer direct requests**.
3. With independent monitoring, observe only whether the test phone requests or associates to the synthetic network. Do not coerce a reconnect with deauthentication.
4. Stop immediately if any unknown device associates. A lack of association is valid evidence of this one device's behavior, **not** a failure of the exercise.
5. Document OS/firmware, client privacy settings, exact event timestamps and recommended auto-join policy.

#### Campaign MK7-04 — WIDS Detection Of Synthetic Active Rogue AP

| Field | Value |
|---|---|
| Campaign name | `PNWC-MK7-04-WIDS-TRAINING` |
| Wizard type | **Client Device Assessment – Active** |
| RF setting | Properly **RF-contained** or remote isolated client-owned testbed |
| SSID | **Only** `PNWC-WIDS-TRAINING-01` |
| Clients | One allowlisted, intentionally enrolled test phone/laptop |
| Features | AP broadcast/association only; **no deauth, credential portal, EAP impersonation or handshake forcing** |
| Observer | Independent [Kismet/Wazuh](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md), [nzyme/Wazuh](../IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md) or AP controller |

1. Explicitly approve **active RF** behavior and a containment plan; verify it cannot affect outside radios. Do not use a crowded site as a test enclosure.
2. Configure a **single** unique training SSID and exact client/SSID allowlists. Disable all SSID auto-collection/pool expansion.
3. Start independent WIDS sensor collection; enable the active campaign only for the approved duration and client, and record the synthetic AP's appearance.
4. Correlate WIDS detection/alert timestamps, sensor identity, allowed client association and false positives using actual logs.
5. Disable the campaign and verify no residual broadcast, unrecognized association or unaffected normal AP marked rogue. Restore all settings.
6. **Success:** detection is visible and correctly classified. **Not success:** capturing client credentials, disconnecting other clients or claiming all rogue APs can be found.

#### Campaign MK7-05 — Before/After Wireless Change Audit

| Field | Value |
|---|---|
| Campaign names | `PNWC-MK7-05-BEFORE` and `PNWC-MK7-05-AFTER` |
| Mode | **Reconnaissance – Monitor Only**, both runs |
| Use case | Client AP/controller update, relocation or channel/security-policy change |
| Comparison | Same scan time, point, antenna, firmware, interface, bands and known AP inventory |

1. Record the change plan and run the first monitor-only campaign.
2. After the legitimate infrastructure update, repeat the identical scan conditions. The Mark VII may not support the desired scheduled cadence; **manually run** the campaign where scheduling does not exist.
3. Diff controller-confirmed BSSIDs, channels, advertised security and detection count. Received signal variation alone is not a calibrated coverage study.
4. Retain local JSON originals and sanitized comparison output; avoid email/Cloud C² unless explicitly approved.
5. Report which differences were expected, unexpected, unresolved or outside the actual radio coverage.

#### Campaign Reporting & Cleanup Template

| Field | Required documentation |
|---|---|
| Authorization | Case ID, permitted site/assets, client/SSID allowlists, RF impact limits and stop contact |
| Device | Mark VII hardware, firmware, available Recon interfaces, MK7AC status, region and antenna |
| Campaign | Exact mode, settings, synthetic SSID, duration, location and UTC timestamps |
| Output | `/root/loot/` report path, JSON/HTML, SHA-256 of original, redacted client copy |
| Evidence | Controller record, real WIDS IDs, null observations, false positives and other corroboration |
| Finish | Campaign off, no unapproved AP, management isolated, upload approvals honored, secrets removed |

<a id="wifi-pineapple-pager--payloads-sideloading--defensive-labs"></a>
## 🍍 WiFi Pineapple Pager — Payloads, Sideloading & Defensive Labs

The **Pager** is a separate platform from the Mark VII. Pager payloads are Bash plus **Pager-specific DuckyScript** in on-device `payload.sh` files, with a display, event-driven alerts and a Recon interface. The **Mark VII runs Campaigns and Modules**, not Pager payloads; a `payload.sh` is also not a USB Rubber Ducky `inject.bin` or Bash Bunny `payload.txt`.

**Official sources:** [Pager documentation](https://documentation.hak5.org/wifi-pineapple-pager/), [Hak5 Pager payload library](https://github.com/hak5/wifipineapplepager-payloads), [Payload categories](https://documentation.hak5.org/wifi-pineapple-pager/payloads-1/introduction-to-payloads), [Command syntax](https://documentation.hak5.org/wifi-pineapple-pager/payloads-1/duckyscript-for-the-wifi-pineapple-pager), [Alert event variables](https://documentation.hak5.org/wifi-pineapple-pager/payloads-1/alert-payloads).

### Payload Families & Trigger Safety

| Type | Invocation | First safe test |
|---|---|---|
| **User** | Operator runs a payload from the on-device menu | Local-only `LOG` and `ALERT` test |
| **Recon** | Launched on an operator-selected AP/client | Display metadata for an explicitly **owned** AP |
| **Alert** | Background event, e.g. `deauth_flood_detected` or `pineapple_client_connected` | Brief defensive notification; corroborate with WIDS |

Alert payloads run **without interactive operator input** and can trigger repeatedly; never open dialogs or start costly jobs from an Alert handler. Firmware-specific event variables differ by event. Do not equate an observed alert to a confirmed exploit or attributable attacker.

### First-Time Setup, Update & Recovery

1. Charge the Pager and connect by a **data-capable USB-C cable** to an isolated operator laptop. Follow [Hak5 Pager setup](https://shop.hak5.org/pages/pager-setup). The documented management address is often `172.16.52.1`; verify the actual address/interface before using SSH.
2. Set a unique root/admin password and restrict management Wi-Fi, SSH and Virtual Pager to a trusted operator. Keep it off production networks during initial validation.
3. Record firmware, clock, available radio/bands, storage space and optional GPS/USB Mods. Backup `/root/`, custom payloads and permitted `/root/loot/` **before updating**.
4. Update only from the [Hak5 download portal](https://downloads.hak5.org) or the model-specific on-device [software update procedure](https://documentation.hak5.org/wifi-pineapple-pager/software-updates/software-updates). Hak5 describes persistence for `/root/`, but modified base packages and files elsewhere may not persist.
5. Start with no automatically run third-party software, no cloud upload, no rogue AP impersonation, no credential collection, no deauth, and no unapproved networking.
6. If a script fails after an update, inspect its actual directory, executable permissions and dependencies. Use vendor [recovery](https://documentation.hak5.org/wifi-pineapple-pager/firmware-recovery) rather than an unreviewed erase/install shortcut.

### Sideloading A Harmless User Payload

Hak5's [source library](https://github.com/hak5/wifipineapplepager-payloads) organizes payloads under `library/user/`, `library/recon/` and `library/alerts/`. The installed payload file is `payload.sh`, possibly with bundled dependencies. Verify the active installed directory **and the User category** against the device's firmware; copying the file alone does not confirm it is installed.

On the operator laptop create `payload.sh`:

~~~bash
#!/bin/bash
# Title: PNWC Pager Preflight
# Author: PNWC
# Description: Local-only UI and notification acceptance
# Version: 1.0
LOG blue "PNWC Pager preflight"
LOG green "No RF tasks or uploads requested"
ALERT "PNWC preflight complete"
exit 0
~~~

Syntax-check `bash -n payload.sh`, capture `sha256sum payload.sh` and verify no extra files or network references. The local syntax check **does not** test the Pager's `LOG`/`ALERT` runtime.

With **USB management connectivity already confirmed**, a common installed User path is `/root/payloads/user/general/pnwc_preflight/payload.sh`:

~~~bash
ssh root@172.16.52.1 'mkdir -p /root/payloads/user/general/pnwc_preflight'
scp ./payload.sh root@172.16.52.1:/root/payloads/user/general/pnwc_preflight/payload.sh
ssh root@172.16.52.1 'chmod 700 /root/payloads/user/general/pnwc_preflight/payload.sh'
~~~

**Do not run these commands until verifying the installed path.** In the Pager UI select the resulting User payload and verify the two log lines and single alert. If invisible, check directory/case, file extension, shebang, LF endings, permissions and menu refresh. Remove only the test directory after documenting successful validation.

### Pager Lab P1 — Defensive Deauth-Event Alert

The [official event example](https://github.com/hak5/wifipineapplepager-payloads/blob/master/library/alerts/deauth_flood_detected/example/payload.sh) documents `_ALERT` and `_ALERT_DENIAL_MESSAGE`. Review its current source and use a *minimal* no-radio handler:

~~~bash
#!/bin/bash
# Title: PNWC Observed WiFi Disruption
# Author: PNWC
# Category: Alerts
if [ "$_ALERT" = "deauth_flood_detected" ]; then
    ALERT "Possible deauth flood: check independent WIDS"
fi
exit 0
~~~

1. Confirm the installed alert event tree; this belongs under `deauth_flood_detected`, **not** User payloads.
2. Validate the conditional in a unit-test harness with mock variables and a **stubbed ALERT command**; no active RF flood is required or appropriate.
3. For naturally observed events during authorized monitoring, correlate with [Kismet + Wazuh](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) logs.
4. Disable handlers that repeat excessively or cause resource issues; an event does not prove deliberate interference or device ownership.

### Pager Lab P2 — Bounded Recon & Local Data Handling

1. Use one owned test AP with a unique synthetic SSID and controller-verified BSSID/channel.
2. Select the AP in Pager Recon and a receive-oriented workflow; verify whether that scan transmits any probes.
3. Hak5's command `PINEAPPLE_RECON_NEW "PNWC-PAGER-LAB"` may create a named session on supported firmware; **that command by itself does not collect frames**.
4. Export only permitted metadata, preserve original hash, redact neighboring identifiers and record GNSS source. Never assume a USB GPS automatically geotags every capture.
5. Keep uploads to WiGLE and other external services off unless consent explicitly covers disclosure and retention.

### Pager Lab P3 — Review A Sideload Without Executing It

1. Pin the exact source commit, not only a community repo name. Inventory `payload.sh`, helper scripts, binaries, dependency manifests, network endpoints, start/stop routines and service modifications.
2. Flag remote `curl`/`wget`/`eval`, `opkg` package changes, cron/init changes, root SSH exposure, hardcoded URLs or credentials, unauthorized uploads, captive portals, deauth modes or traffic interception.
3. Check whether any binary matches the real device's `uname -m` architecture and dynamic dependencies. Hak5 warns that arbitrary x86/ARM binaries do not run on its platform. Do not assume package installs survive an update.
4. Assign a review classification: **local read-only**, **receive-only in scope**, **active association**, **credential interception**, **persistent/system modification**. Only the first two are baseline candidates; all others need separate authorization and operational review.
5. Install **one** approved low-risk utility in an isolated lab, record hashes and changed files/services, then demonstrate uninstall/restore. Never bulk-install an unknown collection.

### Pager Lab P4 — Firmware Upgrade & Rollback Regression

1. Backup `/root/`, payload directories, authorized reports, settings and package inventory on an **operator-controlled encrypted device**.
2. After an official firmware update, run the harmless User payload once, check event/Recon handlers, package dependencies, available flash/storage and manager-only connectivity.
3. Confirm no unexpected active APs, email/Cloud uploads or remote listeners are running. Check retained secrets and remove test credentials.
4. Restore only reviewed custom files. On failure, disable the specific script and use the official firmware-recovery workflow rather than unreviewed system reconfiguration.

<a id="official-and-community-payload-sources"></a>
### Official & Community Payload Sources

| Source | Candidate role | Vetting needed |
|---|---|---|
| [Hak5 WiFi Pineapple Pager payloads](https://github.com/hak5/wifipineapplepager-payloads) | Official curated User, Recon and Alert code | **AS-IS**; verify scripts and binaries, review installed version |
| [Pager Themes](https://github.com/hak5/wifipineapplepager-themes) · [Ringtones](https://github.com/hak5/wifipineapplepager-ringtones) | On-device UI assets, **not payload scripts** | Distinct file formats and storage |
| [TheDadNerd payloads](https://github.com/TheDadNerd/payloads) | Survey convenience source-review candidate | Third-party dependencies, GPS, external endpoints |
| [mobile2gps](https://github.com/ryanpohlner/mobile2gps) | Phone-assisted location feed candidate | Accuracy, binary provenance, data disclosure |
| [Pager WDGoWars](https://github.com/LOCOSP/pineapple_pager_wdgwars) | Wardrive/session export candidate | Optional public upload, credentials, location retention |
| [Quartermaster-Pager](https://github.com/valleytechsolutions/Quartermaster-Pager) | Quartermaster wardriver packaged as a Pager reconnaissance payload; separate from the CardputerZero and Pi releases and shipped without the node firmware | Bundled core and package check; review its upload settings and location retention before use |
| [NullSec Pineapple Suite](https://github.com/bad-antics/nullsec-pineapple-suite) | **Review only**: broad collection, mixed-risk components | Intrusive functionality and service/persistence changes; never blind-install |

**Evidence:** record case/ROE, board firmware, installed payload category/path, source URL/commit/hash, package/binary dependencies, approved events and radios, logs/time, exact export path, WIDS corroboration, data-sharing approval, and cleanup. Community payloads are **not guaranteed secure or compatible** because they appear in a repository.

<a id="selecting-a-workflow"></a>
## 🧭 Selecting A Workflow

| Your primary objective | Start with |
| --- | --- |
| Flipper-first GPS-tagged inventory on Scout Lite | [SigRoam](./sigroam-scout-lite.md) |
| Keep factory firmware and use a broad wireless toolkit | [Marauder](./esp32-marauder.md) |
| Phone map, BLE and a Biscuit device or DIY C5 | [Biscuit](./biscuit.md) |
| Split two C5 chips into distinct firmware roles | [AWOK Dual C5 / Biscuit](./awok-dual-c5-biscuit.md) |
| Smartphone-centric collection / iosESP expansion | [Wardrive Go](./wardrive-go.md) |
| Linux-based professional survey, heterogeneous adapters and auditable source logs | [Kismet](./kismet.md) |

<a id="collection-principles"></a>
## 📐 Collection Principles

![Authorized passive wireless survey workflow](../assets/diagrams/wardriving-collection-lifecycle.svg)

*Wireless location identifiers can be sensitive; assess collection and disclosure separately.*

- **Observe, don't interfere.** Avoid deauthentication, impersonation, beacon injection, credential collection or capture of third-party data as part of an ordinary wardrive.
- **Fix GPS first.** A row without a trustworthy fix cannot reliably support a spatial inventory; a low satellite count or sudden coordinate jump should be annotated.
- **Beware limitations.** Channel hopping misses brief transmissions; apparent unique-device counts vary by MAC randomization and deduplication; RSSI is not calibrated distance.
- **Separate stored records from display counters.** Compare counts and sample rows in the final CSV or database.
- **Respect versions.** A Flipper `.fap` is not ESP32 scanner firmware; a firmware image for one C5 board/port is not automatically correct for another.
- **Protect data.** BSSID + timestamp + coordinates can reveal sensitive sites or movements. A WiGLE upload is a separate disclosure decision.

<a id="suggested-documentation-layout"></a>
## 🗂️ Suggested Documentation Layout

~~~text
Wardriving/
├── README.md
├── field-workflow.md
├── data-handling.md
├── sigroam-scout-lite.md
├── esp32-marauder.md
├── biscuit.md
├── awok-dual-c5-biscuit.md
├── wardrive-go.md
└── kismet.md
~~~

<a id="project-and-format-references"></a>
<a id="project--format-references"></a>
## 📚 Project & Format References

- [SigRoam](https://github.com/pingequalab/sigroam-wardriving) / [Scout Lite](https://github.com/pingequalab/scout-lite)
- [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder)
- [Biscuit DIY](https://biscuitshop.us/pages/diy-biscuits) / [AWOK Dual C5](https://awokdynamics.com/products/dual-c5-mini)
- [Wardrive Go for Android](https://play.google.com/store/apps/details?id=com.rocketgod.wardrive) / [iOS](https://apps.apple.com/us/app/wardrive-go/id6783390938)
- [Kismet wardrive mode](https://www.kismetwireless.net/docs/readme/configuring/wardrive/) / [WiGLE](https://wigle.net/)

_Core platform guides last verified on 2026-10-22; additional upstream repository references checked on 2026-10-26. Specific releases and UI labels can change. No hardware tests are claimed by these documents._

---

**Radio/packet source lists:** [PCAP Tools](https://github.com/caesar0301/awesome-pcaptools) and [the cross-domain index](../Documentation/awesome-hacking-collections-integration.md) complement controlled surveys; PCAP analysis alone does not authorize live RF operations.

<a id="related-repository-areas"></a>
## 📎 See Also

- [ESP32-S3 DIY honeypots](../IncidentResponse/HoneyPot/esp32-s3-honeypots.md): ShadowSentry/HoneyMire service decoys are separate from passive wardriving inventory; no automatic RF attack attribution.

- [Kismet + Wazuh Wireless IDS Lab](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md): stationary authorized wireless attack monitoring and centralized SIEM correlation, not passive GPS inventory.

- [Wireshark master filters and field cheat sheet](../Documentation/wireshark-master-filters.md): post-capture analysis of authorized packet traces; raw 802.11 management frames require an appropriate radio and fixed-channel collection.
- [Wi-Fi Deauthentication & Disassociation Analysis](../Documentation/wifi-deauthentication-detection.md): a **separate, authorized wireless intrusion-monitoring workflow** for interpreting disconnect frames and distinguishing spoofing from normal management traffic; unlike passive AP inventory, it needs an 802.11-capable sensor and corroborating logs.
- [SDR and RF](../SDR/README.md): radio fundamentals, spectrum measurements and antenna diagnostics—not a substitute for Wi-Fi MAC-layer logging.
- [Flipper Zero](../Documentation/flipper_zero_guide.md) and [hardware hacking](../HardwareHacking/README.md): UART, GPIO, power and device compatibility.
- [OPSEC](../OPSEC/README.md): identity, access controls and location-data minimization.
- [CAD & 3D Printing](../CAD/README.md): design printed holders, mounts and antenna brackets for survey gear; the [GPS cradle tutorial](../CAD/OpenSCAD/04-tutorial-gps-cradle.md) adds a GNSS module and SMA antenna bulkhead to a handheld.
- [Network Audit Playbook](../PlayBooks/NetworkAuditPlayBook.md): define assessment scope and reporting.
- [Incident response](../IncidentResponse/README.md): contextualize rogue AP findings; a new SSID is not by itself proof of maliciousness.
- **Nearby pages:** [463N7 Signal Sleuth](../Documentation/portable-device-checkouts.md#signal-sleuth) · [463N7 Cerberus and Sentinel](../Documentation/portable-device-checkouts.md#cerberus-and-sentinel)
- **Nearby pages:** [Portable Device Checkouts](../Documentation/portable-device-checkouts.md) · [Flipper Firmware Comparison](../Documentation/flipper-firmware-comparison.md) · [SD Card Data & Resources](../Documentation/portable-device-sd-data.md)

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
