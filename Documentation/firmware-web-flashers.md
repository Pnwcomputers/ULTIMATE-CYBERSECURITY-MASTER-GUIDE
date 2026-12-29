# 📦 Firmware Web Flashers & Installers

_Last reviewed: 2026-11-24 (targeted LAB5/Biscuit follow-up; other vendor entries were not rechecked)._

> [!CAUTION]
> **Authorized use only.** Flash hardware you own or are authorized to modify.
> Flashing may erase keys, settings and logs. Review [LEGAL.md](../LEGAL.md) and
> identify the exact board, chip, revision and recovery procedure first.

**Section index:** [Technical Documentation](README.md)

<a id="purpose"></a>
## 🎯 Purpose

![Firmware installation workflow from identifying exact board and chip through verified image selection, supported flashing method, post-boot acceptance and a stop/recovery gate](../assets/diagrams/firmware-flashing-verification-gates.svg)

*Conceptual firmware-safety sequence.* Browser flashing depends on a supported [Web Serial API and user-granted port permission](https://developer.chrome.com/docs/capabilities/serial/). The correct image, bootloader and partition layout vary by chip and project; follow the [Espressif flash documentation](https://docs.espressif.com/projects/esptool/en/latest/esp32/esptool/flashing-firmware.html) rather than copying offsets across devices. A successful write does not prove functional compatibility or trustworthiness.

Companion to the [firmware master catalog](./esp32-security-firmware-catalog.md).
Dedicated installers below select builds for a named project. The separate
multi-device/multi-firmware list covers catalog tools and general uploaders.
A flasher can write an incompatible or untrusted image successfully; a completed
write is not evidence that the firmware is safe or supports your hardware.

<a id="biscuit-release--recovery-routes"></a>
## ♻️ Biscuit Release & Recovery Routes

| Resource | Description / Boundary |
|---|---|
| [Biscuit Release Downloads](https://github.com/CodeHedge/diy_node_web_flasher/releases) | Vendor docs link raw DIY/Node images and layouts here. Installer repository is archived; prefer current vendor flasher and verify release provenance. |
| [Biscuit Desktop Recovery Utility](https://github.com/CodeHedge/biscuit_flasher) | Python utility for named Pro/Ultra/Crumb products; not a browser flasher or the DIY workflow. |

<a id="after-installation-validate-the-selected-firmware"></a>
## ✅ After Installation: Validate The Selected Firmware

A successful write only verifies part of the setup. Use the
[dedicated firmware lab routes](./esp32-security-firmware-catalog.md#dedicated-setup--validation-guides)
to confirm the board, runtime interface, log destination and a harmless expected
result. In particular, GhostESP capture, C5/Piglet coordinator modes, Pico-Ducky
setup mode and Evil Crow web assets require checks beyond the flash progress bar.

<a id="navigation"></a>
## 🗂️ Navigation

| Resource | Description |
|---|---|
| [Dedicated Installers](#dedicated-project-installers) | Upstream-associated firmware-to-flasher mappings |
| [Multi-Device / Multi-Firmware](#multi-device--multi-firmware-web-flashers) | Catalog tools, general uploaders & reusable installer framework |
| [Other Update Methods](#other-update-methods) | Desktop, UF2, SD, DFU & host-side workflows |
| [Browser & Image Checks](#browser--image-checks) | Connection prerequisites, image layout & provenance |
| [Verification Notes](#verification-notes) | What was checked & unresolved limitations |

<a id="dedicated-project-installers"></a>
## 📦 Dedicated Project Installers

Several dedicated installers support many boards but only one firmware family;
that does not make them multi-firmware catalogs. Links were established from
project READMEs, project wiki installation pages or vendor documentation.

**A device image and its controller app are separate artifacts.** Match each
one to the hardware that runs it, then confirm the documented serial/API pairing.

```mermaid
flowchart LR
  C5[ESP32-C5 radio board] -->|radio firmware image| J[JanOS / projectZero]
  CARD[Cardputer / ADV] -->|separate controller app| CUI[Cardputer controller UI]
  TAB[Tab5] -->|separate controller app| TUI[Tab5 controller UI]
  FLIP[Flipper Zero] -->|FAP package| FAP[Lab_C5 controller app]
  J -. compatible serial/API .-> CUI
  J -. compatible serial/API .-> TUI
  J -. check Flipper firmware/API support .-> FAP
```

| Firmware / Official Installer | Scope & Important Limits |
|---|---|
| [Bruce Web Flasher](https://bruce.computer/flasher) | [Bruce upstream](https://github.com/BruceDevices/firmware). Select exact M5Stack/LILYGO/CYD or other supported board. Optional RF/NFC hardware is still required. |
| [JCMK Marauder Installer](https://justcallmekoko.github.io/MarauderInstaller/) | [Marauder install wiki](https://github.com/justcallmekoko/ESP32Marauder/wiki/update-firmware) recommends this installer. Board revisions, Flipper accessories, Cardputer and C5 targets have different images. |
| [GhostESP Flasher](https://ghostesp.net/flasher) | [Revival upstream](https://github.com/GhostESP-Revival/GhostESP). Select target and release channel. Upstream explicitly recommends its official flasher or GitHub release binaries over mirrors. |
| [Evil-Flasher](https://7h30th3r0n3.github.io/Evil-Flasher/) | [Evil-M5Project upstream](https://github.com/7h30th3r0n3/Evil-M5Project) links this installer. Supports listed M5/CYD/AWOK targets; stage `/evil/` SD assets and follow [Evil-M5 qualification labs](./evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs). **Not** JanOS MonsterC5 firmware. |
| [LAB5 JanOS C5 Flasher](https://c5lab.github.io/projectZero/janos_flash.html) | Official [projectZero](https://github.com/C5Lab/projectZero) ESP32-C5 Monster radio firmware; Main/Development selection. **Separately** install the Cardputer/Tab5 app or Flipper FAP, not the same image. [LAB5 lab](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment). |
| [LAB5 Cardputer Controller Flasher](https://c5lab.github.io/M5MonsterC5-CardputerADV/janos_flash.html) | [M5MonsterC5-CardputerADV](https://github.com/C5Lab/M5MonsterC5-CardputerADV) **controller app**, not the C5 JanOS radio. Match original Cardputer/ADV target. |
| [LAB5 Tab5 Controller Flasher](https://c5lab.github.io/M5MonsterC5-Tab5/janos_flash.html) | [M5MonsterC5-Tab5](https://github.com/C5Lab/M5MonsterC5-Tab5) separately flashed Tab5 UI; JanOS still runs on the external C5. |
| [LAB5 Flipper FAP Tools](https://c5lab.github.io/projectZero/) | Upstream Flipper `Lab_C5.fap` uploader specifically advertises Unleashed/Momentum; a **Flipper FAP is not** an ESP32 image. Check firmware API and UART compatibility. |
| [ESP32 Bit Pirate Flasher](https://geo-tp.github.io/ESP32-Bit-Pirate/webflasher/) | [Bit Pirate upstream](https://github.com/geo-tp/ESP32-Bit-Pirate), formerly ESP32 Bus Pirate. Select S3 target, flash size and pin mapping; project Web Serial terminal is a different tool. |
| [C5 Wardriver Installer](https://justcallmekoko.github.io/C5WardriverInstaller/) | [Dual Band Wardriver upstream](https://github.com/justcallmekoko/ESP32DualBandWardriver) recommends this installer. Use documented DevKit/host-board or T-Dongle build; GPS/SD wiring matters. |
| [Biscuit Flasher](https://flasher.biscuitshop.us/) | [Official DIY hardware matrix](https://codehedge.github.io/Biscuit-Wiki/devices/diy.html). Vendor firmware for supported Pro/Ultra/Crumb, DIY, AWOK and node models. Some devices have two different MCUs; distinguish full install, update and beta channels. |
| [Scout Lite Installer](https://flash.pingequa.com/devices/scout-lite) | [Vendor hardware documentation](https://github.com/pingequalab/scout-lite). Use Scout Lite-specific options and matching Flipper controller/mode. SigRoam FAP installation is separate from writing an ESP image. |
| [PINGEQUA BW16 / 5Ghost Flasher](https://flash.pingequa.com/devices/bw16-5ghost) | **Realtek RTL8720DN**, not ESP32; board firmware and [Flipper 5Ghost FAP installer](https://flash.pingequa.com/devices/flipper-pingequa) are separate. [Device setup & test labs](./flipper_zero_guide.md#lab-e--bw16--rtl8720dn-correct-firmware--dual-band-survey). |
| [Rabbit-Labs Poltergeist Flasher](https://flasher.site/) | Linked by [Rabbit-Labs' product documentation](https://rabbit-labs.com/product/rabbit-labs-poltergeist-5ghz-wifi-board/) for its **ESP32-C5** board. Select the verified Poltergeist firmware target, not a generic C5 image; [board acceptance lab](./flipper_zero_guide.md#lab-f--rabbit-labs-poltergeist-wi-fi-ir--sd-acceptance). |
| [PINGEQUA RF Lab App](https://github.com/pingequalab/rf-lab) | **Flipper FAP installation**, not CC1101/nRF24 radio firmware; choose matching firmware API and dual-board pin routing. [Combined-module lab](./flipper_zero_guide.md#lab-c--pingequa-cc1101--nrf24-two-in-one-module). |
| [Meshtastic Flasher](https://flasher.meshtastic.org/) | [Firmware upstream](https://github.com/meshtastic/firmware). Multi-board installer for one ecosystem; select MCU, board and region. Non-ESP targets can use different update transports/files. |
| [ExpressLRS Web Flasher](https://expresslrs.github.io/web-flasher/) | [ExpressLRS upstream](https://github.com/ExpressLRS/ExpressLRS). Only supported TX/RX targets and update paths; not every ExpressLRS board uses an ESP serial workflow. |
| [Momentum Web Updater](https://momentum-fw.dev/update/) | [Momentum upstream](https://github.com/Next-Flip/Momentum-Firmware). Flipper Zero updater, not an ESP32 uploader or a flasher for its external Wi-Fi module. |
| [Unleashed Web Installer](https://web.unleashedflip.com/) | [Unleashed upstream](https://github.com/DarkFlippers/unleashed-firmware) links this installer. Updates Flipper Zero itself; the ESP accessory flasher below is a separate service. |
| [HaleHound Installer](https://flash.halehound.com/) | Dedicated project installer linked by [upstream](https://github.com/JesseCHale/HaleHound-CYD); exact CYD/RF-Hat target and peripherals matter. |
| [nyanBOX Installer](https://nyandevices.com/flasher) | Dedicated device installer linked by [upstream](https://github.com/jbohack/nyanBOX); not a generic NRF24 or ESP32 image. |
| [SquachWatch Installer](https://squachwatch.com/) | Dedicated project installer linked by [upstream](https://github.com/skizzophrenic/SquachWatch-CYD); distinguish display controllers and beta targets. |
| [MeshCore Installer](https://meshcore.io/flasher) | Dedicated ecosystem installer linked by [upstream](https://github.com/meshcore-dev/MeshCore); role, LoRa module and region settings differ from Meshtastic. |
| [Dragon Detector Flasher](https://valleytechsolutions.github.io/Dragon-Detector-Flasher/) | Valley Tech Solutions installer linked by [upstream](https://github.com/valleytechsolutions/Dragon-Detector); verifies release checksums and sets the clock over USB. Pick the exact ESP32-S3 display model; a separate P4/beta installer exists on the companion site. |
| [LORA Tunnel Flasher](https://valleytech-lora-tunnel.pages.dev/) | Linked by [upstream](https://github.com/valleytechsolutions/LORA-Tunnel); separate binary per board (Heltec kit, Cardputer ADV + Cap LoRa-1262, Wio Tracker L2 Pro). CardputerZero installs its Linux app from Store instead; see [Zero app qualification](../Cyberdeck/docs/CARDPUTERZERO.md#recommended-apps--software). |
| [Flock-Noir Flasher](https://valleytech-flock-noir.pages.dev/) | Linked by [upstream](https://github.com/valleytechsolutions/Flock-Noir); Seeed XIAO ESP32-S3 Sense only (needs the camera variant). |
| [Skid-Detector Flasher](https://valleytech-skid-detector.pages.dev/) | Linked by [upstream](https://github.com/valleytechsolutions/Skid-Detector); select the XIAO S3/C3/C6/C5 or wired ESP32/S2 profile. |
| [Dash-Chan Flasher](https://valleytech-dash-chan.pages.dev/) | Linked by [upstream](https://github.com/valleytechsolutions/Dash-Chan) for the M5Stack StackChan K151; bundles an Avatar Studio step after flashing. |
| [Quartermaster installers](https://github.com/valleytechsolutions/Quartermaster/releases) | Per-platform release images/`.deb` from [upstream](https://github.com/valleytechsolutions/Quartermaster) (CardputerZero App Store, Raspberry Pi DIY, and the ARGON/HackberryPi/uConsole/PocketCHIP/desktop ports). Not a single universal image. Quartermaster Node firmware for ESP32-C5/C3/C6/S3 boards has no web flasher: the host app writes it over USB under **Node → Flash a node** ([nodes guide](https://github.com/valleytechsolutions/Quartermaster/blob/main/docs/guide/nodes.md)). |
| [Mesh Detect Recon Flasher](https://colonelpanichacks.github.io/mesh-detect-recon/flasher/) | Colonel Panic installer linked by [upstream](https://github.com/colonelpanichacks/mesh-detect); flashes the XIAO listener for Mesh-Detect hardware. The [Drone Mesh Mapper flasher](https://colonelpanichacks.github.io/drone-mesh-mapper/flasher/) installs the node builds. Configure the Heltec V3 in the Meshtastic app. |
| [AXEOFF Flasher](https://colonelpanichacks.github.io/axeoff/) | Colonel Panic headless Axon-detector installer linked by [upstream](https://github.com/colonelpanichacks/axeoff) for the XIAO ESP32-S3; also folds into OUI-SPY Unified Blue. |
| [Cerberus USB Installer](https://463n7.github.io/Cerberus-Flasher/) | 463N7 installer for Cerberus Sentinel S3 + onboard C5 (v1.0.0); firmware source is private, the [flasher repo](https://github.com/463N7/Cerberus-Flasher) holds the web app and binaries. See [Cerberus checkout](./portable-device-checkouts.md#cerberus-and-sentinel). |

> [!CAUTION]
> The [official JanOS C5 flasher](https://c5lab.github.io/projectZero/janos_flash.html) documents that its optional **Erase** action clears the full flash, including NVS settings. Normal flashing writes both OTA app slots. Back up first; use full erase only when the upstream recovery instructions call for it.

<a id="multi-device--multi-firmware-web-flashers"></a>
## 🌐 Multi-Device / Multi-Firmware Web Flashers

This is the separate general-purpose list. **Uploader** means you supply a
compatible binary/layout; **catalog** means the tool offers firmware selections;
**framework** means developers must provide a manifest and hosting integration.
None offers universal firmware-to-board compatibility.

| Tool / Primary Source | Type, Device Scope & Firmware Selection |
|---|---|
| [ESP Terminator](https://espterminator.com/) — [author site](https://dagnazty.dev/) | Multi-device catalog/uploader with ESP, Flipper and other target-specific workflows. [Usage guide](./esp-terminator.md); verify each image against upstream, not only the catalog label. |
| [Unleashed ESP Flasher](https://espflasher.unleashedflip.com/) — [upstream association](https://github.com/DarkFlippers/unleashed-firmware) | Multi-firmware catalog for specified WROOM, S2 Flipper Wi-Fi Dev Board and C5 modules. Lists Marauder, GhostESP, FlipperHTTP and target-dependent Blackmagic. Unleashed's endorsement does not establish endorsement by each firmware author; prefer GhostESP's own installer. |
| [ESP Web Tool](https://esptool.spacehuhn.com/) — [Spacehuhn source](https://github.com/SpacehuhnTech/espwebtool) | General uploader for supported ESP32/ESP8266 targets. Supply upstream binaries and correct offsets. The older `esp.huhn.me` address redirects here; do not count it as a second service. |
| [ESPHome Web](https://web.esphome.io/) — [ESPHome Web Tools source](https://github.com/esphome/esp-web-tools) | Browser upload/install interface for supported ESP devices, including local firmware preparation/upload workflows. Not a catalog of all security firmware; verify accepted binary format before use. |
| [Espressif esptool-js source and documentation](https://github.com/espressif/esptool-js) | Vendor's browser serial uploader library. The hosted demo returned HTTP 404 during this review. Supports chips implemented by the current library; manually match binary parts and addresses. A newly released chip may require a newer tool. |
| [ESPConnect](https://thelastoutpostworkshop.github.io/ESPConnect/) — [source](https://github.com/thelastoutpostworkshop/ESPConnect) | General ESP uploader, backup, serial and filesystem interface. README lists ESP32-family targets and limited ESP8266 support. Raw-flash backups may contain secrets; protect them. |
| [Launcher Web Flasher](https://bmorcelli.github.io/Launcher/webflasher.html) — [Launcher source](https://github.com/bmorcelli/Launcher) | **Launcher ecosystem:** browser installer installs Launcher itself across supported M5Stack/LILYGO/other boards. The separate [firmware catalog](https://bmorcelli.github.io/Launcher/catalog.html) supports discovery; Launcher handles supported on-device SD/online firmware changes. Do not assume the web installer directly flashes every catalog item. |
| [ESP Web Tools](https://esphome.github.io/esp-web-tools/) — [source](https://github.com/esphome/esp-web-tools) | Reusable multi-chip/multi-image **installer framework**, not a hosted security-firmware catalog. A site author supplies chip-family manifests, image parts and offsets. Included separately from the ESPHome Web user interface to explain what many dedicated installers use. |

GhostESP's upstream explicitly declines to verify third-party mirrors/flashers.
Use its dedicated official installer or upstream binaries even when a generic
uploader or catalog advertises GhostESP support. Catalog presence alone does not
establish upstream endorsement, freshness or integrity.

<a id="other-update-methods"></a>
## 🔄 Other Update Methods

| Resource | Why It Is Separate |
|---|---|
| [M5Burner](https://docs.m5stack.com/en/download) | Desktop application and firmware ecosystem; not a browser flasher. NEMO and other M5 projects document this route. Check publisher identity and exact device category. |
| [pico-ducky](https://github.com/dbisu/pico-ducky) | CircuitPython UF2 plus project files on Pico mass storage; different from ESP ROM serial flashing. |
| [WiFi Duck](https://github.com/SpacehuhnTech/WiFiDuck) | ESP8266 plus ATmega32U4 installation. Its runtime browser UI edits scripts; it is not a two-MCU firmware installer. |
| [Sniffle](https://github.com/nccgroup/Sniffle) | TI UniFlash/DSLite and matching firmware/host code; do not upload TI images with an ESP tool. |
| [HackRF](https://github.com/greatscottgadgets/hackrf) | Host tools, firmware update and DFU recovery; not an ESP target. |
| [PortaPack Mayhem](https://github.com/portapack-mayhem/mayhem-firmware) | Project release/update workflow plus matching SD assets; a device web interface is not automatically a verified browser recovery flasher. |
| [Flipper Official Firmware](https://github.com/flipperdevices/flipperzero-firmware) | Follow upstream install/update instructions or qFlipper. Flipper firmware and the ESP accessory firmware require separate update workflows. |
| [Proxmark3](https://github.com/RfidResearchGroup/proxmark3) | Dedicated flashing tool and matching host/firmware builds. |
| [ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra) | Upstream-linked GUI/CLI updater. A browser console alone does not establish firmware-update capability. |

<a id="browser--image-checks"></a>
## 💾 Browser & Image Checks

1. Use HTTPS and a browser explicitly supported by the chosen installer. Desktop
   Chrome/Edge commonly support Web Serial; Firefox/Safari/mobile support varies
   by API, extension, USB bridge and operating system. Do not assume all browsers
   have the same connection method.
2. Connect a data-capable USB cable and identify the correct USB interface.
   Install a trusted bridge driver only when required. Close other serial monitors.
   Enter BOOT/RESET/download mode according to the board documentation.
3. Check publisher, upstream link, firmware version/channel, exact target,
   flash size, merged versus separate images and documented offsets. Never copy
   offsets from an unrelated board or assume every binary belongs at address zero.
4. Back up authorized data first. Full erase, app-only update and factory image
   are different operations. Confirm whether NVS, pairing data, filesystems and
   SD assets must be restored or replaced.
5. Grant the browser access only to the intended device. Inspect downloaded
   scripts/binaries and hashes/signatures where published. Flashers execute code
   in the browser and can write persistent firmware; a trusted domain alone does
   not prove every listed image was audited.
6. After flashing, confirm device identity/version, reboot normally and run a
   benign functional check. Keep the recovery image and documented recovery path.

<a id="verification-notes"></a>
## ✅ Verification Notes

Installer association was checked against upstream/vendor documentation and the
pages were retrieved on 2026-11-07. All listed dedicated installer pages and
general flasher entrypoints returned HTTP 200 through the review fetches.

Targeted follow-up on 2026-11-24: checked the [official JanOS C5 flasher](https://c5lab.github.io/projectZero/janos_flash.html)
for its OTA-slot and full-erase behavior; confirmed the three C5Lab repositories
linked above are not archived, while `CodeHedge/diy_node_web_flasher` is archived.
This follow-up does not refresh the other vendors' status or their 2026-11-07 page checks.
The 2026-11-07 page checks establish page availability only, not a successful
serial connection, download, manifest validation, image authenticity or hardware
flash. No device was connected and no firmware was written.

The local link checker could not validate the Biscuit endpoint's TLS certificate
chain; a separate Firecrawl retrieval returned HTTP 200 with the expected official
installer content and board selection. Treat this as a recorded checker limitation,
not a reason to disable certificate verification. The FCC jammer source linked
from the catalog returned HTTP 403 to the automated checker; it is not counted
as a successfully validated page. A guessed Flipper updater hostname failed DNS
and was excluded; use upstream instructions instead of inferred installer URLs.

Activity metadata for the general tools: ESP Web Tool last push 2026-11-04;
ESP Web Tools 2026-11-02; esptool-js 2026-11-02; ESPConnect 2026-10-15;
Launcher 2026-11-07. All were non-archived at review. These are repository push
dates, not evidence that every firmware entry in their catalogs is maintained.

Recheck upstream ownership, redirects, board manifests, production/beta selection
and browser API requirements when updating this reference. Report inaccessible
sources explicitly rather than treating HTTP 403, TLS failures or DNS errors as
validated links.

<a id="related-guides"></a>
## 📎 See Also

| Resource | Description |
|---|---|
| [Firmware Master Catalog](./esp32-security-firmware-catalog.md) | Projects, supported target examples, use-cases & maintenance signals |
| [Device-First Firmware References](../firmware-hardware-compatibility.md) | Selection links; this page no longer publishes a compatibility matrix |
| [Wardriving](../Wardriving/README.md) | Hardware/controller pairing, GPS & data handling |
| [Hardware Hacking](../HardwareHacking/README.md) | Electronics, debug interfaces & bench foundations |

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
