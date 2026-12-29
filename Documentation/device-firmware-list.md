# 💾 Device-First Firmware List

_Last reviewed: 2026-11-07_

> [!CAUTION]
> **Authorized use only.** Identify the exact board revision, chip, flash size,
> display and radio peripherals before selecting an image. Read [LEGAL.md](../LEGAL.md).

[463N7 Signal Sleuth](./portable-device-checkouts.md#signal-sleuth) · [463N7 Cerberus and Sentinel](./portable-device-checkouts.md#cerberus-and-sentinel)

[Portable Device Checkouts](./portable-device-checkouts.md) · [Flipper Firmware Comparison](./flipper-firmware-comparison.md) · [SD Card Data & Resources](./portable-device-sd-data.md)

<a id="purpose"></a>
## 🎯 Purpose

Start with the device you own, then choose a verified project and its installation
workflow. This list complements the [project catalog](./esp32-security-firmware-catalog.md)
and supersedes broad chip-family checkmarks for selection. It is not a guarantee
that every project release supports every revision of a listed device.

<a id="navigation"></a>
## 🗂️ Navigation

| Resource | Description |
|---|---|
| [M5Stack Devices](#m5stack-devices) | StickC, Cardputer and Core families |
| [ESP32 Boards & Survey Appliances](#esp32-boards--survey-appliances) | Exact DIY targets and vendor multi-MCU products |
| [Pi & HID Devices](#raspberry-pi--usb-hid-devices) | Linux images, theme managers and CircuitPython |
| [Dedicated Radio Hardware](#dedicated-radio-hardware) | BLE sniffers, RF, RFID and LoRa devices |
| [Installation Methods](#installation-methods) | Project installer versus generic uploader versus other formats |

**Host & peripheral compatibility:** The [SBC, Firmware & Radio Add-On Matrix](./sbc-radio-addon-compatibility.md) maps Linux Pi/uConsole hosts, M5Stack/ESP32/Flipper targets, CC1101, PN532/NFC, nRF24, GNSS, Pi HATs and required drivers. Its classifications distinguish native functions, ordinary USB client connectivity and **conditional** monitor/sniffer or GPIO integration. Also see [Passive BLE Scanning](./bluetooth-passive-scanning-sniffing.md) and [LAN TAPs](./network-taps-and-packet-visibility.md).

<a id="how-to-read-the-list"></a>
## 🔄 How To Read The List

![Device-first firmware decision flow separating hardware identification, upstream target compatibility, installation format and post-flash qualification](../assets/diagrams/device-firmware-compatibility-selection.svg)

*Conceptual compatibility gate.* A similarly named MCU does not imply the same GPIO, flash size, firmware partition map or accessory support. A Flipper FAP, ESP32 radio firmware and a separate UI controller build are **not interchangeable**. Match the [upstream firmware target matrix](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware) and exact board before any write.

Named choices mean the reviewed primary documentation identifies that target or
a clearly named build. They do not mean all features are present, that the image
was flashed here, or that every similarly named board works. Follow each project's
target matrix and release notes. For activity and primary authors, use the catalog.
Generic development libraries require a build; they are not complete appliance images.

<a id="m5stack-devices"></a>
## 🔌 M5Stack Devices

| Device | Radio / Architecture | Documented Firmware Choices | Selection Limits |
|---|---|---|---|
| M5StickC / Plus / Plus2 | Original ESP32 family, 2.4 GHz Wi-Fi/BLE | [Bruce](./bruce_firmware.md), [NEMO](./nemo-firmware.md); selected [Evil-M5](./evil_m5.md) installer targets | Verify exact model and per-device features. USB bridge alone cannot emulate a keyboard. [Plus2 lab](../HardwareHacking/m5stickc-plus2-hackstarterpack.md). |
| Original M5Cardputer | ESP32-S3, 2.4 GHz Wi-Fi/BLE, native USB | Bruce, NEMO, Evil-M5, [GhostESP](./ghostesp-revival.md), [Marauder](../Wardriving/esp32-marauder.md), [ESP32 Bit Pirate](../HardwareHacking/esp32-bit-pirate.md), [PORKCHOP](../Wardriving/additional-survey-firmware.md) | Follow exact target/SD/partition configuration. PORKCHOP's reviewed 5 GHz workflow requires a separate C5 radio. |
| M5Cardputer ADV | S3-based, different board/peripheral revision | Bruce, [Evil-M5](./evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs), GhostESP, Marauder, Bit Pirate, PORKCHOP, [ChimeraBLE](./chimerable.md), [FlipperHTTP](https://github.com/jblanked/FlipperHTTP) | A [LAB5 M5MonsterC5](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) is a separate **external C5 + JanOS** companion with independently flashed Cardputer app. Never put a JanOS C5 binary on the Cardputer S3. |
| M5Stack CardputerZero / Lite | Raspberry Pi CM0, ARM Linux and microSD | [M5 Imager and CardputerZero Linux setup](../Cyberdeck/docs/CARDPUTERZERO.md#install--recover-the-system) · [Recommended Apps](../Cyberdeck/docs/CARDPUTERZERO.md#recommended-apps--software) | Select the CardputerZero Linux image. ESP32 M5Cardputer firmware targets are incompatible. |
| M5Stack CardputerZero (as a wardriver / tool host) | Raspberry Pi CM0 Linux handheld | [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) all-radio wardriver (also flashes [Quartermaster Node boards](#quartermaster-node-boards)), [LORA Tunnel](https://github.com/valleytechsolutions/LORA-Tunnel) (with Cap LoRa-1262), [PM0](https://github.com/valleytechsolutions/PM0) Proxmark3 client UI, [RaspyJack](./portable-device-checkouts.md#raspyjack-raspijack) | Linux apps for the CM0 image, not ESP32 firmware. LORA Tunnel needs the Cap LoRa-1262 (U214); PM0 needs a connected Proxmark3 and is a source preview outside the Store with limited hardware acceptance. Built-in apps, share codes and limits: [CardputerZero Apps & Store](../Cyberdeck/docs/CARDPUTERZERO.md#apps--store). |
| M5Stack Cardputer ADV (expansion & LoRa) | ESP32-S3 with the 14-pin expansion header | [LORA Tunnel](https://github.com/valleytechsolutions/LORA-Tunnel) with Cap LoRa-1262; GPIO/RF expansion via [PALPack](https://github.com/valleytechsolutions/PALPack) (XIAO ESP32-C5 + ATGM336H GNSS + dual SMA) or [CardConverter V2](https://github.com/valleytechsolutions/CardConverter-V2) (Flipper-style 18-pin header) | Expansion boards are open hardware (Gerbers/BOM), not firmware. Confirm the ADV vs Zero pin map before wiring an adapter. |
| M5Stack StackChan K151 | ESP32-S3 desktop robot with display | [Dash-Chan](https://github.com/valleytechsolutions/Dash-Chan) passive-radio companion/wardriver | 2.4 GHz Wi-Fi/BLE only; an affectionate-companion UI does not change the passive-detection limits. |
| M5Core2 | Original ESP32, 2.4 GHz Wi-Fi/BLE | Bruce, Evil-M5 named Core2 build | Native S3 USB assumptions do not apply. Confirm exact Core2 and external-module wiring. |
| M5CoreS3 / SE | ESP32-S3 | Bruce, Evil-M5 named CoreS3 builds | Match SE/revision, USB connector and attached hardware; do not flash a Core2 image. |
| AtomS3 Lite / StampS3 | ESP32-S3 | Bit Pirate named targets; other M5 projects only where exact target is listed | Lite versus screen-equipped Atom and Stamp carrier pins differ. |

<a id="esp32-boards--survey-appliances"></a>
## 🔌 ESP32 Boards & Survey Appliances

| Device | Radio / Architecture | Documented Firmware Choices | Selection Limits |
|---|---|---|---|
| ESP32 WROOM DevKit | Original ESP32, 2.4 GHz Wi-Fi/BLE | GhostESP generic WROOM, ChimeraBLE `esp32dev`, target-specific FlipperHTTP | GPIO/display/SD wiring must match. This is not blanket Marauder/CYD compatibility. |
| ESP32-S3 DevKit / SuperMini | S3, 2.4 GHz Wi-Fi/BLE/USB | Bit Pirate named generic builds, GhostESP S3, target-specific FlipperHTTP | Required flash size and pin mapping vary. No native 5 GHz Wi-Fi from an S3 image alone. |
| ESP32-S3 touchscreen handheld (ESP32-DIV style) | S3 with TFT + external CC1101/NRF24/PN532/GPS/IR | [ESP32-DIV](https://github.com/cifertech/ESP32-DIV); [HaleHound-CYD](https://github.com/JesseCHale/HaleHound-CYD) is a CYD-targeted fork | Match the exact display and wire each external radio to the documented GPIOs; PA radios need their own 3.3 V supply. |
| LAB5 M5MonsterC5 / Cardputer ADV / Tab5 companion | ESP32-C5-WROOM-1U **separate** radio + distinct ESP32-S3/Cardputer or Tab5 UI controller | [projectZero JanOS](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) + separately flashed [Cardputer/Tab5 app](https://github.com/C5Lab/M5MonsterC5-CardputerADV) | Exact LAB5 hardware/UART, controller and bootloader; a generic C5 image, Evil-M5, Biscuit, AWOK or Marauder build is **not** interchangeable. |
| ESP32-C5 DevKit / JCMK host board | C5, 2.4/5 GHz Wi-Fi/BLE | [C5 Wardriver](../Wardriving/esp32-c5-wardriver.md), Biscuit DIY named target, GhostESP C5; selected Marauder target; [Quartermaster Node](#quartermaster-node-boards) (ESP32-C5-DevKitC-1) | Exact DevKit revision and carrier power/jumper rules matter. One radio does not scan both bands simultaneously. Quartermaster Node needs a chip revision v1.0 or later; early v0.1 sample chips cannot run it. |
| LilyGo T-Dongle C5 | C5 plus onboard display/SD | C5 Wardriver T-Dongle build, [Piglet](../Wardriving/piglet.md) T-Dongle variant, [Biscuit DIY](../Wardriving/biscuit.md) | Do not flash a DevKit image merely because both use C5. Verify GPS/SD pin assignments. |
| Seeed XIAO ESP32-C5 | C5 | Piglet, ChimeraBLE `xiao_esp32c5`, Biscuit DIY, selected Marauder target, [Quartermaster Node](#quartermaster-node-boards) | Biscuit docs specify 8 MB flash and label XIAO SD support beta; inspect the actual board. |
| Seeed XIAO S3 / C3 / C6 | Distinct chips; these Wi-Fi builds are 2.4 GHz | Piglet's named build/profile; [OUI-Spy Unified Blue](./portable-device-checkouts.md#oui-spy-unified-blue) for documented XIAO ESP32-S3; [Quartermaster Node](#quartermaster-node-boards) on all three | Do not flash a C5 image onto S3; OUI-SPY selector AP may transmit even when detection is receive-only. |
| <a id="quartermaster-node-boards"></a>Quartermaster Node boards: Seeed XIAO ESP32-C5 / C3 / C6 / S3, Espressif ESP32-C5-DevKitC-1, ESP32-C3-DevKitM-1, ESP32-C6-DevKitC-1, ESP32-S3-DevKitC-1, M5Stack Stamp-C5, ESP32-C3 Super Mini | C5 scans 2.4 and 5 GHz; C3, C6 and S3 scan 2.4 GHz only | [Quartermaster Node firmware](https://github.com/valleytechsolutions/Quartermaster/blob/main/docs/guide/nodes.md), flashed from the host app under **Node → Flash a node** | A scanning accessory for a [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) host (CardputerZero or DIY Pi), not a standalone wardriver: it has no log or GPS of its own. USB, wireless (one plugged-in hub plus battery nodes) or a Stamp-C5 wired to the CardputerZero top port. Upstream asks for 4 MB flash or more and an ESP32-C3 at revision v0.3 or later. |
| Seeed XIAO ESP32-S3 (surveillance/ALPR detectors) | S3, 2.4 GHz Wi-Fi/BLE; S3 Sense adds a camera | [Flock-Noir](https://github.com/valleytechsolutions/Flock-Noir) (S3 Sense, ALPR/Axon + wardrive), [Skid-Detector](https://github.com/valleytechsolutions/Skid-Detector) (nightlight + awareness), Colonel Panic [OUI-SPY standalone builds](https://github.com/colonelpanichacks/oui-spy) (Detector/Foxhunter/Flock-You/Sky-Spy/AXEOFF) | Match the exact XIAO model; Flock-Noir needs the Sense camera variant. Detection hints are indicators, not proof of a device or operator. |
| Seeed XIAO ESP32-S3/C3 + Heltec LoRa 32 V3 | S3/C3 listener bridged by UART to a Heltec V3 (SX1262 LoRa) | [mesh-detect](https://github.com/colonelpanichacks/mesh-detect) / Mesh Detect Recon; [Deepwoods](https://github.com/colonelpanichacks/deepwoods_device_detection) | Two boards with distinct roles; set the Heltec Serial module and a private Meshtastic channel. Never relay detections on a public channel. |
| KALCARD business-card PCB | Seeed XIAO ESP32-C5 carrier | Runs [Piglet](https://github.com/Hamspiced/piglet) (the [KALCARD](https://github.com/valleytechsolutions/KALCARD) board is the hardware, firmware is Piglet) | Open-hardware PCB; follow Piglet's XIAO C5 target and flash-size notes. |
| LAB5 MonsterC5 + Flipper | ESP32-C5 external Wi-Fi board with Flipper FAP UI | [LAB5 JanOS firmware + Lab_C5 FAP](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) | Distinct JanOS C5 image and Flipper FAP; verify firmware/API/UART and the vendor FAP's stated Flipper firmware support. |
| Flipper official Wi-Fi Dev Board | ESP32-S2 accessory | Marauder Flipper/S2 target, GhostESP S2, FlipperHTTP S2 | S2 has no Bluetooth. Flipper firmware/FAP updates and ESP image updates are separate. |
| PINGEQUA Scout Lite | C5 + GPS + microSD | [Vendor SigRoam/Marauder modes](../Wardriving/sigroam-scout-lite.md); supported Biscuit reflash workflow | Use vendor target and matched controller. GPS and log destination change with firmware/mode. |
| Biscuit Pro / Ultra | C5 scanner + WROOM gateway | Vendor product-specific Biscuit images | Two MCU roles and firmware updates; not two interchangeable copies of a DIY image. |
| Biscuit Crumb / DIY | Single C5, model-specific hardware | [Biscuit ecosystem labs](../Wardriving/biscuit.md#ecosystem-assessment-labs--deployment-examples); vendor Crumb or DIY build respectively | Crumb recovery script and DIY installer are distinct. App export is not automatically SD CSV logging. |
| AWOK Dual C5 Touch / Mini | Two physical C5 radios | [Biscuit named AWOK target](../Wardriving/awok-dual-c5-biscuit.md); other images only for the independently supported port/role | Identify each USB/MCU. Neither named AWOK model has an SD slot in reviewed Biscuit docs. |
| CYD ESP32-2432S028R / related display boards | Original ESP32 plus variant display/touch | Named Bruce/GhostESP/Evil-M5 builds, [HaleHound](https://github.com/JesseCHale/HaleHound-CYD), [SquachWatch](https://github.com/skizzophrenic/SquachWatch-CYD), [Dragon Detector](https://github.com/valleytechsolutions/Dragon-Detector) CYD build, [463N7 CYD Wi-Fi Air Monitor](https://github.com/463N7/CYD_wifi_monitor); experimental independent FancyGotchi CYD port | ILI9341/ST7789, USB and touch variants differ; independent port documentation needs validation. A common CYD label does not prove a matching pin map. |
| NM-CYD-C5 / NM-RF-Hat | Distinct C5/CYD/RF carrier combinations | SquachWatch named C5 beta; HaleHound named RF-Hat targets | C5 base board and original ESP32 CYD with RF-Hat are not synonyms. Check exact target table. |
| nyanBOX hardware | ESP32 + triple NRF24 + OLED | [nyanBOX device firmware](https://github.com/jbohack/nyanBOX) | Dedicated wiring/power; generic ESP32 or NRF24 support is insufficient. |
| wardriver.uk Rev3 | Two WROOM-32U boards plus GPS/SD | [Rev3 A and B programs](../Wardriving/additional-survey-firmware.md) | Both radios remain 2.4 GHz; select stable release and correct A/B physical roles. |
| ESP32-S3 AMOLED / LCD display boards (Waveshare, LILYGO) & M5Stack Dial / StopWatch | ESP32-S3 with a built-in display, 2.4 GHz Wi-Fi/BLE | [Dragon Detector](https://github.com/valleytechsolutions/Dragon-Detector) (choose the exact board from the flasher's list) | Many display driver/resolution variants; confirm the exact panel and model before flashing. Watch/badge faces are cosmetic; radio limits still apply. |
| 463N7 Signal Sleuth (v1.1) | Dual ESP32-WROOM-32U + BW16 (5 GHz) + ATGM336H GNSS + microSD; Joseph Hewitt Rev3 lineage | [463N7 SignalSleuth](https://github.com/463N7/SignalSleuth) / inherited [Rev3](https://github.com/JosephHewitt/wardriver_rev3/); [bench checkout](./portable-device-checkouts.md#signal-sleuth) | Revision-specific parts and A/B firmware roles; 463N7 recommends a 16 GB-or-smaller FAT32 card. Confirm the BW16 build and pin map for this PCB. |
| 463N7 Cerberus Dev Board (Sentinel) | ESP32-S3 (touchscreen + storage) with an onboard ESP32-C5 radio | [Sentinel](https://463n7.github.io/Cerberus-Flasher/) via the official installer; [bench checkout](./portable-device-checkouts.md#cerberus-and-sentinel) | Back up each processor's image before flashing. Local-HTTP dashboard and unencrypted SD; keep diagnostics to an isolated lab. |

<a id="raspberry-pi--usb-hid-devices"></a>
## 🔌 Raspberry Pi & USB HID Devices

| Device | Software Choices | Installation Format | Limits |
|---|---|---|---|
| Pi Zero 2 W / Pi 3 / 4 / 5 | [jayofelony Pwnagotchi](https://github.com/jayofelony/pwnagotchi), documented [Bjorn](./bjorn_pi.md) hardware/OS combinations | Selected SD image or Linux application setup | Projects have separate OS/architecture/display requirements. Current Pwnagotchi `noai` differs from legacy AI descriptions; not inherently passive. |
| Pi Zero 2 W + compatible LCD/Ethernet HAT | [RaspyJack](./portable-device-checkouts.md#raspyjack-raspijack); [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) DIY image for the same two Waveshare LCD HATs, also offered inside RaspyJack as a reconnaissance payload | Raspberry Pi OS Lite + reviewed root-installed Python/Linux services | Privileged WebUI and payload collection: isolate, audit installer and do not assume Pi onboard radio supports monitor mode. |
| Raspberry Pi (DIY wardriver) + Waveshare LCD HAT, ARGON POD 2.8", HackberryPi CM5, ClockworkPi uConsole, PocketCHIP or R36MAX | Linux handhelds with a small screen and buttons | [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) (DIY/ARGON builds; experimental R36MAX port for ROCKNIX), [Quartermaster Lite](https://github.com/valleytechsolutions/quartermaster-lite) (HackberryPi CM5 / uConsole CM4), [Quartermaster-PocketCHIP](https://github.com/valleytechsolutions/Quartermaster-PocketCHIP), [Quartermaster Desktop](https://github.com/valleytechsolutions/Quartermaster-Desktop) (Linux laptops/decks) | Each platform ships its own image/package; several are marked pre-release pending hardware checks. The CM5 image is not for a uConsole. These are Linux apps, not ESP32 firmware; the DIY Pi build can also flash and use [Quartermaster Node boards](#quartermaster-node-boards). |
| Original Pi Zero W | Legacy Pwnagotchi builds; supported Bjorn setup as documented | 32-bit legacy image/application dependencies | Current Pwnagotchi upstream does not promise new releases for the old Zero W. Do not install a 64-bit Zero 2 W image. |
| Pi running a compatible Pwnagotchi fork | [FancyGotchi 2.0](./fancygotchi-pwnagotchi.md) | Theme/plugin manager on an existing OS | Not a standalone firmware image. Check fork, display and Python compatibility; Pi Zero W/Pi 4 caveats remain. |
| Pico / Pico W / Pico 2 / Pico 2 W | [pico-ducky](../HardwareHacking/pico-ducky-lab.md); named FlipperHTTP Pico variants | Matching CircuitPython UF2 plus files, or project-specific image | USB HID, runtime Wi-Fi UI and an ESP browser flasher are different workflows. |
| ESP8266 + ATmega32U4 WiFi Duck | [Spacehuhn WiFi Duck](https://github.com/SpacehuhnTech/WiFiDuck) | Separate firmware/build for each MCU | ESP8266 supplies Wi-Fi; 32U4 supplies USB HID. Not pico-ducky or a native ESP32 HID build. |

<a id="dedicated-radio-hardware"></a>
## 📡 Dedicated Radio Hardware

| Device | Firmware / Software | Installation Route | Limits |
|---|---|---|---|
| Sniffle-supported TI boards | [Sniffle](./ble-capture-sniffle.md) | TI/device-specific flashing plus matching host release | TI target/bridge baud variant matters; not an ESP32 image. |
| Ubertooth One | [Ubertooth](https://github.com/greatscottgadgets/ubertooth) | Matching host/firmware and documented DFU | Distinct radio hardware and PHY capabilities. |
| Electronic Cats CatSniffer (v1.2–v3.1) | RP2040 + TI CC1352 multiprotocol USB board | [CatSniffer firmware](https://github.com/ElectronicCats/CatSniffer); also a [Sniffle](./ble-capture-sniffle.md) target | Multiband (BLE/802.15.4/Zigbee/Thread/Sub-1 GHz/LoRa). Per-version firmware differs; not an ESP32 image. |
| Evil Crow RF V2 | [Vendor/custom firmware](../SDR/evil-crow-rf-v2.md) | Matched source/binary + SD web assets | CC1101/NRF narrowband hardware; not a HackRF IQ stream. |
| HackRF + supported PortaPack | [HackRF / Mayhem](../SDR/hackrf.md#section-9-portapack--mayhem-field-workflow) | Upstream update/recovery plus matching assets | Half duplex; firmware and SD application assets must match hardware revision. |
| Flipper Zero | [Official / Momentum / Unleashed](./flipper_zero_guide.md) | Firmware-specific updater/qFlipper route | STM32WB device; no onboard Wi-Fi scanner. Accessory firmware is a separate installation. |
| Hak5 WiFi Pineapple Mark VII / Pineapple Pager | Commercial auditing appliance (vendor OS); Pager also runs sideloaded payloads | [Mark VII assessment guide](../Wardriving/README.md#wifi-pineapple-mark-vii--authorized-wireless-security-assessment) · [Pager payloads & labs](../Wardriving/README.md#wifi-pineapple-pager--payloads-sideloading--defensive-labs) | Vendor firmware and web UI, not a flash-your-own ESP target; transmit-capable features are authorized-use only. The [Quartermaster Pager](https://github.com/valleytechsolutions/Quartermaster-Pager) payload is a separate add-on. |
| Proxmark3 RDV4 / supported generic variants | [RRG/Iceman](https://github.com/RfidResearchGroup/proxmark3) | Matched platform build and client flasher | Generic versus RDV4 settings differ. |
| ChameleonUltra / Lite | [Upstream device firmware](https://github.com/RfidResearchGroup/ChameleonUltra) | Supported GUI/CLI update | Ultra and Lite feature sets differ; not an ESP32 NFC image. |
| Supported Heltec / RAK / other LoRa boards | [Meshtastic](https://github.com/meshtastic/firmware) or [MeshCore](https://github.com/meshcore-dev/MeshCore) | Each project's exact target/role installer | Different protocols and images; region, RF module and role matter. Do not infer both projects support every model from a vendor name. See the [radio-module frequency and protocol distinctions](./esp32-security-firmware-catalog.md#common-external-radio-examples). |
| Heltec WiFi LoRa 32 Expansion Kit V2 / V4-R8, Wio Tracker L2 Pro, Cardputer ADV + Cap LoRa-1262 | ESP32-S3 + SX1262 LoRa, GNSS and microSD per board | [LORA Tunnel](https://github.com/valleytechsolutions/LORA-Tunnel) (separate binary per board) | Wi-Fi/BLE/LoRa wardriving recorder with receive-first mesh decode; verify the LoRa band variant and fitted radio. The single SX1262 cannot receive two mesh profiles at once. |
| XIAO ESP32-S3/C3 + Heltec LoRa 32 V3 (Mesh-Detect PCB) | Dual-board listener + LoRa relay | [mesh-detect / Mesh Detect Recon](https://github.com/colonelpanichacks/mesh-detect) | Drone Remote ID and surveillance detection carried over a private Meshtastic channel; flash the XIAO, configure the Heltec in the Meshtastic app. |

<a id="installation-methods"></a>
## 📦 Installation Methods

| Route | Use It For |
|---|---|
| [Dedicated project installers](./firmware-web-flashers.md#dedicated-project-installers) | Upstream-selected board/layout where supplied |
| [ESP Terminator](./esp-terminator.md) | Multi-firmware discovery/uploader; verify each selected image against upstream |
| [General web uploaders](./firmware-web-flashers.md#multi-device--multi-firmware-web-flashers) | Compatible user-supplied images/layouts, not automatic trust or board validation |
| SD / UF2 / DFU / client tools | Pi, Pico, TI, RFID and SDR devices with distinct formats/transports |

<a id="evidence--maintenance"></a>
## 🧾 Evidence & Maintenance

This is a source-backed selection list, not an exhaustive or hardware-tested
support matrix. Upstream references and dated metadata live in the
[verification snapshot](./firmware-catalog-verification.json). Recheck exact board
manifests before a purchase or flash. A missing device here means support was not
established in this review, not that the project cannot support it.

## 📎 See Also

- [Portable Security Device Field Checkouts](portable-device-checkouts.md)
- [Flipper Zero Firmware & App Compatibility](flipper-firmware-comparison.md)
- [Portable Device SD Card Data & Resources](portable-device-sd-data.md)
- [ESP32 & Related Security Firmware Master Catalog](esp32-security-firmware-catalog.md)
- [SBCs, Portable Security Devices, Firmware & Radio Add-On Compatibility](sbc-radio-addon-compatibility.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
