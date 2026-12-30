# 🛡️ Ultimate Cybersecurity Master Guide

<p align="center">
  <img src="./assets/cybersecurityguide.png" alt="PNWC Ultimate Cybersecurity Master Guide" width="600"/>
</p>

<p align="center"><strong>Professional Cybersecurity Knowledge Base · Red Team · Blue Team · Purple Team</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Maintained-Yes-green" alt="Maintained"/>
  <img src="https://img.shields.io/badge/References-Curated-blue" alt="Curated references"/>
  <img src="https://img.shields.io/badge/Resources-Guides_%26_Tools-orange" alt="Guides and tools"/>
  <img src="https://img.shields.io/badge/Focus-Cross_Domain-purple" alt="Cross-domain cybersecurity"/>
  <img src="https://img.shields.io/badge/Scripts-Source_Collection-red" alt="Scripts"/>
  <img src="https://img.shields.io/badge/Use-See_LEGAL.md-yellow" alt="Review legal notice"/>
  <a href="./NOTICE.md"><img src="https://img.shields.io/badge/Docs-CC_BY_4.0-lightgrey" alt="Docs license: CC BY 4.0"/></a>
  <a href="./NOTICE.md"><img src="https://img.shields.io/badge/Code-MIT-blue" alt="Code license: MIT"/></a>
  <img src="https://img.shields.io/github/last-commit/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE" alt="Last commit"/>
</p>

<p align="center">
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/guide-tests.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/guide-tests.yml/badge.svg" alt="Guide tests"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/link-check.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/link-check.yml/badge.svg" alt="Link check"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/markdownlint.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/markdownlint.yml/badge.svg" alt="Markdown lint"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/code-quality.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/code-quality.yml/badge.svg" alt="Code quality"/></a>
</p>

**A practical cybersecurity knowledge base** for IT operations, defensive security, authorized assessment, hardware, software development and laboratory research.

> [!NOTE]
> This is a maintained reference and learning project, not a blanket claim of deployment validation. Review [Legal & Responsible Use](./LEGAL.md), the [Verification Protocol](./Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) and any guide-specific prerequisites before applying procedures.

| Start with | Best for |
|---|---|
| [Start Here](./START_HERE.md) | Role-based learning and practical starting points |
| [Browse By Area](#-navigate-by-area) | Topic hubs and related guides |
| **[Hardware & Firmware Quick Access](#-hardware--firmware-quick-access)** | ESP32 boards, M5Stack, CYD, radio devices, firmware catalogs and installers |
| **[Field Quick Access](#-field-quick-access)** | Checklists, cheat sheets, commands and troubleshooting for use on site |
| [Complete Documentation Index](./DOCUMENTATION_INDEX.md) | Every indexed Markdown page |
| [Programming Hub](./Programming/README.md) | Scripts, development environments, AI coding and testing |
| [Project Wiki](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/wiki) | Readable online reference |
| [Quality & maintenance](#-quality--maintenance) | Evidence, automation and reporting corrections |

Search the repository or use its topic hubs for depth. The navigation tables below preserve direct links to specialist material.

---

<a id="hardware--firmware-quick-access"></a>
## 🔧 Hardware & Firmware Quick Access

Start with your **exact device**, then choose firmware or a compatible accessory. The device-first list maps boards to documented targets; the firmware catalog organizes projects and links to dedicated guides. This is a navigation shortcut, not a compatibility guarantee.

### Browse By Device

| Device or hardware family | Open the guide |
|---|---|
| **ESP32, ESP32-S2/S3, C3/C5/C6, XIAO, LilyGO, CYD (Cheap Yellow Display) and DIY boards** | [ESP32 Boards & Survey Appliances](./Documentation/device-firmware-list.md#esp32-boards--survey-appliances) |
| **M5Stack** (M5StickC/Plus2, Cardputer/ADV, Core, Atom, Stamp) | [M5Stack Devices & Firmware](./Documentation/device-firmware-list.md#m5stack-devices) · [M5StickC Plus2 Guide](./HardwareHacking/m5stickc-plus2-hackstarterpack.md) |
| **CardputerZero / Lite** (Linux, not ESP32 firmware) | [Dedicated CardputerZero Guide & Recommended Apps](./Cyberdeck/docs/CARDPUTERZERO.md) |
| **Wireless Survey Devices** (ESP32-C5, Biscuit, AWOK, Piglet, SigRoam, Pineapple) | [Wardriving & Wireless Device Guides](./Wardriving/README.md) · [ESP32 C5 Wardriver](./Wardriving/esp32-c5-wardriver.md) · [Biscuit](./Wardriving/biscuit.md) · [Piglet](./Wardriving/piglet.md) |
| **Raspberry Pi, uConsole & Cyberdecks** | [Pi & USB HID Devices](./Documentation/device-firmware-list.md#raspberry-pi--usb-hid-devices) · [uConsole](./uConsole/README.md) · [PNWC Cyberdeck](./Cyberdeck/README.md) |
| **Flipper Zero & Dedicated Radio Devices** (RF, NFC/RFID, SDR, BLE, LoRa) | [Flipper Zero Guide](./Documentation/flipper_zero_guide.md) · [Dedicated Radio Hardware](./Documentation/device-firmware-list.md#dedicated-radio-hardware) · [SDR](./SDR/README.md) |

### Browse By Firmware, Installation Or Hardware Task

| What are you looking for? | Open the resource |
|---|---|
| **All Devices & Compatible Firmware** | [Device-First Firmware List](./Documentation/device-firmware-list.md) · [Hardware & Firmware Compatibility](./firmware-hardware-compatibility.md) |
| **ESP32 Firmware Projects** (Bruce, GhostESP, Marauder, NEMO, Evil-M5, OUI-SPY, Bit Pirate and more) | [ESP32 & Related Security Firmware Master Catalog](./Documentation/esp32-security-firmware-catalog.md) · [Dedicated Setup & Validation Guides](./Documentation/esp32-security-firmware-catalog.md#dedicated-setup--validation-guides) |
| **Flash, Update & Recover Firmware** | [Web Flashers & Installers](./Documentation/firmware-web-flashers.md) · [ESP Terminator](./Documentation/esp-terminator.md) |
| **Radio Modules & Add-Ons** (CC1101, nRF24, PN532, GPS, Wi-Fi/BLE adapters, Pi HATs) | [SBC, Firmware & Radio Add-On Compatibility](./Documentation/sbc-radio-addon-compatibility.md) |
| **Device Setup, Testing & Storage** | [Portable Device Checkouts](./Documentation/portable-device-checkouts.md) · [SD Card Data & Resources](./Documentation/portable-device-sd-data.md) · [Flipper Firmware Comparison](./Documentation/flipper-firmware-comparison.md) |
| **Hardware Hacking, Board Design & Electronics** | [Hardware Hacking Hub](./HardwareHacking/README.md) · [Circuit Design & Device Engineering](./HardwareHacking/CircuitDesign/README.md) · [Hardware Testing](./HardwareTesting/README.md) |

For the full collection, see [DIY Hardware & Firmware References](#diy-hardware--firmware-references-esp32-raspberrypi-etc) below.

---

## 📋 Field Quick Access

Open these on site. Guides with a checklist, commands or a quick reference also have a **Jump to** line under the title.

| Need | Open |
|---|---|
| **Checklists** | [All Checklists](./Checklists/README.md) · [Windows Build Review](./Checklists/Windows-Build-Review-Checklist.md) · [Active Directory](./Checklists/ActiveDirectory.md) · [Linux Privilege Escalation](./Checklists/Linux-Privilege-Escalation.md) · [VoIP](./Checklists/voip-checklist.md) |
| **Network Commands & Faults** | [Cross-Vendor CLI Cheat Sheet](./Documentation/Network-CLI/cheat-sheet.md) · [Troubleshooting Playbooks](./Documentation/Network-CLI/troubleshooting/README.md) · [Printable Sheets](./Documentation/Network-CLI/printables/README.md) |
| **Packet Capture** | [Wireshark Cheat Sheet](./Documentation/wireshark-cheatsheet.md) · [Wireshark Filter List](./Documentation/wireshark-master-filters.md) |
| **System Commands** | [Debian-Based Linux](./Documentation/LinuxCheatSheet.md) · [Arch Linux](./Documentation/ArchLinux_CheatSheet.md) · [CLI Field Reference](./Documentation/devhints-cli-field-reference.md) · [Docker](./ContainerSecurity/docker-cli-operations-reference.md) |
| **Wireless, RF & Devices** | [Wardriving Field Workflow](./Wardriving/field-workflow.md) · [Portable Device Checkouts](./Documentation/portable-device-checkouts.md) · [NanoVNA Quick Reference](./SDR/nanovna/07-quick-reference.md) · [Marauder Cheat Sheet](./Documentation/WifiMarauder_CheatSheet.md) |
| **Incident & Evidence** | [Incident Response Playbook](./PlayBooks/BlueTeam_IncResp_Simple.md) · [Volatility Cheat Sheet](./IncidentResponse/Digital-Forensics/Memory/volatility_cheatsheet.md) · [Drive Assessment & Write Blocking](./IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) · [Report Templates](./Templates/README.md) |

---

## 🧭 About This Index

This landing page routes readers to section READMEs, specialist guides and the three [primary master guides](#primary-master-guides). Each hub provides a readable starting point; the file browser is optional. Use the complete documentation index when you need an exhaustive catalog.

## 📑 Contents

- [🔧 Hardware & Firmware Quick Access](#-hardware--firmware-quick-access)
- [📋 Field Quick Access](#-field-quick-access)
- [🎯 Start Here](#-start-here)
- [🧭 Navigate By Area](#-navigate-by-area)
- [📚 Primary Master Guides](#-primary-master-guides)
- [🧩 Operational Sections](#-operational-sections)
- [🔎 Subsection Indexes & Focused Entry Points](#-subsection-indexes--focused-entry-points)
- [📖 Supporting Guides & Reference Material](#-supporting-guides--reference-material)
- [🆕 Unique & Personal Content](#-unique--personal-content)
- [✅ Quality & Maintenance](#-quality--maintenance)
- [📊 Repository at a Glance](#-repository-at-a-glance)
- [🚀 What You Can Do With This Guide](#-what-you-can-do-with-this-guide)
- [🏆 What Makes This Guide Different](#-what-makes-this-guide-different)
- [🙏 Credits & Acknowledgments](#-credits--acknowledgments)
- [📚 Complete Bibliography](#-complete-bibliography)
- [⚖️ Legal Disclaimer](#️-legal-disclaimer)
- [📜 License](#-license)
- [📬 Contributing & Contact](#-contributing--contact)
- [📎 See Also](#-see-also)

---

## 🎯 Start Here

**Featured Project:** **[PNWC Cyberdeck — Public Reference Edition](./Cyberdeck/README.md)** 
A work-in-progress public reference for portable assessments, network segmentation, hardware roles and offline evidence gathering. It does not include the private operator portal or claim a finished operational platform.

| I Want To... | Start Here |
|---|---|
| Browse Every Documentation Page | [Complete Documentation Index](./DOCUMENTATION_INDEX.md) |
| Find My ESP32, M5Stack, CYD, Radio Device Or Firmware | [Hardware & Firmware Quick Access](#-hardware--firmware-quick-access) |
| Understand program lifecycle and safe cleanup | [Program Lifecycle & Self-Cleanup](./Programming/program-lifecycle-and-cleanup.md) · [Offline Lifecycle Lab](./Programming/labs/README.md) |
| Verify changes and secure software delivery | [Debugging, Testing & Secure Delivery](./Programming/testing-and-delivery.md) |
| Learn programming for security & IT work | [Programming Hub](./Programming/README.md): languages, recipes, templates and complete programs |
| Develop, test and ship maintainable software | [Software Engineering & Developer Productivity Handbook](./Programming/Handbook/README.md) |
| Find an existing script by purpose & language | [Script & Program Index](./Programming/script-index.md) |
| Detect network configuration drift | [Configuration Management & Drift](./Documentation/Network-CLI/configuration-management.md) · [Offline lab](./Documentation/Network-CLI/automation-labs.md) |
| Automate network device inventory with Python | [Multivendor Network Automation](./Documentation/Network-CLI/python-network-automation.md) |
| Learn networking & network engineering | [Networking Hub](./Networking/README.md) — fundamentals, architecture, administration, security, packet analysis and isolated labs |
| Find router, switch and firewall CLI commands | [Network Device CLI Reference & Cheat Sheets](./Documentation/Network-CLI/README.md): platform references that now include Arista EOS, Dell OS10, Cisco Business, SONiC, TP-Link Omada, PAN-OS, Check Point Gaia, SonicOS, Open vSwitch, Proxmox VE, FRRouting and OpenBSD |
| Troubleshoot a network fault across vendors | [Multivendor Troubleshooting Playbooks](./Documentation/Network-CLI/troubleshooting/README.md) · [Protocol Library: packet diagrams & Wireshark filters](./Documentation/Network-CLI/protocols/README.md) · [Printable reference sheets](./Documentation/Network-CLI/printables/README.md) |
| Practice networking or review saved device output offline | [Isolated practice labs](./Documentation/Network-CLI/labs/README.md) · [Lab platforms compared](./Documentation/Network-CLI/labs/lab-platforms.md) · [netkit offline-first toolkit](./Documentation/Network-CLI/toolkit/README.md) |
| Build or reuse CLI automation | [CLI Programming & Automation](./Data-Engineering/CLI-Programming/README.md) |
| Choose or troubleshoot a cable run | [Cable Selection & Signal Integrity](./HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) |
| Learn cable types, connectors, lengths & loss | [Cabling Hub](./Cabling/README.md): copper, fiber/SFP, RF coax, AV, power |
| Search Guide Text on GitHub | [Open repository code search](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/search?type=code) — Enter your topic in the search box; GitHub sign-in is required |
| Search Wiki Pages | [Open the project Wiki](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/wiki) and use its search field |
| Search Offline | [Local search helper](./tools/search_docs.py) — If you have a clone, run `python tools/search_docs.py "printer identification dots"` |
| Learn Basic Computer & Network Concepts & Technician SOP's | [IT Manual](https://pnw-computers.github.io/IT-Manual/) |
| Choose A Learning Path By Role | [Start Here: Choose Your Path](./START_HERE.md#-choose-your-path) |
| Filter Guides By Role, Level, Evidence Or ATT&CK Technique | [Guide Metadata](./metadata/README.md) |
| Find A Guide By Goal Or Task | [Start Here: Quick Start](./START_HERE.md#-quick-start) |
| Browse Every Section | [Navigate By Area](#-navigate-by-area) |

[Portable Device Checkouts](./Documentation/portable-device-checkouts.md) · [Flipper Firmware Comparison](./Documentation/flipper-firmware-comparison.md) · [SD Card Data & Resources](./Documentation/portable-device-sd-data.md)

![Diagram showing when to use local search, GitHub code search, Wiki search, or the complete documentation index](./assets/diagrams/repository-search-paths.svg)

*Use the offline helper when you have a local copy; otherwise use GitHub code search, the Wiki, or the documentation index.*

---

## 🧭 Navigate By Area

**Browse without opening the GitHub Code file list:** choose a subject in the table below, then select a linked guide from that section's README. For a reader-first route, [START HERE](./START_HERE.md).

### Defensive Security Quick Paths

| Resource | Description |
|---|---|
| [Incident Response](./IncidentResponse/README.md) | Blue Team triage and incident response |
| [Hardening & Defensive Baselines](./Hardening/README.md) | Email authentication, patching, endpoint baselines, zero trust, vendor risk and small-business programs |
| [Stalking the Wily Hacker](./CaseStudies/stalking-the-wily-hacker.md) | Historical anomaly detection, espionage investigation, evidence and deception |
| [Stealing the Network — Study Companion](./CaseStudies/Stealing-the-Network/README.md) | Fictional security scenarios, historical tools, 42 chapter reading prompts, defensive controls and offline exercises |
| [History of Cybersecurity & Landmark Investigations](./CaseStudies/history-of-cybersecurity.md) | Nine historical studies covering incident response, digital rights, identity trust and classical cryptanalysis (including the Zodiac ciphers) |
| [PNWC WinPE Recovery & Triage](./IncidentResponse/Digital-Forensics/pnwc-winpe-recovery-triage.md) | Companion Windows deployment/recovery builder; preserve live evidence before reboot |
| [Honeypot Platforms & DIY Sensors](./IncidentResponse/HoneyPot/readme.md) | Defensive deception labs and reporting |
| [Kismet/nzyme IDS & IPS](./IncidentResponse/IDS%26IPS/readme.md) | Wireless and network intrusion detection |
| [Wazuh & Other SIEMs](./IncidentResponse/SIEM/README.md) | Centralized logs, detections and alerts |
| [Wireless/Wardriving](./Wardriving/README.md) | Authorized wireless surveys |
| [PNWC Cyberdeck Public Reference](./Cyberdeck/README.md) | Portable assessment design, manual workflows and offline evidence inventory |

| Area | Start here | Also in this area |
|------|-----------|-------------------|
| 🚀 **Start & Master Guides** | [START_HERE.md](./START_HERE.md) | [Ultimate](./ultimate_cybersecurity_master_guide.md) · [Enhanced](./ENHANCED_MASTER_GUIDE.md) · [Specialized Topics](./SPECIALIZED_TOPICS_GUIDE.md) · [Cliff Notes](./cybersecurity_cliff_notes.md) |
| 🗡️ **Offensive Security** | [Tradecraft](./Tradecraft/README.md) | [Pentoo Linux](./Tradecraft/pentoo-linux-guide.md) · [Advanced Techniques](./advanced_techniques_supplement.md) · [Part 2](./advanced_techniques_part2.md) · [PlayBooks](./PlayBooks/README.md) · [Checklists](./Checklists/README.md) |
| 🕸️ **App, Cloud & Container** | [WebAppSecurity](./WebAppSecurity/README.md) | [Cloud](./Cloud/README.md) ([Identity](./Cloud/Identity/README.md)) · [ContainerSecurity](./ContainerSecurity/README.md) |
| 🛡️ **Defensive & Incident Response** | [IncidentResponse](./IncidentResponse/README.md) | [REMnux Malware Analysis](./ReverseEngineering/remnux-malware-analysis-guide.md) · [Endpoint Visibility](./IncidentResponse/Endpoint-Visibility/README.md) · [SIEM](./IncidentResponse/SIEM/README.md) · [IDS & IPS](./IncidentResponse/IDS%26IPS/readme.md) · [Honeypots](./IncidentResponse/HoneyPot/readme.md) · [Raspberry Pi](./IncidentResponse/HoneyPot/raspberry-pi-honeypot-lab.md) · [Proxmox VM](./IncidentResponse/HoneyPot/proxmox-vm-honeynet.md) · [ESP32-S3](./IncidentResponse/HoneyPot/esp32-s3-honeypots.md) · [Honeypots → Wazuh](./IncidentResponse/HoneyPot/wazuh-honeypot-integration.md) · [Digital Forensics](./IncidentResponse/Digital-Forensics/README.md) · [Homelab](./Homelab/README.md) |
| 🧳 **Portable Cyberdeck & Field Assessments** | [PNWC Cyberdeck](./Cyberdeck/README.md) | [Architecture](./Cyberdeck/docs/ARCHITECTURE.md) · [Assessment Workflow](./Cyberdeck/docs/ASSESSMENT_WORKFLOW.md) · [Hardware & Status](./Cyberdeck/docs/HARDWARE_AND_STATUS.md) · [CardputerZero Guide & Apps](./Cyberdeck/docs/CARDPUTERZERO.md) · [Evidence & Privacy](./Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md) |
| 🗄️ **Data Engineering & Automation** | [Data Engineering](./Data-Engineering/README.md) | [Secure Data Pipelines](./Data-Engineering/data_pipelines.md) · [Scripts](./Scripts/README.md) |
| 💻 **Programming** | [Programming Hub](./Programming/README.md) | [Common Traits](./Programming/common-traits.md) · [Languages Compared](./Programming/languages-compared.md) · [Combining Languages](./Programming/combining-languages.md) · [Security & Ops Uses](./Programming/security-and-operations-uses.md) · [Complete Programs](./Programming/complete-programs.md) · [Code Recipes](./Programming/code-recipes.md) · [Templates](./Programming/templates/README.md) · [Script Index](./Programming/script-index.md)  · [Practical Programming Techniques](./Programming/development-techniques.md) · [CLI & Development Environments](./Programming/development-environment.md) · [Testing & Release Workflow](./Programming/development-workflow.md) · [AI Coding & Self-Hosted Agents](./Programming/ai-assisted-development.md) |
| 🔌 **Cabling & Physical Layer** | [Cabling Hub](./Cabling/README.md) | [Copper & PoE](./Cabling/copper-network-cabling.md) · [Fiber & SFP](./Cabling/fiber-optics-and-transceivers.md) · [RF & Coax](./Cabling/rf-antenna-and-coax.md) · [Video, Audio & Peripheral](./Cabling/video-audio-and-peripheral-cabling.md) · [Power & Loss](./Cabling/power-signal-loss-and-amplification.md) · [Installation Environments](./Cabling/installation-environments.md) |
| 🌐 **Networking & Network Engineering** | [Networking Hub](./Networking/README.md) | [Protocol Library](./Documentation/Network-CLI/protocols/README.md) · [Network CLI](./Documentation/Network-CLI/README.md) · [Architecture](./Documentation/Network-Architecture/README.md) · [Troubleshooting](./Documentation/Network-CLI/troubleshooting/README.md) · [Network Testers](./Networking/Network-Testers/README.md) · [Practice Labs](./Documentation/Network-CLI/labs/README.md) |
| 🧮 **Algorithms & Computational Foundations** | [Algorithms](./Algorithms/README.md) | [Foundations](./Algorithms/foundations-and-complexity.md) · [Graphs & Routing](./Algorithms/graphs-and-routing.md) · [Search & Sorting](./Algorithms/search-sorting-and-indexing.md) · [Compression & Crypto](./Algorithms/compression-hashing-and-crypto.md) · [Detection & Recommendations](./Algorithms/detection-and-recommendations.md) · [Offline Labs](./Algorithms/labs.md) · [Hexadecimal](./Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII & Unicode](./Algorithms/ascii-and-character-encoding.md) |
| 🦀 **Rust & Memory-Safe Development** | [Rust For Cybersecurity](./Programming/Rust/README.md) | [Fundamentals](./Programming/Rust/rust-fundamentals-for-security.md) · [Cargo, Crates & Supply Chain](./Programming/Rust/cargo-crates-and-supply-chain.md) · [Secure Development](./Programming/Rust/secure-rust-development.md) · [Tooling & Malware](./Programming/Rust/rust-in-security-tooling.md) · [Project Ideas](./Programming/Rust/project-ideas.md) · [Hands-On Labs](./Programming/Rust/labs/README.md) |
| 🔍 **OSINT & Recon** | [OSINT](./OSINT/README.md) | [Tools Catalog](./OSINT/OSINT_TOOLS_CATALOG.md) · [Tsurugi Linux OSINT](./OSINT/TSURUGI_LINUX_OSINT_GUIDE.md) · [Investigator Playbook](./OSINT/Playbook/README.md) |
| 📍 **Wireless Surveying & Wardriving** | [Wardriving](./Wardriving/README.md) | [SigRoam](./Wardriving/sigroam-scout-lite.md) · [Marauder](./Wardriving/esp32-marauder.md) · [Biscuit](./Wardriving/biscuit.md) · [AWOK Dual C5](./Wardriving/awok-dual-c5-biscuit.md) · [Wardrive Go](./Wardriving/wardrive-go.md) · [Kismet](./Wardriving/kismet.md) · [Wireshark Filters](./Documentation/wireshark-master-filters.md) · [Deauthentication Analysis](./Documentation/wifi-deauthentication-detection.md) · [Kismet + Wazuh Lab](./IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) · [nzyme + Wazuh](./IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md) |
| 🔧 **Hardware, ESP32 & Firmware** | [Hardware & Firmware Quick Access](#-hardware--firmware-quick-access) | [Device-First List](./Documentation/device-firmware-list.md) · [ESP32 Firmware Catalog](./Documentation/esp32-security-firmware-catalog.md) · [Web Flashers](./Documentation/firmware-web-flashers.md) |
| 📡 **Specialized & Hardware** | [SPECIALIZED_TOPICS_GUIDE.md](./SPECIALIZED_TOPICS_GUIDE.md) | [AI](./AI/README.md) · [SDR](./SDR/README.md) · [HardwareHacking](./HardwareHacking/README.md) · [HardwareTesting](./HardwareTesting/README.md) · [SpaceSecurity](./SpaceSecurity/README.md) · [Mobile](./Mobile/README.md) · [uConsole](./uConsole/README.md) · [CAD & 3D Printing](./CAD/README.md) |
| 🔐 **Governance, Crypto & Reference** | [Compliance](./Compliance/README.md) | [PCI DSS Scoping](./Compliance/pci-dss-scoping.md) · [Cryptography](./Cryptography/README.md) · [Security Keys & Passkeys](./Cryptography/security-keys-passkeys.md) · [Encrypted Storage](./Cryptography/encrypted-storage.md) · [Documentation](./Documentation/README.md) · [GLOSSARY.md](./GLOSSARY.md) · [OPSEC](./OPSEC/README.md) |
| 📰 **Press Freedom & Source Safety** | [Press Freedom](./OPSEC/press-freedom/README.md) | [Device & Mobile Protection](./OPSEC/press-freedom/device-network-protection.md) · [Data Retention](./OPSEC/press-freedom/data-retention-removal.md) · [Duress & Seizure Response](./OPSEC/press-freedom/duress-seizure-response.md) |
| ⚖️ **Legal & Contributing** | [LEGAL.md](./LEGAL.md) | [STYLE_GUIDE.md](./STYLE_GUIDE.md) · [Contributing](./.github/CONTRIBUTING.md) · [Security Policy](./.github/SECURITY.md) |

**All sections A–Z:** [AI](./AI/README.md) · [Algorithms](./Algorithms/README.md) · [Assets & Diagrams](./assets/README.md) · [Cabling](./Cabling/README.md) · [CAD](./CAD/README.md) · [Case Studies](./CaseStudies/README.md) · [Checklists](./Checklists/README.md) · [Cloud](./Cloud/README.md) · [Compliance](./Compliance/README.md) · [Container Security](./ContainerSecurity/README.md) · [Cryptography](./Cryptography/README.md) · [Cyberdeck](./Cyberdeck/README.md) · [Data Engineering](./Data-Engineering/README.md) · [Documentation](./Documentation/README.md) · [Hardening](./Hardening/README.md) · [Hardware Hacking](./HardwareHacking/README.md) · [Hardware Testing](./HardwareTesting/README.md) · [Homelab](./Homelab/README.md) · [Incident Response](./IncidentResponse/README.md) · [Mobile](./Mobile/README.md) · [OPSEC](./OPSEC/README.md) · [OSINT](./OSINT/README.md) · [PDF](./PDF/README.md) · [Playbooks](./PlayBooks/README.md) · [Programming](./Programming/README.md) (incl. [Rust](./Programming/Rust/README.md)) · [Repo Reports](./Repo-Reports/README.md) · [Reverse Engineering](./ReverseEngineering/README.md) · [Scripts](./Scripts/README.md) · [SDR](./SDR/README.md) · [Space Security](./SpaceSecurity/README.md) · [Templates](./Templates/README.md) · [Tradecraft](./Tradecraft/README.md) · [uConsole](./uConsole/README.md) · [Wardriving](./Wardriving/README.md) · [Web App Security](./WebAppSecurity/README.md)

---

<a id="primary-master-guides"></a>

## 📚 Primary Master Guides

| Guide | Description |
|---|---|
| 🔥 **[Ultimate Cybersecurity Master Guide](./ultimate_cybersecurity_master_guide.md)** | THE main comprehensive guide - curated research, practical references and authorized assessment lifecycle guidance |
| 🔥 **[Enhanced Cybersecurity Master Guide](./ENHANCED_MASTER_GUIDE.md)** | Extended procedures, reference material and PNWC operational experience; verify environment-specific advice before deployment |
| 🔥 **[Specialized Topics Guide](./SPECIALIZED_TOPICS_GUIDE.md)** | Deep-dive into specialized/emerging domains: AI & LLM Security, Hardware Hacking, Hardware Testing, uConsole Cyberdeck, Space Security, SDR & RF Security |

---

## 🧩 Operational Sections
### _A grouped map of the whole repository_

| Section | Description |
|---|---|
| 🤖 [AI Cybersecurity Resources](./AI/README.md) | Self-hosted AI agents (OpenClaw, AnythingLLM), LLM prompting for security, offline AI deployment, and AI-powered security workflows |
| 🛠️ [CAD & 3D Printing](./CAD/README.md) | OpenSCAD design for printable cases, cradles, adapters and replacement parts, with hardware mockups, clash testing, snap fits, a full T-Embed + GPS cradle tutorial and [mechanical movements](./CAD/OpenSCAD/07-mechanical-movements.md) (gears, ratchets, cams, toggles) |
| 📋 [Checklists](./Checklists/README.md) | Pre-engagement, testing, and post-engagement checklists |
| ☁️ [Cloud Security](./Cloud/README.md) | Shared-responsibility models, common misconfigurations, and provider-specific attack surfaces and hardening for AWS, Azure/Entra ID, and GCP, plus a cross-provider [Cloud Identity](./Cloud/Identity/README.md) section |
| 📋 [Compliance & GRC](./Compliance/README.md) | Governance, risk, and compliance guidance covering NIST CSF 2.0, ISO 27001, SOC 2, PCI DSS, CIS Controls, GDPR, HIPAA, CCPA, and control mapping |
| 📦 [Container & Kubernetes Security](./ContainerSecurity/README.md) | Container image and runtime attack surfaces, container escape techniques, and Kubernetes hardening using RBAC, Pod Security Standards, and network policies; canonical guides for SBOMs, signing and provenance, CI/CD and GitHub Actions, admission control, workload identity and runtime detection, plus two CI-verified labs ([supply chain](./ContainerSecurity/labs/supply-chain/README.md), [Kubernetes admission](./ContainerSecurity/labs/k8s-admission/README.md)) |
| 🔐 [Cryptography](./Cryptography/README.md) | Practical cryptography reference covering current and deprecated algorithms, TLS, password storage, key management, and post-quantum standards including FIPS 203, 204, and 205, plus classical ciphers, leetspeak, and cryptanalysis |
| 🧳 [Cyberdeck: OTG CybSec Audit Platform](./Cyberdeck/README.md) | Public-safe portable assessment architecture, authorization workflow and offline evidence manifest tool; private portal excluded |
| 🔌 [Cabling](./Cabling/README.md) | Copper categories, pinouts and PoE; fiber types, connectors and SFP/QSFP optics; RF coax and connectors; HDMI/DisplayPort/audio/serial; voltage drop, dB budgets, amplifiers; residential, commercial and server-room practice |
| 🗄️ [Data Engineering & Pipeline Infrastructure](./Data-Engineering/README.md) | General data engineering learning path, existing infrastructure resources, and a proposed documentation roadmap; start with [Secure Data Pipelines](./Data-Engineering/data_pipelines.md) for TLS, SSH, Git, structured logs, Redis/Memcached, Kafka, and Ansible |
| 💻 [Programming](./Programming/README.md) | The structure and design principles shared across languages and disciplines; Bash, PowerShell, Python, Go, Rust, C and query languages compared; combining languages; defense, testing, operations and record-keeping uses; seven tested programs explained function by function; recipes, templates and an index of every script in the repository |
| 📚 [Documentation](./Documentation/README.md) | Supplemental technical documentation, command references, and cheat sheets |
| 💾 [Encrypted Drives & USB Storage](./Cryptography/encrypted-storage.md) | BitLocker, LUKS, VeraCrypt, DIY vaults and [PhantomDrive](./Cryptography/phantomdrive-guide.md) research |
| 🛡️ [Hardening & Defensive Baselines](./Hardening/README.md) | Email authentication (SPF/DKIM/DMARC under RFC 9989), vulnerability & patch management (KEV, EPSS, CVSS 4.0), Windows, Linux & macOS endpoint baselines, zero trust, awareness training, deepfake defense, vendor risk and a small-business security program |
| 🥷 [Hardware Hacking](./HardwareHacking/README.md) | Physical and electronic attack techniques against embedded systems, microcontrollers, SoCs, and cryptographic hardware |
| 🔑 [Hardware Security Keys & Passkeys](./Cryptography/security-keys-passkeys.md) | FIDO2/WebAuthn, L1-L3+ certification, [SoloKeys](./Cryptography/solokeys-guide.md), passkeys and recovery workflows |
| 🧰 [Hardware Testing](./HardwareTesting/README.md) | Diagnostic, benchmarking, and reliability stress-testing guides and scripts for PC test benches |
| 🏠 [Homelab Guides](./Homelab/README.md) | Building and maintaining safe, isolated labs for offensive and defensive security practice |
| 🚨 [Incident Response](./IncidentResponse/README.md) | Blue Team operations covering threat detection, log aggregation, artifact analysis, and standardized incident-response procedures — including dedicated [IDS & IPS](./IncidentResponse/IDS%26IPS/readme.md) (nzyme, Suricata/Zeek) and [Honeypot](./IncidentResponse/HoneyPot/readme.md) (OpenCanary, Cowrie, Dionaea, T-Pot, HoneyPi) deployment guides |
| 📱 [Mobile Security](./Mobile/README.md) | Kali NetHunter on OnePlus 6, [UserLAnd Linux environments on Android](./Mobile/UserLAnd/readme.md), Android and iOS application pentesting, mobile forensics, and field SOPs |
| 🥷 [Navigating the DarkWeb](https://navigating-the-darkweb.readthedocs.io/en/latest/) | A Comprehensive Guide to Darknets, Tools, and Intelligence in an online book written by [Sébastien Damaye](https://github.com/sebastiendamaye) |
| 🔬 [Network Audit Playbook](./PlayBooks/NetworkAuditPlayBook.md) | Field-ready professional network security audit procedure |
| 📋 [Operational Playbooks](./PlayBooks/cybersecurity_playbooks.md) | Full index of playbooks covering network audits, Wi-Fi assessments, incident response, phishing, and unauthorized-access investigations |
| 🔴 [OPSEC](./OPSEC/README.md) | Operational security practices covering anonymity workflows, isolated virtual machines, identity separation, and personal rules for professionals, plus [what the Five, Nine & Fourteen Eyes alliances mean for provider choice](./OPSEC/five-nine-fourteen-eyes.md) |
| 🔍 [OSINT Guide, Tools & Techniques](./OSINT/OSINT_GUIDE.md) | Comprehensive OSINT methodology linking about 200 tools and services, investigation workflows, and automated VM setup |
| 📄 [PDF Resources](./PDF/README.md) | Curated PDF references and guides |
| 📚 [Playbooks Collection](./PlayBooks/README.md) | Simple, detailed, and multi-script Purple Team, Blue Team, Red Team, and incident-response exercises and procedures |
| 📰 [Press Freedom, Source Protection & Digital Safety](./OPSEC/press-freedom/README.md) | Journalist computer, cellphone, network and confidential-source security; lawful retention and disposal; duress and device seizure preparation |
| 🔬 [Reverse Engineering](./ReverseEngineering/README.md) | Ghidra installation, binary analysis, scripting, headless workflows, version comparison, and safe malware sourcing via vx-underground |
| 🦀 [Rust For Cybersecurity](./Programming/Rust/README.md) | Memory-safe systems programming for security work: what Rust's ownership model prevents and what it does not, Cargo and crates with supply-chain controls (cargo-audit, cargo-deny, cargo-vet), secure-coding rules, Rust in security tools, platforms and malware, project ideas, and a tested offline [lab workspace](./Programming/Rust/labs/README.md) |
| 💻 [Scripts](./Scripts/README.md) | Security automation scripts, exploitation tools, reconnaissance utilities, payloads, and general-purpose programs |
| 📻 [SDR](./SDR/README.md) | Software Defined Radio theory, security assessment techniques, practical workflows and applications; RF, NFC/RFID, SubGhz |
| 📊 [SIEM Deployment Guides](./IncidentResponse/SIEM/README.md) | ELK Stack, Wazuh, Splunk, and Graylog deployment, setup, and configuration guides |
| 🎣 [SOP: Phishing Analysis Playbook](./PlayBooks/sop_phishing_analysis.md) | Standard operating procedure for phishing-email triage and analysis |
| 👾 [Space Security](./SpaceSecurity/README.md) | Offensive and defensive security across the space, ground, and communications segments of modern space systems |
| 🗂️ [Report Templates](./Templates/README.md) | Templates (structure and CVSS vector grammar checked in CI) for assessment reports, findings with CVSS v4.0/SSVC/CWE fields, executive summaries, remediation tracking, retests, incident timelines, chain of custody, detection validation and cloud configuration assessments, each with a filled example |
| 🗡️ [Tradecraft](./Tradecraft/README.md) | Red Team, Blue Team, and Purple Team tradecraft covering Active Directory, C2 frameworks, AV/EDR evasion, LOLBins, threat intelligence, detection logic, and defensive countermeasures |
| 📟 [uConsole](./uConsole/README.md) | Configuration, portable pentesting setups, and operational workflows optimized for the [ClockworkPi](https://www.clockworkpi.com/) [uConsole](https://www.clockworkpi.com/uconsole) cyberdeck |
| 🚷 [Unauthorized Access Investigation Playbook](./PlayBooks/unauth_access.md) | Playbook for investigating suspected or confirmed unauthorized-access incidents |
| 📍 [Wardriving & Wireless Surveying](./Wardriving/README.md) | GNSS-tagged Wi-Fi/BLE inventory, Flipper/ESP32-C5 hardware, mobile and Kismet guides, field procedures, and private log handling |
| 🕸️ [Web Application Security](./WebAppSecurity/README.md) | OWASP Top 10 guidance, an [integrated OWASP Cheat Sheet Series reference](./WebAppSecurity/owasp-cheat-sheet-series.md) (139 current sheets plus 4 retired entries, finding → fix map), a complete web-application pentesting methodology, and canonical API security guides (authorization, OAuth 2.0/OIDC, sessions and tokens, rate limits, uploads and parsers, error handling, webhooks, GraphQL and gRPC) with a CI-verified [vulnerable vs fixed API lab](./WebAppSecurity/labs/secure-api/README.md) |

---

## 🔎 Subsection Indexes & Focused Entry Points

| Parent Area | Subsection / Guide | Coverage |
|---|---|---|
| AI | [AnythingLLM AgentFlows](./AI/AnythingLLM/README.md) | Configured security research and analysis flows |
| AI | [OpenClaw](./AI/OpenClaw/README.md) | Self-hosted agent setup on TrueNAS SCALE |
| Data Engineering | [Secure Data Pipelines](./Data-Engineering/data_pipelines.md) | Secure transport, parsing, enrichment, streaming, and deployment labs |
| Hardware Testing | [Python Diagnostic Suite](./HardwareTesting/py/README.md) | Automated hardware tests and result reporting |
| Incident Response | [Backup & Restore Recovery Lab](./IncidentResponse/Recovery/labs/backup-restore/README.md) | CI-verified restore test on synthetic files: restic with an append-only rest-server, a benign simulated destructive event, pre-event restore verified by SHA-256 and `restic check --read-data` |
| Incident Response | [Detection Engineering](./IncidentResponse/DetectionEngineering/README.md) | One CI engine-verified canary lab on synthetic fixtures: Suricata PCAP replay, Wazuh logtest, Sigma validation and conversion, YARA-X |
| Incident Response | [Digital Forensics](./IncidentResponse/Digital-Forensics/README.md) | Memory, disk, and live-response references |
| Incident Response | [Endpoint Visibility](./IncidentResponse/Endpoint-Visibility/README.md) | Sysmon, Linux audit/syslog, and Osquery telemetry |
| Incident Response | [Honeypots](./IncidentResponse/HoneyPot/readme.md) | Raspberry Pi, Proxmox VM, ESP32-S3, OpenCanary, Cowrie and Wazuh reporting, with direct project guides |
| Incident Response | [IDS & IPS](./IncidentResponse/IDS%26IPS/readme.md) | Wireless and wired intrusion detection guides |
| Incident Response | [OpenBSD PF Firewall](./IncidentResponse/Firewalls/openbsd_pf.md) | Rulesets, network-edge deployment, monitoring, and lab validation |
| Incident Response | [SIEM](./IncidentResponse/SIEM/README.md) | Centralized search and security monitoring guides |
| Incident Response | [Tsurugi Bento Portable DFIR](./IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md) | Windows field-response toolkit, live triage, Sysinternals, evidence export, RAM/disk acquisition decisions and integrity verification |
| Mobile | [UserLAnd](./Mobile/UserLAnd/readme.md) | Linux userspace on Android, with distribution-specific material |
| OPSEC | [Whonix + Kicksecure USB](./OPSEC/whonix-kicksecure-usb-guide.md) · [Tails USB](./OPSEC/tails-usb-setup-guide.md) | Distinct host/guest, persistence, installation, and validation workflows |
| OSINT | [Investigator Playbook](./OSINT/Playbook/README.md) | Investigation workflow entry point |
| Reverse Engineering | [Ghidra Master Guide](./ReverseEngineering/ghidra-guide-index.md) | Five parts and 23 chapters; start with the section index |
| Reverse Engineering | [REMnux Malware Analysis](./ReverseEngineering/remnux-malware-analysis-guide.md) | Isolated malware-analysis workstation, Proxmox installation, offline triage, PE/PDF and network evidence workflows |
| Reverse Engineering | [vx-underground](./ReverseEngineering/vx-underground.md) | Malware samples, source, APT reports, and a lab-only intake workflow |
| Rust | [Hands-On Rust Security Labs](./Programming/Rust/labs/README.md) | One Cargo workspace with four tested offline tools: SSH log triage, entropy & PE/ELF header inspection, loopback listener audit, SHA-256 integrity manifests |
| Scripts | [Bash Bunny](./Scripts/Bash/BashBunny/README.md) | Payload setup, USB device-control validation & five authorized labs |
| Scripts | [Retired Shell and Stager Sources](./Scripts/GO/shells/README.md) | Inert historical filenames; defensive references only |
| Scripts | [USB Rubber Ducky](./Scripts/Ducky/README.md) | DuckyScript compilation & six authorized HID assessment labs |
| SDR | [NanoVNA Field Guide](./SDR/nanovna/README.md) · [HackRF Audit Playbook](./PlayBooks/HackRFAuditPlayBook.md) | Antenna/RF measurements and spectrum-survey engagement procedures |
| Tradecraft | [Pentoo Linux](./Tradecraft/pentoo-linux-guide.md) | Gentoo-based penetration-testing platform, scoped assessments and wireless tool workflows |
| uConsole | [CM4 / CM5 Setup Scripts](./uConsole/scripts/README.md) · [CM4 Safety Review](./uConsole/CM4-SAFETY-REVIEW.md) | Conservative CM4 preflight, CM5/Parrot setup and display recovery; explicit hardware validation required |
| Wardriving | [Field Workflow](./Wardriving/field-workflow.md) · [Data Handling](./Wardriving/data-handling.md) · [Wi-Fi Deauthentication Detection](./Documentation/wifi-deauthentication-detection.md) | Authorization, GPS-quality tests, archived results, WiGLE disclosure decisions |

---

<a id="supporting-guides"></a>

## 📖 Supporting Guides & Reference Material

### PCI DSS Scoping & Segmentation

| Guide | Description |
|---|---|
| [PCI DSS 4.0.1 Scoping & Segmentation Field Guide](./Compliance/pci-dss-scoping.md) | Evidence-based scope review for payment-data flows, connected-to and security-impacting systems, segmentation, service providers, and recurring review |
| [Blank PCI DSS Scope Review Worksheet](./Compliance/pci-scope-review-template.md) | Privacy-conscious template for recording scope decisions and evidence; not a compliance certification |

### Focused Security Tool Guides

| Tool Guide | Focus |
|---|---|
| [Metasploit Framework](./Tradecraft/metasploit-framework-guide.md) | Canonical Metasploit reference: module research, controlled labs & detection |
| [Nmap](./Documentation/nmap-guide.md) | Scoped network inventory, TCP/UDP scanning, NSE & evidence |
| [RouterSploit](./Tradecraft/routersploit-guide.md) | Embedded-device research & safe labs |
| [Seeker](./Tradecraft/seeker-geolocation-threat-analysis.md) | Browser geolocation abuse, consent & defense |
| [Sherlock](./OSINT/sherlock-guide.md) | Username OSINT, corroboration & privacy |
| [sqlmap](./WebAppSecurity/sqlmap-guide.md) | Local SQLi detection, remediation & verification |
| [THC Hydra](./Tradecraft/hydra-guide.md) | Controlled credential audits, lockout safety & telemetry |
| [Zphisher](./Tradecraft/zphisher-threat-analysis.md) | Credential-phishing threat analysis & safe training |

### Wireless, Bluetooth & Password-Auditing Reference

| Reference | Coverage |
|---|---|
| [Complete Wireless Security Toolkit](./Documentation/wireless-toolkit-reference.md) | Aircrack-ng, Kismet, Fern, Wifite, Pixiewps, Spooftooph, BlueMaho & other pertinent tools |
| [Wi-Fi Adapter Comparison](./Documentation/wifi-adapter-selection-guide.md) | ALFA, Atheros, MediaTek, Realtek, Linux/Kali, monitor mode, injection, band & driver matrices |
| [Bluetooth/BLE & RF Adapter Comparison](./Documentation/bluetooth-radio-adapter-guide.md) | Ubertooth, Nordic nRF52, TI, EFR32, YARD Stick One, ATtiny & platform limitations |
| [Hashcat](./Documentation/hashcat-guide.md) | General offline password audit, synthetic labs & backends |
| [Wordlists & Candidate Generation](./Documentation/wordlists-password-auditing.md) | SecLists, Crunch, CeWL, CUPP, John & safe dataset handling |
| [Rainbow Tables](./Documentation/rainbow-tables-guide.md) | Precomputation vs salts, KDFs & historical tools |

### Expanded Bluetooth, SBC & Network Visibility

| Resource | Description |
|---|---|
| [Passive BLE Scanning & Packet Sniffing](./Documentation/bluetooth-passive-scanning-sniffing.md) | Passive vs active scan requests, BlueZ HCI, Nordic raw RF capture & MAC rotation |
| [SBC, Firmware & Add-On Compatibility](./Documentation/sbc-radio-addon-compatibility.md) | Pi/uConsole/Flipper/ESP32, CC1101, NFC, GPS, HATs and Wi-Fi/Bluetooth USB support |
| [LAN TAPs, Throwing Star & SPAN](./Documentation/network-taps-and-packet-visibility.md) | Active/passive copper, fiber, 10/100 limits, aggregation, bypass & IDS visibility |

### Defensive Wireless, Network Segmentation & Wireshark

| Reference | Coverage |
|---|---|
| [Counter-Surveillance, Rogue Devices & Detection](./Documentation/counter-surveillance-wireless-threats.md) | Pwnagotchi, FancyGotchi, Bjorn, Piglet, Evil-M5, deauth, BLE, MITM & Wireshark |
| [MITM Detection & Prevention](./Documentation/mitm-detection-prevention.md) | ARP/DHCP/IPv6, TLS, evil twins, endpoint and switch controls |
| [DNS Hijacking, DNSSEC, DoH, DoT & Protective DNS](./Documentation/dns-hijacking-secure-dns.md) | Modern resolver architecture, monitoring, policy and privacy |
| [DMZs, VLANs, ACLs, 802.1Q & Port Mirroring](./Documentation/network-segmentation-dmz-acl-vlan.md) | Network zones, tagging, NAC, SPAN/RSPAN/ERSPAN, firewall policy |
| [Redundant Network Architecture, WAN Failover & 5G](./Documentation/redundant-network-architecture.md) | DIY and turnkey dual-WAN, firewall HA, MC-LAG, campus topologies and acceptance testing |
| [Network Architecture & Configuration Handbook](./Documentation/Network-Architecture/README.md) | Sixteen small, medium, large and enterprise design profiles; illustrated topologies, configuration workbook and deployment tests |
| [Physical Network Infrastructure](./Documentation/Network-Architecture/physical-infrastructure.md) | Rack, fiber, patch panels and power; [industry networks](./Documentation/Network-Architecture/specialized-industries.md) and [deployment templates](./Documentation/Network-Architecture/deployment-templates.md) |
| [Wireshark Defensive Investigations](./Documentation/wireshark-defensive-investigations.md) | Cross-domain packet capture, display filters, source visibility & corroboration |

### Network Device Inventory & Integrated Detection

| Reference | Coverage |
|---|---|
| [NetAlertX Device Discovery & Tracking](./Documentation/netalertx-device-discovery-monitoring.md) | New/changed devices, multi-VLAN limits, Docker, event/alert integration |
| [Device Discovery & Monitoring Comparison](./Documentation/network-device-discovery-comparison.md) | NetAlertX, LibreNMS, Zabbix, NetBox, ntopng, arpwatch, WatchYourLAN and related systems |
| [Unified Wazuh, Snort, nzyme, Kismet & NetAlertX](./IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) | Sensor placement, standardized events, Wireshark correlation and validated alerts |
| [Wazuh Deployment](./IncidentResponse/SIEM/wazuh.md) | Manager, agents, Docker, FIM, rules and integration |
| [Snort 3 IDS/IPS](./IncidentResponse/IDS%26IPS/snort.md) | Lua, rules, packet capture, offline tests, IDS vs IPS |
| [nzyme Wireless Detection](./IncidentResponse/IDS%26IPS/nzyme_wids.md) | Distributed monitor-mode taps, rogue AP/deauth, Wazuh |

### Algorithms, Computing & Cybersecurity

| Guide | Focus |
|---|---|
| [Algorithm Foundations & Complexity](./Algorithms/foundations-and-complexity.md) | Big-O, data structures, correctness & secure performance |
| [Dijkstra, A*, OSPF & BGP](./Algorithms/graphs-and-routing.md) | Shortest paths and routing policy distinctions |
| [Binary Search, PageRank & Timsort](./Algorithms/search-sorting-and-indexing.md) | Indexed lookups, stable sorting, ranking & telemetry search |
| [Huffman, DEFLATE, SHA-256 & TLS](./Algorithms/compression-hashing-and-crypto.md) | Data formats, authenticated encryption & integrity |
| [Algorithmic Crypto Parallels & Trust Graphs](./Algorithms/cryptography-parallels.md) | Hash tables vs SHA-256, entropy, PKI, TLS key derivation, side channels & PQC |
| [Detection & Recommendation Algorithms](./Algorithms/detection-and-recommendations.md) | Pattern matching, anomaly scores, streaming & abuse prevention |
| [Runnable Offline Algorithm Labs](./Algorithms/labs.md) | Synthetic examples & local tests without external traffic |

### Hexadecimal, ASCII & Byte-Level Security

| Guide | Focus |
|---|---|
| [Hexadecimal & Binary Data Analysis](./Algorithms/hexadecimal-and-binary-analysis.md) | Number bases, byte inspection, endianness, binary editing & security applications |
| [ASCII, Unicode & Character Encoding](./Algorithms/ascii-and-character-encoding.md) | Text encodings, control bytes, decoding & input validation |
| [Hex & ASCII Field Reference & Offline Labs](./Algorithms/hex-ascii-field-reference.md) | Full ASCII lookup table, commands, synthetic binary, encoding, YARA & packet labs |

### Curated Research & Practice

| Resource | Description |
|---|---|
| [Awesome OSINT List](./OSINT/awesome-osint-list-curated.md) | Curated OSINT discovery and research resources |
| [Awesome-Hacking / h4cker / Training Ecosystems](./Documentation/awesome-hacking-collections-integration.md) | [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) and [h4cker](https://github.com/The-Art-of-Hacking/h4cker), plus topic-specific routing and review caveats |
| [Cypherpunk Historical Toolkit Review](./Documentation/cypherpunk-pentesting-toolkit-review.md) | Historical tools and their modern relevance |
| [Ethical CTF Pathways](./PlayBooks/security-training-lab-pathways.md) | Controlled lab and training progression |

### DIY Hardware & Firmware References *(ESP32, RaspberryPi, etc)*

[Return To Hardware & Firmware Quick Access](#-hardware--firmware-quick-access)

| Resource | Description |
|---|---|
| [Device & Hardware Firmware List](./Documentation/device-firmware-list.md) | Start with your exact device, chip and radios to find documented firmware choices and installation limits |
| [ESP32 & Related Firmware Catalog](./Documentation/esp32-security-firmware-catalog.md) | Verified upstream references, target examples & maintenance signals |
| [Security Firmware Master Catalog](./Documentation/esp32-security-firmware-catalog.md) | Browse upstream projects by Wi-Fi, BLE, HID, RF/SDR, RFID, LoRa and related Pi software |
| [Firmware Web Flashers](./Documentation/firmware-web-flashers.md) | Dedicated project installers and multi-device/multi-firmware tools, including ESP Terminator |
| [Hardware Hacking Guides](./HardwareHacking/README.md) | Board setup, electronics, protocol interfaces and device-specific labs |
| [Wiring, Network Connectors & Data Cables](./HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables) | Ethernet, fiber, USB, Thunderbolt, harnesses and cable security |
| [Drive Assessment & Forensic Write Blocking](./IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) | Evidence acquisition, write blockers and failing-media triage |
| [Circuit Design & Device Engineering](./HardwareHacking/CircuitDesign/README.md) | Power and charging, USB-C and PD, storage, displays, signal buses, firmware programming and PCB bring-up |
| [CAD & 3D Printing: OpenSCAD](./CAD/OpenSCAD/README.md) | Design printable cases, adapters and replacement parts; mock up devices, connectors and cables to prove fit before printing; [mechanical movements](./CAD/OpenSCAD/07-mechanical-movements.md) for shutters, latches and test fixtures |
| [WiFi Pineapple Mark VII Campaigns](./Wardriving/README.md#optimized-mark-vii-setup--campaign-configuration) | Recommended setup plus five scoped, reproducible wireless assessment campaigns |
| [WiFi Pineapple Pager Payloads](./Wardriving/README.md#wifi-pineapple-pager--payloads-sideloading--defensive-labs) | User/Recon/Alert, payload.sh side-loading, review, monitoring and recovery |
| [Popular Rubber Ducky Payload GitHub Projects](./Scripts/Ducky/README.md#curated-github-payload-projects--popularity-compatibility--trust) | Source-reviewed official/community GitHub libraries, popularity, DuckyScript generation and safer testing |
| [Popular Bash Bunny Payload GitHub Projects](./Scripts/Bash/BashBunny/README.md#curated-github-bash-bunny-payload-collections--compatibility) | Device-specific sources, historical/archived references, source validation and firmware compatibility |
| [Hak5 Payload Platform Compatibility](./HardwareHacking/README.md#hak5-payload-ecosystem-official--side-loaded-code) | Shark Jack, Packet Squirrel, Key Croc, Bash Bunny, Rubber Ducky and Pineapple format/safety matrix |
| [Evil-M5 Field Assessments](./Documentation/evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs) | M5Cardputer/ADV and supported models, Evil-Flasher, eight new safe firmware/USB/Wi-Fi/BLE labs |
| [LAB5 C5 Monster / JanOS](./Documentation/microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) | ESP32-C5 board with independent Cardputer/Tab5/Flipper controller, exact firmware & eight deployment labs |
| [Standalone Marauder](./Documentation/WiFiMarauder_Guide.md#dedicated-standalone-marauder-deployment-playbook) & [Flipper Marauder](./Documentation/flipper_zero_guide.md#flipper-marauder-companion-deployment-labs) | Separate ESP32 and Flipper firmware, safe assessment labs and supported radio/SD limitations |
| [Bruce Firmware](./Documentation/bruce_firmware.md#exercise-b7--repeatable-bruce-board-qualification) & [OUI-SPY](./Documentation/microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs) | ESP32 multi-radio board qualification and receive-focused detection labs |
| [RaspyJack](./Homelab/workflows/self-hosted_network_attacks.md#raspyjack--raspberry-pi-portable-assessment-workflow) & [Biscuit Ecosystem](./Wardriving/biscuit.md#ecosystem-assessment-labs--deployment-examples) | Raspberry Pi portable assessment and phone-managed C5/Node/dual-C5 labs |
| **New portable hardware lab:** [M5StickC Plus2 / HackStarterPack](./HardwareHacking/m5stickc-plus2-hackstarterpack.md) | Model-specific IR, Sub-GHz CC1101, BLE/HID and safe captive-portal exercises, with credited upstream sources |

These are source-attributed references, not claims that every upstream tool is installed or tested.

### Core References

| Resource | Description |
|---|---|
| **[Hugging Face Hub & Model Security](./AI/hugging-face-guide.md)** | Discover, review, download and publish AI models and datasets securely |
| **[Unsloth & Training Your Own AI](./AI/unsloth-model-training.md)** | Local fine-tuning, LoRA/QLoRA, dataset preparation, evaluation and model deployment |
| **[Machine Learning Systems (MLSysBook) Reading Map](./AI/mlsysbook-machine-learning-systems.md)** | Security-first route through Harvard's open ML systems textbook series and TinyTorch, mapped to the AI handbook guides |
| **[AI Engineering & Agent Operations Handbook](./AI/README.md#ai-engineering--agent-operations-handbook)** | Organized learning path through 10 comprehensive architecture, tooling, security, testing, and operations guides |
| **[Authorized AI Security Operations](./AI/ai-security-operations-workflows.md)** | Wazuh-style lab workflow with written scope, event intake, least-privilege agents, verification, human approval and reporting |
| **[MCP & Secure Agent Tooling](./AI/mcp-tooling-and-permissions.md)** | Tool integration, scopes, OAuth, host permissions, consent and safe execution contracts |
| **[AI Agent Evaluations & Regression Tests](./AI/ai-evaluation-and-regression-testing.md)** | Evidence-backed quality gates, deterministic checks, model evaluations, security fixtures and CI |
| **[Practical AI Usage](./AI/ai-usage-interaction-guide.md)** | Bounded prompts, context loading, privacy, evidence and repeatable work |
| **[Notes, Memory, Hooks & Automation](./AI/notes-hooks-and-automation.md)** | Detailed setup and comparison of persistent notes, skills, Git/AI hooks, cron and webhooks; testing, failure handling and security controls |
| **[Agent Loops, Graphs & Self-Improving Systems](./AI/agent-loops-and-graphs.md)** | What agent loops are, the loop contract, goal/time/proactive loops, when a loop becomes a graph, guardrails and worked security, development and research examples |
| **[Milestones & Acceptance Criteria](./AI/milestones-and-acceptance-criteria.md)** | Measurable project gates, complete worked cybersecurity example, evidence, reusable templates, handoffs and safe release |
| **[Agent/Project Lanes & Milestones](./AI/agent-project-workflows.md)** | Apply goals, acceptance gates, role-based agents, reviews and resume checkpoints |
| **[Fact-Checking & AI Audits](./AI/verification-and-ai-audits.md)** | Evidence-based checking of claims, sources and agent actions |
| **[Notebooks, GPTs & Plugins](./AI/ai-workspaces-notebooks-and-assistants.md)** | Projects, notebooks, reusable assistants and integrations |
| [Glossary](./GLOSSARY.md) | Acronyms and terms used across the repository (C2, EDR, IoC, TTP, OPSEC, SIEM, etc.) |
| **[OWASP Cheat Sheet Series Reference](./WebAppSecurity/owasp-cheat-sheet-series.md)** | All OWASP application security cheat sheets by topic, a Top 10:2025 map, a finding → fix lookup for reports and an offline mirror |
| **[Cheat Sheet & Reference Index](./Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md)** | Reviewed system administration, OSINT, wireless, forensics, Bash, SDR, ports and security quick references |
| **[PNWC Cyberdeck Public Reference](./Cyberdeck/README.md)** | Public companion to the proprietary Cyberdeck prototype: network zones, consent-first workflows, hardware status and local-only evidence hashing |
| **[Staged Client Security Assessment Blueprint](./PlayBooks/assessment-service-integration-map.md)** | Consent, OWASP/SCuBA checks, endpoint/DFIR collection, Atomic/Sigma validation, supply-chain checks, findings and retests |
| **[Upstream Security Project Source Register](./Documentation/upstream-security-projects-register.md)** | Verified project links, license considerations, workflow ownership, integration status and maintenance process |
| **[Security API Catalog & Cookbook](./Documentation/security-public-api-catalog.md)** | Curated Public APIs resources for OSINT, threat intelligence, NVD/CISA KEV, supply-chain and web/API assessment |
| **[Curated Technical Documentation](./Documentation/curated-technical-docs.md)** | Links to relevant documentation from Beautiful Docs: GitHub, Git, FreeBSD, FastAPI, Django, PostgreSQL, Redis, Packer and writing standards |
| **[Proxy Types, Froxy & DNS Leak Reference](./OPSEC/proxy-reference-froxy.md)** | Proxy trust comparison, SOCKS5/SSH and public-list risks; Froxy is for isolated research, not high-sensitivity traffic |
| **[Docker Operations & Security Cheat Sheet](./ContainerSecurity/docker-cli-operations-reference.md)** | Inspection-first Docker CLI/Compose commands, daemon/security boundaries, image/volume inventories and destructive-operation cautions |
| **[CLI Field Cheat Sheet (Devhints-informed)](./Documentation/devhints-cli-field-reference.md)** | Original command examples for shell, logs, curl/TLS, rsync, GnuPG, Git, Docker and session management |
| [Cybersecurity Cliff Notes](./cybersecurity_cliff_notes.md) | Quick command reference; the essentials at a glance |
| [Advanced Techniques - Part 1](./advanced_techniques_supplement.md) | Defensive supplement: detection and controls for remote-administration tools, pivoting, cloud identity, containers, and AD abuse |
| [Advanced Techniques - Part 2](./advanced_techniques_part2.md) | Defensive concepts: memory safety and secure builds, identity, endpoint monitoring, web application design, plus a mobile app design summary (canonical checklist in [Mobile/](./Mobile/README.md#-secure-mobile-app-design-defender-checklist)); no exploit development |
| [DIY Hardware & Firmware References](./firmware-hardware-compatibility.md) | Device-first links to current firmware sources; exact board support must be checked upstream |
| [Debian Linux Command Cheat Sheet](./Documentation/LinuxCheatSheet.md) | Linux CLI commands for Debian/Ubuntu/Kali/Parrot |
| [Arch Linux Command Cheat Sheet](./Documentation/ArchLinux_CheatSheet.md) | Linux CLI commands for Arch |
| [BlackArch Linux Cheat Sheet](./Documentation/blackarch.md) | Linux CLI commands for BlackArch |
| **[Wireshark Master Filter List](./Documentation/wireshark-master-filters.md)** | 133 indexed display filters, safe capture/BPF examples, TShark and defensive packet triage |
| **[Wireshark Field Cheat Sheet](./Documentation/wireshark-cheatsheet.md)** | Fast reference for TCP/DNS/DHCP/TLS/QUIC/802.11 and troubleshooting |
| [OSINT Cheat Sheet](./OSINT/OSINT_CHEATSHEET.md) | Quick-reference OSINT cheat sheet |

---

### Maintenance & Historical Reviews

**Current verification process:** [Repository Verification & Content Completeness Protocol](./Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) documents evidence grades, executable-code and dependency review, placeholder disposition, limitations of CI, and November 11, 2026 sampled findings. [Repository Maintenance, Worker Roles & Automation](./Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md) explains CI runners, task lifecycle, release/review gates, monthly triage and safety boundaries. Run [offline quality inventory](./tools/repository_quality_audit.py) locally or consult the [CI inventory workflow](./.github/workflows/repository-quality-inventory.yml) for a continuously updated review queue. A passing CI job is not an end-to-end technical certification.

**Current integration/CI review:** [November 3, 2026 quality report](./Repo-Reports/audits/INTEGRATION-QUALITY-REVIEW-2026-11-03.md) describes the November 3 merged updates, verified checks, corrections and runtime limitations; it is not a current whole-repository audit.

| Resource | Purpose |
|---|---|
| [Repository Reports & Audit Records](./Repo-Reports/README.md) | Index of every dated audit, review and remediation record |
| [Factual Accuracy Review (2026-11-28)](./Repo-Reports/REVIEW_2026-11-28.md) | Most recent repository-wide review |
| [Audit Findings Register](./Repo-Reports/AUDIT_FINDINGS.md) | Historical August assessment and remediation register; read its scope notice |
| [Repository Security Remediation & Staging Plan](./Repo-Reports/SECURITY_REMEDIATION_PLAN.md) | Historical October draft; re-verify claims and status against the current branch |
| [Audit Report](./Repo-Reports/AUDIT_REPORT.md) | Historical planning proposals, linked to the findings register |

These records describe their dated review scope; they do not certify the current repository.

---

## 🆕 Unique & Personal Content

Content sourced from PNWC's internal Notion knowledge base and real-world operations - not found in textbooks.

### 🔴 OPSEC & Operations

- Personal field rules (*"ALWAYS use a 3rd-party network!"*)
- VM isolation and compartmentalization procedures
- Anonymity and identity-separation workflows

### 🔍 OSINT Arsenal

- About 200 linked tools and services, organized by category
- Automated OSINT VM build scripts
- Full investigation methodology (target profiling → pivot → report)

### 📘 Team Playbooks

**Purple Team**

- [Purple Team - Simple](./PlayBooks/PurpleTeam_Simple.md)
- [Purple Team - Detailed](./PlayBooks/PurpleTeam_Detailed.md)
- [Purple Team - Multi-Script](./PlayBooks/PurpleTeam_Multi-Scrip.md)

**Blue Team**

- [Blue Team - Incident Response Simple](./PlayBooks/BlueTeam_IncResp_Simple.md)
- [Blue Team - Incident Response Enhanced](./PlayBooks/BlueTeam_IncResp_Enhanced.md)

**Data Engineering, Detection Pipelines & SIEM**

- [Data Engineering Section](./Data-Engineering/README.md)
- [Secure Data Pipelines & Security Automation](./Data-Engineering/data_pipelines.md)
- [Endpoint Visibility](./IncidentResponse/Endpoint-Visibility/README.md)
- [ELK Stack (Elastic) SIEM Deployment](./IncidentResponse/SIEM/elk_stack.md)
- [Wazuh SIEM Deployment](./IncidentResponse/SIEM/wazuh.md)
- [Splunk SIEM Deployment](./IncidentResponse/SIEM/splunk.md)
- [Graylog SIEM Deployment](./IncidentResponse/SIEM/graylog.md)
- [Log Aggregation Guide](./IncidentResponse/log_agg.md)

### 💻 Custom Scripts & Tools

- **[`pnwc_install_tools.sh`](./Scripts/pnwc_install_tools.sh)** - Cross-distro Linux tool installer (apt · pacman · dnf)
- **[PowerShell](./Scripts/PowerShell)** - 14 scripts: AD testing, SMB auth, brute force, port scanning, reverse shells, system enumeration
- **[Python](./Scripts/Python)** - Scripts for network recon, credential analysis, Bluetooth, web, geolocation, exploitation tools
- **[Bash](./Scripts/Bash)** - System admin, recon, auditing, log analysis utilities (`Scripts/Bash/`)
- **[C](./Scripts/C)** - Low-level utilities: user enumeration, port scanning, system manipulation
- **SQL scripts** - No bundled examples; the unsafe static WordPress account-creation example was retired.
- **[Go](./Scripts/GO)** - (`Scripts/GO/`)

### 🎯 Attack Case Studies & Verified Hardware Research

The [Case Studies Index](./CaseStudies/README.md) organizes sourced hardware, RFID, key-fob and side-channel disclosures with defensive takeaways. Start with [Unsaflok (three million hotel doors)](./CaseStudies/hardware/unsaflok-3m-hotel-locks.md), [Onity](./CaseStudies/hardware/onity-locks-2012.md), [Tesla Key Fob](./CaseStudies/hardware/tesla-model-s-key-fob-2018.md), or [EUCLEAK](./CaseStudies/hardware/eucleak-yubikey-2024.md).

### 🎯 Attack Case Studies (Historical References)

Browse the [historical case study references](./CaseStudies/README.md#attack-case-studies-historical-references) in the Case Studies Index for Stuxnet, WannaCry, EternalBlue, SolarWinds, Carbanak, NotPetya, and the Snowden / NSA disclosures.

### 🔧 Hardware Arsenal Documented

| Device | Reference |
|---|---|
| Bit Pirate | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/BitPirate.md) |
| Bus Pirate | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/BusPirate.md) |
| ESP32 Bit Pirate | [Lab Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/esp32-bit-pirate.md) |
| Flipper Zero & Expansion Boards | [Flipper Zero Field Guide](./Documentation/flipper_zero_guide.md) · [CC1101 / nRF24 / AWOK / BW16 / Poltergeist Labs](./Documentation/flipper_zero_guide.md#flipper-zero-expansion-boards-selection-setup--field-assessment-labs) · [Project](https://flipper.net/) |
| GreatFET One | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/GreatFETone.md) |
| HiLetgo USB Logic Analyzer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/HiLetgo.md) |
| Innomaker LA1010 Logic Analyzer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/LA1010.md) |
| JTAGulator | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/JTAGulator.md) |
| M5StickC Plus2 | [HackStarterPack Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/m5stickc-plus2-hackstarterpack.md) |
| Proxmark3 | [Project](https://proxmark.com/) |
| Raspberry Pi Pico / Pico-Ducky | [Lab Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/pico-ducky-lab.md) |
| T48 / TL866-3G IC Programmer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/T48_TL866-3G.md) |
| WiFi Pineapple Mark VII | [Authorized Wireless Assessment Guide](./Wardriving/README.md#wifi-pineapple-mark-vii--authorized-wireless-security-assessment) · [Product](https://shop.hak5.org/products/wifi-pineapple) |

### 📟 uConsole & Portable Operations

Field-side cybersecurity requires reliable, highly-portable hardware. This section is dedicated to the **ClockworkPi uConsole**. It includes step-by-step documentation on turning the uConsole into a dedicated cyberdeck for mobile operations.

- **OS & Toolkit Optimization:** Customizing Kali Linux, Parrot OS, or custom Debian builds for the uConsole's unique form factor.
- **SDR & Wireless Assessments:** Configurations for running Wireshark, Kismet, and RTL-SDR in the field.
- **Hardware Interfacing:** Using the uConsole for serial connections, hardware debugging, and local network audits.

| Category | Device | Reference |
|---|---|---|
| Hak5 Suite | Rubber Ducky | [Product](https://shop.hak5.org/products/usb-rubber-ducky) |
| Hak5 Suite | Bash Bunny | [Product](https://shop.hak5.org/products/bash-bunny) |
| Hak5 Suite | LAN Turtle | [Hak5 support and model downloads](https://downloads.hak5.org/turtle) |
| Hak5 Suite | Packet Squirrel | [Product](https://shop.hak5.org/products/packet-squirrel) |
| Hak5 Suite | Shark Jack | [Product](https://shop.hak5.org/products/shark-jack) |
| Hak5 Suite | O.MG Cable | [Product](https://shop.hak5.org/products/omg-cable) |
| RF / SDR | HackRF One | [Project](https://greatscottgadgets.com/hackrf/) |
| RF / SDR | RTL-SDR | [Project](https://www.rtl-sdr.com/) |
| RF / SDR | Ubertooth One | [Project](https://greatscottgadgets.com/ubertoothone/) |
| RF / SDR | YardStick One | [Project](https://greatscottgadgets.com/yardstickone/) |
| Wi-Fi Adapter | Alfa AWUS036ACH | [ALFA documentation](https://docs.alfa.com.tw/Product/AWUS036ACH/); dual-band 802.11ac USB adapter; verify Linux driver compatibility |
| Wi-Fi Adapter | Alfa AWUS036NHA | [ALFA product reference](https://www.alfa.com.tw/products/awus036nha); legacy 2.4 GHz 150 Mbps adapter (EOL) |
| Wi-Fi Adapter | TP-Link TL-WN722N | [TP-Link product & support](https://www.tp-link.com/us/home-networking/usb-adapter/tl-wn722n/); 2.4 GHz 150 Mbps adapter; check hardware revision and matching drivers |

---

## ✅ Quality & Maintenance

Automated maintenance uses GitHub Actions and deterministic scripts, without requiring Copilot or an AI coding assistant. Third-party action references are pinned to full commit SHAs; workflows use read-only defaults and grant write access only to jobs that need it. Check the actual workflow results for each revision: static checks and review markers are not factual or deployment certification. See the [workflow catalog](./.github/workflows/README.md) for what each job checks.

| Check | What it covers |
|---|---|
| Guide tests & labs | Unit tests for tools and installers, plus CI-verified detection, recovery, supply-chain, Kubernetes and API labs |
| Links & Markdown | Offline link and anchor checks on every PR, a weekly external link sweep, markdownlint, code-block parsing |
| Metadata & duplicates | [Guide labels](./metadata/README.md) checked against each page, and long text copied between guides |
| Code quality | actionlint and zizmor for workflows, ShellCheck for shell scripts, Ruff for Python, PowerShell parsing |
| Content freshness | A monthly queue of missing/stale review markers and version/release candidates; full per-section JSON inventory |
| Housekeeping | A weekly pull request that regenerates the changelog, indexes and the statistics below |

For evidence standards and how to submit a correction, see the [verification protocol](./Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) and [maintenance operations](./Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md). Found something wrong or outdated? Open an [outdated content](./.github/ISSUE_TEMPLATE/outdated_content.md) or [verification finding](./.github/ISSUE_TEMPLATE/verification_finding.md) issue.

## 📊 Repository at a Glance

<!-- repo-stats:start -->

| Metric | Count |
|---|---|
| Content sections | 36 top-level folders |
| Markdown documents | 728 |
| Source files | 500 (Python 323 · Shell 104 · OpenSCAD 22 · PowerShell 17 · Go 15 · Rust 9 · C 6 · JavaScript 2 · Ruby 2) |
| Hands-on labs | 9 lab workspaces under `labs/` folders |
| Original diagrams | 439 SVGs in `assets/diagrams/` |
| Automated checks | 31 GitHub Actions workflows · 88 test modules |
| Tracked files | 2,069 |

*Generated by `tools/update_readme_stats.py` from tracked files and refreshed by the weekly housekeeping workflow. Counts describe the repository, not how much of it has been deployment-tested.*

<!-- repo-stats:end -->

---

## 🚀 What You Can Do With This Guide

### Learning & Practice

- ✅ Conduct professional penetration tests
- ✅ Perform OSINT investigations
- ✅ Execute incident response procedures
- ✅ Study and adapt security automation scripts
- ✅ Assess IoT and embedded device security
- ✅ Study exploitation workflows and the memory-safety defenses that counter them
- ✅ Build and operate a security homelab
- ✅ Learn secure data pipelines, structured telemetry, streaming, and repeatable deployments
- ✅ Analyze real-world attack campaigns
- ✅ **Deploy Portable Cyberdecks**: Set up and optimize the uConsole for on-the-go pentesting, SDR (Software Defined Radio), and field operations.

### For Your Career

- ✅ Build background knowledge for OSCP+, CEH, GPEN, CySA+ and CISSP
- ✅ Build skills for SOC analyst roles
- ✅ Work as a professional pentester or red teamer
- ✅ Specialize in OSINT, forensics, or hardware security
- ✅ Build automation tooling for security workflows

## 🏆 What Makes This Guide Different

| Feature | Detail |
|---|---|
| 📚 Reference bibliography | Curated books and researchers; verify technical claims against the cited sources and editions |
| 🏢 Original guides and runbooks | Topic-focused explanations, field checklists and operational references |
| 🎯 Security case studies | Evidence-based analysis of incidents, controls and defensive lessons |
| ⚙️ Operational playbook collection | Procedures for assessment, incident response, and team exercises |
| 🛠️ Security script collection | Source examples to review and validate in the intended environment |
| 📡 Hardware and embedded security | Device, protocol, firmware and compatibility guides |
| 🔍 OSINT research resources | Curated sources and methods; listings do not imply every project is verified or integrated |
| 🤖 AI security workflows | Self-hosted LLM integration for security operations |
| 🎓 Certification background | Supports OSCP+, CEH, GPEN, CySA+ and CISSP study; not mapped to official exam objectives |
| 🔁 Cross-domain coverage | Offense + Defense + Operations + Forensics + Data Engineering |

---

## 🙏 Credits & Acknowledgments

This guide stands on the shoulders of the global cybersecurity community.

<details>
<summary><strong>📎 Cited Sources For Curated Reference Additions</strong></summary>

The following external resources informed **selected, original PNWC reference
pages**; their content is not bulk mirrored. Links point to the source projects
and their own license terms. Specific command or installation instructions
should be checked against the linked maintainers' current documentation before
use.

| Original source and license | Where its ideas/links are used | Scope and cautions |
| --- | --- | --- |
| [Beautiful Docs — matheusfelipeog](https://github.com/matheusfelipeog/beautiful-docs) ([MIT](https://github.com/matheusfelipeog/beautiful-docs/blob/master/LICENSE)) | [Curated technical documentation](./Documentation/curated-technical-docs.md), [style conventions](./STYLE_GUIDE.md), and topic-specific learning links | Inspiration and links to independent docs, not a guarantee that their version-specific instructions are current |
| [Froxy — matheusfelipeog](https://github.com/matheusfelipeog/froxy) ([MIT](https://github.com/matheusfelipeog/froxy/blob/master/LICENSE)); underlying [proxy-list — clarketm](https://github.com/clarketm/proxy-list) | [Proxy types, Froxy and DNS-leak reference](./OPSEC/proxy-reference-froxy.md) in [OPSEC](./OPSEC/README.md) | Python free-proxy directory interface only; not vetted egress or a promise of anonymity; never send confidential client information through unknown proxies |
| [Docker Cheat Sheet — wsargent](https://github.com/wsargent/docker-cheat-sheet) ([CC BY 4.0](https://github.com/wsargent/docker-cheat-sheet/blob/master/LICENSE)) | [Docker operations and diagnostics](./ContainerSecurity/docker-cli-operations-reference.md) and [container security](./ContainerSecurity/README.md) | Third-party historical command collection; this guide uses independently written examples and prioritizes [official Docker CLI](https://docs.docker.com/reference/cli/docker/) and [Engine security](https://docs.docker.com/engine/security/) documentation |

**Review scope (November 2, 2026):** source READMEs and licensing were
inspected; new cross-references were checked for repository path correctness.
External tool behavior, every older upstream link and production Docker/Froxy
execution were **not** exhaustively tested. The documentation does not authorize
active probing, anonymous-proxy use with client data, or unapproved Docker
changes. See the [legal notice](./LEGAL.md).

**Other already-integrated references:** [Devhints commands (merged PR #156)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/156) from [rstacruz/cheatsheets](https://github.com/rstacruz/cheatsheets), [Public APIs catalog (merged PR #157)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/157) from [public-apis/public-apis](https://github.com/public-apis/public-apis), and [Beautiful Docs/Froxy/Docker references (merged PR #158)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/158).

</details>

<details>
<summary><strong>📎 Additional Sourced Assessment, Detection & Research Workflows</strong></summary>

New PNWC guides are original summaries and procedural checklists with direct
links to upstream source repositories. **Documentation-only integration does
not imply installation, third-party content mirroring or production testing.**
The complete source and license register is [available in the upstream project register](./Documentation/upstream-security-projects-register.md).

| Original GitHub resources | Where their guidance is integrated |
| --- | --- |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) (CC BY-SA 4.0) | [Catalog, Top 10:2025 map, finding → fix lookup and offline mirror](./WebAppSecurity/owasp-cheat-sheet-series.md) |
| [OWASP WSTG](https://github.com/OWASP/wstg) and [OWASP ASVS](https://github.com/OWASP/ASVS) (CC BY-SA 4.0); [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) (MIT) | [Versioned web/API verification and safe template review](./WebAppSecurity/owasp-assessment-and-nuclei.md) |
| [Red Canary Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (MIT); [SigmaHQ](https://github.com/SigmaHQ/sigma); [Elastic detection rules](https://github.com/elastic/detection-rules) | [Purple Team test procedures](./PlayBooks/purple-team-detection-validation.md) and [detection rule validation](./IncidentResponse/SIEM/detection-content-validation.md). Check individual rule licensing. |
| [Velociraptor](https://github.com/Velocidex/velociraptor) and [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) (Apache-2.0 for ForensicArtifacts) | [Consent-first endpoint and DFIR evidence acquisition](./IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) |
| [CISA ScubaGear](https://github.com/cisagov/ScubaGear) (CC0-1.0) | [Microsoft 365/Entra configuration baseline assessment](./Cloud/m365-scuba-assessment.md) |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (BSD-3-Clause) | [Issue management, evidence, remediation and retests](./PlayBooks/assessment-findings-lifecycle.md) |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard), [Syft](https://github.com/anchore/syft), [OSV-Scanner](https://github.com/google/osv-scanner), [Trivy](https://github.com/aquasecurity/trivy), [Cosign](https://github.com/sigstore/cosign) (Apache-2.0); [Gitleaks](https://github.com/gitleaks/gitleaks) (MIT) | [Software supply-chain / SBOM assurance](./ContainerSecurity/software-supply-chain-assessment.md) |
| [Bellingcat Toolkit](https://github.com/bellingcat/toolkit) and [MVT](https://github.com/mvt-project/mvt) | [OSINT source verification](./OSINT/bellingcat-source-verification.md) and [consensual mobile forensic triage](./Mobile/mvt-forensic-triage.md). Review source-specific licenses and data practices. |
| [YARA-X](https://github.com/VirusTotal/yara-x) (BSD-3-Clause), [Promptfoo](https://github.com/promptfoo/promptfoo) (MIT), and [rtl_433](https://github.com/merbanan/rtl_433) (GPL-2.0) | [Malware rule lab](./ReverseEngineering/yara-x-rule-lab.md), [LLM/agent evaluations](./AI/llm-security-evaluation-promptfoo.md), and [receive-only IoT telemetry](./SDR/rtl433-passive-telemetry-lab.md) |

**Verification boundary:** References, methodology and internal paths were
reviewed; upstream code execution, customer scans, Microsoft tenant access,
radio capture and automated deployment were not undertaken. Confirm source
release, file license and legal scope before operational reuse.

</details>

<details>
<summary><strong>🛠️ Key Tools & Frameworks</strong></summary>

### Exploitation & Post-exploitation

| Resource | Notes |
|---|---|
| [Metasploit Framework](https://www.rapid7.com/) | Rapid7 |
| [Impacket](https://github.com/fortra/impacket) | Fortra |
| [BloodHound](https://github.com/SpecterOps/BloodHound) | SpecterOps |
| [CrackMapExec](https://github.com/byt3bl33d3r/CrackMapExec) | *(archived)* |
| [NetExec](https://github.com/Pennyw0rth/NetExec) | Network assessment and administration tool for authorized internal security testing |
| [Empire](https://github.com/BC-SECURITY/Empire) | BC Security |
| [PowerSploit](https://github.com/PowerShellMafia/PowerSploit) | *(archived)* |
| [Nishang](https://github.com/samratashok/nishang) | PowerShell scripts for authorized penetration testing and red-team labs |
| [PEASS-ng](https://github.com/peass-ng/PEASS-ng) | Carlos Polop |
| [Responder](https://github.com/lgandx/Responder) | Laurent Gaffié |

### OSINT

| Resource | Notes |
|---|---|
| [theHarvester](https://github.com/laramies/theHarvester) | Collects public email addresses, names and subdomains |
| [Sherlock](https://github.com/sherlock-project/sherlock) | Finds social-network profiles associated with a username |
| [Maltego](https://www.maltego.com/) | Visual link analysis and OSINT investigation platform |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | Automates OSINT collection and attack-surface mapping |
| [Recon-ng](https://github.com/lanmaster53/recon-ng) | Modular framework for collecting and organizing open-source intelligence |
| [Amass](https://github.com/owasp-amass/amass) | OWASP project for asset discovery and attack-surface mapping |
| [Maigret](https://github.com/soxoj/maigret) | Builds username-based profiles across public websites |
| [Holehe](https://github.com/megadose/holehe) | Checks whether an email address is associated with supported online services |
| [H8mail](https://github.com/khast3x/h8mail) | Email OSINT and breach-data research; supports local data and external services |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | Phone-number OSINT and public-source information gathering |
| [Photon](https://github.com/s0md3v/Photon) | Web crawler for OSINT data collection |
| [Michael Bazzell / IntelTechniques](https://inteltechniques.com/) | OSINT and privacy books, training and investigation resources |
| [Trace Labs projects](https://github.com/tracelabs) | Nonprofit coordinating crowdsourced OSINT searches for missing people |

### Network & Web Security

| Resource | Notes |
|---|---|
| [Nmap](https://nmap.org/) | Network discovery, port scanning and service identification |
| [Wireshark](https://www.wireshark.org/) | Packet capture and network-protocol analysis |
| [Burp Suite](https://portswigger.net/burp) | PortSwigger web application security testing platform |
| [ZAP](https://www.zaproxy.org/) | Zed Attack Proxy (formerly OWASP ZAP; left OWASP in 2023, now "ZAP by Checkmarx"); web application scanning and testing |
| [Nikto](https://github.com/sullo/nikto) | Web server scanner for known issues and configuration weaknesses |
| [SQLmap](https://sqlmap.org/) | Automated SQL injection detection and database security testing |
| [Gobuster](https://github.com/OJ/gobuster) | Enumerates web paths, DNS names and virtual hosts |
| [ffuf](https://github.com/ffuf/ffuf) | Web fuzzing for discovering paths, parameters and other application inputs |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | ProjectDiscovery template-based vulnerability scanner |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | ProjectDiscovery passive subdomain discovery tool |
| [httpx](https://github.com/projectdiscovery/httpx) | ProjectDiscovery |
| [AutoRecon](https://github.com/AutoRecon/AutoRecon) | Tib3rius |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Reference collection of web security payloads and testing techniques |
| [SecLists](https://github.com/danielmiessler/SecLists) | Wordlists and test data for security assessments |
| [ExploitDB](https://www.exploit-db.com/) | Public archive of exploit references, proof-of-concept code and security papers |

### Password & Credentials

| Resource | Notes |
|---|---|
| [Hashcat](https://hashcat.net/hashcat/) | CPU/GPU password recovery and offline hash auditing |
| [John the Ripper](https://www.openwall.com/john/) | Openwall password recovery and offline password-strength auditing |
| [Hydra](https://github.com/vanhauser-thc/thc-hydra) | THC tool for authorized network login and password auditing |
| [Mimikatz](https://github.com/gentilkiwi/mimikatz) | Benjamin Delpy |

### Wireless & RF

| Resource | Notes |
|---|---|
| [Aircrack-ng](https://www.aircrack-ng.org/) | Wi-Fi capture, analysis and security auditing suite |
| [Kismet](https://www.kismetwireless.net/) | Wireless discovery, packet collection and intrusion detection |
| [Wifite2](https://github.com/derv82/wifite2) | Automates wireless network security auditing (Kali packages the [kimocoder fork](https://github.com/kimocoder/wifite2)) |
| [Bettercap](https://www.bettercap.org/) | Simone Margaritelli |
| [ChipWhisperer](https://github.com/newaetech/chipwhisperer) | NewAE Technology |
| [OpenOCD](https://openocd.org/) | On-chip debugging, programming and boundary-scan support |
| [Bus Pirate](https://docs.buspirate.com/) | Hardware interface tool for interacting with embedded serial buses |

### Forensics & Reverse Engineering

| Resource | Notes |
|---|---|
| [Volatility](https://volatilityfoundation.org/) | Memory-forensics framework for investigating RAM captures |
| [Autopsy](https://www.autopsy.com/) | Digital-forensics platform for examining disks and file-system evidence |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/) | NSA |
| [radare2](https://rada.re/) | pancake |
| [IDA Pro](https://hex-rays.com/ida-pro) | Hex-Rays |
| [Binwalk](https://github.com/ReFirmLabs/binwalk) | Firmware inspection and embedded-file extraction |
| [YARA](https://github.com/VirusTotal/yara) | Pattern-based rules for identifying and classifying files and malware |
| [vx-underground](https://vx-underground.org) | Malware research archive with source code, samples and papers |
| [MalwareBazaar](https://bazaar.abuse.ch/) | malware sample and research libraries |
| [Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/) | Mark Russinovich |

### Monitoring & Defense

| Resource | Notes |
|---|---|
| [Snort](https://www.snort.org/) | Rule-based network intrusion detection and prevention |
| [Suricata](https://suricata.io/) | Network intrusion detection, prevention and security monitoring |
| [Zeek](https://zeek.org/) | Network traffic analysis with structured logs for security investigations |
| [OSSEC](https://www.ossec.net/) | Host intrusion detection, log analysis and file-integrity monitoring |
| [Elastic Stack](https://www.elastic.co/) | Search, ingestion and visualization tools for logs and security analytics |
| [Splunk](https://www.splunk.com/) | Machine-data search, log analysis and security monitoring platform |
| [Graylog](https://graylog.org/) | Centralized log collection, search and security analytics |
| [Wazuh](https://wazuh.com/) | Open-source SIEM and XDR platform for endpoint and security monitoring |
| [Security Onion](https://securityonionsolutions.com/) | Integrated platform for network security monitoring and threat hunting |
| [nzyme](https://nzyme.org/) | Network defense platform for traffic visibility and threat detection |

### Honeypots & Deception

| Resource | Notes |
|---|---|
| [OpenCanary](https://github.com/thinkst/opencanary) | Thinkst |
| [Cowrie](https://github.com/cowrie/cowrie) | Michel Oosterhof |
| [Dionaea](https://github.com/DinoTools/dionaea) | DinoTools |
| [T-Pot](https://github.com/telekom-security/tpotce) | Deutsche Telekom Security |

</details>

<details>
<summary><strong>📚 Book Authors & Publishers</strong></summary>

**No Starch Press** *(primary reference publisher)*

- David Kennedy et al. - *Metasploit: The Penetration Tester's Guide*
- Georgia Weidman - *Penetration Testing: A Hands-On Introduction*
- OccupyTheWeb - *Linux Basics for Hackers*
- Justin Seitz - *Black Hat Python*
- Al Sweigart - *Automate the Boring Stuff with Python*

**Other key works:** Nick Aleks & Dolev Farhi (*Black Hat Bash*) · Travis Goodspeed (*Microcontroller Exploits*) · Seth Enoka (*Cybersecurity for Small Networks*) · Peter Kim (*The Hacker Playbook 3*) · Ben Clark (*RTFM / BTFM*) · Christopher Hadnagy (*Social Engineering*) · Kevin Mitnick (*The Art of Invisibility*)

> See the [full 78-entry bibliography](#complete-bibliography) below.

</details>

<details>
<summary><strong>🐧 Security Linux Distributions</strong></summary>

| Distribution | Reference |
|---|---|
| BackBox | [Official Site](https://www.backbox.org/) |
| BlackArch | [Official Site](https://blackarch.org/) |
| Kali Linux | [Official Site](https://www.kali.org/) |
| Parrot Security OS | [Official Site](https://www.parrotsec.org/) |
| Tails | [Official Site](https://tails.net/) |
| Whonix | [Official Site](https://www.whonix.org/) |

</details>

<details>
<summary><strong>🌐 Knowledge Frameworks & Communities</strong></summary>

| Resource | Type / Notes |
|---|---|
| [CISA](https://www.cisa.gov/) | Cybersecurity advisories and guidance |
| [CVE](https://www.cve.org/) | Vulnerability identifier program |
| [Hack The Box](https://www.hackthebox.com/) | Practical security training |
| [MITRE ATT&CK](https://attack.mitre.org/) | Adversary tactics and techniques |
| [NIST NVD](https://nvd.nist.gov/) | Vulnerability records |
| [OverTheWire](https://overthewire.org/) | Interactive security exercises |
| [OWASP](https://owasp.org/) | Application security |
| [PentesterLab](https://pentesterlab.com/) | Web security training |
| [SANS](https://www.sans.org/) | Security training and research |
| [TryHackMe](https://tryhackme.com/) | Guided security labs |
| [TryHackMe FREE Roadmap](https://github.com/uttambodara/TryHackMeRoadmap) | Community-curated learning roadmap, by [Uttambodara](https://github.com/uttambodara); availability and room counts may change |
| [VulnHub](https://www.vulnhub.com/) | Practice machines |

</details>

<details>
<summary><strong>🔐 Privacy & Anonymity Tools</strong></summary>

| Resource | Type |
|---|---|
| [IVPN](https://www.ivpn.net/) | VPN service |
| [Mullvad VPN](https://mullvad.net/) | VPN service |
| [Proton Mail](https://proton.me/mail) | Email service |
| [ProtonVPN](https://protonvpn.com/) | VPN service |
| [Signal](https://signal.org/) | Encrypted messaging |
| [Tor Project](https://www.torproject.org/) | Anonymity network |
| [VeraCrypt](https://veracrypt.io/) | Encrypted storage |

</details>

<details>
<summary><strong>🎓 Certification Bodies</strong></summary>

| Organization | Training / Certification Examples |
|---|---|
| [CompTIA](https://www.comptia.org/) | Security+, PenTest+, CySA+ |
| [EC-Council](https://www.eccouncil.org/) | CEH, CHFI |
| [GIAC](https://www.giac.org/) | GPEN, GWAPT, GCIH |
| [ISC2](https://www.isc2.org/) | CISSP |
| [OffSec](https://www.offsec.com/) | Security training and certifications |

</details>

<details>
<summary><strong>👥 Notable Security Researchers</strong></summary>

Kevin Mitnick (1963–2023) · Bruce Schneier · Dan Kaminsky (1979–2021) · HD Moore · Tavis Ormandy · Marcus Hutchins · Brian Krebs · Troy Hunt · Katie Moussouris · Parisa Tabriz · The Grugq · and countless others

---

<a id="complete-bibliography"></a>

</details>

---

## 📚 Complete Bibliography

<details>
<summary><strong>I. Foundational & General Hacking</strong></summary>

1. **Hacking: The Art of Exploitation (2nd Ed.)** - Jon Erickson · No Starch Press · 2008 · ISBN 978-1593271442
2. **The Basics of Hacking and Penetration Testing (2nd Ed.)** - Patrick Engebretson · Syngress · 2013 · ISBN 978-0124116443
3. **Gray Hat Hacking: The Ethical Hacker's Handbook (5th Ed.)** - Allen Harper et al. · McGraw-Hill · 2018 · ISBN 978-1260108415
4. **The Hacker's Underground Handbook** - David Melnichuk · Self-published · 2008
5. **Hacking: Computer Hacking Beginners Guide** - Alan T. Norman · Self-published
6. **The Code Book** - Simon Singh · Anchor Books · 1999 · ISBN 978-0385495325
7. **Steal This Computer Book 4.0** - Wallace Wang · No Starch Press · 2006 · ISBN 978-1593271053
8. **Cybersecurity - Attack and Defense Strategies** - Yuri Diogenes, Erdal Ozkaya · Packt · 2018 · ISBN 978-1788475297
9. **The NICE Cyber Security Framework** - Izzat Alsmadi · Springer · 2019 · ISBN 978-3030023591
10. **Ethical Hacking MindMap** - Educational material
11. **Introduction to Ethical Hacking** - Chinni Diwakar · Educational material

</details>

<details>
<summary><strong>II. Penetration Testing & Operations</strong></summary>

12. **Penetration Testing: A Hands-On Introduction to Hacking** - Georgia Weidman · No Starch Press · 2014 · ISBN 978-1593275648
13. **The Hacker Playbook 3: Red Team Edition** - Peter Kim · Secure Planet · 2018 · ISBN 978-1980901754
14. **Advanced Penetration Testing** - Wil Allsopp · Wiley · 2017 · ISBN 978-1119367680
15. **Google Hacking for Penetration Testers, Vol. 2** - Johnny Long et al. · Syngress · 2007 · ISBN 978-1597491761
16. **Real-World Bug Hunting** - Peter Yaworski · No Starch Press · 2019 · ISBN 978-1593278618
17. **Quick Start Guide to Penetration Testing** - Sagar Rahalkar · Apress · 2019 · ISBN 978-1484242698
18. **Offensive Security OSCP Exam with AD Preparation** - Michael Mancao · Educational material · 2022
19. **OSCP Like Vulns Machines** - Joas Antonio · Educational material
20. **Pentest in Office365 and Security** - Joas Antonio · Educational material
21. **Exploiting Misconfigurations (CSP Bypass)** - Jamy Casteel · GIAC/SANS Gold Paper · 2021

</details>

<details>
<summary><strong>III. Defense & Team Strategies</strong></summary>

22. **RTFM: Red Team Field Manual** - Ben Clark · CreateSpace · 2014 · ISBN 978-1494295509
23. **Blue Team Field Manual (BTFM)** - Alan J. White, Ben Clark · CreateSpace · 2017 · ISBN 978-1541216044
24. **Purple Team Field Manual (PTFM)** - Tim Bryant · Self-published · 2020
25. **Jump-start Your SOC Analyst Career** - Tyler Wall, Jarrett Rodrick · Apress · 2021 · ISBN 978-1484269039

</details>

<details>
<summary><strong>IV. Operating Systems, Tools & Frameworks</strong></summary>

26. **Kali Linux Revealed** - Raphaël Hertzog, Jim O'Gorman, Mati Aharoni · Offsec Press · 2017 · ISBN 978-0997615609
27. **Mastering Kali Linux for Advanced Penetration Testing** - Robert W. Beggs · Packt · 2014 · ISBN 978-1782163121
28. **Linux Basics for Hackers** - OccupyTheWeb · No Starch Press · 2019 · ISBN 978-1593278557
29. **Metasploit: The Penetration Tester's Guide (2nd Ed.)** - David Kennedy et al. · No Starch Press · 2024 · ISBN 978-1718502987
30. **Metasploit Penetration Testing Cookbook** - Abhinav Singh · Packt · 2012 · ISBN 978-1849517409
31. **Nmap 6: Network Exploration and Security Auditing Cookbook** - Paulino Calderón Pale · Packt · 2012 · ISBN 978-1849517447
32. **Reconnaissance: Nmap and NSE Practical Guide** - INVETECK GLOBAL · Educational material
33. **Hacking Android** - Kotipalli, Imran · Packt · 2016 · ISBN 978-1785883149
34. **Developing Burp Suite Extensions** - Luca Carettoni · DOYENSEC · Conference presentation
35. **Linux for Beginners** - Noah Herrmann · Self-published · 2021
36. **How Linux Works (3rd Ed.)** - Brian Ward · No Starch Press · 2021 · ISBN 978-1718500402
37. **Linux Command Line and Shell Scripting Bible (3rd Ed.)** - Blum, Bresnahan · Wiley · 2015 · ISBN 978-1118983843
38. **Shell Scripting: Expert Recipes** - Steve Parker · Wrox
39. **Ultimate Linux Projects** - Future PLC (Linux Format) · 2022

</details>

<details>
<summary><strong>V. Web & Network Security</strong></summary>

40. **The Web Application Hacker's Handbook (2nd Ed.)** - Stuttard, Pinto · Wiley · 2011 · ISBN 978-1118026472
41. **Web Application Security for Dummies** - Mike Shema · Wiley · 2011 · ISBN 978-1119994879
42. **Network Security Assessment (3rd Ed.)** - Chris McNab · O'Reilly · 2016 · ISBN 978-1491910955
43. **The Shellcoder's Handbook (2nd Ed.)** - Anley, Heasman, Lindner, Richarte · Wiley · 2007 · ISBN 978-0470080238
44. **Web Scraping with Python (2nd Ed.)** - Ryan Mitchell · O'Reilly
45. **SAST Scanners Cheat Sheet** - WeHackPurple / @SheHacksPurple · Educational material
46. **Session Hijacking** - Educational material
47. **SQL Injection - Comprehensive Guide** - Educational material
48. **Learn SQL Using Squid Game** - @codechips (Cody) · Educational material

</details>

<details>
<summary><strong>VI. Wireless & Mobile Hacking</strong></summary>

49. **WiFi Hacking for Beginners** - James Wells · Self-published
50. **Kali Linux Wireless Pentesting and Security for Beginners** - Hardeep Singh · 2017
51. **WiFi: Hack Proof Your Wireless Network** - Barnes, Bautts, Lloyd et al. · Syngress
52. **Hacking HLR, HSS and MME Core Network Elements** - Philippe Langlois · Black Hat USA 2014
53. **Hacking LTE Public Warning Systems** - Weiguang Li · HAXPO Conference

</details>

<details>
<summary><strong>VII. Reverse Engineering & Exploit Development</strong></summary>

54. **Practical Reverse Engineering** - Dang, Gazet, Bachaalany · Wiley · 2014 · ISBN 978-1118787311
55. **Mastering Reverse Engineering** - Reginald Wong · Packt · 2018 · ISBN 978-1788838849
56. **Reverse Engineering for Beginners** - Dennis Yurichev · Creative Commons · 2016
57. **Reverse Engineering for Beginners (Lite)** - Dennis Yurichev · Creative Commons

</details>

<details>
<summary><strong>VIII. Programming & Data Science For Security</strong></summary>

58. **Black Hat Python** - Justin Seitz · No Starch Press · 2014 · ISBN 978-1593275907
59. **Violent Python** - TJ O'Connor · Syngress · 2012 · ISBN 978-1597499576
60. **Understanding Network Hacks: Attack and Defense with Python** - Bastian Ballmann · Springer · 2015 · ISBN 978-3662444368
61. **Hacking with Python: The Ultimate Beginner's Guide** - Steve Tale · Self-published · 2017
62. **Perl Programming for Beginners** - Nathan Metzler · Lightbulb Publishing
63. **Malware Data Science** - Joshua Saxe, Hillary Sanders · No Starch Press · 2018 · ISBN 978-1593278595
64. **Machine Learning Mastery with Python** - Jason Brownlee · Machine Learning Mastery · 2016
65. **Deep Learning with Python** - Jason Brownlee · Machine Learning Mastery · 2016
66. **Long Short-Term Memory Networks with Python** - Jason Brownlee · Machine Learning Mastery · 2017
67. **Machine Learning with Python for Everyone** - Mark E. Fenner · Addison-Wesley

</details>

<details>
<summary><strong>IX. Social Engineering & Forensics</strong></summary>

68. **Social Engineering: The Science of Human Hacking** - Christopher Hadnagy · Wiley · 2018 · ISBN 978-1119433385
69. **The Art of Invisibility** - Kevin Mitnick · Little, Brown & Company · 2017 · ISBN 978-0316380492
70. **Digital Forensics Explained (2nd Ed.)** - Greg Gogolin · CRC Press · 2021 · ISBN 978-0367502812
71. **How to Hide Data in Audio Files (Steganography)** - Ismael Nelson S. · Educational material

</details>

<details>
<summary><strong>X. Dark Web & Lab Guides</strong></summary>

72. **Dark Web: Exploring and Data Mining the Dark Side of the Web** - Hsinchun Chen · Springer · 2012 · ISBN 978-1461415565
73. **Inside the Dark Web** - Arun Adhikari · DARKNET
74. **Footprinting and Reconnaissance LAB** - Chinni Diwakar · Educational material
75. **Sniffers LAB - Network Traffic Analysis & MITM** - Chinni Diwakar · Educational material
76. **DOS LAB - Denial of Service Attack Techniques** - Chinni Diwakar · Educational material
77. **Metasploit Framework Guide** - Chinni Diwakar · Educational material
78. **System Hacking LAB** - Chinni Diwakar · Educational material

</details>

---

## ⚖️ Legal Disclaimer

| ❌ NEVER | ✅ ALWAYS |
|---|---|
| Test without written authorization | Obtain written permission before any test |
| Use tools on systems you don't own | Act within the scope of your engagement |
| Share exploit code irresponsibly | Follow responsible disclosure practices |
| Violate local, state, or federal law | Comply with all applicable laws and regulations |

**Unauthorized activity may violate criminal or civil law, contract, or policy depending on the conduct, authorization, and jurisdiction. Use this material only within approved scope and follow the laws and rules that apply to the specific activity.**

### Authorized Use Cases

- Professional penetration testing with signed client authorization
- Security research in isolated lab environments you own
- CTF (Capture the Flag) competitions
- Homelab and educational practice on your own systems
- Defensive security tooling and monitoring

See [LEGAL.md](./LEGAL.md) for general legal and responsible-use considerations.

---

## 📜 License

Original written content (guides, playbooks, checklists, templates and original diagrams) is licensed under [CC BY 4.0](./LICENSE): you may share and adapt it, including commercially, if you credit Jon-Eric Pienkowski / Pacific Northwest Computers and link back. Original code is licensed under the [MIT License](./LICENSE-CODE).

Third-party material is **not** covered and keeps its owners' terms. That includes the bundled PDFs, the archived `Scripts/GO` collection, code adapted from *Violent Python*, and the PNWC name, logos and photo. The AI-generated raster images in `assets/` carry no copyright claim and are free to reuse. [NOTICE.md](./NOTICE.md) lists every exclusion and shows how to give credit.

---

## 📬 Contributing & Contact

This is a personal operational knowledge base, but the security community thrives on shared knowledge.

- **PNWC Website:** [pnwcomputers.com](https://pnwcomputers.com)
- **Email:** pnwcomputers@pm.me
- **GitHub:** [github.com/Pnwcomputers](https://github.com/Pnwcomputers)

<p align="center">
  <a href="https://www.jonpienkowski.com">
    <img src="./assets/jon-pienkowski.webp" alt="Jon Pienkowski · Pacific Northwest Computers · Mindwedgie" width="360"/>
  </a><br/>
  <a href="https://www.jonpienkowski.com">www.jonpienkowski.com</a>
</p>

Want to help the community?
- Contribute to the open-source tools referenced here
- Write and publish your own security research
- Mentor newcomers entering the field
- Practice responsible disclosure on vulnerabilities you find
- Purchase the original books to support the authors

---

<p align="center">
  <strong>Use it wisely. Use it ethically. Use it legally.</strong><br/>
  <em>Learn → Practice → Contribute back to the community. 🚀</em>
</p>

---

<a id="-related-files"></a>
## 📎 See Also

| Guide | Description |
|---|---|
| [CHANGELOG.md](./CHANGELOG.md) | Repository change history |
| [Complete Documentation Index](./DOCUMENTATION_INDEX.md) | Grouped, linked catalog of every Markdown document in this repository |
| [Data Engineering](./Data-Engineering/README.md) | Data infrastructure and learning roadmap |
| [Diagram and Image Asset Index](./assets/README.md) | Catalog of topic diagrams, owner-provided images, and visual references across security and technology sections |
| [ENHANCED_MASTER_GUIDE.md](./ENHANCED_MASTER_GUIDE.md) | Enhanced deep-dive guide |
| [LEGAL.md](./LEGAL.md) | Legal and responsible-use notice |
| [Press Freedom and Source Protection](./OPSEC/press-freedom/README.md) | Journalist device, source confidentiality and retention / duress planning |
| [Secure Data Pipelines](./Data-Engineering/data_pipelines.md) | TLS, SSH, Git, parsing, enrichment, Kafka, and Ansible |
| [SPECIALIZED_TOPICS_GUIDE.md](./SPECIALIZED_TOPICS_GUIDE.md) | Third guide in the series |
| [START_HERE.md](./START_HERE.md) | Quick navigation guide to all sections |
| [Visual Coverage Review](./Repo-Reports/audits/VISUAL-AUDIT-2026-11-02.md) | Repository-wide image inventory, integration results, verification limits and future needs |

*Main index reorganized December 7, 2026 (structure, navigation and the fact corrections listed in PR #851) · Maintained by [PNW Computers](https://pnwcomputers.com) · Vancouver, WA*
