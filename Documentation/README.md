# 📚 Technical Documentation

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Comprehensive technical documentation, guides, and reference materials for cybersecurity operations**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Documentation](https://img.shields.io/badge/Documentation-Cybersecurity%20Base-blue?style=for-the-badge)
![Knowledge Base](https://img.shields.io/badge/Category-Knowledge%20Base-green?style=for-the-badge)
![Cybersecurity Ops](https://img.shields.io/badge/Use-Security%20Operations-orange?style=for-the-badge)

</div>

---

## 🎯 Purpose

Index and navigation hub for all documentation in the `Documentation/` directory - covering wireless security tools, privacy/anonymity, programming references, system administration, and hardware platform guides.

**Historical toolkit review:** [Cypherpunk security-pentesting-toolkit](cypherpunk-pentesting-toolkit-review.md) covers what an older tool collection still teaches and which entries are dated.

**Curated third-party GitHub resources:** [Awesome-Hacking + h4cker + Awesome-Hacking-Resources](awesome-hacking-collections-integration.md) with topic routing, license notes and safe adoption decisions.

## ⚙️ Function

Catalogs a growing documentation library by category, explains the writing and verification conventions, provides usage guidance for security professionals, IT administrators and students, and routes readers to related sections such as Homelab, OSINT, AI and Incident Response. Use the repository inventory for current counts.

## 🏆 Goal

Enable readers to quickly find the right documentation file for their current task - whether that's a wireless engagement, OSINT operation, lab setup, or scripting reference - without browsing the entire directory.

## 📋 When To Use

- Starting point for any Documentation/ section: find the right file for your current task
- Onboarding new team members to the repo structure
- Checking what documentation exists before writing a new guide (avoid duplication)

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Expanded Device & Firmware Coverage](#-expanded-device--firmware-coverage)
- [Detection Validation & Research](#-detection-validation--research)
- [Dedicated Firmware Labs](#-dedicated-firmware-labs)
- [Firmware Catalog & Installers](#-firmware-catalog--installers)
- [Overview](#-overview)
- [Current Documentation](#-current-documentation)
- [Documentation Categories](#️-documentation-categories)
- [How To Use This Documentation](#-how-to-use-this-documentation)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Repository Statistics](#-repository-statistics)
- [Architecture & Future Coverage](#️-architecture--future-coverage)
- [See Also](#-see-also)

## 🚀 Start Here

| Resource | Best for |
|---|---|
| [Find every reference](../DOCUMENTATION_INDEX.md) | Complete documentation catalog |
| [Networking & Network Engineering](../Networking/README.md) | Subject-first navigation across networking, architecture, security, monitoring, troubleshooting and labs |
| [Network device CLI reference](./Network-CLI/README.md) | OpenWrt, MikroTik, Cisco, UniFi, EdgeOS, pfSense, OPNsense and Junos commands and cheat sheets, plus Arista EOS, Dell OS10, Cisco Business, SONiC, TP-Link Omada, PAN-OS, Check Point Gaia, SonicOS, Open vSwitch, Proxmox VE, FRRouting and OpenBSD |
| [Network troubleshooting playbooks](./Network-CLI/troubleshooting/README.md) · [Protocol library](./Network-CLI/protocols/README.md) | Step-by-step multivendor fault diagnosis; packet diagrams and Wireshark display filters |
| [netkit toolkit](./Network-CLI/toolkit/README.md) · [Practice labs](./Network-CLI/labs/README.md) · [Printable sheets](./Network-CLI/printables/README.md) | Offline review of saved device output, isolated text-defined labs and US Letter reference sheets |
| [CLI field commands](./devhints-cli-field-reference.md) | Command-line and operations reference |
| [Portable device guides](./portable-device-checkouts.md) | Hardware selection and checkouts |
| [Check lab evidence](./LAB-VERIFICATION-MATRIX.md) | Scope and verification limitations |

<a id="expanded-device--firmware-coverage"></a>
## 📟 Expanded Device & Firmware Coverage

| Resource | Description / Boundary |
|---|---|
| [CardputerZero Field Guide & Recommended Apps](../Cyberdeck/docs/CARDPUTERZERO.md) | Linux image, Zero-native Store apps, approved IT/bench workflows and hardware qualification. |
| [ChimeraBLE](./chimerable.md) | BLE active-scan setup and owned-device metadata inspection. |
| [FancyGotchi / Pwnagotchi](./fancygotchi-pwnagotchi.md) | Theme versus image versus independent ESP32 CYD firmware. |

<a id="detection-validation--research"></a>
## 🔬 Detection Validation & Research

| Guide | Focus |
|---|---|
| [Offline Canary Detection Evidence Validator](CANARY-DETECTION-VALIDATOR.md) | Synthetic positive/negative controls, strict evidence classification, latency and alert outcomes |
| [Hardware Case Studies](../CaseStudies/README.md) | Source-backed incident/research reviews and hardware cross-links |

<a id="dedicated-firmware-labs"></a>
## 🧪 Dedicated Firmware Labs

| Resource | Role & Compatibility Boundary |
|---|---|
| [GhostESP Revival](./ghostesp-revival.md) | Board-specific install and owned Wi-Fi/BLE observation/capture validation. |
| [NEMO](./nemo-firmware.md) | M5Stack setup, benign discovery and USB/SD interpretation limits. |
| [Evil-M5 Field Labs](./evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs) | Board-specific flasher, SD setup, safe Wi-Fi/BLE/HID and eight deployment labs. |
| [LAB5 C5 Monster / JanOS](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) | Independent ESP32-C5 firmware, Cardputer/Tab5/Flipper app roles, eight assessment labs. |
| [BLE Capture / Sniffle](./ble-capture-sniffle.md) | Scanner selection, TI firmware/client matching and advertisement-only PCAP validation. |

<a id="firmware-catalog--installers"></a>
## 💾 Firmware Catalog & Installers

| Resource | Description |
|---|---|
| [ESP32 & Related Firmware Catalog](./esp32-security-firmware-catalog.md) | Primary upstream projects, supported targets, use-cases & dated activity notes |
| [Firmware Web Flashers](./firmware-web-flashers.md) | Dedicated installers plus a separate multi-device/multi-firmware reference |
| [Device & Hardware Firmware List](./device-firmware-list.md) | Start with named hardware, then select verified firmware and installer routes |
| [ESP Terminator Guide](./esp-terminator.md) | Multi-device/multi-firmware catalog use and recovery checks |
| [Firmware Verification Record](./firmware-catalog-verification.json) | Source metadata, reviewed documents and link-check limitations |

## 🧭 Overview

This directory contains comprehensive technical documentation, operational procedures, and reference materials for cybersecurity professionals, IT administrators, security researchers, and students. The documentation focuses on practical implementation and real-world application of security concepts.

### What You'll Find Here:
* 📖 **Technical implementation guides**
* 🔧 **Tool configuration documentation**
* 📝 **Command reference sheets**
* 🎓 **Training materials and cheat sheets**
* 🔐 **Security best practices**
* 💡 **Setup and configuration guides**
* 🌐 **Network security documentation**

## 📂 Current Documentation

### Dedicated Wireless, Bluetooth & Credential Tool Guides

| Resource | Description | Type |
|---|---|---|
| [Wireless Tool Ecosystem](./wireless-toolkit-reference.md) | Directory of Wi-Fi/Bluetooth tools and active/passive boundaries | Index |
| [Wi-Fi Adapter Selection](./wifi-adapter-selection-guide.md) | Chipsets, drivers, bands, monitor mode, injection & Linux/Kali compatibility | Hardware guide |
| [Bluetooth, BLE & RF Hardware](./bluetooth-radio-adapter-guide.md) | Ubertooth, Nordic, TI, Silicon Labs, YARD Stick One, ATtiny & platform matrix | Hardware guide |
| [Fern WiFi Cracker](./fern-wifi-cracker-guide.md) | GUI auditing, dependencies, historical capabilities & defensive labs | Tool guide |
| [Wifite2 & Wifite3](./wifite-guide.md) | Toolchain comparison, adapter support, scoped automation & safeguards | Tool guide |
| [Pixiewps](./pixiewps-guide.md) | WPS weak-entropy analysis, applicability & remediation | Tool guide |
| [Spooftooph](./spooftooph-guide.md) | Bluetooth identifier manipulation threat model, controls & compatibility | Tool guide |
| [BlueMaho](./bluemaho-guide.md) | Legacy Bluetooth suite, source review & modern equivalents | Historical guide |
| [Hashcat](./hashcat-guide.md) | General offline password auditing with synthetic hashes | Tool guide |
| [Wordlists & Candidates](./wordlists-password-auditing.md) | SecLists, Crunch, CeWL, CUPP, John & secure handling | Reference |
| [Rainbow Tables](./rainbow-tables-guide.md) | Precomputed chains, salted KDFs & defensive design | Reference |

### Expanded Bluetooth, SBC & Wired Monitoring Guides

| Guide | Focus | Type |
|---|---|---|
| [Passive Bluetooth Scanning & Sniffing](./bluetooth-passive-scanning-sniffing.md) | Passive/active BLE, `bluetoothctl`, `btmon`, raw sniffers, privacy and address rotation | Protocol guide |
| [SBC, Firmware & Radio Add-Ons](./sbc-radio-addon-compatibility.md) | Raspberry Pi, uConsole, ESP32/Flipper, USB Wi-Fi/BLE, CC1101, PN532, nRF24, GPS & Pi HATs | Compatibility matrix |
| [LAN TAPs & Network Visibility](./network-taps-and-packet-visibility.md) | Great Scott Throwing Star, copper/fiber TAP, 1G+ active, SPAN, breakout and IDS | Network guide |
| [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) | Ethernet and fiber/SFP, AV, RF connectors, channel length and loss | Physical-layer guide |

### Defensive Wireless, DNS, MITM & Segmentation Playbooks

| Guide | Why It Matters | Type |
|---|---|---|
| [Counter-Surveillance & Rogue Wireless Devices](./counter-surveillance-wireless-threats.md) | Detection and controls for Pwnagotchi, FancyGotchi, Bjorn, Piglet, Evil-M5, Flipper/Bruce | Defensive playbook |
| [MITM Detection & Prevention](./mitm-detection-prevention.md) | ARP, DHCP, IPv6 RA, rogue AP, TLS and proxy; Wireshark validation | Defensive playbook |
| [DNS Hijacking & Secure DNS](./dns-hijacking-secure-dns.md) | DNSSEC, DoH, DoT, DoQ, ODoH, protective DNS, incident response | Architecture guide |
| [Localhost, 127.0.0.1 & 0.0.0.0](./localhost-127-0-0-1-vs-0-0-0-0.md) | Loopback vs. the unspecified address, bind-address exposure, 0.0.0.0 Day, dual-stack and sinkhole behavior | Network guide |
| [Network Segmentation, DMZ, ACLs & VLANs](./network-segmentation-dmz-acl-vlan.md) | 802.1Q tagging, guest/IoT isolation, NAC, SPAN/RSPAN/ERSPAN, policy matrix | Network guide |
| [Redundant Network Architecture, WAN Failover & 5G](./redundant-network-architecture.md) | From single-gateway cellular backup to firewall HA, MC-LAG, campus topologies and multivendor deployment | Network guide |
| [Network Architecture & Configuration Handbook](./Network-Architecture/README.md) | Sixteen illustrated design profiles, IP/VLAN/policy examples, sizing and acceptance tests | Network guide |
| [Physical Infrastructure, Industry Networks & Templates](./Network-Architecture/physical-infrastructure.md) | [Industry designs](./Network-Architecture/specialized-industries.md) · [Downloadable worksheets](./Network-Architecture/deployment-templates.md) | Network guide |
| [Wireshark Defensive Investigations](./wireshark-defensive-investigations.md) | Deauth, MITM, DNS, VLAN, BLE & TAP case workflows and evidence handling | Capture playbook |

**Existing comprehensive pages retained:** [Pwnagotchi](./pwnagotchi_cheatsheet.md), [FancyGotchi](./fancygotchi-pwnagotchi.md), [Bjorn](./bjorn_pi.md), [Evil-M5](./evil_m5.md), [Piglet Wardriver](../Wardriving/piglet.md), [Aircrack-ng](./Aircrack-ng_Commands.md), [Wireshark](./wireshark.md) and [802.11 Deauth](./wifi-deauthentication-detection.md).

### Device Discovery, Inventory & Sensor Correlation

| Guide | Purpose | Type |
|---|---|---|
| [NetAlertX](./netalertx-device-discovery-monitoring.md) | Device arrivals/departures, authorized scans, VLAN limits, Docker, protected alerts | Device inventory |
| [Device Discovery Platform Comparison](./network-device-discovery-comparison.md) | NetAlertX, LibreNMS, Zabbix, NetBox, ntopng, arpwatch, WatchYourLAN and other tools | Comparison |
| [Unified Wazuh/Snort/nzyme/Kismet/NetAlertX](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) | Multi-source observability, Wazuh pipeline, Wireshark evidence & blind spots | Operations architecture |
| [Wazuh Manager & Agents](../IncidentResponse/SIEM/wazuh.md) | SIEM, FIM, event rules and version-specific deployment | SIEM guide |
| [Snort 3](../IncidentResponse/IDS%26IPS/snort.md) | Packet signatures, rule validation and rated TAP/SPAN sensor paths | IDS/IPS guide |
| [nzyme](../IncidentResponse/IDS%26IPS/nzyme_wids.md) | Wi-Fi WIDS, sensor taps, coverage, alerts and false positives | WIDS guide |

### Wireless Security, WiFi & Network Tools
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [Aircrack-ng_Commands.md](./Aircrack-ng_Commands.md) | Complete Aircrack-ng command reference | Reference |
| [nmap-guide.md](./nmap-guide.md) | Scoped Nmap TCP/UDP discovery, scripts, evidence & detection | Guide |
| [wifi-deauthentication-detection.md](./wifi-deauthentication-detection.md) | Legitimate 802.11 disconnects vs spoofing, PMF interpretation, Wireshark/TShark and Kismet detection | Defensive guide |
| [WiFiMarauder_Guide.md](./WiFiMarauder_Guide.md) | Standalone Marauder firmware selection, six field assessment labs & Flipper comparison | Guide |
| [WifiMarauder_CheatSheet.md](./WifiMarauder_CheatSheet.md) | Quick reference for WiFi Marauder commands | Cheat Sheet |
| [pwnagotchi_cheatsheet.md](./pwnagotchi_cheatsheet.md) | Pwnagotchi setup and command reference | Cheat Sheet |
| [bjorn_pi.md](./bjorn_pi.md) | How-to scan, attack, and exfiltrate from a network that Bjorn is connected to | Guide |
| [bruce_firmware.md](./bruce_firmware.md) | Bruce board setup, radio-specific modules, eight additional field exercises & defensive validation | Guide |
| [evil_m5.md](./evil_m5.md) | Evil-M5 platform setup, eight original exercises plus eight device-qualification and defensive field labs | Guide |
| [flipper_zero_guide.md](./flipper_zero_guide.md) | Flipper Zero hardware & companion Marauder UART/ESP32 installation with five field labs | Guide |
| **[Wireshark Master Filter List](./wireshark-master-filters.md)** | 133 display-filter examples, capture BPF distinctions, TShark, Wi-Fi and security triage | Master reference |
| **[Wireshark Field Cheat Sheet](./wireshark-cheatsheet.md)** | Quick copyable filters and GUI/CLI troubleshooting workflow | Cheat sheet |
| [Wireshark filter catalog TSV](./wireshark-filter-catalog.tsv) | Machine-readable, syntax-tested list with caveats | Data/reference |
| [wireshark.md](./wireshark.md) | Advanced router, remote, BLE, Zigbee, hardware capture and protocol reference | Advanced guide |
| [hcxtoolshashcat.md](./hcxtoolshashcat.md) | HCX tools and Hashcat for WiFi password cracking | Guide |
| [microcontroller_wifi_testing.md](./microcontroller_wifi_testing.md) | Wireless testbed, [OUI-SPY](./microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs) and eight [LAB5 MonsterC5/JanOS labs](./microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) | Guide |
| [Biscuit Ecosystem](../Wardriving/biscuit.md#ecosystem-assessment-labs--deployment-examples) | Pro, Ultra, Crumb, DIY, Node & AWOK eight practical labs | Field workflow |
| [RaspyJack Portable Pi](../Homelab/workflows/self-hosted_network_attacks.md#raspyjack--raspberry-pi-portable-assessment-workflow) | Raspberry Pi install, WebUI isolation, network and logging lab exercises | Lab workflow |

### Privacy & Anonymity
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [TOR.md](./TOR.md) | Tor Browser and Tor daemon setup, proxychains integration, bridges, .onion services, and OPSEC | Guide |
| [VPN.md](./VPN.md) | Mullvad VPN deep-dive: kill switch, multi-hop, DNS leak prevention, CLI usage, and operational security workflows | Guide |
| [OPSEC proxy types / Froxy](../OPSEC/proxy-reference-froxy.md) | HTTP/HTTPS/SOCKS5 comparisons, DNS leaks and warnings for public proxy lists | Companion |

### Programming & Scripting
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [CLI Programming & Automation](../Data-Engineering/CLI-Programming/README.md) | Runnable local examples, language selection, shell interop and reusable templates | Learning path |
| [python.md](./python.md) | Python programming reference for security applications | Reference |
| **[curated-technical-docs.md](./curated-technical-docs.md)** | Select links from Beautiful Docs for software, security labs, writing and documentation tooling | Curated links |
| [arduinoIDE.md](./arduinoIDE.md) | Arduino IDE general setup & configuration guide | Guide |
| [vscode.md](./vscode.md) | Visual Studio Code general setup & configuration guide | Guide |

### System Administration
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [LinuxCheatSheet.md](./LinuxCheatSheet.md) | Reviewed Linux commands, system administration, hardware hacking toolkit, WSL2, SDR/RF, and OSINT tools | Cheat Sheet |
| [devhints-cli-field-reference.md](./devhints-cli-field-reference.md) | Original field commands for Bash, find/grep, curl/TLS, rsync/SCP, GnuPG, Git, Docker and tmux/screen | Cheat Sheet |
| [ArchLinux_CheatSheet.md](./ArchLinux_CheatSheet.md) | Reviewed Arch-specific deep reference: pacman, AUR helpers (yay/paru/pamac), makepkg/PKGBUILD, kernel/module management, systemd, mirrors, security tooling setup | Cheat Sheet |
| [blackarch.md](./blackarch.md) | BlackArch repository setup (strap.sh), keyring management, tool category installation, mirror configuration, and system maintenance | Guide |
| [virtualmachines.md](./virtualmachines.md) | Virtual machine setup and management guide | Guide |
| [vulnerable-lab-targets.md](./vulnerable-lab-targets.md) | Deliberately vulnerable systems & practice ranges — turnkey (Vulhub, Ludus, GOAD) and DIY (DVWA, Juice Shop, Metasploitable), isolation and log collection | Guide |

### Physical Security
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [Locksport.md](./Locksport.md) | Lock picking fundamentals, impressioning, safe manipulation, and competitive locksport | Guide |

### Security Assessment Resources
| File | Description | Size/Type |
| :--- | :--- | :--- |
| [SAST.Scanners.-.We.Hack.Purple.Cheat.Sheet.pdf](./SAST.Scanners.-.We.Hack.Purple.Cheat.Sheet.pdf) | Static Application Security Testing scanners reference | PDF |
| [Ethical.Hacking.MindMap.pdf](./Ethical.Hacking.MindMap.pdf) | Ethical hacking methodology and concepts mind map | PDF |
| [subdomains.txt](./subdomains.txt) | Subdomain wordlist for enumeration and discovery | Wordlist |
| [references.md](./references.md) | Port/service conventions, HTTP status and regex patterns with validation caveats | Reference Guide |
| **[Security API Catalog & Cookbook](./security-public-api-catalog.md)** | Curated provider API references, NVD/CISA KEV, URLhaus auth caveat, and read-only CLI examples | API reference |
| **[Security Project Source Register](./upstream-security-projects-register.md)** | Source attribution, licenses, integrated guides, lab-only status and update process for 20+ selected projects | Reference index |
| **[Cheat Sheet / Reference Review Index](../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md)** | Direct links to every reviewed quick reference and its validation/provenance status | Master index |

### Other Resources
| Site | Description |
| :--- | :--- |
| [Anarcho Copy](https://edu.anarcho-copy.org/) | An open digital archive and shadow library project that provides free, unrestrictive access to books, programming manuals, cybersecurity guides, etc |
| [Navigating the DarkWeb](https://navigating-the-darkweb.readthedocs.io/en/latest/) | A Comprehensive Guide to Darknets, Tools, and Intelligence” is an online book written by Sébastien Damaye |

## 🗂️ Documentation Categories

### 1. Wireless Security Documentation
* **Aircrack-ng:** Packet capture, WEP/WPA cracking, and deauthentication attacks.
* **WiFi Marauder:** ESP32-based beacon spam, sniffing, and reconnaissance.
* **Pwnagotchi:** AI-powered handshake collection and plugin management.
* **Wireshark:** [Master filters](./wireshark-master-filters.md), [field cheat sheet](./wireshark-cheatsheet.md), [advanced capture reference](./wireshark.md), and packet-analysis workflows.
* **[Deauthentication detection](./wifi-deauthentication-detection.md):** Understand legitimate disconnects, spoofing indicators, PMF, wireless IDS, and incident triage.
* **HCX Tools & Hashcat:** Hash extraction and dictionary/brute-force attacks.

### 2. Privacy & Anonymity Tools
* **TOR Network:** Browser and daemon installation, proxychains integration, hidden services (.onion), bridges, and OPSEC.
* **VPN Configuration:** Mullvad setup, protocol selection, kill switch implementation, multi-hop, and DNS leak prevention.

### 3. Programming Resources
* **Python for Security:** Network operations, exploitation frameworks, and automation scripts.

### 4. System Administration
* **Linux Fundamentals:** User permissions, process control, network config, hardware hacking toolkit, WSL2, and OSINT tools.
* **Virtualization:** Hypervisor setup and snapshot management for safe testing.
* **BlackArch:** Arch-based penetration testing distribution setup and tooling.

### 5. Physical Security
* **Locksport:** Lock mechanics, picking/impressioning technique, safe manipulation, and competitive locksport.

## 📖 How To Use This Documentation

### For Security Professionals
1.  **Wireless Security Assessments:** Review Aircrack-ng and use Pwnagotchi for handshakes.
2.  **Privacy-Focused Operations:** Set up TOR/VPN and follow OPSEC protocols.
3.  **Tool Development:** Reference the Python guide to automate testing tasks.

### For IT Administrators
1.  **System Hardening:** Use Linux commands to implement security best practices.
2.  **Network Security:** Conduct authorized WiFi audits and monitor for rogue access.
3.  **Secure Remote Access:** Deploy VPNs with multi-factor authentication.

### For Students & Learners
1.  **Building Skills:** Start with Linux fundamentals and the Ethical Hacking Mind Map.
2.  **Hands-On Practice:** Build a home lab with virtual machines for safe testing.

## ⚠️ Security & Legal Disclaimer

<a id="-critical-authorized-and-responsible-use"></a>
### 🔴 Critical: Authorized & Responsible Use
**IMPORTANT: AUTHORIZED USE ONLY**

This documentation is provided for educational purposes in controlled environments and authorized security assessments with written permission.

### 🚫 Strictly Prohibited:
* Unauthorized wireless network testing or access.
* Cracking passwords for networks you do not own.
* Intercepting communications without authorization.
* Using anonymity tools for illegal activities.

> **Legal Note:** Unauthorized access to networks or interception of communications can violate federal, state and local laws, including the CFAA and applicable wiretap laws. The legal consequences depend on jurisdiction and conduct. Obtain written authorization and an agreed scope before testing; see [Legal Notice](../LEGAL.md).

## 🤝 Contributing

We welcome contributions from security professionals and researchers.

1.  **Fork** the repository.
2.  **Create** documentation following our quality standards.
3.  **Include** prominent legal warnings and tested examples.
4.  **Submit** a pull request.

## 📚 Resources

* **Legal:** [CISA](https://www.cisa.gov/), [EFF Coders' Rights](https://www.eff.org/issues/coders)
* **Standards:** [OWASP](https://owasp.org/), [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
* **Tools:** [Kali Linux](https://www.kali.org/), [Aircrack-ng Docs](https://www.aircrack-ng.org/documentation.html)

## 📊 Repository Statistics

* **Inventory status:** Dynamic; use this index and the GitHub directory listing rather than a stale hard-coded document count.
* **Index reviewed:** November 11, 2026 (navigation and editorial status, not every external URL or command).
* **Maintained by:** Pacific Northwest Computers (PNWC)
* **Status:** Actively maintained; see the [verification protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) for evidence levels.

## 🏗️ Architecture & Future Coverage

| Topic | Available starting point | Remaining validation or expansion |
|---|---|---|
| Zero Trust | [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) and [Cloud Security](../Cloud/README.md) | Add a vendor-neutral, end-to-end identity/device/policy lab before claiming a complete implementation. |
| DMZ & Network Segmentation | [Homelab](../Homelab/README.md) and [Network Audit Playbook](../PlayBooks/NetworkAuditPlayBook.md) | Add an example ruleset with explicit trust boundaries, default-deny verification, and rollback evidence. |
| Security Architecture | [Container Security](../ContainerSecurity/README.md), [Compliance](../Compliance/README.md), and [Incident Response](../IncidentResponse/README.md) | Add a threat-model-to-control mapping and an independently reviewed architectural decision record. |

These are scoped coverage gaps, not nonexistent documents or promises of completed labs.

<a id="-related-files"></a>
## 📎 See Also

- [Diagram and Image Asset Index](../assets/README.md) - Topic-specific visual workflows and diagrams across the repository
- [Repository Visual Coverage Review](../Repo-Reports/audits/VISUAL-AUDIT-2026-11-02.md) - Placement audit, validation limits, and future screenshot requirements
- [../Homelab/README.md](../Homelab/README.md) - Homelab build guides and network architecture
- [../OSINT/README.md](../OSINT/README.md) - OSINT methodology and tools guide
- [../Checklists/README.md](../Checklists/README.md) - Security assessment checklists
- [../Scripts/README.md](../Scripts/README.md) - Scripts that implement many documented techniques
- [../HardwareHacking/README.md](../HardwareHacking/README.md) - Hardware hacking tools and techniques
- [../CAD/README.md](../CAD/README.md) - CAD & 3D printing: OpenSCAD guides for printed cases, mounts, adapters and replacement parts
- **Development references:** [AI-Assisted & Self-Hosted Coding](../Programming/ai-assisted-development.md) · [CLI & Development Environments](../Programming/development-environment.md).
- **Nearby pages:** [Portable Device Checkouts](./portable-device-checkouts.md) · [Flipper Firmware Comparison](./flipper-firmware-comparison.md) · [SD Card Data & Resources](./portable-device-sd-data.md)
- **Byte-level foundations:** [Hexadecimal & Binary Data Analysis](../Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII, Unicode & Character Encoding](../Algorithms/ascii-and-character-encoding.md) · [Hex & ASCII Field Reference & Offline Labs](../Algorithms/hex-ascii-field-reference.md).
- **Security API reference:** [Public APIs security catalog and read-only cookbook](./security-public-api-catalog.md) lists relevant providers, authentication caveats, privacy controls and integration status.
- **M5StickC Plus2:** [Safe HackStarterPack lab and source mapping](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) complements the device-specific [Bruce](bruce_firmware.md) and [Evil-M5](evil_m5.md) chapters.
- **Curated cheat sheet/reference index:** [October 2026 Review & Navigation](../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md). Covers Debian, Arch, ports/HTTP/regex, Aircrack-ng, Marauder, Pwnagotchi, Wireshark, OSINT, Volatility, NanoVNA, Bash, glossary and general cliff notes. Also see the [November 2026 Devhints-informed CLI field reference](./devhints-cli-field-reference.md) for practical command examples. PDF references retain separate provenance and currency caveats.
- **Current verification record:** [November 29 expansion review](../Repo-Reports/audits/EXPANSION-REVIEW-2026-11-29.md) records the focused source checks, parser corrections, exact local test results and remaining live-lab limits. The earlier [November 3 integration review](../Repo-Reports/audits/INTEGRATION-QUALITY-REVIEW-2026-11-03.md) remains a historical snapshot.
- **Operational verification:** [Lab & SIEM/EDR Validation Matrix](LAB-VERIFICATION-MATRIX.md) and [Wazuh Synthetic Rule Validation & Recovery](WAZUH-SYNTHETIC-RULE-VALIDATION.md) records procedure-specific evidence, test blockers and non-production fixture boundaries. [Main Branch Ruleset Setup](../Repo-Reports/maintenance/BRANCH-PROTECTION-SETUP.md) lists the admin-only checks and safe PR enforcement settings. [Legacy Archive Dispositions](../Scripts/GO/ARCHIVE-INVENTORY.md) identifies older Python examples without claiming modern runtime support.
- **November 11, 2026 source audits:** [Complete 167-Cell Disposition](../Repo-Reports/audits/MARKDOWN-EMPTY-CELL-REVIEW-2026-11-11.md) (with [machine-readable manifest](../Repo-Reports/audits/MARKDOWN-EMPTY-CELL-REVIEW-2026-11-11.json)) distinguishes corrected missing table headings from intentionally empty case/measurement templates. [External Link Sweep](../Repo-Reports/audits/EXTERNAL-LINK-AUDIT-2026-11-11.md) and [full 205-outcome JSON](../Repo-Reports/audits/EXTERNAL-LINK-AUDIT-2026-11-11.json) identify concrete 404 repairs separately from 403/429/timeout uncertainties. The [December 3 recheck](../Repo-Reports/audits/EXTERNAL-LINK-RECHECK-2026-12-03.md) replaces the dead links from the November 30 weekly sweep and confirms that its GitHub 503s were throttling. [Audit queue dispositions](../Repo-Reports/maintenance/AUDIT-QUEUE-DISPOSITIONS.json) record the line-level review decisions the monthly audit queue now honors.
- **Navigation and illustrations:** [Guide Navigation & Visual Expansion](guide-navigation-and-visual-expansion.md) records the link and image census, the highest-value gaps, and the checks for future additions.
- **Repository-wide quality review:** [Verification & Content Completeness Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) covers source provenance, technical claims, testable examples, placeholders, external links, confidence levels, and evidence retention. [Maintenance, Workers & Automation](../Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md) covers the CI jobs, local setup, scheduled triage, source-control protections and task lifecycle.

<a id="️-related-directories"></a>
### Related Directories

| Directory | Description |
| :--- | :--- |
| [`/Homelab/`](../Homelab/) | Homelab build guides, network architecture, and lab environment setup |
| [`/OSINT/`](../OSINT/) | OSINT methodology, tools guide, and investigator cheat sheet |

---

<div align="center">

**📚 Use These Resources Responsibly: Authorization is MANDATORY**

*These techniques are powerful - use them ethically and legally.*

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
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
