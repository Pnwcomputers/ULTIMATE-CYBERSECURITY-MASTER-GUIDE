# Guide Catalog

> Moved out of the root README during the December 2026 front-door cleanup.
> Every listing that used to sit on the README lives here unchanged apart from
> fact corrections. For a machine-generated list of every page, use the
> [Complete Documentation Index](../DOCUMENTATION_INDEX.md).

_Last reviewed: 2026-12-07_

## Contents

- [Defensive Security Quick Paths](#defensive-security-quick-paths)
- [Operational Sections](#operational-sections)
- [Subsection Indexes & Focused Entry Points](#subsection-indexes--focused-entry-points)
- [Supporting Guides & Reference Material](#-supporting-guides--reference-material)
- [What You Can Do With This Guide](#-what-you-can-do-with-this-guide)

## Defensive Security Quick Paths


| Resource | Description |
|---|---|
| [Incident Response](../IncidentResponse/README.md) | Blue Team triage and incident response |
| [PNWC WinPE Recovery & Triage](../IncidentResponse/Digital-Forensics/pnwc-winpe-recovery-triage.md) | Companion Windows deployment/recovery builder; preserve live evidence before reboot |
| [Honeypot Platforms & DIY Sensors](../IncidentResponse/HoneyPot/readme.md) | Defensive deception labs and reporting |
| [Kismet/nzyme IDS & IPS](../IncidentResponse/IDS%26IPS/readme.md) | Wireless and network intrusion detection |
| [Wazuh & Other SIEMs](../IncidentResponse/SIEM/README.md) | Centralized logs, detections and alerts |
| [Wireless/Wardriving](../Wardriving/README.md) | Authorized wireless surveys |
| [PNWC Cyberdeck Public Reference](../Cyberdeck/README.md) | Portable assessment design, manual workflows and offline evidence inventory |

## Operational Sections
### _A grouped map of the whole repository_

| Section | Description |
|---|---|
| 🤖 [AI Cybersecurity Resources](../AI/README.md) | Self-hosted AI agents (OpenClaw, AnythingLLM), LLM prompting for security, offline AI deployment, and AI-powered security workflows |
| 🛠️ [CAD & 3D Printing](../CAD/README.md) | OpenSCAD design for printable cases, cradles, adapters and replacement parts, with hardware mockups, clash testing, snap fits, a full T-Embed + GPS cradle tutorial and [mechanical movements](../CAD/OpenSCAD/07-mechanical-movements.md) (gears, ratchets, cams, toggles) |
| 📋 [Checklists](../Checklists/README.md) | Pre-engagement, testing, and post-engagement checklists |
| ☁️ [Cloud Security](../Cloud/README.md) | Shared-responsibility models, common misconfigurations, and provider-specific attack surfaces and hardening for AWS, Azure/Entra ID, and GCP, plus a cross-provider [Cloud Identity](../Cloud/Identity/README.md) section |
| 📋 [Compliance & GRC](../Compliance/README.md) | Governance, risk, and compliance guidance covering NIST CSF 2.0, ISO 27001, SOC 2, PCI DSS, CIS Controls, GDPR, HIPAA, CCPA, and control mapping |
| 📦 [Container & Kubernetes Security](../ContainerSecurity/README.md) | Container image and runtime attack surfaces, container escape techniques, and Kubernetes hardening using RBAC, Pod Security Standards, and network policies; canonical guides for SBOMs, signing and provenance, CI/CD and GitHub Actions, admission control, workload identity and runtime detection, plus two CI-verified labs ([supply chain](../ContainerSecurity/labs/supply-chain/README.md), [Kubernetes admission](../ContainerSecurity/labs/k8s-admission/README.md)) |
| 🔐 [Cryptography](../Cryptography/README.md) | Practical cryptography reference covering current and deprecated algorithms, TLS, password storage, key management, and post-quantum standards including FIPS 203, 204, and 205, plus classical ciphers, leetspeak, and cryptanalysis |
| 🧳 [Cyberdeck: OTG CybSec Audit Platform](../Cyberdeck/README.md) | Public-safe portable assessment architecture, authorization workflow and offline evidence manifest tool; private portal excluded |
| 🔌 [Cabling](../Cabling/README.md) | Copper categories, pinouts and PoE; fiber types, connectors and SFP/QSFP optics; RF coax and connectors; HDMI/DisplayPort/audio/serial; voltage drop, dB budgets, amplifiers; residential, commercial and server-room practice |
| 🗄️ [Data Engineering & Pipeline Infrastructure](../Data-Engineering/README.md) | General data engineering learning path, existing infrastructure resources, and a proposed documentation roadmap; start with [Secure Data Pipelines](../Data-Engineering/data_pipelines.md) for TLS, SSH, Git, structured logs, Redis/Memcached, Kafka, and Ansible |
| 💻 [Programming](../Programming/README.md) | The structure and design principles shared across languages and disciplines; Bash, PowerShell, Python, Go, Rust, C and query languages compared; combining languages; defense, testing, operations and record-keeping uses; seven tested programs explained function by function; recipes, templates and an index of every script in the repository |
| 📚 [Documentation](../Documentation/README.md) | Supplemental technical documentation, command references, and cheat sheets |
| 💾 [Encrypted Drives & USB Storage](../Cryptography/encrypted-storage.md) | BitLocker, LUKS, VeraCrypt, DIY vaults and [PhantomDrive](../Cryptography/phantomdrive-guide.md) research |
| 🥷 [Hardware Hacking](../HardwareHacking/README.md) | Physical and electronic attack techniques against embedded systems, microcontrollers, SoCs, and cryptographic hardware |
| 🔑 [Hardware Security Keys & Passkeys](../Cryptography/security-keys-passkeys.md) | FIDO2/WebAuthn, L1-L3+ certification, [SoloKeys](../Cryptography/solokeys-guide.md), passkeys and recovery workflows |
| 🧰 [Hardware Testing](../HardwareTesting/README.md) | Diagnostic, benchmarking, and reliability stress-testing guides and scripts for PC test benches |
| 🏠 [Homelab Guides](../Homelab/README.md) | Building and maintaining safe, isolated labs for offensive and defensive security practice |
| 🚨 [Incident Response](../IncidentResponse/README.md) | Blue Team operations covering threat detection, log aggregation, artifact analysis, and standardized incident-response procedures — including dedicated [IDS & IPS](../IncidentResponse/IDS%26IPS/readme.md) (nzyme, Suricata/Zeek) and [Honeypot](../IncidentResponse/HoneyPot/readme.md) (OpenCanary, Cowrie, Dionaea, T-Pot, HoneyPi) deployment guides |
| 📱 [Mobile Security](../Mobile/README.md) | Kali NetHunter on OnePlus 6, [UserLAnd Linux environments on Android](../Mobile/UserLAnd/readme.md), Android and iOS application pentesting, mobile forensics, and field SOPs |
| 🥷 [Navigating the DarkWeb](https://navigating-the-darkweb.readthedocs.io/en/latest/) | A Comprehensive Guide to Darknets, Tools, and Intelligence in an online book written by [Sébastien Damaye](https://github.com/sebastiendamaye) |
| 🔬 [Network Audit Playbook](../PlayBooks/NetworkAuditPlayBook.md) | Field-ready professional network security audit procedure |
| 📋 [Operational Playbooks](../PlayBooks/cybersecurity_playbooks.md) | Full index of playbooks covering network audits, Wi-Fi assessments, incident response, phishing, and unauthorized-access investigations |
| 🔴 [OPSEC](../OPSEC/README.md) | Operational security practices covering anonymity workflows, isolated virtual machines, identity separation, and personal rules for professionals, plus [what the Five, Nine & Fourteen Eyes alliances mean for provider choice](../OPSEC/five-nine-fourteen-eyes.md) |
| 🔍 [OSINT Guide, Tools & Techniques](../OSINT/OSINT_GUIDE.md) | Comprehensive OSINT methodology linking about 200 tools and services, investigation workflows, and automated VM setup |
| 📄 [PDF Resources](../PDF/README.md) | Curated PDF references and guides |
| 📚 [Playbooks Collection](../PlayBooks/README.md) | Simple, detailed, and multi-script Purple Team, Blue Team, Red Team, and incident-response exercises and procedures |
| 📰 [Press Freedom, Source Protection & Digital Safety](../OPSEC/press-freedom/README.md) | Journalist computer, cellphone, network and confidential-source security; lawful retention and disposal; duress and device seizure preparation |
| 🔬 [Reverse Engineering](../ReverseEngineering/README.md) | Ghidra installation, binary analysis, scripting, headless workflows, version comparison, and safe malware sourcing via vx-underground |
| 🦀 [Rust For Cybersecurity](../Rust/README.md) | Memory-safe systems programming for security work: what Rust's ownership model prevents and what it does not, Cargo and crates with supply-chain controls (cargo-audit, cargo-deny, cargo-vet), secure-coding rules, Rust in security tools, platforms and malware, project ideas, and a tested offline [lab workspace](../Rust/labs/README.md) |
| 💻 [Scripts](../Scripts/README.md) | Security automation scripts, exploitation tools, reconnaissance utilities, payloads, and general-purpose programs |
| 📻 [SDR](../SDR/README.md) | Software Defined Radio theory, security assessment techniques, practical workflows and applications; RF, NFC/RFID, SubGhz |
| 📊 [SIEM Deployment Guides](../IncidentResponse/SIEM/README.md) | ELK Stack, Wazuh, Splunk, and Graylog deployment, setup, and configuration guides |
| 🎣 [SOP: Phishing Analysis Playbook](../PlayBooks/sop_phishing_analysis.md) | Standard operating procedure for phishing-email triage and analysis |
| 👾 [Space Security](../SpaceSecurity/README.md) | Offensive and defensive security across the space, ground, and communications segments of modern space systems |
| 🗂️ [Report Templates](../Templates/README.md) | Templates (structure and CVSS vector grammar checked in CI) for assessment reports, findings with CVSS v4.0/SSVC/CWE fields, executive summaries, remediation tracking, retests, incident timelines, chain of custody, detection validation and cloud configuration assessments, each with a filled example |
| 🗡️ [Tradecraft](../Tradecraft/README.md) | Red Team, Blue Team, and Purple Team tradecraft covering Active Directory, C2 frameworks, AV/EDR evasion, LOLBins, threat intelligence, detection logic, and defensive countermeasures |
| 📟 [uConsole](../uConsole/README.md) | Configuration, portable pentesting setups, and operational workflows optimized for the [ClockworkPi](https://www.clockworkpi.com/) [uConsole](https://www.clockworkpi.com/uconsole) cyberdeck |
| 🚷 [Unauthorized Access Investigation Playbook](../PlayBooks/unauth_access.md) | Playbook for investigating suspected or confirmed unauthorized-access incidents |
| 📍 [Wardriving & Wireless Surveying](../Wardriving/README.md) | GNSS-tagged Wi-Fi/BLE inventory, Flipper/ESP32-C5 hardware, mobile and Kismet guides, field procedures, and private log handling |
| 🕸️ [Web Application Security](../WebAppSecurity/README.md) | OWASP Top 10 guidance, an [integrated OWASP Cheat Sheet Series reference](../WebAppSecurity/owasp-cheat-sheet-series.md) (139 current sheets plus 4 retired entries, finding → fix map), a complete web-application pentesting methodology, and canonical API security guides (authorization, OAuth 2.0/OIDC, sessions and tokens, rate limits, uploads and parsers, error handling, webhooks, GraphQL and gRPC) with a CI-verified [vulnerable vs fixed API lab](../WebAppSecurity/labs/secure-api/README.md) |

## Subsection Indexes & Focused Entry Points

| Parent Area | Subsection / Guide | Coverage |
|---|---|---|
| AI | [AnythingLLM AgentFlows](../AI/AnythingLLM/README.md) | Configured security research and analysis flows |
| AI | [OpenClaw](../AI/OpenClaw/README.md) | Self-hosted agent setup on TrueNAS SCALE |
| Data Engineering | [Secure Data Pipelines](../Data-Engineering/data_pipelines.md) | Secure transport, parsing, enrichment, streaming, and deployment labs |
| Hardware Testing | [Python Diagnostic Suite](../HardwareTesting/py/README.md) | Automated hardware tests and result reporting |
| Incident Response | [Backup & Restore Recovery Lab](../IncidentResponse/Recovery/labs/backup-restore/README.md) | CI-verified restore test on synthetic files: restic with an append-only rest-server, a benign simulated destructive event, pre-event restore verified by SHA-256 and `restic check --read-data` |
| Incident Response | [Detection Engineering](../IncidentResponse/DetectionEngineering/README.md) | One CI engine-verified canary lab on synthetic fixtures: Suricata PCAP replay, Wazuh logtest, Sigma validation and conversion, YARA-X |
| Incident Response | [Digital Forensics](../IncidentResponse/Digital-Forensics/README.md) | Memory, disk, and live-response references |
| Incident Response | [Endpoint Visibility](../IncidentResponse/Endpoint-Visibility/README.md) | Sysmon, Linux audit/syslog, and Osquery telemetry |
| Incident Response | [Honeypots](../IncidentResponse/HoneyPot/readme.md) | Raspberry Pi, Proxmox VM, ESP32-S3, OpenCanary, Cowrie and Wazuh reporting, with direct project guides |
| Incident Response | [IDS & IPS](../IncidentResponse/IDS%26IPS/readme.md) | Wireless and wired intrusion detection guides |
| Incident Response | [OpenBSD PF Firewall](../IncidentResponse/Firewalls/openbsd_pf.md) | Rulesets, network-edge deployment, monitoring, and lab validation |
| Incident Response | [SIEM](../IncidentResponse/SIEM/README.md) | Centralized search and security monitoring guides |
| Incident Response | [Tsurugi Bento Portable DFIR](../IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md) | Windows field-response toolkit, live triage, Sysinternals, evidence export, RAM/disk acquisition decisions and integrity verification |
| Mobile | [UserLAnd](../Mobile/UserLAnd/readme.md) | Linux userspace on Android, with distribution-specific material |
| OPSEC | [Whonix + Kicksecure USB](../OPSEC/whonix-kicksecure-usb-guide.md) · [Tails USB](../OPSEC/tails-usb-setup-guide.md) | Distinct host/guest, persistence, installation, and validation workflows |
| OSINT | [Investigator Playbook](../OSINT/Playbook/README.md) | Investigation workflow entry point |
| Reverse Engineering | [Ghidra Master Guide](../ReverseEngineering/ghidra-guide-index.md) | Five parts and 23 chapters; start with the section index |
| Reverse Engineering | [REMnux Malware Analysis](../ReverseEngineering/remnux-malware-analysis-guide.md) | Isolated malware-analysis workstation, Proxmox installation, offline triage, PE/PDF and network evidence workflows |
| Reverse Engineering | [vx-underground](../ReverseEngineering/vx-underground.md) | Malware samples, source, APT reports, and a lab-only intake workflow |
| Rust | [Hands-On Rust Security Labs](../Rust/labs/README.md) | One Cargo workspace with four tested offline tools: SSH log triage, entropy & PE/ELF header inspection, loopback listener audit, SHA-256 integrity manifests |
| Scripts | [Bash Bunny](../Scripts/Bash/BashBunny/README.md) | Payload setup, USB device-control validation & five authorized labs |
| Scripts | [Retired Shell and Stager Sources](../Scripts/GO/shells/README.md) | Inert historical filenames; defensive references only |
| Scripts | [USB Rubber Ducky](../Scripts/Ducky/README.md) | DuckyScript compilation & six authorized HID assessment labs |
| SDR | [NanoVNA Field Guide](../SDR/nanovna/README.md) · [HackRF Audit Playbook](../PlayBooks/HackRFAuditPlayBook.md) | Antenna/RF measurements and spectrum-survey engagement procedures |
| Tradecraft | [Pentoo Linux](../Tradecraft/pentoo-linux-guide.md) | Gentoo-based penetration-testing platform, scoped assessments and wireless tool workflows |
| uConsole | [CM4 / CM5 Setup Scripts](../uConsole/scripts/README.md) · [CM4 Safety Review](../uConsole/CM4-SAFETY-REVIEW.md) | Conservative CM4 preflight, CM5/Parrot setup and display recovery; explicit hardware validation required |
| Wardriving | [Field Workflow](../Wardriving/field-workflow.md) · [Data Handling](../Wardriving/data-handling.md) · [Wi-Fi Deauthentication Detection](../Documentation/wifi-deauthentication-detection.md) | Authorization, GPS-quality tests, archived results, WiGLE disclosure decisions |

<a id="supporting-guides"></a>

## 📖 Supporting Guides & Reference Material:

### PCI DSS Scoping & Segmentation

| Guide | Description |
|---|---|
| [PCI DSS 4.0.1 Scoping & Segmentation Field Guide](../Compliance/pci-dss-scoping.md) | Evidence-based scope review for payment-data flows, connected-to and security-impacting systems, segmentation, service providers, and recurring review |
| [Blank PCI DSS Scope Review Worksheet](../Compliance/pci-scope-review-template.md) | Privacy-conscious template for recording scope decisions and evidence; not a compliance certification |


### Focused Security Tool Guides

| Tool Guide | Focus |
|---|---|
| [Metasploit Framework](../Tradecraft/metasploit-framework-guide.md) | Canonical Metasploit reference: module research, controlled labs & detection |
| [Nmap](../Documentation/nmap-guide.md) | Scoped network inventory, TCP/UDP scanning, NSE & evidence |
| [RouterSploit](../Tradecraft/routersploit-guide.md) | Embedded-device research & safe labs |
| [Seeker](../Tradecraft/seeker-geolocation-threat-analysis.md) | Browser geolocation abuse, consent & defense |
| [Sherlock](../OSINT/sherlock-guide.md) | Username OSINT, corroboration & privacy |
| [sqlmap](../WebAppSecurity/sqlmap-guide.md) | Local SQLi detection, remediation & verification |
| [THC Hydra](../Tradecraft/hydra-guide.md) | Controlled credential audits, lockout safety & telemetry |
| [Zphisher](../Tradecraft/zphisher-threat-analysis.md) | Credential-phishing threat analysis & safe training |

### Wireless, Bluetooth & Password-Auditing Reference

| Reference | Coverage |
|---|---|
| [Complete Wireless Security Toolkit](../Documentation/wireless-toolkit-reference.md) | Aircrack-ng, Kismet, Fern, Wifite, Pixiewps, Spooftooph, BlueMaho & other pertinent tools |
| [Wi-Fi Adapter Comparison](../Documentation/wifi-adapter-selection-guide.md) | ALFA, Atheros, MediaTek, Realtek, Linux/Kali, monitor mode, injection, band & driver matrices |
| [Bluetooth/BLE & RF Adapter Comparison](../Documentation/bluetooth-radio-adapter-guide.md) | Ubertooth, Nordic nRF52, TI, EFR32, YARD Stick One, ATtiny & platform limitations |
| [Hashcat](../Documentation/hashcat-guide.md) | General offline password audit, synthetic labs & backends |
| [Wordlists & Candidate Generation](../Documentation/wordlists-password-auditing.md) | SecLists, Crunch, CeWL, CUPP, John & safe dataset handling |
| [Rainbow Tables](../Documentation/rainbow-tables-guide.md) | Precomputation vs salts, KDFs & historical tools |

### Expanded Bluetooth, SBC & Network Visibility

| Resource | Description |
|---|---|
| [Passive BLE Scanning & Packet Sniffing](../Documentation/bluetooth-passive-scanning-sniffing.md) | Passive vs active scan requests, BlueZ HCI, Nordic raw RF capture & MAC rotation |
| [SBC, Firmware & Add-On Compatibility](../Documentation/sbc-radio-addon-compatibility.md) | Pi/uConsole/Flipper/ESP32, CC1101, NFC, GPS, HATs and Wi-Fi/Bluetooth USB support |
| [LAN TAPs, Throwing Star & SPAN](../Documentation/network-taps-and-packet-visibility.md) | Active/passive copper, fiber, 10/100 limits, aggregation, bypass & IDS visibility |

### Defensive Wireless, Network Segmentation & Wireshark

| Reference | Coverage |
|---|---|
| [Counter-Surveillance, Rogue Devices & Detection](../Documentation/counter-surveillance-wireless-threats.md) | Pwnagotchi, FancyGotchi, Bjorn, Piglet, Evil-M5, deauth, BLE, MITM & Wireshark |
| [MITM Detection & Prevention](../Documentation/mitm-detection-prevention.md) | ARP/DHCP/IPv6, TLS, evil twins, endpoint and switch controls |
| [DNS Hijacking, DNSSEC, DoH, DoT & Protective DNS](../Documentation/dns-hijacking-secure-dns.md) | Modern resolver architecture, monitoring, policy and privacy |
| [DMZs, VLANs, ACLs, 802.1Q & Port Mirroring](../Documentation/network-segmentation-dmz-acl-vlan.md) | Network zones, tagging, NAC, SPAN/RSPAN/ERSPAN, firewall policy |
| [Wireshark Defensive Investigations](../Documentation/wireshark-defensive-investigations.md) | Cross-domain packet capture, display filters, source visibility & corroboration |

### Network Device Inventory & Integrated Detection

| Reference | Coverage |
|---|---|
| [NetAlertX Device Discovery & Tracking](../Documentation/netalertx-device-discovery-monitoring.md) | New/changed devices, multi-VLAN limits, Docker, event/alert integration |
| [Device Discovery & Monitoring Comparison](../Documentation/network-device-discovery-comparison.md) | NetAlertX, LibreNMS, Zabbix, NetBox, ntopng, arpwatch, WatchYourLAN and related systems |
| [Unified Wazuh, Snort, nzyme, Kismet & NetAlertX](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) | Sensor placement, standardized events, Wireshark correlation and validated alerts |
| [Wazuh Deployment](../IncidentResponse/SIEM/wazuh.md) | Manager, agents, Docker, FIM, rules and integration |
| [Snort 3 IDS/IPS](../IncidentResponse/IDS%26IPS/snort.md) | Lua, rules, packet capture, offline tests, IDS vs IPS |
| [nzyme Wireless Detection](../IncidentResponse/IDS%26IPS/nzyme_wids.md) | Distributed monitor-mode taps, rogue AP/deauth, Wazuh |

### Algorithms, Computing & Cybersecurity:

| Guide | Focus |
|---|---|
| [Algorithm Foundations & Complexity](../Algorithms/foundations-and-complexity.md) | Big-O, data structures, correctness & secure performance |
| [Dijkstra, A*, OSPF & BGP](../Algorithms/graphs-and-routing.md) | Shortest paths and routing policy distinctions |
| [Binary Search, PageRank & Timsort](../Algorithms/search-sorting-and-indexing.md) | Indexed lookups, stable sorting, ranking & telemetry search |
| [Huffman, DEFLATE, SHA-256 & TLS](../Algorithms/compression-hashing-and-crypto.md) | Data formats, authenticated encryption & integrity |
| [Algorithmic Crypto Parallels & Trust Graphs](../Algorithms/cryptography-parallels.md) | Hash tables vs SHA-256, entropy, PKI, TLS key derivation, side channels & PQC |
| [Detection & Recommendation Algorithms](../Algorithms/detection-and-recommendations.md) | Pattern matching, anomaly scores, streaming & abuse prevention |
| [Runnable Offline Algorithm Labs](../Algorithms/labs.md) | Synthetic examples & local tests without external traffic |

### Hexadecimal, ASCII & Byte-Level Security:

| Guide | Focus |
|---|---|
| [Hexadecimal & Binary Data Analysis](../Algorithms/hexadecimal-and-binary-analysis.md) | Number bases, byte inspection, endianness, binary editing & security applications |
| [ASCII, Unicode & Character Encoding](../Algorithms/ascii-and-character-encoding.md) | Text encodings, control bytes, decoding & input validation |
| [Hex & ASCII Field Reference & Offline Labs](../Algorithms/hex-ascii-field-reference.md) | Full ASCII lookup table, commands, synthetic binary, encoding, YARA & packet labs |

### Curated Research & Practice:

| Resource | Description |
|---|---|
| [Awesome OSINT List](../OSINT/awesome-osint-list-curated.md) | Curated OSINT discovery and research resources |
| [Awesome-Hacking / h4cker / Training Ecosystems](../Documentation/awesome-hacking-collections-integration.md) | [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) and [h4cker](https://github.com/The-Art-of-Hacking/h4cker), plus topic-specific routing and review caveats |
| [Cypherpunk Historical Toolkit Review](../Documentation/cypherpunk-pentesting-toolkit-review.md) | Historical tools and their modern relevance |
| [Ethical CTF Pathways](../PlayBooks/security-training-lab-pathways.md) | Controlled lab and training progression |

### DIY Hardware & Firmware References: *(ESP32, RaspberryPi, etc)*

| Resource | Description |
|---|---|
| [Device & Hardware Firmware List](../Documentation/device-firmware-list.md) | Start with your exact device, chip and radios to find documented firmware choices and installation limits |
| [ESP32 & Related Firmware Catalog](../Documentation/esp32-security-firmware-catalog.md) | Verified upstream references, target examples & maintenance signals |
| [Security Firmware Master Catalog](../Documentation/esp32-security-firmware-catalog.md) | Browse upstream projects by Wi-Fi, BLE, HID, RF/SDR, RFID, LoRa and related Pi software |
| [Firmware Web Flashers](../Documentation/firmware-web-flashers.md) | Dedicated project installers and multi-device/multi-firmware tools, including ESP Terminator |
| [Hardware Hacking Guides](../HardwareHacking/README.md) | Board setup, electronics, protocol interfaces and device-specific labs |
| [Wiring, Network Connectors & Data Cables](../HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables) | Ethernet, fiber, USB, Thunderbolt, harnesses and cable security |
| [Drive Assessment & Forensic Write Blocking](../IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) | Evidence acquisition, write blockers and failing-media triage |
| [Circuit Design & Device Engineering](../HardwareHacking/CircuitDesign/README.md) | Power and charging, USB-C and PD, storage, displays, signal buses, firmware programming and PCB bring-up |
| [CAD & 3D Printing: OpenSCAD](../CAD/OpenSCAD/README.md) | Design printable cases, adapters and replacement parts; mock up devices, connectors and cables to prove fit before printing; [mechanical movements](../CAD/OpenSCAD/07-mechanical-movements.md) for shutters, latches and test fixtures |
| [WiFi Pineapple Mark VII Campaigns](../Wardriving/README.md#optimized-mark-vii-setup--campaign-configuration) | Recommended setup plus five scoped, reproducible wireless assessment campaigns |
| [WiFi Pineapple Pager Payloads](../Wardriving/README.md#wifi-pineapple-pager--payloads-sideloading--defensive-labs) | User/Recon/Alert, payload.sh side-loading, review, monitoring and recovery |
| [Popular Rubber Ducky Payload GitHub Projects](../Scripts/Ducky/README.md#curated-github-payload-projects--popularity-compatibility--trust) | Source-reviewed official/community GitHub libraries, popularity, DuckyScript generation and safer testing |
| [Popular Bash Bunny Payload GitHub Projects](../Scripts/Bash/BashBunny/README.md#curated-github-bash-bunny-payload-collections--compatibility) | Device-specific sources, historical/archived references, source validation and firmware compatibility |
| [Hak5 Payload Platform Compatibility](../HardwareHacking/README.md#hak5-payload-ecosystem-official--side-loaded-code) | Shark Jack, Packet Squirrel, Key Croc, Bash Bunny, Rubber Ducky and Pineapple format/safety matrix |
| [Evil-M5 Field Assessments](../Documentation/evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs) | M5Cardputer/ADV and supported models, Evil-Flasher, eight new safe firmware/USB/Wi-Fi/BLE labs |
| [LAB5 C5 Monster / JanOS](../Documentation/microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment) | ESP32-C5 board with independent Cardputer/Tab5/Flipper controller, exact firmware & eight deployment labs |
| [Standalone Marauder](../Documentation/WiFiMarauder_Guide.md#dedicated-standalone-marauder-deployment-playbook) & [Flipper Marauder](../Documentation/flipper_zero_guide.md#flipper-marauder-companion-deployment-labs) | Separate ESP32 and Flipper firmware, safe assessment labs and supported radio/SD limitations |
| [Bruce Firmware](../Documentation/bruce_firmware.md#exercise-b7--repeatable-bruce-board-qualification) & [OUI-SPY](../Documentation/microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs) | ESP32 multi-radio board qualification and receive-focused detection labs |
| [RaspyJack](../Homelab/workflows/self-hosted_network_attacks.md#raspyjack--raspberry-pi-portable-assessment-workflow) & [Biscuit Ecosystem](../Wardriving/biscuit.md#ecosystem-assessment-labs--deployment-examples) | Raspberry Pi portable assessment and phone-managed C5/Node/dual-C5 labs |
| **New portable hardware lab:** [M5StickC Plus2 / HackStarterPack](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) | Model-specific IR, Sub-GHz CC1101, BLE/HID and safe captive-portal exercises, with credited upstream sources |

These are source-attributed references, not claims that every upstream tool is installed or tested.

### Core References:

| Resource | Description |
|---|---|
| **[AI Engineering & Agent Operations Handbook](../AI/README.md#ai-engineering--agent-operations-handbook)** | Organized learning path through 10 comprehensive architecture, tooling, security, testing, and operations guides |
| **[Authorized AI Security Operations](../AI/ai-security-operations-workflows.md)** | Wazuh-style lab workflow with written scope, event intake, least-privilege agents, verification, human approval and reporting |
| **[MCP & Secure Agent Tooling](../AI/mcp-tooling-and-permissions.md)** | Tool integration, scopes, OAuth, host permissions, consent and safe execution contracts |
| **[AI Agent Evaluations & Regression Tests](../AI/ai-evaluation-and-regression-testing.md)** | Evidence-backed quality gates, deterministic checks, model evaluations, security fixtures and CI |
| **[Practical AI Usage](../AI/ai-usage-interaction-guide.md)** | Bounded prompts, context loading, privacy, evidence and repeatable work |
| **[Notes, Memory, Hooks & Automation](../AI/notes-hooks-and-automation.md)** | Detailed setup and comparison of persistent notes, skills, Git/AI hooks, cron and webhooks; testing, failure handling and security controls |
| **[Milestones & Acceptance Criteria](../AI/milestones-and-acceptance-criteria.md)** | Measurable project gates, complete worked cybersecurity example, evidence, reusable templates, handoffs and safe release |
| **[Agent/Project Lanes & Milestones](../AI/agent-project-workflows.md)** | Apply goals, acceptance gates, role-based agents, reviews and resume checkpoints |
| **[Fact-Checking & AI Audits](../AI/verification-and-ai-audits.md)** | Evidence-based checking of claims, sources and agent actions |
| **[Notebooks, GPTs & Plugins](../AI/ai-workspaces-notebooks-and-assistants.md)** | Projects, notebooks, reusable assistants and integrations |
| [Glossary](../GLOSSARY.md) | Acronyms and terms used across the repository (C2, EDR, IoC, TTP, OPSEC, SIEM, etc.) |
| **[OWASP Cheat Sheet Series Reference](../WebAppSecurity/owasp-cheat-sheet-series.md)** | All OWASP application security cheat sheets by topic, a Top 10:2025 map, a finding → fix lookup for reports and an offline mirror |
| **[Cheat Sheet & Reference Index](../Documentation/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md)** | Reviewed system administration, OSINT, wireless, forensics, Bash, SDR, ports and security quick references |
| **[PNWC Cyberdeck Public Reference](../Cyberdeck/README.md)** | Public companion to the proprietary Cyberdeck prototype: network zones, consent-first workflows, hardware status and local-only evidence hashing |
| **[Staged Client Security Assessment Blueprint](../PlayBooks/assessment-service-integration-map.md)** | Consent, OWASP/SCuBA checks, endpoint/DFIR collection, Atomic/Sigma validation, supply-chain checks, findings and retests |
| **[Upstream Security Project Source Register](../Documentation/upstream-security-projects-register.md)** | Verified project links, license considerations, workflow ownership, integration status and maintenance process |
| **[Security API Catalog & Cookbook](../Documentation/security-public-api-catalog.md)** | Curated Public APIs resources for OSINT, threat intelligence, NVD/CISA KEV, supply-chain and web/API assessment |
| **[Curated Technical Documentation](../Documentation/curated-technical-docs.md)** | Links to relevant documentation from Beautiful Docs: GitHub, Git, FreeBSD, FastAPI, Django, PostgreSQL, Redis, Packer and writing standards |
| **[Proxy Types, Froxy & DNS Leak Reference](../OPSEC/proxy-reference-froxy.md)** | Proxy trust comparison, SOCKS5/SSH and public-list risks; Froxy is for isolated research, not high-sensitivity traffic |
| **[Docker Operations & Security Cheat Sheet](../ContainerSecurity/docker-cli-operations-reference.md)** | Inspection-first Docker CLI/Compose commands, daemon/security boundaries, image/volume inventories and destructive-operation cautions |
| **[CLI Field Cheat Sheet (Devhints-informed)](../Documentation/devhints-cli-field-reference.md)** | Original command examples for shell, logs, curl/TLS, rsync, GnuPG, Git, Docker and session management |
| [Cybersecurity Cliff Notes](../cybersecurity_cliff_notes.md) | Quick command reference; the essentials at a glance |
| [Advanced Techniques - Part 1](../advanced_techniques_supplement.md) | Defensive supplement: detection and controls for remote-administration tools, pivoting, cloud identity, containers, and AD abuse |
| [Advanced Techniques - Part 2](../advanced_techniques_part2.md) | Defensive concepts: memory safety and secure builds, identity, endpoint monitoring, web application design, plus a mobile app design summary (canonical checklist in [Mobile/](../Mobile/README.md#-secure-mobile-app-design-defender-checklist)); no exploit development |
| [DIY Hardware & Firmware References](../firmware-hardware-compatibility.md) | Device-first links to current firmware sources; exact board support must be checked upstream |
| [Debian Linux Command Cheat Sheet](../Documentation/LinuxCheatSheet.md) | Linux CLI commands for Debian/Ubuntu/Kali/Parrot |
| [Arch Linux Command Cheat Sheet](../Documentation/ArchLinux_CheatSheet.md) | Linux CLI commands for Arch |
| [BlackArch Linux Cheat Sheet](../Documentation/blackarch.md) | Linux CLI commands for BlackArch |
| **[Wireshark Master Filter List](../Documentation/wireshark-master-filters.md)** | 133 indexed display filters, safe capture/BPF examples, TShark and defensive packet triage |
| **[Wireshark Field Cheat Sheet](../Documentation/wireshark-cheatsheet.md)** | Fast reference for TCP/DNS/DHCP/TLS/QUIC/802.11 and troubleshooting |
| [OSINT Cheat Sheet](../OSINT/OSINT_CHEATSHEET.md) | Quick-reference OSINT cheat sheet |

---

### Maintenance & Historical Reviews:

**Current verification process:** [Repository Verification & Content Completeness Protocol](../Documentation/REPOSITORY-VERIFICATION-PROTOCOL.md) documents evidence grades, executable-code and dependency review, placeholder disposition, limitations of CI, and November 11, 2026 sampled findings. [Repository Maintenance, Worker Roles & Automation](../Documentation/REPOSITORY-MAINTENANCE-OPERATIONS.md) explains CI runners, task lifecycle, release/review gates, monthly triage and safety boundaries. Run [offline quality inventory](../tools/repository_quality_audit.py) locally or consult the [CI inventory workflow](../.github/workflows/repository-quality-inventory.yml) for a continuously updated review queue. A passing CI job is not an end-to-end technical certification.

**Current integration/CI review:** [November 3, 2026 quality report](../Documentation/INTEGRATION-QUALITY-REVIEW-2026-11-03.md) describes the November 3 merged updates, verified checks, corrections and runtime limitations; it is not a current whole-repository audit.

| Resource | Purpose |
|---|---|
| [Repository Reports & Audit Records](../Reports/README.md) | Index of every dated audit, review and remediation record |
| [Factual Accuracy Review (2026-11-28)](../Reports/REVIEW_2026-11-28.md) | Most recent repository-wide review |
| [Audit Findings Register](../Reports/AUDIT_FINDINGS.md) | Historical August assessment and remediation register; read its scope notice |
| [Repository Security Remediation & Staging Plan](../Reports/SECURITY_REMEDIATION_PLAN.md) | Historical October draft; re-verify claims and status against the current branch |
| [Audit Report](../Reports/AUDIT_REPORT.md) | Historical planning proposals, linked to the findings register |

These records describe their dated review scope; they do not certify the current repository.

---

## 🆕 Unique & Personal Content:

Content sourced from PNWC's internal Notion knowledge base and real-world operations - not found in textbooks.

### 🔴 OPSEC & Operations:

- Personal field rules (*"ALWAYS use a 3rd-party network!"*)
- VM isolation and compartmentalization procedures
- Anonymity and identity-separation workflows

### 🔍 OSINT Arsenal:

- About 200 linked tools and services, organized by category
- Automated OSINT VM build scripts
- Full investigation methodology (target profiling → pivot → report)

### 📘 Team Playbooks:

**Purple Team**

- [Purple Team - Simple](../PlayBooks/PurpleTeam_Simple.md)
- [Purple Team - Detailed](../PlayBooks/PurpleTeam_Detailed.md)
- [Purple Team - Multi-Script](../PlayBooks/PurpleTeam_Multi-Scrip.md)

**Blue Team**

- [Blue Team - Incident Response Simple](../PlayBooks/BlueTeam_IncResp_Simple.md)
- [Blue Team - Incident Response Enhanced](../PlayBooks/BlueTeam_IncResp_Enhanced.md)

**Data Engineering, Detection Pipelines & SIEM**

- [Data Engineering Section](../Data-Engineering/README.md)
- [Secure Data Pipelines & Security Automation](../Data-Engineering/data_pipelines.md)
- [Endpoint Visibility](../IncidentResponse/Endpoint-Visibility/README.md)
- [ELK Stack (Elastic) SIEM Deployment](../IncidentResponse/SIEM/elk_stack.md)
- [Wazuh SIEM Deployment](../IncidentResponse/SIEM/wazuh.md)
- [Splunk SIEM Deployment](../IncidentResponse/SIEM/splunk.md)
- [Graylog SIEM Deployment](../IncidentResponse/SIEM/graylog.md)
- [Log Aggregation Guide](../IncidentResponse/log_agg.md)

### 💻 Custom Scripts & Tools:

- **[`pnwc_install_tools.sh`](../Scripts/pnwc_install_tools.sh)** - Cross-distro Linux tool installer (apt · pacman · dnf)
- **[PowerShell](../Scripts/PowerShell)** - 14 scripts: AD testing, SMB auth, brute force, port scanning, reverse shells, system enumeration
- **[Python](../Scripts/Python)** - Scripts for network recon, credential analysis, Bluetooth, web, geolocation, exploitation tools
- **[Bash](../Scripts/Bash)** - System admin, recon, auditing, log analysis utilities (`Scripts/Bash/`)
- **[C](../Scripts/C)** - Low-level utilities: user enumeration, port scanning, system manipulation
- **SQL scripts** - No bundled examples; the unsafe static WordPress account-creation example was retired.
- **[Go](../Scripts/GO)** - (`Scripts/GO/`)

### 🎯 Attack Case Studies & Verified Hardware Research:

The [Case Studies Index](../CaseStudies/README.md) organizes sourced hardware, RFID, key-fob and side-channel disclosures with defensive takeaways. Start with [Unsaflok (three million hotel doors)](../CaseStudies/hardware/unsaflok-3m-hotel-locks.md), [Onity](../CaseStudies/hardware/onity-locks-2012.md), [Tesla Key Fob](../CaseStudies/hardware/tesla-model-s-key-fob-2018.md), or [EUCLEAK](../CaseStudies/hardware/eucleak-yubikey-2024.md).

### 🎯 Attack Case Studies (Historical References):

Browse the [historical case study references](../CaseStudies/README.md#attack-case-studies-historical-references) in the Case Studies Index for Stuxnet, WannaCry, EternalBlue, SolarWinds, Carbanak, NotPetya, and the Snowden / NSA disclosures.

### 🔧 Hardware Arsenal Documented:

| Device | Reference |
|---|---|
| Bit Pirate | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/BitPirate.md) |
| Bus Pirate | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/BusPirate.md) |
| ESP32 Bit Pirate | [Lab Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/esp32-bit-pirate.md) |
| Flipper Zero & Expansion Boards | [Flipper Zero Field Guide](../Documentation/flipper_zero_guide.md) · [CC1101 / nRF24 / AWOK / BW16 / Poltergeist Labs](../Documentation/flipper_zero_guide.md#flipper-zero-expansion-boards-selection-setup--field-assessment-labs) · [Project](https://flipper.net/) |
| GreatFET One | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/GreatFETone.md) |
| HiLetgo USB Logic Analyzer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/HiLetgo.md) |
| Innomaker LA1010 Logic Analyzer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/LA1010.md) |
| JTAGulator | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/JTAGulator.md) |
| M5StickC Plus2 | [HackStarterPack Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/m5stickc-plus2-hackstarterpack.md) |
| Proxmark3 | [Project](https://proxmark.com/) |
| Raspberry Pi Pico / Pico-Ducky | [Lab Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/pico-ducky-lab.md) |
| T48 / TL866-3G IC Programmer | [Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/HardwareHacking/T48_TL866-3G.md) |
| WiFi Pineapple Mark VII | [Authorized Wireless Assessment Guide](../Wardriving/README.md#wifi-pineapple-mark-vii--authorized-wireless-security-assessment) · [Product](https://shop.hak5.org/products/wifi-pineapple) |

### 📟 uConsole & Portable Operations:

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

- ✅ Build background knowledge for certifications such as OSCP+, CEH, GPEN, CySA+ and CISSP (content is not mapped to any exam objective list)
- ✅ Build skills for SOC analyst roles
- ✅ Work as a professional pentester or red teamer
- ✅ Specialize in OSINT, forensics, or hardware security
- ✅ Build automation tooling for security workflows

## Related Files

- [Root README](../README.md) · [START_HERE](../START_HERE.md) · [Credits & Bibliography](../CREDITS.md)
