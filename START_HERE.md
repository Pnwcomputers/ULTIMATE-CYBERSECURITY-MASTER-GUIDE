# 🛡️ Start Here - Your Complete Cybersecurity Guide Collection

<p align="center">
  <img src="assets/cybersecurityguide.png" alt="PNWC Ultimate Cybersecurity Master Guide" width="600"/>
</p>

**⚡ Jump to:** [Quick Start](#-quick-start)

> **Role- and Goal-Based Navigation Guide**  
> Direct paths to readable guide pages for every practitioner role (Red Team, Blue Team, OSINT, Forensics, Homelab, Career), without browsing GitHub's Code file list.

**Developer handbook:** [Software Engineering & Developer Productivity Handbook](Programming/Handbook/README.md).

**Additional development resources:** [Program Lifecycle & Self-Cleanup](./Programming/program-lifecycle-and-cleanup.md) · [Debugging, Testing & Secure Delivery](./Programming/testing-and-delivery.md).

<a id="-purpose--function"></a>
## 🎯 Purpose

Routes readers by role and objective (beginner, pentester, OSCP candidate, blue team, red team, OSINT investigator, hardware hacker) straight to the relevant subset of **human-readable section indexes and guides**. Differs from [README.md](README.md) (flat catalog) by curating a structured path rather than listing everything.

## 📋 When To Use

- **First Visit:** Start here to find your role-specific reading list.
- **Orientation:** When asking "what should I read next for X goal?" rather than looking up a specific command or tool.

## 📑 Table Of Contents

- [Quick Start](#-quick-start)
- [Your Complete Library](#-your-complete-library)
- [Choose Your Path](#-choose-your-path)
- [What You'll Learn](#-what-youll-learn)
- [Get Started Now](#-get-started-now)
- [Legal & Ethical Use Only](#️-legal--ethical-use-only)
- [You're Ready](#-youre-ready)
- [See Also](#-see-also)

## ⚡ Quick Start

**Looking for the PNWC Cyberdeck?** Start at the **[Cyberdeck Public Reference & Project Index](Cyberdeck/README.md)** for the field hardware architecture, authorized assessment workflow, evidence guidance and current status. This companion does not distribute the private application.

**Can't find a topic?** Browse the [Complete Documentation Index](DOCUMENTATION_INDEX.md), including all nested guides.

**Search without a local copy:** [Search guide text on GitHub](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/search?type=code) and enter your topic in the search box (GitHub sign-in is required). [Search Wiki pages](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/wiki) from the Wiki search field. If you have a clone, the [local search helper](tools/search_docs.py) also searches file names and guide text: `python tools/search_docs.py "printer identification dots"`; use `--section CaseStudies` to narrow results or `--all-terms` to require every query word.

Choose your goal, follow the linked guides, and return here for the next stage. Read the [Legal Terms & Disclaimer](LEGAL.md) before testing systems; client or third-party security testing requires clear authorization.

### 🎓 Learning, Research & Career

| Goal | Recommended Route |
|---|---|
| **Learn networking & network engineering** | [Networking Hub](./Networking/README.md) → [Protocol Library](./Documentation/Network-CLI/protocols/README.md) → [Architecture Handbook](./Documentation/Network-Architecture/README.md) → [Isolated Network Labs](./Documentation/Network-CLI/labs/README.md) |
| **Test a wall jack, cable run or PoE device on site** | [Network Testers](./Networking/Network-Testers/README.md) → the guide for your tester → [Copper Network Cabling](./Cabling/copper-network-cabling.md) → [Troubleshooting Playbooks](./Documentation/Network-CLI/troubleshooting/README.md) |
| **Learn programming for security & IT** | [Programming Hub](Programming/README.md) → [Languages Compared](Programming/languages-compared.md) → [Complete Programs](Programming/complete-programs.md) → [Script & Program Index](Programming/script-index.md) |
| **Set up an efficient development workflow** | [Practical Programming Techniques](./Programming/development-techniques.md) → [CLI & Development Environments](./Programming/development-environment.md) → [Testing & Release Workflow](./Programming/development-workflow.md) → [AI Coding & Self-Hosted Agents](./Programming/ai-assisted-development.md) |
| **Write or reuse CLI automation** | [CLI Programming & Automation](Data-Engineering/CLI-Programming/README.md) → [Scripts inventory](Scripts/README.md) → [Data pipeline guidance](Data-Engineering/data_pipelines.md). |
| **New to Cybersecurity** | Start with [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md) → Part I (Foundations) |
| **Understand Everyday Algorithms & Their Security Uses** | [Algorithm Index](Algorithms/README.md) → [Complexity & Data Structures](Algorithms/foundations-and-complexity.md) → [Graphs & Routing](Algorithms/graphs-and-routing.md) → [Offline Labs](Algorithms/labs.md) |
| **Read Hex, ASCII & Binary Data** | [Hexadecimal](./Algorithms/hexadecimal-and-binary-analysis.md) → [ASCII & Unicode](./Algorithms/ascii-and-character-encoding.md) → [Field Reference & Labs](./Algorithms/hex-ascii-field-reference.md) |
| **Explore PageRank, Binary Search, Sorting & Compression** | [Search, Indexing & Ranking](Algorithms/search-sorting-and-indexing.md) → [Compression, Hashing & Cryptography](Algorithms/compression-hashing-and-crypto.md) |
| **Learn Rust For Security Tools & Memory Safety** | [Rust For Cybersecurity](Programming/Rust/README.md) → [Fundamentals](Programming/Rust/rust-fundamentals-for-security.md) → [Hands-On Labs](Programming/Rust/labs/README.md) → [Secure Development](Programming/Rust/secure-rust-development.md) → [Project Ideas](Programming/Rust/project-ideas.md) |
| **Understand How Cryptography Relates To Other Algorithms** | [Cryptographic Algorithmic Parallels](Algorithms/cryptography-parallels.md) → [Cryptography Reference](Cryptography/algorithms.md) → [Applied TLS, KDFs & Identity](Cryptography/applied-crypto.md) |
| **Study historical incidents & hardware disclosures** | [Case Studies Index](./CaseStudies/README.md) → [Historical Attack Analyses](./ENHANCED_MASTER_GUIDE.md#real-world-attack-case-studies) for incident details and defensive lessons. |
| **Need Quick Commands** | Use [Cliff Notes](cybersecurity_cliff_notes.md) for security concepts or the [CLI Field Cheat Sheet](Documentation/devhints-cli-field-reference.md) for everyday Linux, transfer, GPG, Git and Docker commands |
| **Researching source projects for this guide** | [Verified upstream source register](Documentation/upstream-security-projects-register.md) with license and integration status. |
| **Looking for authoritative software or API documentation** | [Curated Technical Docs](Documentation/curated-technical-docs.md) → [Writing conventions](STYLE_GUIDE.md). |
| **Preparing for OSCP** | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md) + [Enhanced Master Guide](ENHANCED_MASTER_GUIDE.md) + [Advanced Techniques Part 2](advanced_techniques_part2.md) (defensive memory-safety concepts, not exploit development; OffSec moved the Buffer Overflow modules out of PEN-200 in its 2023 update) + [Playbooks](PlayBooks/cybersecurity_playbooks.md) |
| **Professional Pentester** | [Pentoo Linux workstation and assessment workflow](Tradecraft/pentoo-linux-guide.md) + [Network Audit Playbook](PlayBooks/NetworkAuditPlayBook.md) + the other master guides as reference |
| **OSINT Investigator** | [OSINT Guide](OSINT/OSINT_GUIDE.md) (canonical technique and tooling) + [OSINT section index](OSINT/README.md) + [Tradecraft/OSINT Threat Intel](Tradecraft/osint-threat-intel.md) (threat intelligence) |
| **Red Team Operator** | [Tradecraft](Tradecraft/README.md) + [Advanced Techniques](advanced_techniques_supplement.md) + [Scripts](Scripts/README.md) |
| **Using AI for research, coding or longer projects** | [Practical AI Usage](AI/ai-usage-interaction-guide.md) → [Domain Vocabulary & Terminology-Driven Prompting](AI/domain-vocabulary-and-terminology-driven-prompting.md) → [Agent/Project Lanes and Resume](AI/agent-project-workflows.md) → [Independent Verification and AI Audits](AI/verification-and-ai-audits.md) → [Projects, Notebooks and Plugins](AI/ai-workspaces-notebooks-and-assistants.md). |
| **Automating work with AI agents** | [Notes, Memory, Hooks & Automation](AI/notes-hooks-and-automation.md) → [Agent Loops, Graphs & Self-Improving Systems](AI/agent-loops-and-graphs.md) → [Agent Reliability & Recovery](AI/agent-reliability-and-recovery.md) → [Agent Threat Modeling & Security](AI/agent-threat-modeling-and-security.md) |
| **AI / LLM Security** | [Specialized Topics Guide](SPECIALIZED_TOPICS_GUIDE.md) (Part I) + [AI Resources](AI/README.md) |

### 🛡️ Security Assessments & Defense

| Goal | Recommended Route |
|---|---|
| **Explore the PNWC Cyberdeck field assessment project** | [Cyberdeck Project Index](Cyberdeck/README.md) → [Architecture](Cyberdeck/docs/ARCHITECTURE.md) → [Wireless Device Operations: Flipper/Pineapple/Marauder/Bruce](Cyberdeck/docs/PORTABLE_WIRELESS_FIELD_DEVICES.md) → [Staged Workflow](Cyberdeck/docs/ASSESSMENT_WORKFLOW.md) → [Evidence & Privacy](Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md). |
| **Building a repeatable client assessment** | [Staged security assessment blueprint](PlayBooks/assessment-service-integration-map.md) → [OWASP verification](WebAppSecurity/owasp-assessment-and-nuclei.md) → [CISA SCuBA](Cloud/m365-scuba-assessment.md) → [Findings and retests](PlayBooks/assessment-findings-lifecycle.md) → [Report templates](Templates/README.md). |
| **Password Hashes, Wordlists & Rainbow Tables** | [Hashcat](Documentation/hashcat-guide.md) → [Wordlists & Candidate Generation](Documentation/wordlists-password-auditing.md) → [Rainbow Tables](Documentation/rainbow-tables-guide.md) for authorized offline auditing. |
| **Network Enumeration & Nmap** | [Nmap Field Guide](Documentation/nmap-guide.md) → [Network Audit Playbook](PlayBooks/NetworkAuditPlayBook.md) → [Network Detection](Tradecraft/network-detection.md). |
| **Authentication & Web-Input Validation** | [Hydra Credential Auditing](Tradecraft/hydra-guide.md) + [sqlmap SQLi Testing](WebAppSecurity/sqlmap-guide.md), using synthetic accounts & lab apps. |
| **Security Frameworks & Routers** | [Metasploit](Tradecraft/metasploit-framework-guide.md) + [RouterSploit](Tradecraft/routersploit-guide.md) for scoped labs & firmware verification. |
| **Phishing, Geolocation & OSINT** | [Zphisher Threat Analysis](Tradecraft/zphisher-threat-analysis.md), [Seeker Privacy Risks](Tradecraft/seeker-geolocation-threat-analysis.md) & [Sherlock OSINT](OSINT/sherlock-guide.md). |
| **Validating SIEM and endpoint detections** | [Atomic Red Team/Sigma lab](PlayBooks/purple-team-detection-validation.md) → [Wazuh detection rule verification](IncidentResponse/SIEM/detection-content-validation.md) → [Detection Engineering labs](IncidentResponse/DetectionEngineering/README.md) → [DFIR triage](IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md). |
| **Understand IDS Pattern Matching, Sliding Windows & Alert Scoring** | [Detection & Recommendation Algorithms](Algorithms/detection-and-recommendations.md) → [Offline Algorithm Labs](Algorithms/labs.md) → [Unified Detection Architecture](IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md). |
| **Auditing code, dependencies or containers** | [SBOM, Scorecard, Gitleaks and signature workflow](ContainerSecurity/software-supply-chain-assessment.md) → [SBOM & dependency analysis](ContainerSecurity/sbom-and-dependency-analysis.md) → [Signing & provenance](ContainerSecurity/signing-and-provenance.md) → [CI/CD threat model & GitHub Actions](ContainerSecurity/ci-cd-threat-model-and-github-actions.md); observed tool behavior in the [supply-chain tooling lab](ContainerSecurity/labs/supply-chain/README.md). |
| **Testing backups and ransomware recovery** | [Ransomware Response Playbook](PlayBooks/ransomware-response-playbook.md) → [short checklist](PlayBooks/cybersecurity_playbooks.md#playbook-2-ransomware-incident) → [Backup & Restore Recovery Lab](IncidentResponse/Recovery/labs/backup-restore/README.md) (CI-observed append-only backup and pre-event restore on synthetic files) → [Incident Response](IncidentResponse/README.md). |
| **Recovering files from a failing, formatted or deleted drive** | [Drive Assessment & Forensic Write Blocking](IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) → [PNWC Recovery Console](HardwareTesting/recovery/README.md) (customer drives you are authorized to work on) |
| **Blue Team / SOC** | [Incident Response](IncidentResponse/README.md) + [Tsurugi Bento field response](IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md) + [Blue Team Playbooks](PlayBooks/README.md) + [SIEM Guides](IncidentResponse/SIEM/README.md) |
| **Security API and threat-feed references** | [Security API Catalog](Documentation/security-public-api-catalog.md) → [OSINT API toolkit](OSINT/Playbook/tools_api.md) → [API ingestion guidance](Data-Engineering/Phase2/api_file_ingestion.md) |
| **Web App Pentester** | [Web Application Security](WebAppSecurity/README.md) ([OWASP Top 10](WebAppSecurity/owasp-top-10.md) + [Methodology](WebAppSecurity/methodology.md) + [OWASP Cheat Sheet Series](WebAppSecurity/owasp-cheat-sheet-series.md) for remediation) |
| **Securing or testing an API** | [API threat modeling](WebAppSecurity/api-threat-modeling.md) → [API authorization](WebAppSecurity/api-authorization.md) → [OAuth 2.0 & OIDC implementation](WebAppSecurity/oauth-oidc-implementation.md) → [Session & token lifecycle](WebAppSecurity/session-and-token-lifecycle.md) → [Rate limiting & resource exhaustion](WebAppSecurity/rate-limiting-and-resource-exhaustion.md) → [File upload & parser boundaries](WebAppSecurity/file-upload-and-parser-boundaries.md) → [Secure error handling](WebAppSecurity/secure-error-handling.md) → [Webhooks, GraphQL & gRPC](WebAppSecurity/webhooks-graphql-and-grpc.md); observed behaviour in the [secure API lab](WebAppSecurity/labs/secure-api/README.md). |
| **Cloud Security** | [Cloud Security](Cloud/README.md) ([AWS](Cloud/aws.md) · [Azure/Entra ID](Cloud/azure.md) · [GCP](Cloud/gcp.md) · [Cloud Identity](Cloud/Identity/README.md)) |
| **Compliance / Auditor** | [Compliance & GRC](Compliance/README.md) ([Frameworks](Compliance/frameworks.md) · [Regulations](Compliance/regulations.md)) |

### 🧰 Infrastructure, Hardware & Field Work

| Goal | Recommended Route |
|---|---|
| **Learn cable types, connectors & loss** | [Cabling Hub](Cabling/README.md) → [Copper & PoE](Cabling/copper-network-cabling.md) → [Fiber & SFP](Cabling/fiber-optics-and-transceivers.md) → [RF & Coax](Cabling/rf-antenna-and-coax.md) → [Power & Loss](Cabling/power-signal-loss-and-amplification.md) |
| **Choose or diagnose a cable run** | [Cable Selection & Signal Integrity](HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) → [Circuit Design wiring and connectors](HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables) → [Network taps](Documentation/network-taps-and-packet-visibility.md) to compare optical loss, insertion risks, and non-inline mirroring. |
| **Need Docker or Compose diagnostics** | [Docker Operations Cheat Sheet](ContainerSecurity/docker-cli-operations-reference.md) → [Container Runtime Security](ContainerSecurity/containers.md) for host/socket risks and hardening. |
| **Container / Kubernetes Security** | [Container & Kubernetes Security](ContainerSecurity/README.md) ([Containers](ContainerSecurity/containers.md) · [Docker CLI/Compose](ContainerSecurity/docker-cli-operations-reference.md) · [Kubernetes](ContainerSecurity/kubernetes.md)) → [Admission, RBAC & NetworkPolicy](ContainerSecurity/kubernetes-admission-rbac-and-network-policy.md) · [Workload identity & secrets](ContainerSecurity/workload-identity-and-secrets.md) · [Runtime detection](ContainerSecurity/container-runtime-detection.md); observed cluster behavior in the [admission lab](ContainerSecurity/labs/k8s-admission/README.md) |
| **Encrypted USB / Hardware Storage** | [Encrypted Storage](Cryptography/encrypted-storage.md) → [PhantomDrive research](Cryptography/phantomdrive-guide.md) for an experimental hidden-volume example. |
| **Hardware Hacker** | [Hardware Hacking](HardwareHacking/README.md) (concepts, safety and setup) + [Specialized Topics Guide](SPECIALIZED_TOPICS_GUIDE.md) (Parts II–III; technique depth and code) + [Enhanced Master Guide](ENHANCED_MASTER_GUIDE.md) (device arsenal) + [Device-First Firmware References](firmware-hardware-compatibility.md); see [Bruce hardware labs](Documentation/bruce_firmware.md#exercise-b7--repeatable-bruce-board-qualification), [RaspyJack Pi lab](Homelab/workflows/self-hosted_network_attacks.md#raspyjack--raspberry-pi-portable-assessment-workflow), [Evil-M5](Documentation/evil_m5.md#evil-m5-firmware-qualification--authorized-deployment-labs) and [LAB5 C5 Monster/JanOS](Documentation/microcontroller_wifi_testing.md#lab5-c5-monster--projectzero-janos-field-assessment). |
| **Hak5 WiFi Pineapple & Payload Labs** | [Mark VII setup and five campaigns](Wardriving/README.md#optimized-mark-vii-setup--campaign-configuration) → [Pager User/Recon/Alert & sideloading](Wardriving/README.md#wifi-pineapple-pager--payloads-sideloading--defensive-labs) → [cross-device payload compatibility](HardwareHacking/README.md#hak5-payload-ecosystem-official--side-loaded-code). |
| **Passive Bluetooth & BLE Packet Sniffing** | [Scanning, Raw Capture & Privacy](Documentation/bluetooth-passive-scanning-sniffing.md) → [Bluetooth Hardware Matrix](Documentation/bluetooth-radio-adapter-guide.md). |
| **SBCs, Firmware & External Modules** | [SBC & Add-On Compatibility](Documentation/sbc-radio-addon-compatibility.md) → [Device-First Firmware](Documentation/device-firmware-list.md). |
| **Identify & Track Authorized Network Devices** | [NetAlertX](Documentation/netalertx-device-discovery-monitoring.md) → [Device Inventory Tool Comparison](Documentation/network-device-discovery-comparison.md) → [Segmentation](Documentation/network-segmentation-dmz-acl-vlan.md). |
| **Deploy Wazuh, Snort 3 & nzyme Together** | [Unified Detection Architecture](IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) → [Wazuh](IncidentResponse/SIEM/wazuh.md) + [Snort 3](IncidentResponse/IDS%26IPS/snort.md) + [nzyme](IncidentResponse/IDS%26IPS/nzyme_wids.md) → [Wireshark Casework](Documentation/wireshark-defensive-investigations.md). |
| **Detect Wireless Threats & Portable Security Tools** | [Counter-Surveillance & Device Threats](Documentation/counter-surveillance-wireless-threats.md) → [802.11 Deauth](Documentation/wifi-deauthentication-detection.md) → [Wireshark Casework](Documentation/wireshark-defensive-investigations.md). |
| **MITM, DNS Hijack & Encrypted DNS** | [MITM Detection & Prevention](Documentation/mitm-detection-prevention.md) → [DNSSEC, DoH & DoT](Documentation/dns-hijacking-secure-dns.md). |
| **DMZ, VLAN Tagging, ACL & Port Mirroring** | [Segmentation & DMZ Architecture](Documentation/network-segmentation-dmz-acl-vlan.md) → [LAN TAPs & SPAN](Documentation/network-taps-and-packet-visibility.md). |
| **LAN TAPs & Wired IDS Visibility** | [TAPs, Throwing Star & SPAN](Documentation/network-taps-and-packet-visibility.md) → [Proxmox Sensor Visibility](Homelab/proxmox-security-monitoring-visibility.md). |
| **Choosing Wi-Fi & Bluetooth Adapters** | [Wi-Fi Adapter Comparison](Documentation/wifi-adapter-selection-guide.md) + [Bluetooth/BLE & RF Hardware](Documentation/bluetooth-radio-adapter-guide.md) → [Wireless Tool Index](Documentation/wireless-toolkit-reference.md). |
| **Wireless Assessment Tools** | [Aircrack-ng](Documentation/Aircrack-ng_Commands.md), [Kismet](Wardriving/kismet.md), [Fern](Documentation/fern-wifi-cracker-guide.md), [Wifite](Documentation/wifite-guide.md), [Pixiewps](Documentation/pixiewps-guide.md), [Spooftooph](Documentation/spooftooph-guide.md) & [BlueMaho](Documentation/bluemaho-guide.md). |
| **Wardriving / Wireless Surveys** | [Wardriving](Wardriving/README.md) → [Field Workflow](Wardriving/field-workflow.md) → [Data Handling](Wardriving/data-handling.md); compare [standalone Marauder](Documentation/WiFiMarauder_Guide.md#dedicated-standalone-marauder-deployment-playbook), [Flipper Marauder](Documentation/flipper_zero_guide.md#flipper-marauder-companion-deployment-labs), [Biscuit](Wardriving/biscuit.md#ecosystem-assessment-labs--deployment-examples), [OUI-SPY](Documentation/microcontroller_wifi_testing.md#oui-spy-unified-blue--authorized-detection-labs), SigRoam, AWOK, Wardrive Go and Kismet by their actual hardware role. |
| **SDR / RF / Space** | [SDR](SDR/README.md) (canonical SDR/RF section) + [SpaceSecurity](SpaceSecurity/README.md) + [Specialized Topics Guide](SPECIALIZED_TOPICS_GUIDE.md) (Part V space security; Part VI is an SDR summary that links into SDR/) |
| **Reverse Engineering / Binary Analysis** | [Reverse Engineering](ReverseEngineering/README.md) + [REMnux Malware Analysis](ReverseEngineering/remnux-malware-analysis-guide.md) + [Ghidra Master Guide](ReverseEngineering/ghidra-guide-index.md) + [vx-underground samples](ReverseEngineering/vx-underground.md) + [Homelab](Homelab/README.md) |
| **Data Engineering / Pipelines** | [Data Engineering](Data-Engineering/README.md) + its phased learning path and [secure pipeline guide](Data-Engineering/data_pipelines.md) |
| **Portable Cyberdeck Network & Hardware Design** | [PNWC Cyberdeck Reference](Cyberdeck/README.md) → [Hardware & Feature Status](Cyberdeck/docs/HARDWARE_AND_STATUS.md). Separate from the ClockworkPi uConsole. |
| **Design printable cases, mounts & adapters (CAD)** | [CAD & 3D Printing](CAD/README.md) → [OpenSCAD Fundamentals](CAD/OpenSCAD/01-fundamentals.md) → [Mockups & Fit Checks](CAD/OpenSCAD/03-mockups-and-fit-checks.md) → [T-Embed + GPS Cradle Tutorial](CAD/OpenSCAD/04-tutorial-gps-cradle.md) → [Design for Printing](CAD/OpenSCAD/05-design-for-printing.md) → [Mechanical Movements](CAD/OpenSCAD/07-mechanical-movements.md) |
| **uConsole Setup** | [uConsole index](uConsole/README.md) · [CM4 safety review](uConsole/CM4-SAFETY-REVIEW.md) · [CM5 recovery](uConsole/CM5-DISPLAY-RECOVERY.md) · [Specialized Topics](SPECIALIZED_TOPICS_GUIDE.md) |
| **Mobile Platform Pentesting** | [Mobile Security](Mobile/README.md) + [Mobile Pentest SOP](Mobile/mobile_pentest_sop.md) + [NetHunter Setup](Mobile/OnePlus_A6003/Kali_NetHunter.md) |

### 🔐 Privacy, Identity & Data Protection

| Goal | Recommended Route |
|---|---|
| **Comparing proxies, SOCKS, VPNs or Tor** | [Proxy Types and Froxy Research](OPSEC/proxy-reference-froxy.md) → [Anonymity Layering](OPSEC/anonymity-layering.md). Do not use unknown public proxies for client data. |
| **Cryptography** | [Cryptography](Cryptography/README.md) ([Algorithms](Cryptography/algorithms.md) · [Applied](Cryptography/applied-crypto.md) · [Classical & Leetspeak](Cryptography/Classical/README.md)) |
| **Security Keys / FIDO2 / Passkeys** | [Hardware Keys & Passkeys](Cryptography/security-keys-passkeys.md) → [SoloKeys](Cryptography/solokeys-guide.md) for enrollment and device verification. |
| **Journalist / Confidential Sources / Press Freedom** | [Press Freedom & Source Safety](OPSEC/press-freedom/README.md) → [Device & Network Protection](OPSEC/press-freedom/device-network-protection.md) → [Data Retention](OPSEC/press-freedom/data-retention-removal.md) → [Duress & Seizure Plan](OPSEC/press-freedom/duress-seizure-response.md). |
| **Privacy Workstation / USB Setup** | [OPSEC](OPSEC/README.md) + [Whonix + Kicksecure USB](OPSEC/whonix-kicksecure-usb-guide.md) or [Tails USB](OPSEC/tails-usb-setup-guide.md); choose the workflow before installation |

### 📚 Curated Research & Training

| Resource | Why Read It |
|---|---|
| [M5StickC Plus2 Hardware Lab](HardwareHacking/m5stickc-plus2-hackstarterpack.md) | Portable hardware exercises |
| [Cypherpunk Toolkit Review](Documentation/cypherpunk-pentesting-toolkit-review.md) | Historical projects and cautions |
| [Awesome OSINT List](OSINT/awesome-osint-list-curated.md) | Curated research sources |
| [Security GitHub Ecosystems](Documentation/awesome-hacking-collections-integration.md) | Browse [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) and [h4cker](https://github.com/The-Art-of-Hacking/h4cker) topic collections; independently verify downstream projects |
| [Ethical CTF Pathways](PlayBooks/security-training-lab-pathways.md) | Safe training exercises |

**Featured Blue Team Sequence:** [Incident Response](IncidentResponse/README.md) → [SIEM/Wazuh](IncidentResponse/SIEM/README.md) → [Wireless IDS](IncidentResponse/IDS%26IPS/readme.md) → [Honeypots](IncidentResponse/HoneyPot/readme.md) → [Honeypot-to-Wazuh Reporting](IncidentResponse/HoneyPot/wazuh-honeypot-integration.md).

## 📚 Your Complete Library

### 🏆 Primary Guides

| Guide | Coverage |
|---|---|
| [Ultimate Cybersecurity Master Guide](ultimate_cybersecurity_master_guide.md) | Fundamentals, methodology, testing lifecycle and foundational skills |
| [Enhanced Cybersecurity Master Guide](ENHANCED_MASTER_GUIDE.md) | Practical workflows, operational considerations, OPSEC and case studies |
| [Specialized Topics Guide](SPECIALIZED_TOPICS_GUIDE.md) | AI, hardware, uConsole, space security, SDR/RF and specialized labs |
| [PNWC Cyberdeck Public Reference](Cyberdeck/README.md) | Portable network assessment project with staged methods, architecture, and evidence workflows |
| [Complete Documentation Index](DOCUMENTATION_INDEX.md) | All linked Markdown guides organized by repository section |

---

### 📖 Quick Reference

| Resource | Description |
|----------|-------------|
| **[Image and Diagram Index](assets/README.md)** | Maps explanatory diagrams to their respective guides, including new FIDO2, encrypted-storage, and source-protection illustrations |
| **[Glossary](GLOSSARY.md)** | Acronyms and terms used across the repository |
| **Browse by [Role](metadata/by-role.md), [Level](metadata/by-level.md), [Evidence](metadata/by-evidence.md) or [ATT&CK Technique](metadata/by-technique.md)** | Filtered guide lists; labels are being added gradually, so use the full index when something is missing |
| **[Repository Maintenance & Automation](Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md)** | CI workers, issues/tasks, contributor setup, periodic checks and reviewed updates |
| **[Repository Verification Protocol](Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)** | Technical source evidence, code/links verification and honest handling of untested examples |
| **[Cheat Sheet & Reference Index](Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md)** | One readable index for reviewed Linux/Arch, network, wireless, Bash, OSINT, IR, SDR and general reference material |
| **[Cybersecurity Cliff Notes](cybersecurity_cliff_notes.md)** | Quick command reference; the essentials at a glance |
| **[Wireshark Field Cheat Sheet](Documentation/wireshark-cheatsheet.md)** | Quick GUI/CLI packet analysis, 802.11, DNS/DHCP, TCP and TLS filter examples |
| **[Wireshark Master Filter List](Documentation/wireshark-master-filters.md)** | Searchable reference and 133 tested display filters for detailed investigations |
| **[Linux Command Cheat Sheet](Documentation/LinuxCheatSheet.md)** | Most-used Linux CLI commands for Debian/Ubuntu/Kali/Parrot/Arch |
| [Device Firmware List](./Documentation/device-firmware-list.md) | Hardware-first firmware and installation choices |
| [ESP32 & Related Firmware Catalog](./Documentation/esp32-security-firmware-catalog.md) | Verified upstream references, target examples & maintenance signals |
| [Firmware Web Flashers](./Documentation/firmware-web-flashers.md) | Dedicated installers & multi-device/multi-firmware tools |
| **[Device-First Firmware References](firmware-hardware-compatibility.md)** | Current source links; check exact board and release support upstream |

---

### 🚀 Advanced Techniques

| Guide | Description |
|-------|-------------|
| **[Advanced Cybersecurity Techniques - Part 1](advanced_techniques_supplement.md)** | Defensive supplement: detection and controls for remote-administration tools, pivoting, cloud identity, containers, and AD abuse |
| **[Advanced Cybersecurity Techniques - Part 2](advanced_techniques_part2.md)** | Defensive concepts: memory safety and secure builds, identity, endpoint monitoring, web application design, plus a mobile app design summary (canonical checklist in [Mobile/](Mobile/README.md#-secure-mobile-app-design-defender-checklist)); no exploit development |

---

### 🗂️ Operational Sections

| Section | Description |
|---------|-------------|
| 📍 **[Wardriving](Wardriving/README.md)** | Authorized wireless mapping, GPS inventory, firmware compatibility, phone-based and Kismet collection |
| 📋 **[Operational Playbooks](PlayBooks/cybersecurity_playbooks.md)** | Field-ready playbooks for professional network & WiFi security audits and pentests |
| 🔍 **[OSINT Guide, Tools & Techniques](OSINT/OSINT_GUIDE.md)** | OSINT methodology, categorized discovery tools and investigation workflows |
| 🗂️ **[Report Templates](Templates/README.md)** | Assessment, finding, executive summary, remediation, retest, incident timeline, custody, detection validation and cloud assessment templates with filled examples |
| 🕵️ **[Tradecraft](Tradecraft/README.md)** | Offensive tradecraft; AD attacks, C2 frameworks, AV/EDR evasion, LOLBins, network detection evasion, threat intel |
| 🕸️ **[Web Application Security](WebAppSecurity/README.md)** | OWASP Top 10 deep-dive and web app pentest methodology (Burp workflow, injection/access-control/API testing) |
| ☁️ **[Cloud Security](Cloud/README.md)** | AWS, Azure/Entra ID, and GCP - shared responsibility, misconfigurations, attack surface, and hardening; [Cloud Identity](Cloud/Identity/README.md) for cross-provider identity security |
| 📋 **[Compliance & GRC](Compliance/README.md)** | Frameworks (NIST CSF 2.0, ISO 27001, SOC 2, PCI DSS, CIS) and regulations (GDPR, HIPAA, CCPA) with control mapping |
| 📦 **[Container & Kubernetes Security](ContainerSecurity/README.md)** | Image/runtime security, container escape, and Kubernetes hardening (RBAC, Pod Security Standards) |
| 🔐 **[Cryptography](Cryptography/README.md)** | Current vs deprecated algorithms, applied crypto (TLS, password storage, key management), post-quantum, classical ciphers & leetspeak |
| 🔑 **[FIDO2 & Security Keys](Cryptography/security-keys-passkeys.md)** | FIDO certification levels, synced/device-bound passkeys, SoloKeys enrollment and account recovery |
| 💾 **[Encrypted Drives](Cryptography/encrypted-storage.md)** | BitLocker, VeraCrypt, LUKS and experimental PhantomDrive USB study |
| 📰 **[Press Freedom & Source Protection](OPSEC/press-freedom/README.md)** | Journalists and newsrooms: source confidentiality, device security, lawful retention, coercion and seizure response |
| 🔴 **[OPSEC](OPSEC/README.md)** | Operational security; anonymity workflows, VM setup, personal rules for professionals |
| 🧳 **[PNWC Cyberdeck Public Reference](Cyberdeck/README.md)** | Portable field-network reference, architecture, staged authorization and offline evidence utility |
| 🏠 **[Homelab Guides](Homelab/README.md)** | Building and maintaining safe, isolated labs for offensive and defensive practice |
| 🚨 **[Incident Response](IncidentResponse/README.md)** | Blue Team operations; threat detection, log aggregation, artifact analysis, SIEM setup |
| 💻 **[Scripts](Scripts/README.md)** | Security automation; Bash, Python, PowerShell, C, Go, Ducky scripts |
| 🦀 **[Rust For Cybersecurity](Programming/Rust/README.md)** | Memory safety and its limits, Cargo crates and supply-chain controls, secure coding, Rust tools and malware, and four tested offline labs |
| 📋 **[Checklists](Checklists/README.md)** | Pre-engagement, testing, and post-engagement checklists |
| 🛡️ **[Hardening & Defensive Baselines](Hardening/README.md)** | Email authentication, patch management and endpoint baselines for Windows, Linux & macOS |
| 🔬 **[Reverse Engineering](ReverseEngineering/README.md)** | Ghidra binary analysis, scripting, headless processing, and comparison workflows |
| 🗄️ **[Data Engineering](Data-Engineering/README.md)** | Phased learning path, ingestion, storage, orchestration, observability, testing, and recovery |
| 📄 **[PDF Resources](PDF/README.md)** | Curated PDF references and guides |
| 📚 **[Documentation](Documentation/README.md)** | Supplemental technical documentation and cheat sheets |

## 🎯 Choose Your Path

### 🌱 Beginner Path

| Step | Guide / Activity |
|---|---|
| 1 | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md); Foundations (Parts I–II) |
| 2 | [Cliff Notes](cybersecurity_cliff_notes.md); Practice commands |
| 3 | [OSINT Guide](OSINT/OSINT_GUIDE.md); Reconnaissance · [Enhanced Master Guide](ENHANCED_MASTER_GUIDE.md); Real-world context |
| 4 | Setup Kali Linux VM → Join [HackTheBox](https://hackthebox.com) or [TryHackMe](https://tryhackme.com/) |

### 💼 Professional Pentester Path

| Step | Guide / Activity |
|---|---|
| 1 | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md); Foundations |
| 2 | [Enhanced Master Guide](ENHANCED_MASTER_GUIDE.md); Operational context |
| 3 | [Tradecraft](Tradecraft/README.md); AD, C2, evasion, LOLBins |
| 4 | [Operational Playbooks](PlayBooks/cybersecurity_playbooks.md); Field procedures |
| 5 | [Advanced Techniques; Part 1](advanced_techniques_supplement.md) |
| 6 | [Advanced Techniques; Part 2](advanced_techniques_part2.md) |
| 7 | [Scripts](Scripts/README.md); Automate everything |
| 8 | Use entire repo as daily reference |

### 🎓 OSCP Certification Path

| Step | Guide / Activity |
|---|---|
| 1 | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md); Foundations |
| 2 | [OSINT Guide](OSINT/OSINT_GUIDE.md) + [Nmap Field Guide](Documentation/nmap-guide.md); Reconnaissance |
| 3 | [Advanced Techniques; Part 2](advanced_techniques_part2.md); defensive memory-safety concepts, with the master guide's [Buffer Overflow Exploitation](ultimate_cybersecurity_master_guide.md#buffer-overflow-exploitation) outline for the attack workflow (Buffer Overflow modules left PEN-200 in the 2023 update) |
| 4 | [Operational Playbooks](PlayBooks/cybersecurity_playbooks.md); Methodology |
| 5 | [Practice with PWK Labs](https://www.offsec.com/blog/pwk-labs-success/) |

### 🛡️ Blue Team / SOC Analyst Path

| Step | Guide / Activity |
|---|---|
| 1 | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md); Part VII (Defensive Security) |
| 2 | [Incident Response](IncidentResponse/README.md); Detection, triage, response procedures |
| 3 | [Incident Response/SIEM](IncidentResponse/SIEM/README.md); ELK, Wazuh, Splunk, Graylog setup |
| 4 | [Blue Team Playbooks](PlayBooks/README.md); Incident response, phishing analysis, unauthorized access |
| 5 | [Tradecraft](Tradecraft/README.md); Understanding what you're defending against |

### 🔴 Red Team Operator Path

| Step | Guide / Activity |
|---|---|
| 1 | [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md); Part IV (Exploitation) |
| 2 | [Tradecraft](Tradecraft/README.md); AD attacks, C2 frameworks, AV/EDR evasion, LOLBins |
| 3 | [Advanced Techniques; Part 1 & 2](advanced_techniques_supplement.md) |
| 4 | [OPSEC](OPSEC/README.md); Stay invisible |
| 5 | [Scripts](Scripts/README.md); Offensive automation |

### 🔍 OSINT Investigator Path

| Step | Guide / Activity |
|---|---|
| 1 | [OSINT Guide](OSINT/OSINT_GUIDE.md); Full methodology and a categorized tool catalog |
| 2 | [Tradecraft/OSINT Threat Intel](Tradecraft/osint-threat-intel.md); IOC operationalization, threat intel platforms |
| 3 | [OSINT Investigator Playbook](OSINT/Playbook/README.md) + [manual investigation guide](OSINT/Playbook/investigation_guide.md); Case management and evidence collection |
| 4 | [Scripts/Python](Scripts/README.md); OSINT automation |

### 🔧 Hardware Hacker Path

| Step | Guide / Activity |
|---|---|
| 1 | [Hardware Hacking](HardwareHacking/README.md); Concepts, safety and bench setup → [Chapter 1: Threat Modeling](HardwareHacking/Chapter1.md) → [Chapter 2: Electrical Fundamentals](HardwareHacking/Chapter2.md) (UART, SPI, I²C, JTAG/SWD, firmware dump triage) |
| 2 | [Specialized Topics Guide](SPECIALIZED_TOPICS_GUIDE.md#part-ii-hardware-hacking); Part II technique depth and code · [Enhanced Master Guide](ENHANCED_MASTER_GUIDE.md#hardware--device-arsenal); Device arsenal |
| 3 | [Firmware & Hardware Compatibility](firmware-hardware-compatibility.md) |
| 4 | Get hardware tools (Flipper Zero, WiFi Pineapple, HackRF, etc.) |
| 5 | Practice: Firmware extraction, programming, reverse engineering |

### 🌐 Network Engineer & Troubleshooting Path

| Step | Guide / Activity |
|---|---|
| 1 | [Network Device CLI Library](Documentation/Network-CLI/README.md); Find your platform, now including Arista EOS, Dell OS10, Cisco Business, SONiC, TP-Link Omada, PAN-OS, Check Point Gaia, SonicOS, Open vSwitch, Proxmox VE, FRRouting and OpenBSD · [Cross-vendor cheat sheet](Documentation/Network-CLI/cheat-sheet.md) |
| 2 | [Protocol Library](Documentation/Network-CLI/protocols/README.md); Packet diagrams, failure signatures and Wireshark display filters |
| 3 | [Troubleshooting Playbooks](Documentation/Network-CLI/troubleshooting/README.md); Ten multivendor playbooks that start with read-only checks |
| 4 | [Practice Labs](Documentation/Network-CLI/labs/README.md); Isolated, text-defined topologies · [Lab platforms compared](Documentation/Network-CLI/labs/lab-platforms.md) |
| 5 | [netkit Toolkit](Documentation/Network-CLI/toolkit/README.md); Review saved device output offline before touching a device |
| 6 | [Printable Sheets](Documentation/Network-CLI/printables/README.md); US Letter references for the bench or the field |

## 🏆 What You'll Learn

✅ Complete penetration testing methodology  
✅ Network reconnaissance and enumeration  
✅ Vulnerability assessment and exploitation  
✅ Active Directory attacks and defense  
✅ C2 frameworks and AV/EDR evasion  
✅ Memory-safety defenses and a buffer-overflow workflow outline  
✅ IoT and hardware hacking (JTAG/SWD)  
✅ Mobile device security (Android/iOS)  
✅ OSINT investigation workflows  
✅ Threat intelligence and IOC operationalization  
✅ Incident response and SIEM operations  
✅ Network defense and hardening  
✅ Python and Bash security automation  
✅ Professional report writing  
✅ Legal and ethical considerations  

## 🚀 Get Started Now

### Today
1. Read this file completely ✅
2. Open [Ultimate Master Guide](ultimate_cybersecurity_master_guide.md)
3. Start with Part I (Foundations)
4. Setup Kali Linux VM

### This Week
- Complete Master Guide Parts I–II
- Practice commands from [Cliff Notes](cybersecurity_cliff_notes.md)
- Join [HackTheBox](https://hackthebox.com) or [TryHackMe](https://tryhackme.com/)
- Explore your [Homelab Guides](Homelab/README.md) and setup a lab

### This Month
- Finish Master Guide
- Work through [Tradecraft](Tradecraft/README.md) section
- Complete 5 CTF machines
- Start certification study

## ⚠️ Legal & Ethical Use Only

🚫 **NEVER** test systems without written permission  
🚫 **NEVER** use for illegal activities  
✅ **ALWAYS** get written authorization  
✅ **ALWAYS** act ethically  
✅ **ALWAYS** follow the law  

See [LEGAL.md](LEGAL.md) for full terms of use.

## 💪 You're Ready

**Everything you need to:**
- Start your cybersecurity career
- Pass major certifications (OSCP, CEH, GPEN)
- Conduct professional penetration tests
- Run red team operations
- Defend networks and respond to incidents
- Investigate with OSINT

**Now go build something amazing. 🚀**

---

*Use wisely. Use legally. Use ethically.*  
*Good luck on your cybersecurity journey!*

---

*Built by [Pacific Northwest Computers](https://www.pnwcomputers.com) | [pnwcomputers.com](https://www.pnwcomputers.com)*

<a id="related-files"></a>
## 📎 See Also

| Resource | Description |
|---|---|
| [README.md](README.md) | Full repo index |
| [ENHANCED_MASTER_GUIDE.md](ENHANCED_MASTER_GUIDE.md) | Main comprehensive guide |
| [SPECIALIZED_TOPICS_GUIDE.md](SPECIALIZED_TOPICS_GUIDE.md) | Specialized topics guide |
| [Press Freedom & Source Safety](OPSEC/press-freedom/README.md) | Reporter/source digital-security and duress preparation |
| [Diagram and Image Asset Index](assets/README.md) | Visual walkthroughs and section-specific diagrams |
| [LEGAL.md](LEGAL.md) | Legal terms before using any technique |

---

<!-- guide-footer -->
[Master Index](./README.md) | [Start Here](./START_HERE.md) | [Documentation Index](./DOCUMENTATION_INDEX.md) | [Legal Notice](./LEGAL.md)
<!-- /guide-footer -->
