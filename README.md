# 🛡️ Ultimate Cybersecurity Master Guide

<p align="center">
  <img src="./assets/cybersecurityguide.png" alt="PNWC Ultimate Cybersecurity Master Guide" width="600"/>
</p>

<p align="center"><strong>Professional Cybersecurity Knowledge Base · Red Team · Blue Team · Purple Team</strong></p>

<p align="center">
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/guide-tests.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/guide-tests.yml/badge.svg" alt="Guide tests"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/link-check.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/link-check.yml/badge.svg" alt="Link check"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/markdownlint.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/markdownlint.yml/badge.svg" alt="Markdown lint"/></a>
  <a href="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/code-quality.yml"><img src="https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/workflows/code-quality.yml/badge.svg" alt="Code quality"/></a>
  <img src="https://img.shields.io/github/last-commit/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE" alt="Last commit"/>
  <a href="./LEGAL.md"><img src="https://img.shields.io/badge/Use-Authorized_only-yellow" alt="Authorized use only - see LEGAL.md"/></a>
</p>

A curated, CI-checked cybersecurity knowledge base from [Pacific Northwest Computers](https://pnwcomputers.com): original guides, field playbooks, tested labs and source examples covering offensive, defensive and operational security. Read the [Legal and Responsible Use Notice](./LEGAL.md) before using any tool or technique.

> "It ain't what you don't know that gets you into trouble. It's what you know for sure that just ain't so."

**Ways to browse:** this page · [START_HERE](./START_HERE.md) (by role or goal) · [Guide Catalog](./Documentation/guide-catalog.md) (every curated listing) · [Complete Documentation Index](./DOCUMENTATION_INDEX.md) (every page) · [Project Wiki](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/wiki)

---

## 🎯 Start Here

| I Want To... | Start Here |
|---|---|
| Browse Every Documentation Page | [Complete Documentation Index](./DOCUMENTATION_INDEX.md) |
| Learn programming for security & IT work | [Programming Hub](./Programming/README.md): languages, recipes, templates and complete programs |
| Find an existing script by purpose & language | [Script & Program Index](./Programming/script-index.md) |
| Build or reuse CLI automation | [CLI Programming & Automation](./Data-Engineering/CLI-Programming/README.md) |
| Choose or troubleshoot a cable run | [Cable Selection & Signal Integrity](./HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) |
| Learn cable types, connectors, lengths & loss | [Cabling Hub](./Cabling/README.md): copper, fiber/SFP, RF coax, AV, power |
| Search Guide Text on GitHub | [Open repository code search](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/search?type=code) — Enter your topic in the search box; GitHub sign-in is required |
| Search Wiki Pages | [Open the project Wiki](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/wiki) and use its search field |
| Search Offline | [Local search helper](./tools/search_docs.py) — If you have a clone, run `python tools/search_docs.py "printer identification dots"` |
| Learn Basic Computer & Network Concepts & Technician SOP's | [IT Manual](https://pnw-computers.github.io/IT-Manual/) |
| Choose A Learning Path By Role | [Start Here: Choose Your Path](./START_HERE.md#-choose-your-path) |
| Find A Guide By Goal Or Task | [Start Here: Quick Start](./START_HERE.md#-quick-start) |
| Browse Every Section | [Navigate By Area](#-navigate-by-area) |


**Featured project:** [PNWC Cyberdeck — Public Reference Edition](./Cyberdeck/README.md), a portable field-assessment architecture with authorization-first workflows and offline evidence handling. It is a public reference design and a work in progress, not the private operator portal.

[Portable Device Checkouts](./Documentation/portable-device-checkouts.md) · [Flipper Firmware Comparison](./Documentation/flipper-firmware-comparison.md) · [SD Card Data & Resources](./Documentation/portable-device-sd-data.md)

![Diagram showing when to use local search, GitHub code search, Wiki search, or the complete documentation index](./assets/diagrams/repository-search-paths.svg)

*Use the offline helper when you have a local copy; otherwise use GitHub code search, the Wiki, or the documentation index.*


---

## 🧭 Navigate By Area

| Area | Start here | Also in this area |
|------|-----------|-------------------|
| 🚀 **Start & Master Guides** | [START_HERE.md](./START_HERE.md) | [Ultimate](./ultimate_cybersecurity_master_guide.md) · [Enhanced](./ENHANCED_MASTER_GUIDE.md) · [Specialized Topics](./SPECIALIZED_TOPICS_GUIDE.md) · [Cliff Notes](./cybersecurity_cliff_notes.md) |
| 🗡️ **Offensive Security** | [Tradecraft](./Tradecraft/README.md) | [Pentoo Linux](./Tradecraft/pentoo-linux-guide.md) · [Advanced Techniques](./advanced_techniques_supplement.md) · [Part 2](./advanced_techniques_part2.md) · [PlayBooks](./PlayBooks/README.md) · [Checklists](./Checklists/README.md) |
| 🕸️ **App, Cloud & Container** | [WebAppSecurity](./WebAppSecurity/README.md) | [Cloud](./Cloud/README.md) ([Identity](./Cloud/Identity/README.md)) · [ContainerSecurity](./ContainerSecurity/README.md) |
| 🛡️ **Defensive & Incident Response** | [IncidentResponse](./IncidentResponse/README.md) | [REMnux Malware Analysis](./ReverseEngineering/remnux-malware-analysis-guide.md) · [Endpoint Visibility](./IncidentResponse/Endpoint-Visibility/README.md) · [SIEM](./IncidentResponse/SIEM/README.md) · [IDS & IPS](./IncidentResponse/IDS%26IPS/readme.md) · [Honeypots](./IncidentResponse/HoneyPot/readme.md) · [Raspberry Pi](./IncidentResponse/HoneyPot/raspberry-pi-honeypot-lab.md) · [Proxmox VM](./IncidentResponse/HoneyPot/proxmox-vm-honeynet.md) · [ESP32-S3](./IncidentResponse/HoneyPot/esp32-s3-honeypots.md) · [Honeypots → Wazuh](./IncidentResponse/HoneyPot/wazuh-honeypot-integration.md) · [Digital Forensics](./IncidentResponse/Digital-Forensics/README.md) · [Homelab](./Homelab/README.md) |
| 🧳 **Portable Cyberdeck & Field Assessments** | [PNWC Cyberdeck](./Cyberdeck/README.md) | [Architecture](./Cyberdeck/docs/ARCHITECTURE.md) · [Assessment Workflow](./Cyberdeck/docs/ASSESSMENT_WORKFLOW.md) · [Hardware & Status](./Cyberdeck/docs/HARDWARE_AND_STATUS.md) · [CardputerZero](./Cyberdeck/docs/CARDPUTERZERO.md) · [Evidence & Privacy](./Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md) |
| 🗄️ **Data Engineering & Automation** | [Data Engineering](./Data-Engineering/README.md) | [Secure Data Pipelines](./Data-Engineering/data_pipelines.md) · [Scripts](./Scripts/README.md) |
| 💻 **Programming** | [Programming Hub](./Programming/README.md) | [Common Traits](./Programming/common-traits.md) · [Languages Compared](./Programming/languages-compared.md) · [Combining Languages](./Programming/combining-languages.md) · [Security & Ops Uses](./Programming/security-and-operations-uses.md) · [Complete Programs](./Programming/complete-programs.md) · [Code Recipes](./Programming/code-recipes.md) · [Templates](./Programming/templates/README.md) · [Script Index](./Programming/script-index.md) |
| 🔌 **Cabling & Physical Layer** | [Cabling Hub](./Cabling/README.md) | [Copper & PoE](./Cabling/copper-network-cabling.md) · [Fiber & SFP](./Cabling/fiber-optics-and-transceivers.md) · [RF & Coax](./Cabling/rf-antenna-and-coax.md) · [Video, Audio & Peripheral](./Cabling/video-audio-and-peripheral-cabling.md) · [Power & Loss](./Cabling/power-signal-loss-and-amplification.md) · [Installation Environments](./Cabling/installation-environments.md) |
| 🧮 **Algorithms & Computational Foundations** | [Algorithms](./Algorithms/README.md) | [Foundations](./Algorithms/foundations-and-complexity.md) · [Graphs & Routing](./Algorithms/graphs-and-routing.md) · [Search & Sorting](./Algorithms/search-sorting-and-indexing.md) · [Compression & Crypto](./Algorithms/compression-hashing-and-crypto.md) · [Detection & Recommendations](./Algorithms/detection-and-recommendations.md) · [Offline Labs](./Algorithms/labs.md) · [Hexadecimal](./Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII & Unicode](./Algorithms/ascii-and-character-encoding.md) |
| 🦀 **Rust & Memory-Safe Development** | [Rust For Cybersecurity](./Rust/README.md) | [Fundamentals](./Rust/rust-fundamentals-for-security.md) · [Cargo, Crates & Supply Chain](./Rust/cargo-crates-and-supply-chain.md) · [Secure Development](./Rust/secure-rust-development.md) · [Tooling & Malware](./Rust/rust-in-security-tooling.md) · [Project Ideas](./Rust/project-ideas.md) · [Hands-On Labs](./Rust/labs/README.md) |
| 🔍 **OSINT & Recon** | [OSINT](./OSINT/README.md) | [Tools Catalog](./OSINT/OSINT_TOOLS_CATALOG.md) · [Tsurugi Linux OSINT](./OSINT/TSURUGI_LINUX_OSINT_GUIDE.md) · [Investigator Playbook](./OSINT/Playbook/README.md) |
| 📍 **Wireless Surveying & Wardriving** | [Wardriving](./Wardriving/README.md) | [SigRoam](./Wardriving/sigroam-scout-lite.md) · [Marauder](./Wardriving/esp32-marauder.md) · [Biscuit](./Wardriving/biscuit.md) · [AWOK Dual C5](./Wardriving/awok-dual-c5-biscuit.md) · [Wardrive Go](./Wardriving/wardrive-go.md) · [Kismet](./Wardriving/kismet.md) · [Wireshark Filters](./Documentation/wireshark-master-filters.md) · [Deauthentication Analysis](./Documentation/wifi-deauthentication-detection.md) · [Kismet + Wazuh Lab](./IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) · [nzyme + Wazuh](./IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md) |
| 📡 **Specialized & Hardware** | [SPECIALIZED_TOPICS_GUIDE.md](./SPECIALIZED_TOPICS_GUIDE.md) | [AI](./AI/README.md) · [SDR](./SDR/README.md) · [HardwareHacking](./HardwareHacking/README.md) · [HardwareTesting](./HardwareTesting/README.md) · [SpaceSecurity](./SpaceSecurity/README.md) · [Mobile](./Mobile/README.md) · [uConsole](./uConsole/README.md) · [CAD & 3D Printing](./CAD/README.md) |
| 🔐 **Governance, Crypto & Reference** | [Compliance](./Compliance/README.md) | [PCI DSS Scoping](./Compliance/pci-dss-scoping.md) · [Cryptography](./Cryptography/README.md) · [Security Keys & Passkeys](./Cryptography/security-keys-passkeys.md) · [Encrypted Storage](./Cryptography/encrypted-storage.md) · [Documentation](./Documentation/README.md) · [GLOSSARY.md](./GLOSSARY.md) · [OPSEC](./OPSEC/README.md) |
| 📰 **Press Freedom & Source Safety** | [Press Freedom](./OPSEC/press-freedom/README.md) | [Device & Mobile Protection](./OPSEC/press-freedom/device-network-protection.md) · [Data Retention](./OPSEC/press-freedom/data-retention-removal.md) · [Duress & Seizure Response](./OPSEC/press-freedom/duress-seizure-response.md) |
| ⚖️ **Legal & Contributing** | [LEGAL.md](./LEGAL.md) | [STYLE_GUIDE.md](./STYLE_GUIDE.md) · [Contributing](./.github/CONTRIBUTING.md) · [Security Policy](./.github/SECURITY.md) |

**All sections A–Z:** [AI](./AI/README.md) · [Algorithms](./Algorithms/README.md) · [Assets & Diagrams](./assets/README.md) · [Cabling](./Cabling/README.md) · [CAD](./CAD/README.md) · [Case Studies](./CaseStudies/README.md) · [Checklists](./Checklists/README.md) · [Cloud](./Cloud/README.md) · [Compliance](./Compliance/README.md) · [Container Security](./ContainerSecurity/README.md) · [Cryptography](./Cryptography/README.md) · [Cyberdeck](./Cyberdeck/README.md) · [Data Engineering](./Data-Engineering/README.md) · [Documentation](./Documentation/README.md) · [Hardware Hacking](./HardwareHacking/README.md) · [Hardware Testing](./HardwareTesting/README.md) · [Homelab](./Homelab/README.md) · [Incident Response](./IncidentResponse/README.md) · [Mobile](./Mobile/README.md) · [OPSEC](./OPSEC/README.md) · [OSINT](./OSINT/README.md) · [PDF](./PDF/README.md) · [Playbooks](./PlayBooks/README.md) · [Programming](./Programming/README.md) · [Reports](./Reports/README.md) · [Reverse Engineering](./ReverseEngineering/README.md) · [Rust](./Rust/README.md) · [Scripts](./Scripts/README.md) · [SDR](./SDR/README.md) · [Space Security](./SpaceSecurity/README.md) · [Templates](./Templates/README.md) · [Tradecraft](./Tradecraft/README.md) · [uConsole](./uConsole/README.md) · [Wardriving](./Wardriving/README.md) · [Web App Security](./WebAppSecurity/README.md)

More listings, including section descriptions, subsection indexes and focused tool guides, are in the [Guide Catalog](./Documentation/guide-catalog.md).

---

<a id="primary-master-guides"></a>

## 📚 Primary Master Guides

| Guide | Description |
|---|---|
| 🔥 **[Ultimate Cybersecurity Master Guide](./ultimate_cybersecurity_master_guide.md)** | THE main comprehensive guide - curated research, practical references and authorized assessment lifecycle guidance |
| 🔥 **[Enhanced Cybersecurity Master Guide](./ENHANCED_MASTER_GUIDE.md)** | Extended procedures, reference material and PNWC operational experience; verify environment-specific advice before deployment |
| 🔥 **[Specialized Topics Guide](./SPECIALIZED_TOPICS_GUIDE.md)** | Deep-dive into specialized/emerging domains: AI & LLM Security, Hardware Hacking, Hardware Testing, uConsole Cyberdeck, Space Security, SDR & RF Security |

---

## ✅ Quality & Maintenance

This repository is maintained with GitHub Actions rather than AI code assistants. Every workflow is pinned to a full commit SHA and runs with read-only permissions unless a job needs to open a pull request or an issue. See the [workflow catalog](./.github/workflows/README.md) for what each job checks.

| Check | What it covers |
|---|---|
| Guide tests & labs | Unit tests for tools and installers, plus CI-verified detection, recovery, supply-chain, Kubernetes and API labs |
| Links & Markdown | Offline link and anchor checks on every PR, a weekly external link sweep, markdownlint, code-block parsing |
| Code quality | actionlint and zizmor for workflows, ShellCheck for shell scripts, Ruff for Python, PowerShell parsing |
| Content freshness | A monthly queue of pages whose review dates or version claims have aged past their review window |
| Housekeeping | A weekly pull request that regenerates the changelog, indexes and the statistics below |

Found something wrong or outdated? Open an [outdated content](./.github/ISSUE_TEMPLATE/outdated_content.md) or [verification finding](./.github/ISSUE_TEMPLATE/verification_finding.md) issue.

## 📊 Repository at a Glance

<!-- repo-stats:start -->

| Metric | Count |
|---|---|
| Content sections | 34 top-level folders |
| Markdown documents | 563 |
| Source files | 408 (Python 236 · Shell 100 · OpenSCAD 21 · PowerShell 17 · Go 15 · Rust 9 · C 6 · JavaScript 2 · Ruby 2) |
| Hands-on labs | 7 lab workspaces under `labs/` folders |
| Original diagrams | 409 SVGs in `assets/diagrams/` |
| Automated checks | 28 GitHub Actions workflows · 61 test modules |
| Tracked files | 1,693 |

*Generated by `tools/update_readme_stats.py` from tracked files and refreshed by the weekly housekeeping workflow. Counts describe the repository, not how much of it has been deployment-tested.*

<!-- repo-stats:end -->

---

## ⚖️ Legal & Responsible Use

| ❌ Never | ✅ Always |
|---|---|
| Test without written authorization | Obtain written permission before any test |
| Use tools on systems you don't own or aren't authorized to assess | Act within the scope of your engagement |
| Share exploit code irresponsibly | Follow responsible disclosure practices |

Unauthorized activity may violate criminal or civil law, contract or policy. See [LEGAL.md](./LEGAL.md) for the full notice.

## 📬 Contributing, Credits & Contact

- **Contribute:** [Contributing guide](./.github/CONTRIBUTING.md) · [Style guide](./STYLE_GUIDE.md) · [Security policy](./.github/SECURITY.md)
- **Credits:** tools, frameworks, authors and the full bibliography are in [CREDITS.md](./CREDITS.md)
- **History:** [CHANGELOG.md](./CHANGELOG.md) · [Visual asset index](./assets/README.md)
- **Contact:** [pnwcomputers.com](https://pnwcomputers.com) · jon@pnwcomputers.com · [github.com/Pnwcomputers](https://github.com/Pnwcomputers)

<p align="center">
  <a href="https://www.jonpienkowski.com">
    <img src="./assets/jon-pienkowski.webp" alt="Jon Pienkowski · Pacific Northwest Computers · Mindwedgie" width="360"/>
  </a><br/>
  <a href="https://www.jonpienkowski.com">www.jonpienkowski.com</a>
</p>

<p align="center">
  <strong>Use it wisely. Use it ethically. Use it legally.</strong><br/>
  <em>Maintained by <a href="https://pnwcomputers.com">PNW Computers</a> · Vancouver, WA</em>
</p>
