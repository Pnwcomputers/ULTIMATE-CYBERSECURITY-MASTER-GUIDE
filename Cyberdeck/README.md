# 🧳 Field/OTG CybSec Audit Cyberdeck: Reference Edition

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

<img src="../assets/cyberdeckandgear.png" alt="Field & OTG CybSec Audit Cyberdeck" width="600"/>

**Portable Network Security Assessment & Evidence Workflow**
*Public documentation & offline reference utility*

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md) by Pacific Northwest Computers*

[![Architecture](https://img.shields.io/badge/Architecture-GL.iNet_%7C_MikroTik_%7C_Mini_PC-blue?style=for-the-badge)](#device--platform-references)
[![Workflow](https://img.shields.io/badge/Workflow-Authorization_%7C_Evidence-green?style=for-the-badge)](docs/ASSESSMENT_WORKFLOW.md)
[![Edition](https://img.shields.io/badge/Edition-Public_Reference_Only-orange?style=for-the-badge)](docs/PUBLISHING_AND_RELEASE.md)

</div>

---

> **Publication boundary:** This is a deliberately limited, independently readable public companion to a separate **private, proprietary** PNWC Cyberdeck prototype. It is **not** a copy of the private repository, a release of its local operator portal, a working penetration-testing appliance, or an offer of production-ready automation.

## 🎯 Purpose

Public reference for planning a portable, authorization-first network assessment kit: architecture, field workflow, evidence handling and hardware roles.

## ⚙️ Function

Links the build runbook, acceptance tests, assessment workflow, evidence rules, example templates and two offline tools that create and verify a hash manifest of an evidence folder.

## 🏆 Goal

Help readers design and qualify their own private field kit without mistaking this documentation for a finished appliance or for proof that any hardware was tested.

## 📋 When To Use

- Planning a portable assessment kit and its network zones
- Preparing scope, evidence and report documents for an authorized onsite review
- Hashing a collected evidence folder and checking it later for changes
- Checking what the public edition includes and what stays private

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Use This Reference To Build Your Private Setup](#-use-this-reference-to-build-your-private-setup)
- [Project Concept](#-project-concept)
- [Adapter, Add-On & Capture Hardware](#-adapter-add-on--capture-hardware)
- [Device & Platform References](#-device--platform-references)
- [Typical Field Sequence](#️-typical-field-sequence)
- [Try The Offline Helper](#-try-the-offline-helper)
- [What Is And Is Not Published](#-what-is-and-is-not-published)
- [See Also](#-see-also)

<a id="start-here"></a>
## 🚀 Start Here

| Resource | What It Provides |
| --- | --- |
| [Build & Operations Runbook](docs/BUILD_AND_OPERATIONS.md) | Minimum build, zone policy worksheet, bring-up, field closeout and troubleshooting |
| [Acceptance & Qualification Matrix](docs/ACCEPTANCE_TESTS.md) | Measurable lab and field readiness gates without unverified hardware claims |
| [Public-to-Private Implementation Roadmap](docs/IMPLEMENTATION_ROADMAP.md) | Milestones, private data contracts and completion criteria for expanding your own setup |
| [Architecture & Network Zones](docs/ARCHITECTURE.md) | Portable layout, GL.iNet/MikroTik boundary and visibility limitations |
| **[Portable Wireless & Field Device Operations](docs/PORTABLE_WIRELESS_FIELD_DEVICES.md)** | Field deployment and evidence workflows for Flipper Zero, WiFi Pineapple, Bruce, M5StickC Plus2 and standalone/Flipper Marauder, excluding hardware-hacking bench procedures |
| [One-Click Orchestrated Runs & Pivots](docs/ORCHESTRATED_RUNS.md) | Preview-bound push-button runs, record-and-continue resilience and result-driven follow-ups that never exceed the signed method |
| [Threat-Intel API Integration](docs/THREAT_INTEL_INTEGRATION.md) | Safe pattern and provider catalog for third-party reputation, scan-data, malware and breach lookups |
| [Updates, Launchers & Headless Operation](docs/UPDATES_AND_OPERATIONS.md) | Git-pull updates with per-device deploy keys, one launcher per host, headless service and health checks |
| [Assessment Workflow](docs/ASSESSMENT_WORKFLOW.md) | Authorization-first staged field process and example engagement profiles |
| [Evidence, Privacy & Custody](docs/EVIDENCE_AND_PRIVACY.md) | Local evidence handling, hashes, redaction, retention and limits |
| [Hardware & Feature Status](docs/HARDWARE_AND_STATUS.md) | What the private prototype reports as implemented versus planned, and what is actually in this public edition |
| [Publication Scope & Release Checklist](docs/PUBLISHING_AND_RELEASE.md) | Safe public/private boundaries, license questions, and standalone-repo handoff |
| [Example Engagement Plan](templates/ENGAGEMENT_PLAN.example.md) | Fictional, editable scope and preflight outline; **not a signed authorization or legal agreement** |
| [Example Evidence Record](templates/EVIDENCE_RECORD.example.json) | Synthetic metadata illustrating a single evidence entry |
| [Offline Evidence Manifest Tool](tools/evidence_manifest.py) | Standard-library Python script to hash an already collected local evidence folder |
| [Offline Manifest Verification](tools/verify_manifest.py) | Detect added, missing or changed regular files against a protected saved baseline |
| [Qualification Record](templates/QUALIFICATION_RECORD.example.md) | Record actual hardware, procedure, result, evidence and reviewer |
| [Assessment Report Template](templates/ASSESSMENT_REPORT.example.md) | Coverage, findings, limitations, delivery and retest structure |
| [Generator Tests](tests/test_evidence_manifest.py) · [Verifier Tests](tests/test_verify_manifest.py) | Offline hashing, comparison, malformed baselines and output safeguards |

<a id="use-this-reference-to-build-your-private-setup"></a>
## 🧩 Use This Reference To Build Your Private Setup

Follow the [implementation roadmap](docs/IMPLEMENTATION_ROADMAP.md) to connect public design requirements to private implementation work. Start with inventory, reliable evidence handling and a complete manual synthetic case; qualify segmentation before adding supervised integrations. Keep actual configurations, application code and case data in your private environment.

The public reference includes operational worksheets and offline integrity tools. Hardware readiness and private prototype completion require actual [qualification records](templates/QUALIFICATION_RECORD.example.md); documentation alone does not complete those gates.

<a id="project-concept"></a>
## 💡 Project Concept

A portable cyberdeck can combine an operator workstation, an upstream connectivity router, a downstream segmentation firewall, a local evidence vault and optional manual/specialist collection devices. The guiding principle is **method-first, consent-first, evidence-first**: establish precisely what is authorized, choose a bounded procedure, record what actually happened, and independently review findings.

![Logical cyberdeck architecture showing upstream connection, GL.iNet transport, MikroTik inter-zone policy and the separately intended management, sensor and lab zones](../assets/diagrams/cyberdeck-zone-policy-logical-architecture.svg)

*Conceptual public-reference architecture, not a representation of installed hardware or validated segmentation.* Actual topology and allowable flows depend on verified GL.iNet, MikroTik, host firewall, physical wiring and VLAN configuration. A device cannot enforce isolation for traffic that bypasses its interfaces. See [Architecture & Network Zones](docs/ARCHITECTURE.md) and [Acceptance Tests](docs/ACCEPTANCE_TESTS.md).


This is a **logical reference topology**, not an assertion that any user's GL.iNet, MikroTik, ZimaBoard or downstream interfaces have been configured, hardened, wired or validated. See [Device & Platform References](#device--platform-references) for the official hardware and software links. A router only controls traffic that traverses it; an unmanaged switch does not magically give a passive sensor all network traffic.

<a id="adapter-add-on--capture-hardware"></a>
## 📟 Adapter, Add-On & Capture Hardware

| Reference | Cyberdeck Qualification |
|---|---|
| [SBC, Firmware & Radio Add-Ons](../Documentation/sbc-radio-addon-compatibility.md) | Pi/uConsole/Flipper/ESP32, supported modules, CC1101, NFC, GNSS, HATs & USB power |
| [Passive BLE Scanning & Sniffing](../Documentation/bluetooth-passive-scanning-sniffing.md) | BlueZ events vs Nordic over-the-air RF capture |
| [LAN TAPs, Throwing Star & SPAN](../Documentation/network-taps-and-packet-visibility.md) | Wired capture, gigabit limitations, copper/fiber types and IDS |

These are **hardware qualification references**, not automatically integrated capabilities of the private Cyberdeck prototype.

<a id="device--platform-references"></a>
## 📟 Device & Platform References

The [architecture diagram](docs/ARCHITECTURE.md) and [hardware status matrix](docs/HARDWARE_AND_STATUS.md) use **device families and possible roles**, not a verified bill of materials. The links below go to manufacturer or project documentation; check the exact device model, hardware revision, firmware and interface support before following an installation guide.

| Referenced Device or Platform | Intended Role | Official Product or Project Reference |
| --- | --- | --- |
| GL.iNet travel router | Approved upstream uplink, WISP/repeater or routed connection | [GL.iNet Travel Routers](https://www.gl-inet.com/pages/travel-routers) |
| MikroTik router with RouterOS | Segmentation, firewall and downstream policy | [MikroTik RouterOS Manual](https://manual.mikrotik.com/docs/introduction/) |
| Windows 11 mini PC / Linux operator computer | Local control interface and manual field workflow | **Mini PC manufacturer/model not specified**; select documentation after identifying the installed hardware |
| ZimaBoard | Possible local evidence storage host | [Zima Hardware Overview](https://www.zimaspace.com/docs/hardware/) |
| ZimaBlade (original hardware) | Optional small wired/edge sensor | [ZimaBlade Hardware Guide](https://www.zimaspace.com/docs/hardware/zimablade-overview) · [ZimaBoard SE Product Update](https://shop.zimaspace.com/blogs/zima-campaign-hub/zimablade-is-now-zimaboard-se-product-update) |
| Raspberry Pi | Optional dedicated/portable sensor or lab host | [Raspberry Pi Product Family](https://github.com/raspberrypi/documentation/blob/97485d9742bcd15765f208d8c01735d74d542650/documentation/asciidoc/computers/sbcs/sbc-models.adoc) |
| M5Stack CardputerZero | Pocket Linux terminal for known-endpoint checks, SSH and offline capture review | [CardputerZero Field Guide & Apps](docs/CARDPUTERZERO.md) · [M5Stack specifications](https://docs.m5stack.com/en/CardputerZero) |
| Lenovo Legion Go | Handheld Kali computer with a touch menu and controllers | [Legion Go & Kali Setup Guide](docs/LEGION_GO_KALI.md) · [Lenovo specifications](https://psref.lenovo.com/Product/Legion/Legion_Go_8APU1) |
| ESP-KVM / IP-KVM | Optional out-of-band operator console | [ESP-KVM Project](https://espkvm.io/) — confirm your actual board and firmware match this project |
| Flipper Zero | [Portable Wireless Field Workflow](docs/PORTABLE_WIRELESS_FIELD_DEVICES.md#4-flipper-zero--marauder-companion-procedure): optional supervised specialist device | [Flipper Zero Product](https://flipper.net/products/flipper-zero) · [Guide's Flipper References](../Documentation/flipper_zero_guide.md) |
| ESP32-based boards | [Marauder & Bruce Field Workflow](docs/PORTABLE_WIRELESS_FIELD_DEVICES.md): optional supported wireless/embedded devices | [Espressif ESP32 SoC Families](https://www.espressif.com/en/products/socs) · [Board/Firmware Catalog](../Documentation/esp32-security-firmware-catalog.md) |
| Hak5 devices, including WiFi Pineapple | [Mark VII / Pager Operations](docs/PORTABLE_WIRELESS_FIELD_DEVICES.md#7-wifi-pineapple-mark-vii--pager-procedure): optional separately authorized specialist hardware | [Hak5 Official Gear Catalog](https://shop.hak5.org/pages/gear) · [Guide's Wireless Lab References](../Wardriving/README.md) |
| Kismet, Snort, Wazuh & nzyme | **Software projects**, not additional devices; applicable only with supported sensors and feeds | [Kismet](https://www.kismetwireless.net/) · [Snort](https://www.snort.org/) · [Wazuh](https://wazuh.com/) · [nzyme](https://www.nzyme.org/) |

**Zima naming update (October 2026):** The manufacturer announced that **new ZimaBlade products are becoming ZimaBoard SE**. Owners of earlier ZimaBlade models should continue using their actual hardware specifications; the new SE memory, storage and CPU configuration should not be assumed to apply to an older unit. See the [manufacturer's update](https://shop.zimaspace.com/blogs/zima-campaign-hub/zimablade-is-now-zimaboard-se-product-update).

These are **official reference links, not verified device integrations**, endorsements or purchase recommendations. The topology diagram is plain text and cannot contain individual clickable device links; use this table to open each reference.

<a id="typical-field-sequence"></a>
## 🗺️ Typical Field Sequence

| Stage | Outcome | Gate |
| --- | --- | --- |
| 1. Intake & Written Authorization | Named owner, assets, vantage points, windows, exclusions, contacts and permitted methods | Reviewed and accepted scope before active tests |
| 2. Outside-In Observation | Manual review from a genuinely separate approved source | External runner is **not** included in this edition |
| 3. Onsite Wired Network Review | Authorized host/service inventory, config checks and zone visibility | No implied permission from physical access |
| 4. Controlled Resilience Review | Optional benign canary/segmentation/detection validation | Separate exact methods and observer approval |
| 5. Wireless/Hardware Review | Passive, source-attributed observations where lawful and approved | Device firmware and RF limitations documented |
| 6. Evidence & Findings | Local copies, SHA-256 hashes, observed-versus-inferred labeling | Human analysis and privacy review |
| 7. Report & Close | Limitations, actionable remediation and planned retest | Secure delivery, equipment removal and retention review |

**Scope limitation:** The underlying private prototype focuses on network and infrastructure assessment, not web-app/API exploitation. A short field engagement is not a comprehensive penetration test or a security guarantee.

<a id="try-the-offline-helper"></a>
## 🧪 Try The Offline Helper

Python 3.10+ is sufficient; no third-party packages, network access, target discovery or special hardware are needed.

From the root of the main Guide repository:

```bash
python Cyberdeck/tools/evidence_manifest.py \
  --input Cyberdeck/examples/synthetic-evidence \
  --output /tmp/pnwc-demo-evidence-manifest.json
python Cyberdeck/tools/verify_manifest.py \
  --input Cyberdeck/examples/synthetic-evidence \
  --manifest /tmp/pnwc-demo-evidence-manifest.json
python -m unittest discover -s Cyberdeck/tests -v
```

On Windows, replace the output destination with a folder you control, for example `$env:TEMP\pnwc-demo-evidence-manifest.json`, and run Python with `py -3` if appropriate. The tool only **reads existing local files** and writes a JSON manifest to a separate destination. It does not scan a network, capture traffic, sign manifests or establish a custody chain on its own.

Never put client data, case folders, credentials, signed authorization forms or real assessment exports into Git. Use an approved encrypted location **outside** this checkout.

<a id="what-is-and-is-not-published"></a>
## 🔒 What Is And Is Not Published

| Included In This Public Edition | Intentionally Not Published |
| --- | --- |
| Sanitized conceptual topology and documented security boundaries | Private Python operator portal and workflow engine |
| Generic phased assessment and reporting workflow | Live customer records, scopes, signing packets and evidence |
| Fictional template examples and a harmless offline SHA-256 utility | Authentication tokens, service endpoints, VPN/router configs or credentials |
| Hardware categories, integration caveats and staged roadmap | Proprietary deployment scripts, internal SOPs, vendor-connection details and unreviewed implementations |

**Current status:** The separate private prototype has a localhost dashboard, engagement records, bounded authorized single-target Nmap functions, manual device-export intake and draft reports. It has since added operator-initiated third-party threat-intel lookups, a preview-bound one-click run with result-driven pivots, a health/update panel and Git-pull updates; these are tested offline but not yet qualified live, and only their **design** is described here ([orchestrated runs](docs/ORCHESTRATED_RUNS.md), [threat intel](docs/THREAT_INTEL_INTEGRATION.md), [updates](docs/UPDATES_AND_OPERATIONS.md)). Wider device automation, public-vantage scanning, real e-sign verification and validated encrypted evidence-vault deployment are not completed by publication of this reference.

<a id="related-guides"></a>
## 📎 See Also

| Topic | Reference |
| --- | --- |
| Lab isolation and traffic visibility | [Homelab](../Homelab/README.md) |
| Engagement assessment process | [Assessment Service Integration](../PlayBooks/assessment-service-integration-map.md) |
| Authorized network audit | [Network Audit Playbook](../PlayBooks/NetworkAuditPlayBook.md) |
| Wireless surveying | [Wardriving](../Wardriving/README.md) |
| Portable wireless field operations | [Flipper, Pineapple, M5StickC Plus2, Bruce & Marauder](docs/PORTABLE_WIRELESS_FIELD_DEVICES.md) · [Wireless Survey Guide](../Wardriving/README.md) |
| Device and firmware references | [Device & Platform References](#device--platform-references) · [Firmware Catalog](../Documentation/esp32-security-firmware-catalog.md) |
| Defensive monitoring | [IDS & IPS](../IncidentResponse/IDS%26IPS/readme.md) |
| Printed enclosures, mounts and cable strain relief | [CAD & 3D Printing](../CAD/README.md) · [Mockups & Fit Checks](../CAD/OpenSCAD/03-mockups-and-fit-checks.md) · [Mechanical Movements](../CAD/OpenSCAD/07-mechanical-movements.md) (latches, sliding camera shutters) |
| Operating and legal terms for the parent guide | [Legal Terms](../LEGAL.md) |

- **Developer handbook:** [Software Engineering & Developer Productivity Handbook](../Programming/Handbook/README.md) · [Applied reference](../Programming/Handbook/project-playbooks.md).
- **Development resources:** [Programming Techniques & Code Lifecycle](../Programming/development-techniques.md) · [Debugging, Testing & Secure Delivery](../Programming/testing-and-delivery.md).
- **Nearby pages:** [Ultimate](../ultimate_cybersecurity_master_guide.md) · [Enhanced](../ENHANCED_MASTER_GUIDE.md) · [Specialized Topics](../SPECIALIZED_TOPICS_GUIDE.md)

Copyright © 2026 Pacific Northwest Computers. This public reference has **no separately granted open-source license**; visibility on GitHub must not be mistaken for permission to redistribute proprietary private project materials. See [publication notes](docs/PUBLISHING_AND_RELEASE.md).

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
