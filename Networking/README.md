<a id="networking--network-engineering"></a>

# 🌐 Networking & Network Engineering

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Network design, administration, troubleshooting, security, and reproducible practice**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Focus](https://img.shields.io/badge/Focus-Network_Engineering-blue?style=for-the-badge)
![Scope](https://img.shields.io/badge/Scope-Multivendor_Reference-green?style=for-the-badge)
![Labs](https://img.shields.io/badge/Labs-Isolated_Practice-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-16 (navigation and documentation organization; technical verification remains guide-specific)._

## 🎯 Purpose

Provide a dedicated home for network engineering, from physical connectivity and protocol behavior through enterprise architecture, secure administration and troubleshooting.

![Six networking disciplines: foundations, administration, architecture, security, engineering and practice, linked by an evidence-based operation workflow.](../assets/diagrams/networking-reference-map.svg)

*Conceptual overview. Each linked guide states its own review and execution scope.*

## ⚙️ Function

Connect existing canonical guides, vendor CLI references, original diagrams, packet-analysis resources and reproducible laboratories in one subject index. Related disciplines retain their own authoritative sections.

## 🏆 Goal

Help technicians, students and security practitioners understand how traffic moves, design enforceable boundaries, diagnose failures and verify changes with repeatable evidence.

## 📋 When To Use

- Learning foundational network protocols or planning a new network.
- Selecting or troubleshooting routers, switches, firewalls and wireless infrastructure.
- Reviewing segmentation, availability, monitoring, or configuration drift.
- Choosing or using a handheld [network tester](./Network-Testers/README.md) on site.
- Practicing in isolated virtual networks or analyzing synthetic packet captures.

## 📑 Table Of Contents

- [Learning Path](#️-learning-path)
- [Reference Library](#-reference-library)
- [Organization Policy](#-organization-policy)
- [Validation & Responsible Use](#-validation--responsible-use)
- [See Also](#-see-also)

<a id="learning-path"></a>
## 🗺️ Learning Path

| Level | Topics | Start here |
|---|---|---|
| Foundations | Physical media, addressing, loopback and bind addresses, Ethernet, ARP, DNS, DHCP, TCP/UDP, IPv6 | [Cabling](../Cabling/README.md) · [Protocol library](../Documentation/Network-CLI/protocols/README.md) · [Localhost, 127.0.0.1 & 0.0.0.0](../Documentation/localhost-127-0-0-1-vs-0-0-0-0.md) · [IT Manual](https://pnw-computers.github.io/IT-Manual/) |
| Administration | Switching, routing, vendor CLI, configuration and troubleshooting | [Multivendor CLI](../Documentation/Network-CLI/README.md) · [Troubleshooting](../Documentation/Network-CLI/troubleshooting/README.md) |
| Architecture | Site design, redundancy, segmentation, WAN, racks and deployment | [Architecture handbook](../Documentation/Network-Architecture/README.md) · [Segmentation](../Documentation/network-segmentation-dmz-acl-vlan.md) · [Redundancy](../Documentation/redundant-network-architecture.md) |
| Security | Firewalls, trust boundaries, inventory, wireless security and monitoring | [Network audit](../PlayBooks/NetworkAuditPlayBook.md) · [IDS/IPS](../IncidentResponse/IDS%26IPS/readme.md) · [Wireless](../Wardriving/README.md) |
| Engineering | Automation, configuration drift, network modeling and acceptance testing | [Python network automation](../Documentation/Network-CLI/python-network-automation.md) · [Configuration management](../Documentation/Network-CLI/configuration-management.md) · [Graphs and routing](../Algorithms/graphs-and-routing.md) |
| Practice | Simulated networks, PCAPs, detection and evidence | [Network labs](../Documentation/Network-CLI/labs/README.md) · [Expanded evidence labs](../CaseStudies/Stealing-the-Network/expanded-evidence-labs.md) |

<a id="reference-library"></a>
## 📚 Reference Library

| Domain | Canonical resources |
|---|---|
| Network fundamentals | [IT Manual](https://pnw-computers.github.io/IT-Manual/) · [Localhost, 127.0.0.1 & 0.0.0.0: loopback vs. the unspecified address](../Documentation/localhost-127-0-0-1-vs-0-0-0-0.md) · [Graph and routing algorithms](../Algorithms/graphs-and-routing.md) |
| Network testers | [Tester comparison & field guides](./Network-Testers/README.md): [netool.io](./Network-Testers/netool-io.md), [Pockethernet](./Network-Testers/pockethernet.md), [FNIRSI LPM-10C](./Network-Testers/fnirsi-lpm-10c.md), [PoE Texas & RTN PoE-T100](./Network-Testers/poe-texas.md), [Klein Scout](./Network-Testers/klein-scout.md), [Accessories](./Network-Testers/accessories.md) |
| Physical infrastructure | [Copper and PoE](../Cabling/copper-network-cabling.md), [Fiber and transceivers](../Cabling/fiber-optics-and-transceivers.md), [Racks and infrastructure](../Documentation/Network-Architecture/physical-infrastructure.md) |
| Protocols and packets | [Protocol pages](../Documentation/Network-CLI/protocols/README.md), [Wireshark filter catalog](../Documentation/wireshark-master-filters.md), [Wireshark field reference](../Documentation/wireshark-cheatsheet.md) |
| Platforms | [Vendor command references](../Documentation/Network-CLI/README.md), [Printable sheets](../Documentation/Network-CLI/printables/README.md) |
| Troubleshooting & automation | [Troubleshooting playbooks](../Documentation/Network-CLI/troubleshooting/README.md), [Netkit toolkit](../Documentation/Network-CLI/toolkit/README.md), [Python automation](../Documentation/Network-CLI/python-network-automation.md) |
| Practical exercises | [Isolated network labs](../Documentation/Network-CLI/labs/README.md), [Packet & detection labs](../CaseStudies/Stealing-the-Network/packet-detection-lab.md), [Native evidence validation](../CaseStudies/Stealing-the-Network/native-evidence-validation.md) |
| Network services and topology | [Design profiles](../Documentation/Network-Architecture/README.md), [Specialized industries](../Documentation/Network-Architecture/specialized-industries.md), [Deployment templates](../Documentation/Network-Architecture/deployment-templates.md) |
| Wireless | [Wireless surveying](../Wardriving/README.md), [Wireless toolkit](../Documentation/wireless-toolkit-reference.md), [RF and coax](../Cabling/rf-antenna-and-coax.md) |
| Monitoring | [TAPs and SPAN](../Documentation/network-taps-and-packet-visibility.md), [Discovery and inventory](../Documentation/network-device-discovery-comparison.md), [NetAlertX](../Documentation/netalertx-device-discovery-monitoring.md), [Unified visibility](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) |
| Network assessment & enforcement | [Nmap inventory](../Documentation/nmap-guide.md), [OpenBSD PF](../IncidentResponse/Firewalls/openbsd_pf.md) |
| Defense and investigations | [Detection engineering](../IncidentResponse/DetectionEngineering/README.md), [Wireshark investigations](../Documentation/wireshark-defensive-investigations.md), [Purple team](../PlayBooks/purple-team-detection-validation.md) |
| Virtual and cloud networks | [Cloud security](../Cloud/README.md), [Container security](../ContainerSecurity/README.md), [Homelab](../Homelab/README.md) |

<a id="organization-policy"></a>
## 📐 Organization Policy

This hub owns discovery, not duplicate technical content. Network-CLI and Network-Architecture remain at their existing canonical paths. Cabling, wireless surveying, cloud, incident response and hardware retain their own subject hubs. A later physical migration should inventory inbound links, relative links, source imports, CI path filters, generated indexes and external bookmarks; use separate reviewed changes with compatibility entry points and regression tests.

<a id="validation--responsible-use"></a>
## ✅ Validation & Responsible Use

> [!NOTE]
> A diagram or synthetic packet capture does not establish that a network is deployed or that a production configuration works. Review the evidence in each guide, record exact versions, obtain approved scope, and verify expected and observed results and rollback before making changes.

See [Legal Notice](../LEGAL.md), the [repository verification protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) and the [lab verification matrix](../Documentation/LAB-VERIFICATION-MATRIX.md).

<a id="related-sections"></a>
## 📎 See Also

| Section | Connection to Networking |
|---|---|
| [Algorithms](../Algorithms/README.md) · [Cabling](../Cabling/README.md) | Routing models, physical media and connectivity |
| [Technical Documentation](../Documentation/README.md) · [Programming](../Programming/README.md) | Canonical references, scripts and network automation |
| [Cloud Security](../Cloud/README.md) · [Container Security](../ContainerSecurity/README.md) | Virtual networks, workload boundaries and service connectivity |
| [Data Engineering](../Data-Engineering/README.md) · [Homelab](../Homelab/README.md) | Telemetry pipelines and isolated lab infrastructure |
| [Hardware Hacking](../HardwareHacking/README.md) · [Cyberdeck](../Cyberdeck/README.md) | Physical interfaces and portable assessment environments |
| [Wireless Surveying](../Wardriving/README.md) · [SDR](../SDR/README.md) | Wireless visibility, RF context and collection limitations |
| [Hardening](../Hardening/README.md) · [Incident Response](../IncidentResponse/README.md) | Defensive baselines and response procedures |
| [IDS & IPS](../IncidentResponse/IDS%26IPS/readme.md) · [SIEM](../IncidentResponse/SIEM/README.md) | Packet monitoring and event correlation |
| [Detection Engineering](../IncidentResponse/DetectionEngineering/README.md) · [Engine-verified canary lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md) | Native detection tests and independent evidence records |
| [Digital Forensics](../IncidentResponse/Digital-Forensics/README.md) · [Case Studies](../CaseStudies/README.md) | Evidence interpretation and documented security lessons |
| [Stealing the Network companion](../CaseStudies/Stealing-the-Network/README.md) | Historical network-security literature and reproducible exercises |
| [Playbooks](../PlayBooks/README.md) · [Templates](../Templates/README.md) | Authorized assessments, controlled changes and evidence handoff |

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
