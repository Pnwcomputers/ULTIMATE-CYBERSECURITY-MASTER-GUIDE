<a id="network-architecture--configuration-handbook"></a>

# 🏗️ Network Architecture & Configuration Handbook

<!-- section-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Design & configure networks from small offices to enterprise environments**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md) · [Networking & Network Engineering](../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Network_Architecture-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-15. Primary-source architecture references reviewed. Example plans and drawings are conceptual; no production configuration or hardware validation._

## 🎯 Purpose

Compare representative architectures, choose the right building blocks and document requirements.

Learn how to design, configure, document and troubleshoot networks from a home office to an enterprise. Use this handbook to choose a starting pattern, then use the [multivendor CLI library](../Network-CLI/README.md) and installed-version documentation for actual device configuration.

## ⚙️ Function

Route readers to design profiles, deployment templates, physical infrastructure and acceptance checks.

## 🏆 Goal

Translate a network plan into a reviewable, recoverable implementation.

## 📋 When To Use

Planning new sites, replacing equipment, evaluating resilience or documenting as-built networks.

## 📑 Table Of Contents

- [Choose Your Starting Architecture](#-choose-your-starting-architecture)
- [Architecture Selection Matrix](#-architecture-selection-matrix)
- [Understand The Building Blocks](#-understand-the-building-blocks)
- [DIY & Turnkey Platform Routes](#️-diy--turnkey-platform-routes)
- [Reference Designs & Standards](#-reference-designs--standards)
- [See Also](#-see-also)

<a id="choose-your-starting-architecture"></a>
## 🧭 Choose Your Starting Architecture

| Resource | What It Covers |
|---|---|
| [Small networks](./small.md) | Home/SOHO, segmented retail/office, wired WAN + 5G failover, prosumer/homelab |
| [Medium networks](./medium.md) | Collapsed core, multi-branch SMB, school/clinic, warehouse/OT |
| [Large networks](./large.md) | Three-tier campus, multi-building fiber, data center leaf-spine, regional WAN |
| [Corporate & enterprise networks](./corporate.md) | Hybrid cloud, mission-critical HA/2N, zero trust, retail fleet |
| [Configuration design workbook](./configuration-workbook.md) | Address plans, VLANs, access policy, uplink and PoE sizing, traffic paths, deployment and evidence |
| [Physical infrastructure & structured cabling](./physical-infrastructure.md) | Rack elevations, patch panels, cable management, MDF/IDF fiber, UPS and A/B power |
| [Specialized industry architectures](./specialized-industries.md) | Hotels, hospitals, schools, OT/ICS, fiber ISPs and wireless ISPs |
| [Downloadable deployment templates](./deployment-templates.md) | Eight CSV worksheets and a Markdown as-built handoff template |
| [Redundant WAN, 5G & campus design](../redundant-network-architecture.md) | WAN failover, firewall HA, MC-LAG, vendor selection and fault testing |

These are sixteen representative architectures, not a survey-based ranking. Size is a planning shorthand: a five-person company may have demanding continuity or privacy needs, while a large cloud-first office may have a straightforward LAN. Select for geography, endpoint count, workload, support, recovery goals and regulatory requirements.

<a id="architecture-selection-matrix"></a>
## 📊 Architecture Selection Matrix

| Profile | Choose When | Complexity / Main Limit |
|---|---|---|
| Single gateway star | Low outage impact and modest device count | Low; gateway and circuit are single failure points |
| Segmented managed star | Guest, payment, IoT or admin separation | Low–medium; policy must be enforced at the gateway |
| Dual WAN | Internet-dependent work with tolerable brief interruptions | Medium; sessions may reset; LAN devices remain single points |
| Collapsed core | Several closets, growing uplink capacity and policy needs | Medium; core design, spanning tree or routing must be planned |
| Three-tier | Many distribution blocks and buildings | High; routing, failure domains and operations complexity |
| Leaf-spine | High east-west data-center demand | High; ECMP, overlay, border routing and capacity planning |
| Multi-site WAN / cloud hub | Branches, remote resources and centralized policy | Medium–high; route overlap, tunnel/identity dependencies |
| 2N / HA | Quantified availability and recovery requirements justify duplication | High; common-mode faults and service recovery still matter |
| Zero trust | Resource-centric authorization across locations | Organization-wide change; not a replacement for physical design |

<a id="understand-the-building-blocks"></a>
## 🧱 Understand The Building Blocks

| Term | Purpose |
|---|---|
| WAN / LAN / WLAN | Wide-area transport, local wired network, wireless local network |
| Router / firewall | Select next hop; enforce authorized traffic and optionally NAT (network address translation) |
| Layer 2 switch | Forward Ethernet frames; separate broadcast domains with VLANs |
| Layer 3 switch | Route between networks; may enforce ACLs, but not automatically a stateful firewall |
| AP / PoE | Access point provides Wi-Fi; Power over Ethernet supplies compatible devices |
| Access / distribution / core | Endpoint connectivity, aggregation and policy boundaries, fast inter-block transport |
| MDF / IDF | Main and intermediate distribution frames (equipment/cabling locations) |
| Underlay / overlay | Physical or routed transport; logical tunnels or virtual networks over it |
| HA / MC-LAG / ECMP | High availability, multi-chassis link aggregation and equal-cost multipath; distinct mechanisms |
| SD-WAN / VRF / EVPN | Software-defined WAN, virtual routing and forwarding, Ethernet VPN control plane |
| DNS / DHCP / NTP / AAA | Naming, dynamic addressing, time synchronization and authentication/authorization/accounting |

Logical diagrams show intended connectivity; physical drawings must additionally specify ports, optics, patch panels, rack locations, cable routes and power. Security diagrams must show enforcement and logging paths, which are not always the same as physical links.

<a id="diy--turnkey-platform-routes"></a>
## 🛠️ DIY & Turnkey Platform Routes

| Need | DIY / Self-Managed Options | Integrated / Commercial Options |
|---|---|---|
| Small gateway | OpenWrt, OPNsense, pfSense, MikroTik RouterOS | UniFi, Netgate, supported SMB appliances |
| Medium campus | OPNsense/pfSense HA with supported managed L3 switches; RouterOS where suitable | UniFi supported HA/switching, Cisco Catalyst, Aruba, Fortinet |
| Multi-site WAN | Site-to-site IPsec/WireGuard with documented routing and key management; VyOS/FRRouting where appropriate | Meraki SD-WAN, FortiGate SD-WAN, Peplink, other managed WAN services |
| Large campus/data center | FRRouting lab, supported open network operating systems on qualified hardware | Cisco Catalyst/Nexus, Arista, Juniper, other enterprise fabrics |
| Enterprise identity/cloud | Standards-based RADIUS, identity, VPN and logging components with operational ownership | Managed identity, NAC, cloud transit, ZTNA and SASE offerings |

These are evaluation routes, not a tested interoperability matrix. Assess exact product model, release, licenses, support lifecycle, operational staffing and existing investment. See the [WAN/5G platform notes](../redundant-network-architecture.md) for multi-WAN and HA specifics, and the [CLI reference](../Network-CLI/README.md) for platform commands.

<a id="reference-designs--standards"></a>
## 📚 Reference Designs & Standards

- [Cisco Campus LAN/WLAN design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html)
- [Cisco Nexus VXLAN BGP EVPN design](https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cisco-vxlan-bgp-evpn-design-and-implementation-guide.html)
- [Cisco Meraki SD-WAN architecture](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Architectures_and_Best_Practices/Cisco_Meraki_Best_Practice_Design/Meraki_SD-WAN)
- [NIST SP 800-207 Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [NIST SP 800-82 Rev. 3 OT Security](https://www.nist.gov/publications/guide-operational-technology-ot-security)
- [Microsoft Azure hub-and-spoke design](https://learn.microsoft.com/en-us/azure/networking/design-guide/hub-spoke)

<a id="see-also"></a>
## 📎 See Also

- [Segmentation, DMZ, ACLs & VLANs](../network-segmentation-dmz-acl-vlan.md)
- [Cabling, fiber & power](../../Cabling/README.md)
- [Network TAPs & visibility](../network-taps-and-packet-visibility.md)
- [Routing foundations](../../Algorithms/graphs-and-routing.md)
- [Network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md)
- [Network troubleshooting](../Network-CLI/troubleshooting/README.md)
- [Practice labs](../Network-CLI/labs/README.md)
- **Root subject hub:** [Networking & Network Engineering](../../Networking/README.md) connects this handbook to protocols, multivendor CLI, security and reproducible practice.
- **Historical security companion:** [Stealing the Network — defensive controls](../../CaseStudies/Stealing-the-Network/tactics-and-controls.md) relates configuration, segmentation, remote access and service dependencies to defensive verification.

---

<!-- section-footer -->
[Networking Hub](../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
