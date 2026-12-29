# 🏢 Medium Networks — Architecture & Configuration Profiles

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Design references reviewed; examples are illustrative and not executed on hardware._

> [!CAUTION]
> Use an approved change window, local recovery access, known-good backups and staged tests. The diagrams show logical connectivity, not exact ports or guaranteed failure coverage. Never connect parallel Ethernet links without compatible loop prevention or aggregation.

[Architecture handbook](./README.md) · [WAN/5G & HA](../redundant-network-architecture.md) · [Segmentation](../network-segmentation-dmz-acl-vlan.md)

## 🎯 Purpose

Compare network designs for roughly 50 to 300 users or several sites.

Illustrative 50–300 users or several sites. A medium warehouse or school can have many more devices than staff. The four examples are representative, not a measured popularity ranking. Adapt addressing, port counts, performance and support to your actual site.

![Four medium networks topology examples: Single-Site Collapsed Core, Multi-Branch SMB, School / Clinic / Multi-Wing, Warehouse / Light Industrial](../../assets/diagrams/network-architecture-medium.svg)

The accompanying text is authoritative for trust boundaries, supported mechanisms and failure behavior. Blue lines are logical connectivity; the zero-trust panel also uses dashed logical policy relationships. An edge is not permission to communicate.

<a id="1-single-site-collapsed-core"></a>
## 📌 1. Single-Site Collapsed Core

**Where & why:** Professional offices with multiple access closets; two-tier hierarchical design simplifies growth.

**Layout & traffic path:** Dual WAN → firewall pair where justified → collapsed core/distribution pair → access switches → endpoints. Choose supported MC-LAG/stacking or routed links; never blindly dual-connect L2 ports.

**Configuration plan:** Allocate one /24 per role or floor initially, size for peak leases; VLANs staff, voice, servers, guest and management. Use DHCP relay if gateways are at core; enforce ACLs/firewall at routed trust boundaries. QoS for voice based on measured needs.

**Equipment & sizing:** Firewalls sized for inspected WAN, two L3 core switches, access PoE switches, fiber uplinks, redundant power as justified. Example 10G uplinks subject to utilization.

**Acceptance & failure checks:** Test primary WAN, firewall and each uplink failure; verify STP or routing state, DHCP relay, voice calls, deny rules and PoE headroom.

<a id="2-multi-branch-smb"></a>
## 🌐 2. Multi-Branch SMB

**Where & why:** Two to ten illustrative sites, regional business or multiple professional offices; hub-and-spoke or SD-WAN.

**Layout & traffic path:** Each site has local firewall, switch and AP; encrypted site tunnels to HQ/cloud hub, with controlled local internet breakout. A second hub may be justified.

**Configuration plan:** Allocate nonoverlapping site blocks, e.g. HQ 10.10.0.0/16, branch A 10.11.0.0/16 and branch B 10.12.0.0/16; subnet each by role. Advertise only approved prefixes; use MFA for admin VPN and protect tunnel keys. Keep guest local internet-only.

**Equipment & sizing:** One supported gateway per branch or pairs for critical sites, local WAN and 5G as needed, managed switches and APs, central management and logging.

**Acceptance & failure checks:** Test WAN/tunnel/hub failures, route advertisements, DNS resolution, local breakout and forbidden branch-to-branch traffic.

<a id="3-school--clinic--multi-wing"></a>
## 📌 3. School / Clinic / Multi-Wing

**Where & why:** Schools, outpatient clinics and multi-suite facilities; wireless-heavy two-tier design.

**Layout & traffic path:** Firewall → L3 distribution → access closets by wing → APs and endpoints; dedicated services and identity systems. Prefer wired AP backhaul.

**Configuration plan:** Separate staff, students/patients/visitors, clinical or administrative devices, voice, printers, management and servers as applicable. Use 802.1X/RADIUS where supported, restricted device onboarding, DHCP relay and guest isolation. Privacy and compliance depend on operations, not VLAN labels.

**Equipment & sizing:** Core pair where justified, managed PoE closets, fiber between closets, controller-managed APs from RF survey, UPS, redundant DNS/DHCP/identity where required.

**Acceptance & failure checks:** Validate roaming and capacity during busy periods, guest isolation, authentication fallback, printer exceptions, voice, and closet outage impact.

<a id="4-warehouse--light-industrial"></a>
## 🔄 4. Warehouse / Light Industrial

**Where & why:** Warehouses, distribution and light manufacturing; mixed IT/operational technology (OT) zones.

**Layout & traffic path:** WAN firewall → IT distribution; separate industrial firewall/policy boundary → OT networks. Inventory/ERP services accessed through approved routes; industrial DMZ when needed.

**Configuration plan:** Separate office, scanners, cameras, OT, management and guest. Permit documented protocols between zones only; use industrial DMZ for brokered data exchange where appropriate. Avoid unapproved active scanning or changes to safety systems.

**Equipment & sizing:** Managed PoE switches, industrial-rated equipment where environment requires, fiber for distance/noise, surveyed APs, OT firewall, UPS. Check roaming for scanners and environmental ratings.

**Acceptance & failure checks:** Validate inventory transactions, scanner roaming, controlled zone communication and approved recovery with operations staff; never interrupt safety-critical equipment for a generic test.

<a id="deployment-sequence"></a>
## 📦 Deployment Sequence

1. Inventory endpoints, applications, dependencies, existing addresses and cabling; agree on uptime, throughput and security goals.
2. Draw physical and logical layouts separately. Record VLANs/subnets, gateway location, trunks, route advertisements, trust boundaries, WAN handoffs and power domains.
3. Select supported hardware and exact firmware; verify optics, PoE, capacity and licenses. Set local console access and export the current configuration.
4. Stage the gateway and management network; establish restricted management, DNS, DHCP, time and logging. Add access VLANs and verify tagging before connecting redundant links.
5. Apply least-privilege routing/firewall policy, deploy wireless authentication and guest isolation, then test representative clients and prohibited flows. Introduce redundancy only after baseline connectivity passes.
6. Measure application availability, failover, failback and recovery against agreed targets. Save sanitized as-built diagrams, config versions and evidence; revert on policy bypass, outage or loss of management.

<a id="platform--design-references"></a>
## 📝 Platform & Design References

[Cisco campus design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html) · [Meraki SD-WAN](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Architectures_and_Best_Practices/Cisco_Meraki_Best_Practice_Design/Meraki_SD-WAN) · [NIST OT security](https://www.nist.gov/publications/guide-operational-technology-ot-security)

For model-specific deployment and commands see [multivendor CLI](../Network-CLI/README.md), [WAN failover & 5G guide](../redundant-network-architecture.md), [cabling](../../Cabling/README.md), [network monitoring](../network-device-discovery-comparison.md) and [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md). No device configuration or performance is claimed tested here.

## 📎 See Also

- [Small Networks — Architecture & Configuration Profiles](small.md)
- [Large Networks — Architecture & Configuration Profiles](large.md)
- [Corporate & Enterprise Networks — Architecture & Configuration Profiles](corporate.md)
- [Network Configuration Design Workbook](configuration-workbook.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
