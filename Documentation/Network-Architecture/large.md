# 🏢 Large Networks — Architecture & Configuration Profiles

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Design references reviewed; examples are illustrative and not executed on hardware._

> [!CAUTION]
> Use an approved change window, local recovery access, known-good backups and staged tests. The diagrams show logical connectivity, not exact ports or guaranteed failure coverage. Never connect parallel Ethernet links without compatible loop prevention or aggregation.

[Architecture handbook](./README.md) · [WAN/5G & HA](../redundant-network-architecture.md) · [Segmentation](../network-segmentation-dmz-acl-vlan.md)

## 🎯 Purpose

Compare network designs for multiple buildings, data centers and hundreds to thousands of endpoints.

Illustrative hundreds to thousands of endpoints, multiple buildings or high-throughput computing. These are infrastructure patterns rather than company-size standards. The four examples are representative, not a measured popularity ranking. Adapt addressing, port counts, performance and support to your actual site.

![Four large networks topology examples: Three-Tier Campus, Multi-Building Fiber Campus, Data Center Leaf-Spine, Regional Enterprise WAN](../../assets/diagrams/network-architecture-large.svg)

The accompanying text is authoritative for trust boundaries, supported mechanisms and failure behavior. Blue lines are logical connectivity; the zero-trust panel also uses dashed logical policy relationships. An edge is not permission to communicate.

<a id="1-three-tier-campus"></a>
## 🌐 1. Three-Tier Campus

**Where & why:** Universities, hospitals, major office buildings; access, distribution and core are distinct.

**Layout & traffic path:** Diverse WANs → HA edge → redundant routed core → distribution blocks → access switches and APs. Core transports traffic between distribution blocks and services.

**Configuration plan:** Use site/area IP summaries, routed point-to-point core links, OSPF/IS-IS or approved IGP; choose L2 or routed access deliberately. Enforce zone policy with firewalls/ACLs/VRFs at actual boundaries. Use 802.1X and management separation.

**Equipment & sizing:** Core and distribution pairs, access PoE stacks, diverse fiber, redundant power, monitoring/identity/DNS services. Size by surviving link capacity and oversubscription rather than nominal speed.

**Acceptance & failure checks:** Test each core/distribution path, route convergence, permitted/denied inter-zone flows, wireless controller failover and service dependencies.

<a id="2-multi-building-fiber-campus"></a>
## 🛠️ 2. Multi-Building Fiber Campus

**Where & why:** Municipal sites, business parks, school campuses and hospital complexes; building fault domains.

**Layout & traffic path:** Central edge/services → dual core paths → per-building distribution → local access. Use physically diverse conduits where feasible; routed topology preferred when L2 extension is unnecessary.

**Configuration plan:** Use unique building blocks such as 10.21.0.0/16 and 10.22.0.0/16, summarized where routing design permits. Choose redundant L3 links or documented ring protocol; do not create unprotected L2 loops. Keep local security zones.

**Equipment & sizing:** Fiber paths, optical modules matched to distance and loss budget, building MDF/IDFs, UPS/generator support, local spares and monitoring. Document conduit and power diversity.

**Acceptance & failure checks:** Test one fiber path or building uplink at a time, optical levels, route convergence and local services during isolation. Shared duct cuts can defeat apparent redundancy.

<a id="3-data-center-leaf-spine"></a>
## 🗄️ 3. Data Center Leaf-Spine

**Where & why:** Virtualization clusters, data centers, storage and private clouds; predictable fabric paths.

**Layout & traffic path:** Every leaf connects to every spine in the depicted fabric; external connectivity through border leaf, not directly through spines. Hosts connect to server leaves; dual-homing is optional and design-specific.

**Configuration plan:** Routed underlay with ECMP (equal-cost multipath); BGP EVPN/VXLAN overlay if justified, with VTEPs at leafs. Allocate loopbacks, point-to-point addresses, tenant VRFs/VNIs; enforce firewall/service policy at explicit boundaries. Validate MTU for encapsulation.

**Equipment & sizing:** Two or more spines, server/border leaves, redundant links, server NICs as supported, monitoring and separate management. Calculate fabric oversubscription and failure capacity.

**Acceptance & failure checks:** Test spine loss, leaf loss impact on single-homed hosts, ECMP, overlay reachability, MTU, tenant isolation and border failover.

<a id="4-regional-enterprise-wan"></a>
## 🌐 4. Regional Enterprise WAN

**Where & why:** Healthcare groups, regional finance and distributed enterprises; multiple branches and recovery sites.

**Layout & traffic path:** Branch edges connect over encrypted overlay to two hubs or direct allowed destinations. Internet, private WAN or cellular are transport underlays; not all private WANs provide encryption.

**Configuration plan:** Assign unique site summaries, manage route preference and filtering, restrict intersite access, use local internet breakout only with security policy, measure application SLAs. Define DR service reachability, DNS and identity dependencies.

**Equipment & sizing:** Redundant hubs, branch WAN appliances, multiple providers for critical sites, centrally managed routing/policy, independent monitoring.

**Acceptance & failure checks:** Fail primary hub, primary branch WAN and tunnel independently; check route loops, convergence, reachability of DR services and unauthorized east-west traffic.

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

[Cisco campus design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html) · [Cisco VXLAN BGP EVPN fabric](https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cisco-vxlan-bgp-evpn-design-and-implementation-guide.html) · [Meraki SD-WAN](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Architectures_and_Best_Practices/Cisco_Meraki_Best_Practice_Design/Meraki_SD-WAN)

For model-specific deployment and commands see [multivendor CLI](../Network-CLI/README.md), [WAN failover & 5G guide](../redundant-network-architecture.md), [cabling](../../Cabling/README.md), [network monitoring](../network-device-discovery-comparison.md) and [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md). No device configuration or performance is claimed tested here.

## 📎 See Also

- [Small Networks — Architecture & Configuration Profiles](small.md)
- [Medium Networks — Architecture & Configuration Profiles](medium.md)
- [Corporate & Enterprise Networks — Architecture & Configuration Profiles](corporate.md)
- [Network Configuration Design Workbook](configuration-workbook.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
