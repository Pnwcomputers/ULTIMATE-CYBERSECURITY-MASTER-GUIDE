# 🏢 Corporate & Enterprise Networks — Architecture & Configuration Profiles

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Design references reviewed; examples are illustrative and not executed on hardware._

> [!CAUTION]
> Use an approved change window, local recovery access, known-good backups and staged tests. The diagrams show logical connectivity, not exact ports or guaranteed failure coverage. Never connect parallel Ethernet links without compatible loop prevention or aggregation.

[Architecture handbook](./README.md) · [WAN/5G & HA](../redundant-network-architecture.md) · [Segmentation](../network-segmentation-dmz-acl-vlan.md)

## 🎯 Purpose

Compare network designs for distributed, regulated or business-critical organizations.

Organization-wide design patterns for distributed, regulated or business-critical services. Corporate networks can be small; these patterns describe requirements rather than headcount. The four examples are representative, not a measured popularity ranking. Adapt addressing, port counts, performance and support to your actual site.

![Four corporate & enterprise networks topology examples: Global Hybrid Cloud, Mission-Critical HA / 2N, Zero-Trust Enterprise, Retail / Franchise Fleet](../../assets/diagrams/network-architecture-corporate.svg)

The accompanying text is authoritative for trust boundaries, supported mechanisms and failure behavior. Blue lines are logical connectivity; the zero-trust panel also uses dashed logical policy relationships. An edge is not permission to communicate.

<a id="1-global-hybrid-cloud"></a>
## ☁️ 1. Global Hybrid Cloud

**Where & why:** Multinational organizations with regional offices, on-prem data centers, SaaS and cloud workloads.

**Layout & traffic path:** Regional WAN hubs link branches and on-prem facilities to controlled cloud gateways; cloud hubs connect workload spokes. SaaS access may use separately secured egress.

**Configuration plan:** Plan nonoverlapping address space and cloud routing, private DNS resolution, identity federation, network security groups and centralized egress/inspection where needed. Use regional segmentation, least privilege and redundant private/VPN connectivity based on requirements.

**Equipment & sizing:** Regional gateways, cloud transit hubs, identity and policy services, observability and redundant transport. Confirm provider quotas, routes, costs, residency and shared responsibility.

**Acceptance & failure checks:** Test regional gateway loss, DNS and identity outages, cross-cloud/branch routing, approved access and cloud recovery separately.

<a id="2-mission-critical-ha--2n"></a>
## 📌 2. Mission-Critical HA / 2N

**Where & why:** Critical business services in finance, healthcare, utilities and government; availability driven by workload requirements.

**Layout & traffic path:** Two independently powered paths with WAN, edge, core and service capacity sized for required demand. Cross-path links only where documented; 2N is a capacity concept, not a guarantee.

**Configuration plan:** Use supported HA and state sync; segregate sync and management; define independent failure domains and dependency map. Use application-level replication and recovery plans; network HA does not protect data. Avoid assuming shared storage or DNS is redundant.

**Equipment & sizing:** A/B equipment and power, diverse circuits, redundant switching/service infrastructure, independent recovery access and spares. Each full path must be sufficient for required load to claim 2N.

**Acceptance & failure checks:** Test one component at a time; measure service SLO, restoration, state continuity, data recovery and common-mode risks. Test combined faults only with authorization and recovery plan.

<a id="3-zero-trust-enterprise"></a>
## 📌 3. Zero-Trust Enterprise

**Where & why:** Organizations needing identity-centric access, regulated data or hybrid work; a security architecture rather than a physical topology.

**Layout & traffic path:** Users/devices request access through policy enforcement points to specific resources. Identity/device posture and policy decisions inform access; telemetry supports decisions and investigations.

**Configuration plan:** Use per-resource authorization, MFA, device posture, short-lived credentials, default-deny policy, encrypted transport, segmentation and continuous evaluation as supported. Network location alone grants no implicit trust; policy engine is not necessarily inline.

**Equipment & sizing:** Identity provider, device management, policy engine/enforcement, NAC/ZTNA where appropriate, firewalls and logs/SIEM. Plan bootstrap and identity outage behavior.

**Acceptance & failure checks:** Test revoked identities, unmanaged devices, least privilege, resource isolation, audit records and documented break-glass access; do not equate VLAN deployment with zero trust.

<a id="4-retail--franchise-fleet"></a>
## 💼 4. Retail / Franchise Fleet

**Where & why:** Distributed stores, hotels and restaurants; repeatable branch template and central management.

**Layout & traffic path:** Each store has WAN/5G, gateway, managed PoE and local roles; approved encrypted WAN/management connectivity to central services. Guest internet remains separated.

**Configuration plan:** Use a unique site ID and nonoverlapping subnets, templated POS/back-office/guest/camera/management roles, per-role policy and versioned configuration. Restrict payment flows and validate PCI scope with appropriate specialists. No broad store-to-store trust.

**Equipment & sizing:** Standardized branch kits, cellular backup where needed, zero-touch provisioning where supported, central monitoring, inventory and replacement stock; preserve emergency local administration.

**Acceptance & failure checks:** Test new-store enrollment, config drift/rollback, payment service continuity, guest/POS isolation, central management outage and carrier data consumption.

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

[NIST zero trust](https://csrc.nist.gov/pubs/sp/800/207/final) · [Microsoft Azure hub-spoke](https://learn.microsoft.com/en-us/azure/networking/design-guide/hub-spoke) · [Cisco campus design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html) · [Meraki SD-WAN](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Architectures_and_Best_Practices/Cisco_Meraki_Best_Practice_Design/Meraki_SD-WAN)

For model-specific deployment and commands see [multivendor CLI](../Network-CLI/README.md), [WAN failover & 5G guide](../redundant-network-architecture.md), [cabling](../../Cabling/README.md), [network monitoring](../network-device-discovery-comparison.md) and [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md). No device configuration or performance is claimed tested here.

## 📎 See Also

- [Small Networks — Architecture & Configuration Profiles](small.md)
- [Medium Networks — Architecture & Configuration Profiles](medium.md)
- [Large Networks — Architecture & Configuration Profiles](large.md)
- [Network Configuration Design Workbook](configuration-workbook.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
