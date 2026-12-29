# 🏢 Small Networks — Architecture & Configuration Profiles

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Design references reviewed; examples are illustrative and not executed on hardware._

> [!CAUTION]
> Use an approved change window, local recovery access, known-good backups and staged tests. The diagrams show logical connectivity, not exact ports or guaranteed failure coverage. Never connect parallel Ethernet links without compatible loop prevention or aggregation.

[Architecture handbook](./README.md) · [WAN/5G & HA](../redundant-network-architecture.md) · [Segmentation](../network-segmentation-dmz-acl-vlan.md)

## 🎯 Purpose

Compare network designs for homes and offices of roughly 1 to 50 users.

Illustrative 1–50 users, usually one premises. Device count, applications and outage cost matter more than employee count. The four examples are representative, not a measured popularity ranking. Adapt addressing, port counts, performance and support to your actual site.

![Four small networks topology examples: Home / SOHO, Segmented Office / Retail, Dual-WAN Small Business, Prosumer / Homelab](../../assets/diagrams/network-architecture-small.svg)

The accompanying text is authoritative for trust boundaries, supported mechanisms and failure behavior. Blue lines are logical connectivity; the zero-trust panel also uses dashed logical policy relationships. An edge is not permission to communicate.

<a id="1-home--soho"></a>
## 📌 1. Home / SOHO

**Where & why:** Homes, sole proprietors and very small offices; simple star; low cost and easy support.

**Layout & traffic path:** ISP ONT/modem → all-in-one router → wired or wireless endpoints; optional wired AP. One router handles NAT, DHCP, DNS forwarding and firewalling.

**Configuration plan:** Use a LAN such as 10.10.10.0/24, router .1, DHCP .50–.199; reserve infrastructure addresses. Separate guest and IoT using supported SSID isolation or VLANs; disable WAN admin and unnecessary UPnP. Use WPA3 or WPA2-AES as compatibility requires.

**Equipment & sizing:** One supported router, optional 5–8-port switch and AP; consider UPS for router and ONT. An all-in-one device is a single failure domain.

**Acceptance & failure checks:** Verify DHCP, DNS, internet, guest-to-LAN deny, firmware updates and configuration restore. One ISP and router failure disconnect internet.

<a id="2-segmented-office--retail"></a>
## 💼 2. Segmented Office / Retail

**Where & why:** Shops, cafes, small clinics and offices; managed star with dedicated policy boundary.

**Layout & traffic path:** ISP → firewall → VLAN-aware PoE switch → staff, POS, guest AP and camera/NVR endpoints. Router owns VLAN gateways and inter-zone policy.

**Configuration plan:** Example staff VLAN 10 / 10.10.10.0/24; payment VLAN 20 / 10.10.20.0/24; guest 30 / 10.10.30.0/24; cameras 40 / 10.10.40.0/24; management 99 / 10.10.99.0/24. Permit payment traffic only to approved services, camera to NVR as needed, guest internet only; no general lateral access. PCI DSS scope requires separate assessment.

**Equipment & sizing:** One firewall, 8–24-port managed PoE switch, APs sized by survey, NVR if needed, UPS. Verify PoE budget and VLAN-capable APs.

**Acceptance & failure checks:** Test access-port VLAN assignments, tagged AP uplink, guest isolation, POS transactions and management ACLs. A switch failure affects attached devices.

<a id="3-dual-wan-small-business"></a>
## 🌐 3. Dual-WAN Small Business

**Where & why:** Businesses dependent on SaaS, VoIP, cloud POS or remote support; prioritized WAN failover.

**Layout & traffic path:** Primary fixed ISP and Ethernet 5G CPE feed independent WAN ports on a dual-WAN firewall. LAN switch and APs unchanged.

**Configuration plan:** Prefer wired WAN, monitor independent reachability per circuit, use backup only on failure, configure both egress NAT policies, protect VPN and local routes. Restrict cellular guest/download/backup traffic. Validate DNS and IPv6 on both; CGNAT may prevent inbound service.

**Equipment & sizing:** Three-interface firewall, wired modem, 5G CPE/SIM, 16–48-port managed PoE as demand requires, UPS for whole path. No gateway or switch HA implied.

**Acceptance & failure checks:** Disconnect wired WAN and simulate upstream blackhole with link up; measure new-session recovery, existing calls/VPN behavior, failback and data consumption.

<a id="4-prosumer--homelab"></a>
## 📌 4. Prosumer / Homelab

**Where & why:** Power users, IT professionals and isolated practice environments; services and testing separated.

**Layout & traffic path:** ISP → dedicated firewall → managed switch → trusted clients, hypervisor, storage and isolated lab. Remote administration terminates on the firewall or an approved secure access gateway.

**Configuration plan:** Example trusted 10, servers 20, lab 30, IoT 40, guest 50, management 99; default deny lab-to-trusted and restrict hypervisor management. Use dedicated lab networks, backups and separate credentials; VPN access only to approved admin resources.

**Equipment & sizing:** Multi-NIC x86 or supported appliance, managed switch, AP, NAS and VM host; optional separate backup host. Two firewall VMs on one host do not provide physical HA.

**Acceptance & failure checks:** Verify lab cannot reach trusted devices or unauthorized internet destinations, restore a VM, validate VPN permissions and local console access.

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

[Cisco campus LAN and WLAN design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html)

For model-specific deployment and commands see [multivendor CLI](../Network-CLI/README.md), [WAN failover & 5G guide](../redundant-network-architecture.md), [cabling](../../Cabling/README.md), [network monitoring](../network-device-discovery-comparison.md) and [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md). No device configuration or performance is claimed tested here.

## 📎 See Also

- [Medium Networks — Architecture & Configuration Profiles](medium.md)
- [Large Networks — Architecture & Configuration Profiles](large.md)
- [Corporate & Enterprise Networks — Architecture & Configuration Profiles](corporate.md)
- [Network Configuration Design Workbook](configuration-workbook.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
