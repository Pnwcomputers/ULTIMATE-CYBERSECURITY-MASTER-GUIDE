# ⚙️ Network Configuration Design Workbook

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Illustrative configuration worksheets and calculations; no hardware execution._

**⚡ Jump to:** [Platform-Neutral Build Checklist](#️-platform-neutral-build-checklist)

> [!CAUTION]
> Do not apply these example addresses or policies blindly. Check overlaps, existing devices, IPv6, services, model capabilities, backups and local recovery. Obtain approval before any production change.

[Architecture handbook](./README.md) · [WAN/5G & HA](../redundant-network-architecture.md) · [CLI reference](../Network-CLI/README.md)

**Editable worksheets:** [Downloadable deployment templates](./deployment-templates.md) provide CSV files for address, port, policy, inventory, power, cable, WAN and acceptance records. See [physical infrastructure](./physical-infrastructure.md) for rack and cabling drawings.

## 🎯 Purpose

Turn network requirements into an address plan, policy matrix and acceptance checks before configuring devices.

<a id="from-requirements-to-acceptance"></a>
## ✅ From Requirements To Acceptance

![Network design workflow from inventory and requirements through design, staging, validation, deployment and operations with a rollback path](../../assets/diagrams/network-architecture-workflow.svg)

| Phase | Required Output |
|---|---|
| Discover | Device and site inventory, existing configurations, peak demand, applications, ownership, RF/cabling conditions |
| Design | Physical layout, logical VLAN/IP/routing plan, trust boundaries, traffic matrix, redundancy and sizing |
| Stage | Supported firmware, offline backups, console access, baseline management, isolated lab or pilot |
| Validate | Allowed and denied flows, capacity, failure tests, recorded expected vs observed results |
| Deploy | Approved window, staged changes, rollback triggers, service owner acceptance |
| Operate | As-built diagrams, versioned configuration, monitoring, lifecycle review and recovery exercises |

<a id="example-address--vlan-plan"></a>
## 🧪 Example Address & VLAN Plan

The following private-address plan is illustrative. A site block such as 10.20.0.0/16 may be divided into role-based subnets. Do not use the whole /16 as a single broadcast domain. For a second site use a separate nonoverlapping block (for example 10.21.0.0/16); preserve room for growth, VPN peers and cloud networks. Confirm aggregate route ownership and cloud/provider address restrictions.

| VLAN | Example IPv4 Subnet | Gateway | Role |
|---|---|---|---|
| 10 | 10.20.10.0/24 | 10.20.10.1 | Staff |
| 20 | 10.20.20.0/24 | 10.20.20.1 | Servers |
| 30 | 10.20.30.0/24 | 10.20.30.1 | Guest |
| 40 | 10.20.40.0/24 | 10.20.40.1 | IoT / cameras |
| 50 | 10.20.50.0/24 | 10.20.50.1 | Voice |
| 60 | 10.20.60.0/24 | 10.20.60.1 | POS / restricted business devices |
| 70 | 10.20.70.0/24 | 10.20.70.1 | DMZ |
| 80 | 10.20.80.0/24 | 10.20.80.1 | Monitoring |
| 99 | 10.20.99.0/24 | 10.20.99.1 | Management |

A traditional /24 contains 256 addresses, normally 254 usable host addresses. Reserve gateway, infrastructure, HA addresses and static ranges before choosing DHCP pools. For example .50–.199 inclusive provides 150 leases. A /23 contains 512 addresses, normally 510 usable; choose aligned CIDR boundaries and avoid unnecessarily large broadcast domains. IPv6 requires an independent plan (typically /64 per ordinary SLAAC LAN, provider prefix delegation, router advertisements, DNS and equivalent firewall policy). Never assume IPv4 NAT rules secure IPv6.

### Port & SSID Worksheet

| Connection | Example Configuration |
|---|---|
| Staff workstation | Access/untagged VLAN 10; PVID 10 |
| POS terminal | Access VLAN 60; only approved destination policy |
| Camera | Access VLAN 40; restrict to recorder, DNS/time if required |
| AP | Documented management VLAN and tagged allowed SSID VLANs 10/30/40; native VLAN must match both ends |
| Switch uplink | Approved tagged VLANs only, consistent native behavior; LACP only to compatible logical peer |
| Routed uplink | Dedicated transit subnet, no unnecessary L2 extension; routing adjacency and ACLs |
| Management | Restricted admin network or independent console, MFA where supported |
| Unused port | Administratively disabled or assigned to an unrouted parking VLAN as supported |

Map corporate SSID to staff, guest SSID to guest, and IoT SSID only to devices requiring it. Use enterprise authentication (802.1X/RADIUS) where appropriate, WPA3 or WPA2-AES according to support, and isolate guest clients when required. Choose channels and AP positions using a survey, not fixed AP-per-user assumptions.

<a id="example-policy-matrix"></a>
## 🧪 Example Policy Matrix

A default-deny inter-zone policy is a starting point. Record business exceptions with service owner, source, destination, protocol/port, logging, expiry and change ticket. Apply stateful return handling where supported; a routed ACL may need explicit reverse rules. Same-VLAN traffic can bypass a routed enforcement point.

| Source | Destination | Example Policy |
|---|---|---|
| Staff | Approved application servers | Permit only application ports |
| Guest | Internet | Approved DNS and internet; deny internal IPv4/IPv6 and management |
| IoT | NVR or broker | Permit documented flows; no broad staff access |
| POS | Approved payment service | Restrict egress and internal access to documented needs |
| Voice | Call control/media services | Permit required signaling and media; QoS as tested |
| DMZ | Internal backend | Deny except narrow application flows |
| Monitoring | Approved devices/collectors | Permit required telemetry or polling only |
| Admin jump host | Management | Permit authenticated admin protocols to specific devices |
| All other inter-zone traffic | Any | Deny by default; log selectively to avoid overload |

DNS, DHCP, NTP, authentication, software updates and backups need explicit service plans. Public inbound services should terminate at an appropriate DMZ or secure access gateway rather than expose management. Refer to [segmentation](../network-segmentation-dmz-acl-vlan.md) for deeper rules and packet visibility.

<a id="traffic-paths--failure-domains"></a>
## 🩹 Traffic Paths & Failure Domains

- Internet: staff endpoint → access switch/AP → VLAN gateway and policy → selected WAN → external service. If routing occurs at a core switch, the firewall may only see north-south flows unless inter-zone paths are deliberately routed through it.
- Guest: guest SSID → guest VLAN → guest firewall rules → internet; neither the staff subnet nor management should be reachable.
- Branch: client → branch gateway → authenticated encrypted tunnel → approved hub/resource; local breakout follows separate security policy.
- Data center: host → server leaf → spine → destination leaf → host; external traffic uses the border leaf/edge. ECMP spreads flows, not necessarily one flow across every path.
- WAN failure: detect actual upstream reachability loss → select eligible backup route → establish new sessions → recover primary after stability threshold. IP changes may interrupt existing sessions.
- Device failure: evaluate the entire surviving path including power, optics, gateway ownership, DHCP/DNS/identity and application health; a spare switch on a shelf is not automatic HA.

<a id="equipment--capacity-sizing-examples"></a>
## 🧪 Equipment & Capacity Sizing Examples

| Calculation | Illustrative Example |
|---|---|
| Access ports | 24 PCs + 8 APs + 8 cameras + 4 other endpoints = 44 ports; with 25% growth, plan 55 usable access ports, plus uplinks as applicable. |
| PoE budget | 8 APs at 20 W + 8 cameras at 12 W = 256 W device demand; 25% planning reserve gives 320 W before model-specific allocation/loss checks. Verify PSE budget and per-port PoE class. |
| Uplink oversubscription | 24 × 1 Gbit/s access ports / one 10 Gbit/s uplink = 2.4:1 nominal line-rate ratio; actual demand, LAG hashing and surviving path determine congestion. |
| Firewall capacity | If 500 Mbit/s must survive with IPS/VPN active, qualify measured inspected throughput at expected traffic mix, not raw routing claims. |
| Cellular allowance | 2 Mbit/s sustained for 8 hours ≈ 7.2 GB before overhead; test data caps and restrict nonessential traffic. |
| UPS energy | 120 W for 2 hours = 240 Wh delivered to loads; select using manufacturer load/runtime curves, conversion losses and battery aging. |

Validate switch buffers, packet rate, routing/ACL table capacity, optics, cable length, uplink utilization, UPS runtime, heat and support lifecycle. The figures above are arithmetic examples, not hardware benchmarks.

<a id="platform-neutral-build-checklist"></a>
## ☑️ Platform-Neutral Build Checklist

1. Start with a known-good base gateway, secure admin access, backup and recovery procedure.
2. Build addressing, DHCP/DNS/time services, VLANs and trunk/access ports. Verify tags from both ends before moving clients.
3. Define routing ownership, default routes, allowed route advertisements and zone policy; avoid unintended asymmetric paths across stateful firewalls.
4. Connect access points and configure SSID mappings and authentication. Confirm wired/wireless behavior on each role.
5. Add WAN health checks and fallback, then supported gateway HA and switching redundancy if required. Validate individually before combined testing.
6. Enable logs, monitoring, configuration backups and alerts. Capture visibility on alternate paths without oversubscribing mirrors.
7. Run acceptance tests and document results. Train the service owner on outage response and recovery.

<a id="verification--as-built-evidence"></a>
## 🧾 Verification & As-Built Evidence

| Test / Record | Expected Evidence |
|---|---|
| Addressing | Lease, DNS resolution, gateway/ARP or IPv6 neighbor information, route table |
| VLANs | Port membership, tagged uplinks, correct client assignment |
| Security | Successful approved flows and failed prohibited flows, matching policy counters/logs |
| Capacity | Peak/normal interface utilization, loss/latency, PoE budget and observed demand |
| Wireless | Coverage, authentication, roaming and guest isolation from representative locations |
| Redundancy | Fault injected, timestamp, new-session restoration, existing-session impact, failback |
| Recovery | Backup identifier/hash, successful restore on supported test equipment or documented recovery procedure |
| Operations | Device model/version, physical port map, admin ownership, support dates and alert destination |

Do not mark a deployment validated from a diagram or vendor claim. The [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md), [troubleshooting library](../Network-CLI/troubleshooting/README.md) and [practice labs](../Network-CLI/labs/README.md) provide further procedures.

<a id="see-also"></a>
## 📎 See Also

- [Small network profiles](./small.md)
- [Medium network profiles](./medium.md)
- [Large network profiles](./large.md)
- [Corporate & enterprise profiles](./corporate.md)
- [Cisco campus design reference](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html)
- [Cabling & power](../../Cabling/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
