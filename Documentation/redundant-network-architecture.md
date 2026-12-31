# 🏗️ Redundant Network Architecture, WAN Failover & 5G Backup

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Primary-source documentation review; conceptual diagrams and deployment plans, not hardware-tested configurations._

> [!CAUTION]
> Change only networks you administer or are authorized to test. Take backups, arrange local or independent out-of-band access, schedule an outage window and establish rollback criteria before changing routing, clustering or switching. Do not connect redundant Ethernet links before their loop-prevention or aggregation configuration is ready.

**Prerequisites:** [Network segmentation](./network-segmentation-dmz-acl-vlan.md), [multivendor CLI reference](./Network-CLI/README.md), [cabling and physical layer](../Cabling/README.md).

<a id="purpose--learning-path"></a>
## 🎯 Purpose

Plan network redundancy step by step, from a second internet link to a redundant campus.

## 📑 Table Of Contents

- [Learning Path](#️-learning-path)
- [Level 1 — Single Gateway With WAN & 5G](#-level-1--single-gateway-with-wan--5g)
- [Level 2 — Redundant Firewall Pair](#️-level-2--redundant-firewall-pair)
- [Level 3 — Enterprise Campus Reference](#-level-3--enterprise-campus-reference)
- [Platform Selection & Deployment](#-platform-selection--deployment)
- [Deployment Profiles & Equipment Planning](#-deployment-profiles--equipment-planning)
- [Related Network Topologies & Where They Are Used](#️-related-network-topologies--where-they-are-used)
- [Security, Monitoring & Availability Engineering](#-security-monitoring--availability-engineering)
- [Acceptance Testing & Recovery](#-acceptance-testing--recovery)
- [See Also](#-see-also)

## 🗺️ Learning Path

**Architecture companion:** [Network Architecture & Configuration Handbook](./Network-Architecture/README.md) expands this design into sixteen small, medium, large and corporate network profiles, with an illustrated configuration workbook.

**Physical deployment:** [Rack, cabling, fiber & power](./Network-Architecture/physical-infrastructure.md) explains physical failure domains; [industry profiles](./Network-Architecture/specialized-industries.md) and [deployment templates](./Network-Architecture/deployment-templates.md) support site-specific planning.

A resilient network keeps essential services reachable when an internet circuit, router, switch, cable or power source fails. **Redundancy** provides alternatives; **high availability (HA)** is the coordinated design that detects failures and uses those alternatives. Neither is a guarantee of zero downtime.

| Goal | Start Here |
|---|---|
| Keep a home or small office online during ISP failure | [Level 1](#level-1--single-gateway-with-wan--5g) |
| Protect against firewall hardware failure | [Level 2](#level-2--redundant-firewall-pair) |
| Understand the enterprise reference topology | [Level 3](#level-3--enterprise-campus-reference) |
| Pick a DIY or turnkey platform | [Platform selection](#platform-selection--deployment) |
| Prove the design works | [Acceptance testing](#acceptance-testing--recovery) |

<a id="level-1--single-gateway-with-wan--5g"></a>
## 🌐 Level 1 — Single Gateway With WAN & 5G

Start here before buying duplicate equipment. WAN 1 is a fixed internet circuit (fiber, cable or DSL); WAN 2 is an independent cellular service. A multi-WAN firewall checks both paths and prefers the wired connection while it is healthy.

```mermaid
flowchart TD
    I["Primary ISP — fiber / cable"] --> O["ONT / modem"]
    C["Independent 5G carrier"] --> M["5G modem / CPE"]
    O -->|"WAN 1 — preferred"| F["Dual-WAN firewall"]
    M -->|"WAN 2 — standby"| F
    F --> S["Managed PoE switch"]
    S --> A["Wi-Fi AP"]
    S --> E["Wired clients / servers"]
```

CPE means customer-premises equipment; ONT means optical network terminal; PoE means Power over Ethernet. A cellular modem with Ethernet is often easier to integrate across vendors than a USB modem needing specific drivers. A 5G cellular service is unrelated to the 5 GHz Wi-Fi frequency band.

Normal traffic: client → access switch → firewall → WAN 1 → internet. If monitoring declares WAN 1 unhealthy, eligible new connections use WAN 2. When WAN 1 is stable again, configured failback policy decides when traffic returns. The internal gateway and addressing need not change.

This protects against one WAN outage, not failure of the single firewall, switch, modem on the surviving path, or common power source. A local NAS or printer may remain reachable even if both WANs fail, provided local services do not depend on cloud authentication or DNS.

### Build & Configure

1. Record requirements: critical applications, peak demand, tolerated interruption, monthly cellular allowance, IPv4/IPv6 requirements, inbound services and budget.
2. Acquire a supported three-interface firewall (two WANs and LAN), wired modem/ONT, Ethernet cellular CPE and active SIM/data plan. Add a managed switch, access point and UPS. Check modem bands, carrier approval, antenna placement, APN (access point name), power budget and local coverage.
3. Connect each WAN independently. Configure its supported DHCP, PPPoE or static addressing. For a cellular router in routed mode, use a separate transit subnet that does not overlap LAN, primary WAN or VPN networks. Passthrough/bridge mode is optional and model-specific; it does not remove carrier-side NAT.
4. Confirm each WAN independently reaches DNS and external HTTPS before adding a group. Select distinct stable monitor targets and ensure each probe uses the WAN it measures. A link-up LED or successful ping to the modem alone does not prove internet access.
5. Set wired priority 1 and cellular priority 2 (translate into vendor-specific tiers, distances or metrics). Use monitored health, not only carrier/link state. Configure loss, latency and recovery thresholds suitable for the applications; add hysteresis or a recovery hold-down where supported.
6. Apply outbound firewall/NAT policy to both WANs. Preserve internal/VPN routes ahead of internet policy routing. Verify DNS for router-originated and client traffic; separately validate IPv6 prefix changes, router advertisements, DNS and firewall rules.
7. Restrict cellular fallback to essential traffic, where supported. Test failover, failback and degraded paths before handing over. Save a sanitized configuration and diagram.

### Cellular Planning & Limitations

| Issue | Design Response |
|---|---|
| Carrier-grade NAT (CGNAT) | Inbound port forwarding often cannot work without carrier public addressing. Check actual WAN address and external address; 100.64.0.0/10 is shared address space. |
| Public IP changes | Existing TCP sessions, calls and some VPNs may disconnect; DDNS updates names but does not preserve sessions or defeat CGNAT. |
| Remote access | Prefer an authenticated outbound VPN/overlay to a reachable hub, with least-privilege ACLs. Test reconnection and hub redundancy. |
| Capacity | Measure throughput, latency, jitter and loss at busy hours and during outages; cellular performance varies. |
| Data usage | Disable or throttle guest access, OS downloads, camera cloud uploads and large backups while on metered WAN, subject to operational needs. |
| Signal | Evaluate RSRP, RSRQ and SINR with the actual modem; select approved antennas, cable and placement based on measurements. |
| Shared failure | Different media may still share carrier backhaul, local power or infrastructure. Dual SIM in one modem is not two independent radios. |
| Power | Include both modems, any PoE injector, firewall, switches, access points and critical servers in runtime sizing. |

Example planning calculation: sustained 2 Mbit/s of aggregate application traffic for eight hours consumes approximately 7.2 GB (decimal, excluding overhead). Add measured protocol overhead, retransmissions and reserve. Do not assume unlimited plans permit router use or unlimited high-speed tethering.

<a id="level-2--redundant-firewall-pair"></a>
## 🛡️ Level 2 — Redundant Firewall Pair

```mermaid
flowchart TD
    W["Wired ISP handoff"] --> A["Isolated WAN 1 segment"]
    G["5G CPE handoff"] --> B["Isolated WAN 2 segment"]
    A --> F1["Firewall A — active"]
    A --> F2["Firewall B — standby"]
    B --> F1
    B --> F2
    F1 <-->|"HA / state sync as supported"| F2
    F1 --> L["LAN switching"]
    F2 --> L
    L --> C["Clients use shared LAN gateway"]
```

Both firewalls must be able to reach the usable WAN and LAN after a device failure. WAN segments in this diagram are separate isolated broadcast domains, not ordinary LAN VLANs. Use an approved WAN fan-out switch or provider handoff for each circuit where the platform requires it. A single fan-out switch can itself fail; keep the two WAN segments independent.

A virtual IP (VIP) provides a shared gateway address. CARP (Common Address Redundancy Protocol), VRRP (Virtual Router Redundancy Protocol) and Cisco HSRP (Hot Standby Router Protocol) provide first-hop address redundancy; they do not by themselves synchronize NAT/firewall state, routes, DHCP leases or VPN security associations. Use vendor-supported synchronization and validate each service independently.

For pfSense/OPNsense CARP designs, plan per-node interface addresses plus shared VIPs where required. Typical shared-subnet designs need adequate usable addresses, Layer-2 adjacency and upstream support for virtual MAC/IP movement. Single-address residential or CGNAT cellular handoffs may not support the usual WAN VIP design. A routed upstream CPE with sufficient private transit addresses is one possible design, at the cost of another routing/NAT boundary and CPE failure domain. Validate with the specific vendor and carrier rather than assuming passthrough works for two nodes.

A cluster sync network must be restricted and protected; configuration, session and DHCP synchronization support differ by product. Use independent power, compatible firmware, backup configuration and a tested split-brain/peer-link recovery procedure. A single downstream switch still remains a failure point.

<a id="level-3--enterprise-campus-reference"></a>
## 🌐 Level 3 — Enterprise Campus Reference

The supplied reference photograph shows a UniFi-style campus HA design: two WAN switches (one ISP marked failed), two Enterprise Firewalls, a horizontal firewall interconnect, two ECS Aggregation switches connected by MC-LAG, two groups of Enterprise Campus 24S PoE switches, Enterprise7 APs with two drawn cables and a UniFi 5G Max attached near the access layer. The photograph illustrates roles and apparent surviving paths; it does not establish exact port settings, firmware, state synchronization behavior or failover timing.

The following original schematic adapts that layout to **one primary wired WAN and one 5G backup**. It shows logical WAN handoffs, not an exact recreation of the photograph's physical cellular connection. In a vendor-native LAN-connected cellular backup mode, follow the vendor's documented cabling and HA compatibility instead.

```mermaid
flowchart TD
    I["Primary wired ISP"] --> W1["WAN switch / isolated handoff 1"]
    G["5G carrier + modem"] --> W2["WAN switch / isolated handoff 2"]
    W1 --> F1["Firewall A — active"]
    W1 --> F2["Firewall B — standby"]
    W2 --> F1
    W2 --> F2
    F1 <-->|"HA synchronization"| F2
    F1 --> C1["Aggregation A"]
    F1 --> C2["Aggregation B"]
    F2 --> C1
    F2 --> C2
    C1 <-->|"MC-LAG peer links"| C2
    C1 --> S1["Access stack A — PoE"]
    C2 --> S1
    C1 --> S2["Access stack B — PoE"]
    C2 --> S2
    S1 --> P1["APs / endpoints A"]
    S2 --> P2["APs / endpoints B"]
```

### Read The Diagram From Top To Bottom

| Layer | Why It Exists | Failure Coverage & Limits |
|---|---|---|
| Wired ISP and cellular | Diverse external paths | One path can carry essential traffic if the other fails; surviving capacity must suffice |
| WAN handoffs | Present each separate external network to both firewalls | Each handoff is a potential failure domain; never bridge unrelated ISPs |
| Firewall HA pair | Security enforcement and routing, often active/standby | Device failover when configured; state preservation is feature-dependent |
| Aggregation pair | Collect high-speed uplinks and connect access groups | Surviving peer can forward when a link or switch fails, subject to control-plane design |
| Access stacks | Provide local Ethernet ports, VLANs and PoE | Cross-stack uplinks may survive member failure; devices plugged into the failed member can still lose power/connectivity |
| APs and endpoints | Deliver connectivity to people and equipment | Overlapping Wi-Fi coverage or supported dual-homing may improve survival; client roaming is not guaranteed seamless |

MC-LAG (multi-chassis link aggregation group) enables supported cooperating switches to present an aggregated connection across two chassis. LACP (Link Aggregation Control Protocol) negotiates an aggregate with a compatible logical peer; connecting an ordinary LAG to two unrelated switches can create an invalid topology or loops. Peer-link capacity, peer isolation behavior and split-brain protection matter. Where cross-chassis aggregation is unavailable, use a documented RSTP/MSTP topology with alternate blocked links or a routed Layer-3 design; never disable loop prevention to force both links active.

Switch stacking and MC-LAG are distinct. A stack may share a control plane; MC-LAG has platform-specific inter-peer coordination. Neither automatically protects a single-homed client or guarantees hitless upgrades. Dual AP cables in the photo do not establish whether the AP supports redundant uplinks, LACP, separate data/power or another mode; verify its exact model.

### Walk Through Failures

- Wired ISP fails while Ethernet remains up: WAN health monitors detect loss of internet reachability; firewall sends allowed new sessions through 5G.
- Active firewall fails: the standby assumes gateway duties if heartbeat, addressing and surviving links function. A WAN outage alone does not necessarily require firewall failover.
- Aggregation A fails: supported MC-LAG/stacking/routing moves forwarding to B. A peer-link-only failure has different behavior and needs its own test.
- Access uplink fails: remaining configured path carries traffic. If the endpoint's access port or PoE switch fails, that endpoint can still go offline.
- Building power fails: service continues only as long as all components along a surviving path are powered, including carrier infrastructure beyond your control.

<a id="platform-selection--deployment"></a>
## 📦 Platform Selection & Deployment

These are implementation routes, not paste-ready configurations. Select exact hardware, installed version, support contract and license before translating them into changes. Do not combine independent vendors' HA protocols merely because their names sound similar.

| Platform | WAN Failover | Gateway / LAN Resilience | Suitable Deployment |
|---|---|---|---|
| OPNsense | Monitored gateway groups, policy routing | CARP, state/config sync; compatible managed switches | DIY x86 or commercial appliance, small office and lab |
| pfSense CE/Plus | Tiered gateway groups, monitoring and NAT | CARP, pfsync and supported config/service synchronization | DIY or Netgate appliances |
| UniFi | WAN priority/failover; supported cellular devices | Shadow Mode on eligible pairs; supported ECS MC-LAG/stacking | Integrated SMB/campus ecosystem |
| MikroTik RouterOS v7 | Route distance plus recursive WAN checks | VRRP, supported connection tracking sync; model-dependent switching | Cost-conscious branches, WISP and labs |
| Cisco IOS XE / Catalyst | IP SLA plus tracked routes; compatible cellular hardware | HSRP, supported stacking/virtual switching or routed links | Enterprise and campus engineering |
| Cisco Meraki MX | Uplink health/failover, supported cellular options | Warm spare on supported models | Managed distributed branches |
| OpenWrt | Supported multi-WAN package/policy routing | Separate HA design; not implied by multi-WAN | Home and embedded labs |
| FortiGate | SD-WAN health checks and rules | Supported FortiGate HA cluster | Managed enterprise/branches |
| Peplink | Multi-WAN and supported SpeedFusion overlay | Model/service-dependent HA and tunnel options | Mobile sites, retail and session-sensitive traffic |

### OPNsense & pfSense

For OPNsense, configure and test interfaces, gateway monitor IPs, a gateway group with wired Tier 1 and cellular Tier 2, and appropriate LAN firewall rules using the group. Keep rules for local DNS and internal/VPN destinations ahead of the internet policy, and follow the documented DNS and gateway handling. For pfSense, use monitored gateways and a failover gateway group, choose the trigger level, apply it to internet-bound rules and verify the firewall's own default gateway and resolver behavior. Confirm automatic/manual outbound NAT covers both paths. For HA add CARP VIPs, state and supported configuration synchronization, then test primary-to-secondary ownership for every interface. Start with single-node multi-WAN before adding cluster complexity.

Primary documentation: [OPNsense Multi WAN](https://docs.opnsense.org/manual/how-tos/multiwan.html), [OPNsense HA](https://docs.opnsense.org/manual/hacarp.html), [pfSense Multi-WAN](https://docs.netgate.com/pfsense/en/latest/multiwan/index.html), [pfSense HA with Multi-WAN](https://docs.netgate.com/pfsense/en/latest/recipes/high-availability-multi-wan.html). CLI companions: [OPNsense](./Network-CLI/opnsense.md) and [pfSense](./Network-CLI/pfsense.md).

### Ubiquiti UniFi

On a supported gateway, configure wired internet as primary and cellular as backup via the Network application. UniFi documents dedicated cellular backup and standard WAN modes for eligible 5G devices; consult the exact mode instructions, as a LAN-connected backup device is not wired like an ordinary Ethernet WAN. Verify failover settings and cellular usage controls; inspect policy routes that deliberately block fallback.

To build toward the photographed design, use two identical eligible gateways in Shadow Mode, mirror supported WAN/LAN connections, and configure an eligible aggregation pair using the documented MC-LAG membership and cabling order. Expand to supported access stacking and AP uplinks only after verifying compatibility. A dual-WAN gateway is not necessarily Shadow Mode capable. Ubiquiti's current Shadow Mode document lists supported rack-mounted pairs and firmware prerequisites; consult it for the installed model rather than assuming support on small cloud gateways.

Primary documentation: [WAN failover](https://help.ui.com/hc/en-us/articles/360052548713-WAN-Failover-Load-Balancing-and-Port-Remapping-on-UniFi-Gateways), [cellular best practices](https://help.ui.com/hc/en-us/articles/29887153953559-UniFi-5G-and-LTE-Backup-Best-Practices), [Shadow Mode](https://help.ui.com/hc/en-us/articles/19581768432535-Shadow-Mode-High-Availability-on-UniFi-Cloud-Gateways), [MC-LAG](https://help.ui.com/hc/en-us/articles/19133507506711-Configuring-MC-LAG-in-UniFi-Network), [HA overview](https://help.ui.com/hc/en-us/articles/30297446527767-An-Overview-of-High-Availability-in-UniFi). [CLI companion](./Network-CLI/unifi.md).

### MikroTik RouterOS

Use the wired interface and a supported LTE/5G interface or Ethernet CPE as separate WANs. Configure the preferred and fallback routes with distinct distances; for upstream failures use recursive route monitoring as documented, binding the probe paths to their respective uplinks. DHCP-learned routes and routing tables must be reconciled with the design. Apply the appropriate firewall and source NAT per WAN; test FastTrack/policy-routing interactions where used. A second router may use VRRP for gateway ownership and RouterOS v7 connection tracking synchronization where supported and appropriately configured. VRRP alone does not copy configuration.

Primary documentation: [WAN backup](https://manual.mikrotik.com/docs/high-availability-solutions/load-balancing/failover-wan-backup/), [VRRP](https://manual.mikrotik.com/docs/high-availability-solutions/vrrp/), [LTE/5G](https://manual.mikrotik.com/docs/mobile-networking/lte-5g/). [CLI companion](./Network-CLI/mikrotik-routeros.md).

### Cisco & Meraki

For a supported IOS XE router, configure IP SLA reachability tracking for the primary route and a higher-distance backup default route; ensure probe routing cannot silently switch to the backup and declare the primary healthy. Design NAT for the selected egress and check existing-session behavior. For dual routers, use supported first-hop redundancy with appropriate tracking. Separate firewall HA, switch stacking/virtual switching or routed campus links must be designed and validated for each platform. HSRP alone is not firewall HA.

Meraki MX is a separate managed product family; follow its specific warm-spare and cellular compatibility documentation. Do not assume USB cellular modems supported by a single MX are supported in HA.

Primary documentation: [IOS XE ISP failover](https://www.cisco.com/c/en/us/support/docs/ip/ip-routing/200785-ISP-Failover-with-default-routes-using-I.html), [HSRP](https://www.cisco.com/c/en/us/support/docs/ip/hot-standby-router-protocol-hsrp/9234-hsrpguidetoc.html), [campus LAN/WLAN design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html), [Meraki warm spare](https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Deployment_Guides/MX_Warm_Spare_-_High_Availability_Pair). [CLI companion](./Network-CLI/cisco-ios-xe.md).

### Additional Options

- OpenWrt: investigate the release-specific multi-WAN package and firewall compatibility before deployment; the [upstream mwan3 package](https://github.com/openwrt/packages/blob/master/net/mwan3/Makefile) describes failover/load balancing, but master is not proof of support for a particular firmware image. [OpenWrt CLI](./Network-CLI/openwrt.md).
- FortiGate: define SD-WAN member interfaces and performance SLA health checks, prioritize wired service and configure rules for critical applications; add a documented compatible HA cluster separately. [Fortinet HA guidance](https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/114990/high-availability-and-redundancy), [SLA checks](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/584396/sd-wan-performance-sla), [FortiOS CLI](./Network-CLI/fortios.md).
- Peplink: evaluate a multi-WAN appliance and supported SpeedFusion tunnel for session continuity across transports. The remote tunnel endpoint/service, licensing, overhead and its own availability matter. [SpeedFusion documentation](https://www.peplink.com/technology/speedfusion-vpn/). Vendor continuity claims are not measured results for your applications.

<a id="deployment-profiles--equipment-planning"></a>
## 👥 Deployment Profiles & Equipment Planning

| Profile | Example Equipment | Remaining Risks |
|---|---|---|
| Home/homelab DIY | Existing compatible firewall or small multi-NIC PC; Ethernet 5G CPE; one switch/AP; UPS | Gateway and switch failure |
| Small business turnkey | Supported dual-WAN appliance; supported cellular CPE; managed PoE switch; APs; UPS; support plan | Single gateway unless paired; cloud/carrier dependence |
| Resilient SMB DIY | Two compatible firewalls; isolated WAN fan-out; two managed switches with documented redundancy; UPS A/B; multiple APs | Single-homed devices and ISP CPE |
| Campus turnkey | HA firewalls, dual WAN handoffs, aggregation pair, access stacks, diverse fiber paths, supported APs, independent power | Shared facilities, capacity, configuration and service dependencies |
| Mobile/temporary site | Rugged multi-WAN appliance, 5G and optional satellite, suitable antennas and power; overlay hub if needed | Coverage, congestion, obstruction, data and hub dependency |

For a DIY build, verify NIC driver support, sustained inspected throughput, thermal behavior, power draw, RAM/storage and spare parts before purchase. Virtual firewalls can be useful for labs but two guests on one hypervisor or shared switch do not eliminate host failure. For turnkey procurement, confirm support lifecycle, subscriptions, HA and modem interoperability, replacement SLA, configuration export, management independence, and three-to-five-year total cost (equipment, licenses, data, support, power and maintenance). No prices or performance figures are asserted here.

<a id="related-network-topologies--where-they-are-used"></a>
## 🏗️ Related Network Topologies & Where They Are Used

| Pattern | Layout / Function | Common Environment |
|---|---|---|
| Star | Endpoints attach to central switch | Homes and small offices |
| Extended star / tree | Multiple access switches feed aggregation | Offices, schools, buildings |
| Two-tier collapsed core | Distribution/core combined, access below | Small-to-medium campuses |
| Three-tier hierarchy | Access, distribution and core separate | Large campuses, universities, hospital networks |
| Routed access | L3 uplinks and dynamic routing rather than extended L2 | Larger campuses with controlled fault domains |
| Ring | Alternate path around a loop, controlled by ring protocol or spanning tree | Industrial, metro and utility networks |
| Partial/full mesh | Multiple inter-node links or logical tunnels | Wireless mesh, WAN overlays, service providers |
| Leaf-spine | Every leaf connects to each spine; often routed ECMP and optional EVPN/VXLAN overlay | Data centers, some campus fabrics |
| SD-WAN | Policy-driven transport selection, commonly with overlays | Retail, branch offices, multi-site enterprises |
| Dual-provider BGP edge | Exchange routes with multiple providers under appropriate addressing/policy arrangements | ISPs, data centers and large enterprises |
| Hub-and-spoke / dual hub | Branch tunnels terminate at shared or redundant hubs | Distributed office and cloud connectivity |
| Out-of-band management | Independent administrative path, often cellular or serial console | Data centers, remote sites and critical infrastructure |

Physical topology, logical topology and security zones are separate axes. SD-WAN is not a switch topology, and BGP multihoming is not equivalent to consumer dual-WAN NAT. Leaf-spine favors east-west connectivity; a hierarchical campus design serves building/user aggregation. See [Cisco network topology](https://www.cisco.com/site/us/en/learn/topics/networking/what-is-network-topology.html), [campus design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html), [BGP multihoming example](https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/13768-hsrp-bgp.html) and [routing foundations](../Algorithms/graphs-and-routing.md).

<a id="security-monitoring--availability-engineering"></a>
## 🚨 Security, Monitoring & Availability Engineering

- Preserve segmentation and identical least-privilege firewall policy across normal and fallback paths. Treat WAN fan-out, sync, management, guest, IoT, servers and DMZ as separate trust domains.
- Require authenticated management, protected backups, supported updates, independent recovery access and restricted carrier-modem administration. Avoid exposing router management to the internet.
- Monitor WAN reachability per path, public IP changes, gateway/cluster role, state-sync health, interface errors, STP changes, LACP/MC-LAG status, peer links, switch power and modem signal/data use. Alert through a channel that can work when the site is offline.
- Size the surviving path for critical load (including inspection), not the sum of both paths. N+1 means one additional unit beyond needed capacity; 2N duplicates the required capacity. Neither label alone proves fault isolation.
- Instrument both redundant forwarding paths with approved SPAN/TAP placement; deduplicate mirrored traffic where necessary. Sensor overload or failure must not be confused with loss of production traffic. For inline IPS, explicitly approve and test fail-open versus fail-closed behavior.
- Distinguish failover (switch on failure), failback (return to preferred path), flow-based load balancing (distribute sessions) and tunnel-based bonding (may distribute packets or preserve a stable egress). More WAN links do not automatically combine throughput for a single download.
- Define service-level objectives and recovery time objective (RTO) before tests. Recovery point objective (RPO) concerns data loss/replication rather than WAN routing alone. Example: 99.9% availability allows about 43.2 minutes in a 30-day month; 99.99% allows about 4.32 minutes. State what is measured and which maintenance periods count.

See [network discovery and monitoring](./network-device-discovery-comparison.md), [TAP/packet visibility](./network-taps-and-packet-visibility.md), [segmentation](./network-segmentation-dmz-acl-vlan.md) and [unified IDS visibility](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md).

<a id="acceptance-testing--recovery"></a>
## ✅ Acceptance Testing & Recovery

Run in an isolated lab first. In production test one fault at a time with local console access, notification to stakeholders and a rollback owner. Test combined faults only after individual tests pass. Use a controlled upstream lab router to simulate a blackhole without removing the Ethernet link.

| Test | Expected Result to Verify |
|---|---|
| Baseline on wired WAN | Correct default route, DNS, public IP, allowed/denied traffic and application health |
| Remove primary WAN cable | Eligible new connections use cellular; local routes still work |
| Simulate upstream loss while link stays up | Monitor detects failure beyond directly connected gateway |
| Simulate high loss/latency | Threshold behavior matches policy, avoids unnecessary flapping |
| Restore primary | Document failback timing and session impact |
| Cellular unavailable | Clear alarms; no unexpected alternate path or policy bypass |
| Active firewall failure | Standby owns intended VIPs and forwards permitted traffic; measure session losses |
| Aggregation/uplink failure | Remaining links carry traffic without loop, storm or forbidden traffic |
| HA sync/MC-LAG peer link failure | Document platform-specific split-brain protection and recovery |
| Access member/PoE failure | Record which APs/clients remain reachable; no claim for single-homed endpoints |
| Loss of one power feed | Verify all required surviving equipment, including modems, remains powered |
| IPv6, DNS, VPN and public services | Confirm behavior separately on both paths, including inbound reachability |
| Cellular policy | Critical traffic allowed; disallowed traffic stays blocked; data counters increment as expected |

From a dedicated test client record UTC timestamps, gateway state, routing/NAT decisions, repeated DNS/HTTPS checks to an approved endpoint, a persistent application session, packet loss, first successful new connection and stable recovery. Record public egress IP and cellular consumption, plus relevant logs with secrets and client identifiers redacted. Measure both new-session restoration and existing-session continuity.

For reproducible practice, use two isolated simulated WAN routers, a firewall VM and a test LAN; assign private transit subnets and use only an owned lab HTTP/DNS target. Disconnect or blackhole the first simulated WAN, observe the second, restore the first and repeat. A VM lab establishes routing behavior only, not real modem, RF, power or appliance performance. [Network practice labs](./Network-CLI/labs/README.md) provide a starting environment.

Rollback if management is lost, denied flows succeed, loops occur, both WANs become unusable, or recovery exceeds the agreed limit. Restore the last known-good configuration from local access, remove the newly added redundant link or disable the new routing/HA policy as appropriate to the documented change, restore cabling, verify baseline security and connectivity, and record why the test failed.

### Verification Record Template

| Field | Record |
|---|---|
| Device models, firmware, packages and licenses | Pending site validation |
| Diagram revision, configuration backup hash and change ticket | Pending site validation |
| WAN/cellular addressing and service restrictions | Pending site validation |
| Expected/observed detection, restoration and failback | Pending measurement |
| Session continuity, security policy and monitoring | Pending measurement |
| Tester, date, evidence locations and rollback outcome | Pending measurement |

<a id="see-also"></a>
## 📎 See Also

- [Documentation index](./README.md)
- [Multivendor device CLI reference](./Network-CLI/README.md)
- [Troubleshooting playbooks](./Network-CLI/troubleshooting/README.md)
- [Protocol library](./Network-CLI/protocols/README.md)
- [Network segmentation & VLANs](./network-segmentation-dmz-acl-vlan.md)
- [Network TAPs & packet visibility](./network-taps-and-packet-visibility.md)
- [Cabling, fiber & power](../Cabling/README.md)
- [Network audit playbook](../PlayBooks/NetworkAuditPlayBook.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
