# 🏢 Specialized Industry Network Architectures

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Reference architecture synthesis; no live deployment, compliance assessment, medical or safety-system testing._

**⚡ Jump to:** [Cross-Sector Deployment Checklist](#️-cross-sector-deployment-checklist)

[Architecture handbook](./README.md) · [Physical infrastructure](./physical-infrastructure.md) · [Configuration workbook](./configuration-workbook.md) · [Deployment templates](./deployment-templates.md)

## 🎯 Purpose

Compare network needs in hospitality, healthcare, education, industrial and service-provider environments.

<a id="choose-by-service-requirements"></a>
## 🔀 Choose By Service Requirements

These six profiles illustrate workloads, not universal industry requirements. A hospital may contain a campus, data center, OT network and WAN. A hotel may use a collapsed-core LAN with specialized guest and payment policies. An ISP provides connectivity to subscribers rather than just connecting employees.

> [!CAUTION]
> Obtain authorization and appropriate engineering, privacy, legal and safety review. Do not run disruptive scans, change medical/industrial equipment or test safety systems without approved procedures and responsible personnel. Compliance cannot be inferred from a diagram or VLAN assignment.

![Logical hotel, hospital and school layouts showing separate service zones behind a policy layer](../../assets/diagrams/network-industry-institutional.svg)

<a id="hotels--hospitality"></a>
## 💼 Hotels & Hospitality

**Where & why:** hotels, resorts, conference centers and mixed-use properties need reliable guest access, payment service, property operations and guest privacy.

**Layout:** wired WAN and optional backup → firewall → core/distribution → floor closets → room/corridor APs, wired room devices and back-office services. Large properties may use multiple buildings and redundant distribution.

| Example Zone | Configuration Intent |
|---|---|
| Guest Wi-Fi | Internet only, client isolation as required, separate scopes and rate/fair-use policy |
| Property management system (PMS) / staff | Approved applications and authenticated staff access |
| Payment / POS | Documented payment flows, restricted management and PCI DSS scoping review |
| Room TVs, locks, building automation | Separate roles, narrow controller flows, supported onboarding |
| Voice | Approved calling, media and emergency service dependencies |
| Management | Restricted administration, MFA where supported, logs and backups |

Survey room wall attenuation and peak occupancy; prefer wired AP backhaul. A captive portal is not encryption or a security boundary. Validate room-specific casting isolation where required. Size DHCP and Wi-Fi for simultaneous guest devices rather than room count alone. Keep guest traffic off a constrained cellular backup unless explicitly approved.

**Implementation routes:** UniFi, Cisco/Meraki, Aruba or another suitable managed Wi-Fi platform; OPNsense/pfSense or commercial gateway if support and integration meet requirements.

**Acceptance:** guest-to-guest and guest-to-staff denial as specified, PMS/payment transactions, room isolation, busy-hour Wi-Fi, WAN failover and approved emergency-calling tests.

Sources: [Meraki Hospitality Design Guide](https://documentation.meraki.com/Wireless/Design_and_Configure/Deployment_Guides/MR_Hospitality_Design_Guide_%28CVD%29), [PCI SSC segmentation FAQ](https://www.pcisecuritystandards.org/faqs/1135/). Adequate segmentation may reduce PCI scope, but VLAN creation alone does not establish adequate isolation.

<a id="hospitals--healthcare"></a>
## 💼 Hospitals & Healthcare

**Where & why:** hospitals, clinics and multi-site healthcare organizations require continuity of care, privacy, reliable medical-device connectivity and controlled access.

**Layout:** diverse WANs and HA edge where warranted → resilient campus core/distribution → clinical, medical-device, guest, facilities and administrative networks. Map dependencies including electronic health records (EHR), imaging/PACS, identity, DNS, time, storage and integration systems.

| Example Zone | Configuration Intent |
|---|---|
| Clinical workstations | Approved EHR/imaging workflows, strong identity and endpoint controls |
| Medical devices | Device-specific risk assessment and vendor-supported flows; separate from general access |
| Imaging / clinical servers | Controlled application access, measured storage/network throughput |
| Guest / patient Wi-Fi | Internet only; no clinical or administrative reachability |
| Facilities | Restricted controllers and maintenance access |
| Vendor access | Approved time-limited, authenticated gateway/jump host and audit trail |
| Management / monitoring | Restricted admin and telemetry; minimize patient-data exposure |

Design redundancy according to clinical risk, including access PoE, identity and recovery. Medical-device NAC, encryption and patches require vendor/clinical engineering review. A firewall rule that blocks an unapproved connection may also interrupt treatment if the flow inventory is incomplete.

**Implementation routes:** Cisco, Aruba, Juniper or equivalent campus platforms, supported HA firewalls and independent clinical/security operations. Smaller clinics may use a simpler managed star; risk still governs.

**Acceptance:** tabletop and simulated failover first; test devices and synthetic data where possible. Verify approved clinical workflows, segmentation, alerts, and documented downtime/recovery procedures. Never interrupt active patient treatment for a generic test.

Source: [HHS voluntary healthcare cybersecurity performance goals](https://hhscyber.hhs.gov/cybersecurity-performance-goals.html). These are not a complete HIPAA compliance determination.

<a id="schools-colleges--education"></a>
## 🎓 Schools, Colleges & Education

**Where & why:** K–12 campuses, districts, colleges and universities need reliable instruction, secure administration, dense Wi-Fi and manageable costs.

**Layout:** district WAN/internet → edge/core → local building or floor IDFs → classroom switches and APs. Small schools may use collapsed core; districts may use separate routed site blocks and shared services with local survivability.

| Example Zone | Configuration Intent |
|---|---|
| Administration | Student information and finance systems for authorized roles |
| Staff | Approved instructional and administrative services |
| Students | Learning services, controlled internet and limited lateral access |
| BYOD / guest | Distinct policy, internet-only where appropriate |
| Exams | Approved temporary policy, capacity and change freeze if necessary |
| Cameras, access control, HVAC | Separate roles and restricted controller access |

Use 802.1X/RADIUS where supported, scoped exceptions for legacy endpoints, classroom-concurrency sizing and appropriate privacy controls. Filtering and monitoring requirements vary by jurisdiction and funding; confirm with the school. Document how controller, identity and district WAN outages affect local services.

**Implementation routes:** UniFi, Cisco/Meraki, Aruba or other managed campus systems, with appropriate firewall support and recovery ownership.

**Acceptance:** classroom capacity and roaming, authentication, student-to-admin denial, guest isolation, district WAN outage behavior and restoration. Schedule tests outside instructional or exam windows.

Sources: [Cisco campus design](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-campus-lan-wlan-design-guide.html), [CISA K–12 cybersecurity resources](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/344a1c8).

![Industrial IT/OT DMZ, fiber ISP PON and wireless ISP routed-backhaul architectures](../../assets/diagrams/network-industry-provider-ot.svg)

<a id="industrial-ot--ics"></a>
## 💼 Industrial OT / ICS

**Where & why:** factories, water treatment, warehouses and utilities prioritize safe physical processes, predictable operation and controlled maintenance. OT means operational technology; ICS means industrial control systems.

**Layout:** enterprise IT → IT/OT firewall → industrial DMZ → OT firewall → operations and cell/area networks. PLCs (programmable logic controllers), HMIs (human-machine interfaces), SCADA (supervisory control and data acquisition), historians and engineering stations serve distinct roles. Safety-system wiring is deliberately outside this conceptual diagram.

| Zone | Configuration Intent |
|---|---|
| Enterprise IT | Business apps; no general direct controller access |
| Industrial DMZ | Brokered exchange, approved historian replication, jump/transfer services |
| Operations management | Authorized engineering and supervisory functions |
| Cell / area | Narrow process-specific protocol/device flows |
| Safety systems | Separate safety engineering, controlled interfaces and lifecycle |
| Remote maintenance | Approval, MFA where supported, time limit and audit |

Prefer appropriate passive discovery; maintain offline configurations and vendor-approved patch procedures. Legacy protocols may lack authentication. Industrial rings, routed paths and PRP/HSR must be compatible with equipment and process timing. Ordinary enterprise STP is not a universal substitute. Evaluate industrial ratings, temperature, vibration, EMI and power.

**Implementation routes:** suitable industrial Ethernet switches and firewalls (Cisco industrial, Siemens, Moxa, Hirschmann or equivalent), separate managed IT edge.

**Acceptance:** review approved flow inventory, offline restoration, alarms and operator response; representative failover in a simulator or approved test environment. Process owners and safety engineers define live-test limits.

Source: [NIST SP 800-82 Rev. 3 final](https://csrc.nist.gov/pubs/sp/800/82/r3/final). [Rev. 4 initial public draft](https://csrc.nist.gov/pubs/sp/800/82/r4/ipd) is not a replacement final publication at review date.

<a id="internet-service-providers--fiber-access"></a>
## 🔑 Internet Service Providers & Fiber Access

**Where & why:** regional providers, municipal broadband and carrier networks need scalable subscriber provisioning, internet routing, capacity, availability and customer isolation.

**Layout:** transit/peering → provider edge/core → subscriber edge (BNG, broadband network gateway, where used) → access aggregation/OLT → passive splitter → ONT → customer router. OLT means optical line terminal; ONT means optical network terminal. This simplified PON (passive optical network) example does not cover every ISP. Active Ethernet, HFC/cable, DSL and fixed wireless use different access equipment.

| Component | Design Intent |
|---|---|
| Edge/transit | BGP policy, authorized prefixes, prefix limits and RPKI origin validation |
| Core | Routed transport, diverse links and measured surviving capacity |
| Subscriber edge | DHCP or PPPoE, AAA/RADIUS where used, addressing and service policy |
| PON access | Compatible OLT/ONT, optical loss and shared capacity |
| Management | Separate management plane, OOB access, telemetry and backups |
| Customer isolation | Anti-spoofing, subscriber isolation and protected management |

Plan IPv6 and delegated prefixes, IPv4 scarcity and public-address service. CGNAT shared space 100.64.0.0/10 differs from RFC1918 private space; consider port/session capacity, inbound limitations and lawful record handling. RPKI origin validation does not authenticate the entire AS path; combine with filters and operational monitoring. Confirm resource authorization before public advertisements. Keep lab prefixes/private ASNs in an isolated lab and never leak them to public peers.

**Implementation routes:** supported MikroTik CCR, Juniper, Cisco, Nokia, Arista or equivalent provider platforms; GPON/XGS-PON equipment with compatible provisioning. FRRouting/VyOS can support controlled labs and qualified deployments. Some providers buy managed transit instead of operating their own BGP edge.

**Acceptance:** subscriber provisioning, IPv4/IPv6, isolation, permitted routes, optical loss, shared access capacity, upstream failure and congestion. Simulate route faults only in isolated labs. Maintain network operations center (NOC) escalation and outage procedures.

Sources: [RFC 7454 BGP operations and security](https://datatracker.ietf.org/doc/html/rfc7454), [RIPE NCC origin validation](https://www.ripe.net/manage-ips-and-asns/resource-management/rpki/bgp-origin-validation/), [RFC 6598 shared space](https://datatracker.ietf.org/doc/html/rfc6598), [ITU-T G.984.2](https://www.itu.int/rec/T-REC-G.984.2), [ITU-T broadband access overview](https://www.itu.int/epublications/es/publication/itu-t-gstp-bain-2025-03-broadband-access-and-in-premises-networks).

<a id="wireless-internet-service-providers-wisps"></a>
## 📡 Wireless Internet Service Providers (WISPs)

**Where & why:** rural broadband and remote sites where wired last-mile construction is difficult; reliable backhaul, coverage and subscriber isolation.

**Layout:** provider point of presence (POP) → routed fiber or point-to-point RF backhaul → tower/relay → point-to-multipoint sector radios → fixed customer-premises radios (CPE) → subscriber router. Routed backhaul limits broadcast/failure domains; avoid uncontrolled flat bridging.

| Area | Design Intent |
|---|---|
| Backhaul | Separate capacity and frequency plan; alternate route where warranted |
| Access sectors | Channel width, airtime and subscriber load based on survey |
| Customer CPE | Compatible radio, secure provisioning, isolated management |
| RF | Line of sight, Fresnel clearance, terrain, interference and fade margin |
| Site | Approved mounts, bonding, surge protection, weather-rated equipment and backup power |
| Operations | Monitor modulation, retransmissions, latency, throughput and power |

Illustrative free-space path loss at 5 GHz over 2 km is approximately 112.4 dB using 32.44 + 20 log10(distance in km) + 20 log10(frequency in MHz). For hypothetical 15 dBm transmitter, two 20 dBi antennas and 2 dB combined other losses, ideal received power is -59.4 dBm. These are arithmetic assumptions, not legal transmit settings or a recommended deployment. Compare actual EIRP, approvals, receiver sensitivity at target modulation and measured losses. Terrain, obstacles, weather and interference alter real results.

Spectrum, licensing, DFS, AFC and permitted equipment/power vary by band and jurisdiction. Consult current applicable rules and qualified installers. No universal channel/power prescription is provided.

**Implementation routes:** Ubiquiti UISP/airMAX, MikroTik, Cambium or qualified licensed microwave platforms; select based on survey, regulatory domain, capacity and support.

**Acceptance:** safe installation, approved RF settings, surveyed link quality, simultaneous subscriber demand, separation, backhaul recovery and UPS runtime. Never undertake unsafe tower work.

Sources: [Ubiquiti UISP design center](https://help.uisp.com/hc/en-us/articles/22590760757783-ISP-Wireless-Plan-Build-Scale-Your-Business-With-UISP-Design-Center), [FCC fixed technology definitions](https://help.bdc.fcc.gov/hc/en-us/articles/5290793888795-Fixed-Technology-Codes).

<a id="cross-sector-deployment-checklist"></a>
## ☑️ Cross-Sector Deployment Checklist

1. Identify business, clinical, process or subscriber service owners and legal/safety constraints.
2. Inventory flows and dependencies; map physical, logical, policy and power paths.
3. Choose supported topology, addresses, equipment, failure domains and operational ownership.
4. Stage configurations and backups; verify permitted and prohibited flows in an authorized pilot.
5. Measure application recovery; document dependencies, approved exceptions and remaining risks.
6. Store restricted as-built records and monitor drift; exercise recovery with responsible owners.

See [physical infrastructure](./physical-infrastructure.md), [configuration workbook](./configuration-workbook.md), [WAN/5G failover](../redundant-network-architecture.md), [multivendor CLI](../Network-CLI/README.md) and [deployment templates](./deployment-templates.md).

<a id="see-also"></a>
## 📎 See Also

- [OT, ICS & SCADA Security](../../Hardening/ot-ics-security.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
