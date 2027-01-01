# 🛡️ OT, ICS & SCADA Security

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

**⚡ Jump to:** [Assessment Checklist (Passive First)](#️-assessment-checklist-passive-first)

> [!CAUTION]
> **Safety first.** Industrial systems control physical processes. Active scanning, password changes or patches on a live PLC, HMI or safety system can stop production or cause harm. Coordinate every change with the operator and the system integrator, use maintenance windows, and prefer passive monitoring. Test only with written authorization; see [LEGAL.md](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

Explain how operational technology (OT) differs from IT, which standards apply, and the short list of controls that stop most real-world OT intrusions. Written for IT consultants who support small utilities, manufacturers, building systems or agriculture.

<a id="ot-is-not-it"></a>
## 💼 OT Is Not IT

| | IT | OT / ICS |
|---|---|---|
| Top priority | Confidentiality | **Safety and availability**, then integrity |
| Device lifetime | 3–5 years | 15–30 years |
| Patching | Monthly | Rare; may need vendor approval and downtime |
| Protocols | Authenticated (TLS, Kerberos) | Often unauthenticated (Modbus/TCP, DNP3, BACnet, older Siemens S7, EtherNet/IP) |
| Impact of failure | Data loss | Physical damage, environmental release, injury |

Terms: **PLC** (programmable logic controller), **HMI** (human-machine interface), **SCADA** (supervisory control and data acquisition), **SIS** (safety instrumented system), **historian** (process data store).

<a id="reference-model"></a>
## 🤖 Reference Model

```mermaid
flowchart TB
    L5[Level 4–5: Enterprise IT, internet] --- DMZ[Industrial DMZ: historian mirror, patch server, jump host]
    DMZ --- L3[Level 3: Site operations, SCADA servers]
    L3 --- L2[Level 2: HMIs, engineering workstations]
    L2 --- L1[Level 1: PLCs, controllers]
    L1 --- L0[Level 0: Sensors, actuators, physical process]
```

*Original conceptual diagram of the Purdue model, not a verified site topology. No direct path should exist from Level 4–5 to Level 0–2; traffic passes through the industrial demilitarized zone (DMZ).*

From enterprise IT (Levels 4–5), the model places the industrial DMZ between IT and site operations (Level 3, including SCADA servers). Below site operations are operator interfaces and engineering workstations (Level 2), PLCs and other controllers (Level 1), and the sensors, actuators and physical process (Level 0). The connecting lines show adjacent layers, not permission to communicate or a particular protocol.

<a id="standards--guidance"></a>
## 💡 Standards & Guidance

| Source | Use It For |
|---|---|
| [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) (2023) | Comprehensive U.S. guide to OT security |
| ISA/IEC 62443 series | Zones, conduits and security levels; requirements for asset owners, integrators and product suppliers |
| [CISA Primary Mitigations to Reduce Cyber Threats to OT](https://www.cisa.gov/resources-tools/resources/primary-mitigations-reduce-cyber-threats-operational-technology) (May 2025) | The short, urgent list (below) |
| [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) | Adversary behavior; ICS ATT&CK gained sub-techniques in the April 2026 v19 release |
| [CISA ICS advisories](https://www.cisa.gov/news-events/cybersecurity-advisories/ics-advisories) | Vendor vulnerabilities |

<a id="the-five-primary-mitigations-cisa-fbi-epa-doe--may-2025"></a>
## 🛡️ The Five Primary Mitigations (CISA, FBI, EPA, DOE — May 2025)

Recent attacks on water, energy and other sectors have mostly used basic weaknesses: internet-exposed HMIs and default or guessable passwords ([CISA](https://www.cisa.gov/resources-tools/resources/primary-mitigations-reduce-cyber-threats-operational-technology), [WaterISAC](https://www.waterisac.org/tlpclear-cisa-fact-sheet-primary-mitigations-reduce-cyber-threats-operational-technology)).

| # | Mitigation | How |
|---|---|---|
| 1 | Remove OT connections to the public internet | Find exposed devices (search your public IPs in Shodan/Censys, or use CISA's free vulnerability scanning service); put them behind a firewall and VPN |
| 2 | Change default passwords; use strong, unique ones | Especially on any device that can change the process |
| 3 | Secure remote access | VPN or remote-access gateway with MFA; no exposed VNC or vendor remote tools; vendor access approved per session |
| 4 | Segment IT and OT | Firewall between them; an industrial DMZ for shared services |
| 5 | Practice operating manually | Be able to run the process by hand if control systems go down |

<a id="assessment-checklist-passive-first"></a>
## ☑️ Assessment Checklist (Passive First)

| Area | Question | Method |
|---|---|---|
| Inventory | Do we know every PLC, HMI, controller and its firmware? | Integrator documentation; passive monitoring (Zeek with ICS parsers, Malcolm) |
| Exposure | Is anything reachable from the internet? | External scan of the organization's own public IPs only |
| Credentials | Any default, shared or written-down passwords? | Interviews and configuration review |
| Remote access | Who can connect from outside, and how? | List every VPN account, modem, cellular router and vendor tool |
| Segmentation | Can an office PC reach a PLC? | Firewall rule review; controlled test with operator approval |
| Backups | Are PLC programs and HMI projects backed up offline? | Restore test on spare hardware |
| Monitoring | Would we notice a new device or a program download to a PLC? | Passive network monitoring alerts |

> [!WARNING]
> Do not run Nmap or vulnerability scanners against live controllers without operator approval. Some older devices crash under scan traffic. Use passive monitoring or scan a test bench.

<a id="notable-incidents-to-study"></a>
## 🎓 Notable Incidents To Study

| Incident | Lesson | Read |
|---|---|---|
| Stuxnet (discovered 2010) | Software can damage physical equipment; air gaps can be crossed by USB and contractors | [Enhanced Master Guide](../ENHANCED_MASTER_GUIDE.md#stuxnet-analysis) |
| Unitronics PLC defacements at U.S. water utilities (November 2023) | Internet-exposed HMI with default password | [CISA advisory AA23-335A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a) |
| Pro-Russia hacktivists against U.S. and global OT (2024–2025) | Exposed VNC and weak passwords are enough | [CISA/partners advisory via ASD](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/pro-russia-hacktivists-conduct-opportunistic-attacks-against-us-and-global-critical-infrastructure) |

<a id="sources"></a>
## 📚 References

- [CISA: Primary Mitigations to Reduce Cyber Threats to OT (May 2025)](https://www.cisa.gov/resources-tools/resources/primary-mitigations-reduce-cyber-threats-operational-technology) · [fact sheet PDF](https://www.cisa.gov/sites/default/files/2025-05/fact-sheet-primary-mitigations-to-reduce-cyber-threats-to-operational-technology-508c.pdf)
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [EPA/CISA: internet-exposed HMIs at water systems](https://www.epa.gov/system/files/documents/2024-12/joint-factsheet-epa-cisa-internet-exposed-human-machine-interfaces-508c.pdf)
- [MITRE ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/)

<a id="related-guides"></a>
## 📎 See Also

- [Network Segmentation, DMZ, ACLs & VLANs](../Documentation/network-segmentation-dmz-acl-vlan.md)
- [Zero Trust Architecture](./zero-trust-architecture.md)
- [Wireshark Master Filters](../Documentation/wireshark-master-filters.md) (includes Modbus filters)
- [Vendor & Third-Party Risk](./vendor-and-third-party-risk.md), for integrator and vendor remote access
- [Automotive & CAN Bus Security](../HardwareHacking/automotive-can-bus-security.md), another safety-critical embedded network without built-in authentication
- [Medical Device Security](../HardwareHacking/medical-device-security.md)
- [Specialized Industry Network Architectures](../Documentation/Network-Architecture/specialized-industries.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
