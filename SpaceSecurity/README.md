# 🛰️ Space Security

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Offensive and defensive security across ground, space, and user segments of modern space systems**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Ground Segment](https://img.shields.io/badge/Ground-Mission_Control_%7C_TT%26C-blue?style=for-the-badge)
![Space Segment](https://img.shields.io/badge/Space-FSW_%7C_OBC_%7C_RTOS-red?style=for-the-badge)
![User Segment](https://img.shields.io/badge/User-SATCOM_%7C_GNSS_%7C_VSAT-green?style=for-the-badge)

</div>

---

> [!CAUTION]
> **Authorized use only.** Space, ground, and radio systems can support critical
> services. Test only systems and RF activity within explicit written scope and
> applicable authorizations. Do not transmit toward operational satellites or
> create interference. See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

Index for the Space Security section - covering offensive and defensive security across all three space system segments: 
- **Ground:** [Mission control](https://en.wikipedia.org/wiki/Mission_control_center), [TT&C](https://www.everythingrf.com/community/what-are-tt-c-telemetry-tracking-and-command-systems), [Ground stations](https://en.wikipedia.org/wiki/Ground_station)
- **Space:** [Flight software](https://www.nasa.gov/wp-content/uploads/2015/04/flight_software.pdf), [OBC](https://www.satnow.com/search/on-board-computers), [RTOS](https://www.specialeinvest.com/post/rtos-the-invisible-os-shaping-the-future-of-intelligent-machines)
- **User:** [SATCOM terminals](https://www.satnow.com/browse/satcom-terminals), [GNSS receivers](https://pointonenav.com/insights/gnss-receivers/), [VSATs](https://www.ipinternational.net/vsat-use-cases-for-business/).

## ⚙️ Function

Links to four content parts (Foundations, Ground Segment, Space Segment, User Segment) and a reference appendix. Provides a segment-based attack-surface overview, official pointers to [18 U.S.C. § 1030](https://uscode.house.gov/us/usc/119-134/t18/s1030/), [ITAR](https://www.ecfr.gov/current/title-22/chapter-I/subchapter-M), [EAR](https://www.bis.gov/regulations/ear), [FCC space policy](https://www.fcc.gov/space), tools, and learning resources.

## 🏆 Goal

Serve as the starting point for space security work - directing practitioners to the right Part file for their current focus area (ground infrastructure, flight software, or SATCOM terminal attacks).

## 📋 When To Use

- Choosing which Part to read based on assessment focus (ground vs. space vs. user segment)
- Legal/regulatory reference: ITAR/EAR controls, RF transmission authorization requirements
- Understanding how SDR techniques apply specifically to satellite communication systems

## 📑 Table Of Contents

- [Overview](#-overview)
- [Section Guides](#-section-guides)
- [Space System Segments](#-space-system-segments)
- [Why Space Security Matters Now](#-why-space-security-matters-now)
- [Threat Landscape Summary](#-threat-landscape-summary)
- [Tools Reference](#-tools-reference)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [Repository Statistics](#-repository-statistics)
- [See Also](#-see-also)

## 🧭 Overview

Space systems support services such as navigation, timing, communications, and Earth observation. Long-lived spacecraft and ground systems may carry legacy design assumptions, but age alone does not establish their security posture. Commercial space activity adds varied interfaces across ground infrastructure, spacecraft, radio links, and user equipment.

This section provides an **overview of selected space-security topics**, organized by major system segment.

**What You'll Find Here:**
- 📡 Ground segment penetration testing: mission control, TT&C uplink chains, ground station networks
- 🛰️ Space segment security: flight software vulnerabilities, RTOS exploitation, command injection
- 📺 User segment attacks: SATCOM terminal hacking, GNSS spoofing and jamming, VSAT modem analysis
- 📻 RF link analysis: CCSDS protocol dissection, signal interception, passive reconnaissance
- 🔐 Hardening strategies: command authentication, encryption, network segmentation, defense-in-depth
- 📊 Historical incident analysis: Viasat KA-SAT wiper attack, Turla satellite C2, GNSS spoofing campaigns
- 🧪 Testing methodology: legal frameworks, assessment approaches, lab setup for space security research

## 📂 Section Guides

| Guide | Segment | Description |
|-------|---------|-------------|
| **[PartI.md](./PartI.md)** | Foundations | Space security primer, threat landscape, threat actor categories, STRIDE modeling for space systems, security testing methodology, legal/regulatory framework, and tools overview |
| **[PartII.md](./PartII.md)** | Ground | Ground-space communications, link architecture, frequency bands, CCSDS protocol stack, mission control system architecture, ground segment exploitation, protocol fuzzing, network penetration paths, and hardening controls |
| **[PartIII.md](./PartIII.md)** | Space | Spacecraft software architecture, RTOS platforms (VxWorks, RTEMS, FreeRTOS), flight software vulnerabilities, software upload security, spacecraft hacking scenarios, CubeSat security research, and space segment hardening |
| **[PartIV.md](./PartIV.md)** | User | SATCOM terminal architecture, terminal firmware analysis, VSAT attack surface, GNSS overview and signal weaknesses, jamming and spoofing techniques, real-world GNSS attacks, countermeasures, and industry/regulatory appendices |
| **[Appendices.md](./Appendices.md)** | Reference |  Repo sub-section topic appendices |

### Reading Order

```text
New to space security?
  └─> Start with Part I (Foundations) for terminology, threat landscape, and methodology
  └─> Then Part II (Ground): most attacks originate here
  └─> Then Part IV (User): highest practical applicability for pentesters
  └─> Then Part III (Space): advanced/research context

Experienced practitioner?
  └─> Jump directly to the segment relevant to your engagement
  └─> Part II for authorized ground-system and mission-control assessments
  └─> Part IV for authorized SATCOM terminal review or GNSS security
  └─> Part III for spacecraft FSW analysis or CubeSat research
```

## 🌍 Space System Segments

![Space security ground transport spacecraft and users](../assets/diagrams/space-security-segments.svg)

*Conceptual space-system boundaries; real missions have diverse topologies and safety constraints.*

This guide uses a common three-segment model. Real mission topologies vary, and a compromise can cross segment boundaries only where mission-specific trust, connectivity, and privileges create a path.

| Segment | Description | Key Attack Surface | Primary Risk |
|---------|-------------|-------------------|-------------|
| **Ground** | Earth-based infrastructure that commands and controls spacecraft | Mission control systems, TT&C uplink, ground station networks, VPN/remote access | Possible access path to mission-control or TT&C functions; verify mission-specific controls |
| **Space** | Spacecraft and payloads in orbit | Onboard computer, flight software, RTOS, communication subsystems | FSW exploitation, malicious uploads |
| **User** | End-user equipment receiving satellite services | SATCOM terminals, GNSS receivers, VSAT modems | Firmware exploitation, GNSS spoofing/jamming |

### Segment Interdependency

```text
         ┌─────────────┐
         │   GROUND     │  Mission control, ground stations
         │   SEGMENT    │  TT&C uplink/downlink
         └──────┬───────┘
                │
    Commands ───┤──── Telemetry
                │
         ┌──────┴───────┐
         │    SPACE      │  Satellites, CubeSats
         │   SEGMENT     │  FSW, OBC, payloads
         └──────┬───────┘
                │
   Service ─────┤──── Data
                │
         ┌──────┴───────┐
         │    USER       │  SATCOM terminals, GNSS receivers
         │   SEGMENT     │  VSAT modems, timing systems
         └──────────────┘
```

**Key insight from the Viasat KA-SAT attack (2022):** CERT Polska reported that a misconfigured VPN gateway gave attackers access to Viasat's internal network used to manage the KA-SAT client network. The attackers sent commands to customer modems that **probably** led them to download and run AcidRain, disrupting tens of thousands of end devices. The EU formally attributed the operation to Russia; CERT Polska's technical account describes uncertainty about attribution. This case shows how a management-plane compromise can affect user terminals. [CERT Polska's incident analysis](https://cert.pl/en/uploads/docs/Report_CP_2022.pdf) · [EU Council attribution](https://www.consilium.europa.eu/en/press/press-releases/2022/05/10/russian-cyber-operations-against-ukraine-declaration-by-the-high-representative-on-behalf-of-the-european-union/).

## 🔴 Why Space Security Matters Now

- **Proliferated LEO constellations** (Starlink, OneWeb, Amazon Leo, formerly Project Kuiper) serve millions of users and carry critical infrastructure traffic
- **GNSS is everywhere**: financial systems, power grids, cellular networks, aviation, maritime, and autonomous vehicles all depend on GPS/Galileo/GLONASS timing and positioning
- **Military dependence on commercial SATCOM**: DoD and allied forces rely heavily on commercial satellite communications for operations
- **Nation-state ASAT programs**: Russia, China, Iran, and North Korea actively develop kinetic and cyber capabilities targeting space systems
- **Mission-specific security**: Some legacy spacecraft may predate current practices, but command authentication and update controls must be assessed from mission-specific evidence rather than inferred from age or orbit
- **Expanding attack surface**: CubeSats with open-source FSW, COTS components, and publicly documented protocols lower the barrier for security research and adversarial activity

## ⚡ Threat Landscape Summary

| Actor Type | Motivation | Capability | Historical Example |
|------------|-----------|-----------|-------------------|
| **Nation-state** | Strategic advantage, disruption, espionage | Kinetic ASAT, RF jamming/spoofing, cyber intrusion | Russia (EU attribution): KA-SAT cyberattack (2022) |
| **Criminal** | Financial gain | Ground segment ransomware, data theft | Ransomware on satellite ground ops |
| **Hacktivist** | Political messaging | Low-level jamming, signal hijacking | Signal hijacking incidents |
| **Researcher** | Disclosure, learning | Variable: CTF, lab research | DEFCON Aerospace Village, Hack-A-Sat |
| **Insider** | Sabotage, espionage | High: privileged access to command systems | Undetected until damage occurs |

### Key Historical Incidents

| Year | Incident | Impact |
|------|---------|--------|
| 2007–2008 | Landsat-7 and Terra command-link interference ([USCC 2011](https://www.uscc.gov/sites/default/files/annual_reports/annual_report_full_11.pdf); described as consistent with cyber activity, not conclusively attributed) | Short interference events; for Terra, USCC said the responsible party achieved the steps required to command the satellite but issued no commands |
| 2015 (disclosed) | Turla (Snake) APT: satellite internet C2 ([Kaspersky](https://www.kaspersky.com/blog/satellite-turla/15098/)) | C2 concealment by hijacking downstream-only satellite internet links; spacecraft were not reported compromised |
| 2022 | Viasat KA-SAT cyberattack (attributed by the EU to Russia) | Tens of thousands of end devices lost connectivity; see [CERT Polska's analysis](https://cert.pl/en/uploads/docs/Report_CP_2022.pdf) |
| Since 2022 | GNSS jamming/spoofing reports in regions near conflict zones | Aviation authorities continue to track changing outages and alterations; impacts vary by region and event ([EASA update, July 2026](https://www.easa.europa.eu/en/newsroom-and-events/news/easa-updates-safety-information-bulletin-gnss-interference)) |

## 🔧 Tools Reference

<a id="sdr-and-rf-analysis"></a>
### SDR & RF Analysis

| Tool | Purpose | Notes |
|------|---------|-------|
| [**GNU Radio**](https://www.gnuradio.org/) | SDR signal processing framework | Core platform for all RF analysis |
| [**SDR#**](https://airspy.com/download/) / [**GQRX**](https://www.gqrx.dk/) / [**SDR++**](https://github.com/AlexandreRouma/SDRPlusPlus) | SDR receiver GUI | Spectrum monitoring and visualization |
| [**gr-satellites**](https://github.com/daniestevez/gr-satellites) | Satellite signal decoder | Supports dozens of amateur/CubeSat formats |
| [**SatDump**](https://github.com/SatDump/SatDump) | Satellite data decoder | Meteor, MetOp and other weather satellites (legacy NOAA POES decommissioned 2025) |
| [**HackRF One**](https://greatscottgadgets.com/hackrf/one/) | Half-duplex transceiver (1 MHz – 6 GHz; cannot transmit and receive simultaneously) | TX capability: authorized lab use only |
| [**USRP B210**](https://www.ettus.com/all-products/ub210-kit/) | High-performance SDR (70 MHz – 6 GHz) | Research-grade wideband analysis |
| [**RTL-SDR**](https://www.rtl-sdr.com/) | Receive-only SDR (500 kHz – 1.75 GHz) | Passive monitoring, entry-level |

<a id="ground-system-and-network"></a>
### Ground System & Network

| Tool | Purpose | Notes |
|------|---------|-------|
| [**Wireshark**](https://www.wireshark.org/) | Ground network traffic analysis | Custom CCSDS dissectors available |
| [**COSMOS**](https://github.com/OpenC3/cosmos) | Open-source mission control framework | FSW testing and simulation |
| [**Shodan**](https://www.shodan.io/) / [**Censys**](https://platform.censys.io/) | Internet-exposed ground system discovery | Search for exposed MCS interfaces |
| [**boofuzz**](https://github.com/jtpereyda/boofuzz) | Protocol fuzzing | Target CCSDS parsers and ground APIs |

### GNSS Research

| Tool | Purpose | Notes |
|------|---------|-------|
| [**GPS-SDR-SIM**](https://github.com/osqzss/gps-sdr-sim) | GPS L1 C/A signal simulator | TX requires HackRF: shielded enclosure only |
| [**GNSS-SDRLIB**](https://github.com/taroz/GNSS-SDRLIB) | Multi-constellation SDR receiver/generator | Research use |
| [**Spirent GSS7000**](https://www.spirent.com/products/gnss-simulator-gss7000) | Commercial GNSS simulator | Professional lab testing |

### Firmware Analysis

| Tool | Purpose | Notes |
|------|---------|-------|
| [**binwalk**](https://github.com/ReFirmLabs/binwalk) | Firmware extraction | Standard first step for terminal analysis |
| [**QEMU**](https://www.qemu.org/) | Firmware emulation | Dynamic analysis of extracted binaries |
| [**Ghidra**](https://github.com/NationalSecurityAgency/ghidra/) / [**IDA**](https://hex-rays.com/ida-pro) | Reverse engineering | Static analysis of FSW and terminal firmware |

## ⚠️ Security & Legal Disclaimer

### 🔴 Critical: Authorized Use Only

```text
⚠️ LEGAL AND ETHICAL USE ONLY ⚠️

This section contains attack techniques targeting space systems infrastructure.

✅ AUTHORIZED USES:
   • Security assessments with written authorization from spacecraft operators
   • Red team operations with organizational approval
   • Academic research in shielded RF enclosures or simulation environments
   • Blue team training and detection development
   • CTF competitions (DEFCON Aerospace Village, Hack-A-Sat)
   • Passive RF monitoring within legal boundaries
   • Educational study and professional development

🚫 STRICTLY PROHIBITED:
   • Transmitting RF signals toward operational satellites without authorization
   • Unauthorized access to ground station or mission control systems
   • GNSS jamming or spoofing outside shielded test environments
   • Intercepting protected satellite communications
   • Any activity violating CFAA, FCC regulations, ITAR/EAR, or ITU rules
   • Causing disruption to satellite services or critical infrastructure
   • Any illegal or unethical activities
```

<a id="applicable-laws-and-regulations"></a>
### Applicable Laws & Regulations

| Law / Regulation | Scope |
|-----------------|-------|
| **CFAA (18 U.S.C. § 1030)** | Covers specified computer-access and damage offenses; elements and penalties vary by offense and facts. |
| **FCC radio rules** | Required authority depends on the service, station, equipment and frequency. Some devices/services operate under general authorization or license-by-rule; unauthorized satellite or other radio operation can trigger FCC enforcement. |
| **ITAR / EAR** | Export controls may apply to specifically controlled defense articles, software, technology or technical data and to certain releases or exports; classification and facts matter. |
| **EAR (15 CFR 730-774)** | Additional export controls on dual-use space technology |
| **ITU Radio Regulations** | International spectrum coordination framework implemented through national administrations; check the relevant regulator and service rules for operating authority. |
| **UK Computer Misuse Act 1990** | Unauthorized access to space-related computer systems |
| **EU cybercrime laws** | National implementation and territorial scope vary; determine applicable local law for the system and activity. |

### Warranty Disclaimer

```text
These materials are provided "AS IS" without warranty of any kind.

THE AUTHORS AND CONTRIBUTORS:
• Make no guarantees about technique effectiveness or accuracy
• Are not responsible for damages from unauthorized use
• Are not liable for legal consequences of misuse
• Disclaim all liability for disruption to space systems or services
• May update content without notice

USERS EXPLICITLY ACKNOWLEDGE:
• Space system attacks can disrupt critical infrastructure affecting public safety
• RF transmission requirements vary by service, band, device, and jurisdiction; verify the applicable authorization and technical rules before transmitting
• ITAR/EAR export controls may apply to tools and techniques described herein
• They accept all risks associated with using these attack methodologies
• Authorization must be explicit, written, and from the spacecraft operator
```

## 📚 Resources

<a id="standards-and-guidance"></a>
### Standards & Guidance

| Resource | Description |
|----------|-------------|
| CCSDS 350.0-G-3 | *The Application of Security to CCSDS Protocols* |
| CCSDS 351.0-M-1 | *Security Architecture for Space Data Systems* |
| NIST SP 800-53 Rev 5 | Control families applicable to space (SA, SI, SC, AU) |
| NIST IR 8270 | *Introduction to Cybersecurity for Commercial Satellite Operations* (final, July 2023) |
| CISA Guidance | *Space Systems Critical Infrastructure Security and Resilience* |
| Aerospace Corp | *Defending Space Systems from Cyber Threats* |

<a id="research-and-competitions"></a>
### Research & Competitions

| Resource | Description |
|----------|-------------|
| [Hack-A-Sat](https://afresearchlab.com/technology/hack-a-sat/) | CTF run by US Space Force / AFRL (2020–2023; see the [challenge archive](https://github.com/deptofdefense/hack-a-sat-library)) |
| [DEF CON Aerospace Village](https://aerospacevillage.org/) | Aerospace security community and talks |
| [IOActive: SATCOM Security](https://ioactive.com/resources/white-papers/) | Pre-auth RCE research across major SATCOM vendors (2014, 2018) |
| [Black Hat USA 2018: Ruben Santamarta, *Last Call for SATCOM Security*](https://i.blackhat.com/us-18/Thu-August-9/us-18-Santamarta-Last-Call-For-Satcom-Security.pdf) | Revisited SATCOM vulnerabilities; aviation implications |
| DEF CON 30 (2022): Starlink (original video unavailable on 2026-11-11) | Historical physical fault-injection research; locate verified original recording before citing playback |

### Online Resources

| Resource | URL |
|----------|-----|
| MITRE ATT&CK for ICS | [https://attack.mitre.org/matrices/ics/](https://attack.mitre.org/matrices/ics/) |
| SatNOGS Network | [https://network.satnogs.org/](https://network.satnogs.org/) |
| Space-Track.org | [https://www.space-track.org/](https://www.space-track.org/) |
| AMSAT | [https://www.amsat.org/](https://www.amsat.org/) |
| CCSDS Publications | [CCSDS publication catalogue](https://ccsds.org/publications/) |
| EASA GNSS interference updates | [Current safety bulletin and affected regions](https://www.easa.europa.eu/en/domains/air-operations/global-navigation-satellite-system-outages-and-alterations) |
| EU Council KA-SAT attribution | [Official 2022 statement](https://www.consilium.europa.eu/en/press/press-releases/2022/05/10/russian-cyber-operations-against-ukraine-declaration-by-the-high-representative-on-behalf-of-the-european-union/) |
| FCC ULS License Search | [https://wireless2.fcc.gov/UlsApp/UlsSearch/searchLicense.jsp](https://wireless2.fcc.gov/UlsApp/UlsSearch/searchLicense.jsp) |

## 🔗 Quick Links

### Internal Links
- [🏠 Main Repository](../README.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)
- [✅ Security Checklists](../Checklists/README.md)
- [🔍 OSINT Resources](../OSINT/README.md)
- [📚 Documentation](../Documentation/README.md)
- [🔒 OPSEC Guidelines](../OPSEC/README.md)

### External Resources
- [MITRE ATT&CK](https://attack.mitre.org/)
- [CCSDS Publications](https://ccsds.org/publications/)
- [DEF CON Aerospace Village](https://aerospacevillage.org/)
- [Hack-A-Sat](https://afresearchlab.com/technology/hack-a-sat/) (2020–2023; [challenge archive](https://github.com/deptofdefense/hack-a-sat-library))
- [SatNOGS](https://network.satnogs.org/)

## 📊 Repository Statistics

```text
📁 Sections: 4 (Foundations, Ground Segment, Space Segment, User Segment)
📖 Chapters: 11 + 2 Appendices
🔄 Last Updated: November 2026
👥 Maintained by: Pacific Northwest Computers (PNWC)
📝 Status: Active & Growing
```

<a id="related-files"></a>
## 📎 See Also

- [PartI.md](PartI.md) - Foundations: space system segments, threat landscape, attack taxonomy
- [PartII.md](PartII.md) - Ground segment: TT&C, mission control, ground station attacks
- [PartIII.md](PartIII.md) - Space segment: flight software, RTOS, OBC vulnerabilities
- [PartIV.md](PartIV.md) - User segment: SATCOM terminals, GNSS spoofing, VSAT attacks
- [Appendices.md](Appendices.md) - Industry overview, regulatory bodies, further resources
- [../SDR/sdr_hacking.md](../SDR/sdr_hacking.md) - SDR hacking advanced: GPS spoofing and satellite signal analysis techniques used in this section

---

<div align="center">

**📖 Use These Techniques Responsibly: Authorization is MANDATORY**

*Space systems are critical infrastructure: treat them accordingly.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **RF transmission toward satellites requires EXPLICIT WRITTEN AUTHORIZATION** ⚠️

⚠️ **Unauthorized access or interference may violate applicable law; CFAA liability depends on the covered computer, conduct, and statutory elements. Consult qualified counsel for a specific activity.** ⚠️

⚠️ **ITAR/EAR export controls may apply to satellite security tools and techniques** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
