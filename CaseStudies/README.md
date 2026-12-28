# 🧩 Cybersecurity Case Studies

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Historical incidents and security research, explained through evidence and diagrams**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

<img src="https://img.shields.io/badge/Maintained-Yes-green" alt="Maintained"/>
<img src="https://img.shields.io/badge/References-Primary_Sources-blue" alt="Primary sources"/>
<img src="https://img.shields.io/badge/Focus-Case_Studies-orange" alt="Case studies"/>
<img src="https://img.shields.io/badge/Method-Evidence_Limits-purple" alt="Evidence limits"/>
<img src="https://img.shields.io/badge/Scripts-Source_Collection-red" alt="Scripts"/>
<img src="https://img.shields.io/badge/Use-See_LEGAL.md-yellow" alt="Review legal terms"/>
<img src="https://img.shields.io/github/last-commit/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE" alt="Last Commit"/>

</div>

---

_Last reviewed: 2026-11-24 (navigation and hardware-study visual references only; the historical incident content was not re-audited)_

## 🎯 Purpose

Provide a dedicated starting point for studying documented cybersecurity incidents
and hardware-security research, from enterprise intrusions to physical-device trust
boundaries.

Diagrams are conceptual unless a caption identifies source material; they are not laboratory reproductions or proof of current exploitability.

## ⚙️ Function

Connect each case to its analysis, source material, explanatory visuals, and related
defensive guides. Enterprise incident analyses live in the Enhanced Master Guide; standalone historical and hardware cases live in this section.

## 🏆 Goal

Help readers explain what failed, what the evidence actually establishes, and which
engineering or operational lessons apply to a similar system.

## 📋 When To Use

- Learning how an intrusion moves between systems, identities, or physical components.
- Comparing a disclosed vulnerability with a documented incident.
- Preparing a threat-model discussion, security lesson, or defensive review.
- Checking the limits of a historical claim before applying it to a current deployment.

## 📑 Table Of Contents

- [Start Here](#-start-here)
  - [History of Cybersecurity & Landmark Investigations](./history-of-cybersecurity.md)
  - [Notable Hackers, Phreakers & Security Researchers](./notable-hackers-and-researchers.md)
  - [The Zodiac Killer Ciphers](./zodiac-killer-ciphers.md)
- [Attack Case Studies (Historical References)](#-attack-case-studies-historical-references)
- [Hardware, RFID & Embedded Security](#-hardware-rfid--embedded-security)
- [Reading The Visuals](#️-reading-the-visuals)
- [Case Study Review Checklist](#-case-study-review-checklist)
- [See Also](#-see-also)

<a id="start-here"></a>
## 🚀 Start Here

| If You Want To Understand… | Open |
|---|---|
| How cybersecurity response and digital rights evolved | [History of Cybersecurity & Landmark Investigations](./history-of-cybersecurity.md) |
| How hobbyists broke a killer's ciphers, 51 years apart | [The Zodiac Killer Ciphers](./zodiac-killer-ciphers.md) |
| Who Mitnick's contemporaries, pursuers & successors were | [Notable Hackers, Phreakers & Security Researchers](./notable-hackers-and-researchers.md) |
| How a small accounting anomaly led to an espionage investigation | [Stalking the Wily Hacker](./stalking-the-wily-hacker.md) |
| Worm propagation versus a ransomware payload | [WannaCry](../ENHANCED_MASTER_GUIDE.md#wannacry-breakdown) and [EternalBlue](../ENHANCED_MASTER_GUIDE.md#eternalblue-exploitation) |
| A trusted update becoming an intrusion path | [SolarWinds](../ENHANCED_MASTER_GUIDE.md#solarwinds-attack) and [NotPetya](../ENHANCED_MASTER_GUIDE.md#notpetya-ransomware) |
| Software changing a physical process | [Stuxnet](../ENHANCED_MASTER_GUIDE.md#stuxnet-analysis) |
| A technical foothold becoming financial fraud | [Carbanak](../ENHANCED_MASTER_GUIDE.md#carbanak-apt-campaign) |
| Historical surveillance collection pathways | [Snowden disclosures](../ENHANCED_MASTER_GUIDE.md#edward-snowden-revelations) |
| Physical interfaces and credential trust | [Onity](./hardware/onity-locks-2012.md), [Unsaflok](./hardware/unsaflok-3m-hotel-locks.md), and [DirecTV DSS](./hardware/directv-dss-smart-card-black-sunday.md) |
| Secret recovery and authentication boundaries | [Tesla key fobs](./hardware/tesla-model-s-key-fob-2018.md) and [EUCLEAK](./hardware/eucleak-yubikey-2024.md) |
| Identifying information hidden in ordinary output | [Xerox printer dots](./hardware/xerox-docucolor-machine-identification-code.md) |

<a id="attack-case-studies-historical-references"></a>
## 📰 Attack Case Studies (Historical References)

Incident titles open either a standalone study or an analysis in the Enhanced Master Guide. The source links provide external background references; the detailed hardware research entries follow below.

| Incident | Type |
|---|---|
| [Stalking the Wily Hacker](./stalking-the-wily-hacker.md) | Anomaly detection and espionage investigation |
| [The Zodiac Killer Ciphers](./zodiac-killer-ciphers.md) | Classical cryptanalysis, crowdsourced codebreaking and verifying claimed solutions |
| [Morris Worm](./morris-worm-1988.md) | Worm propagation and CERT/CC |
| [Operation Sundevil](./operation-sundevil-1990.md) | Computer crime investigation and digital rights |
| [Kevin Mitnick Investigation](./kevin-mitnick-investigation.md) | Social engineering and identity trust |
| [Notable Hackers, Phreakers & Security Researchers](./notable-hackers-and-researchers.md) | Sourced profiles of 21 figures, from phone phreaks to bug-bounty pioneers |
| [Solar Sunrise](./solar-sunrise-1998.md) | Known vulnerabilities and crisis coordination |
| [Moonlight Maze](./moonlight-maze.md) | Persistent espionage and attribution limits |
| [Operation Aurora](./operation-aurora-2009-2010.md) | Targeted corporate intrusion |
| [RSA SecurID Breach](./rsa-securid-breach-2011.md) | Authentication vendor trust |
| [Stuxnet](../ENHANCED_MASTER_GUIDE.md#stuxnet-analysis) | Nation-state cyberweapon - Iranian nuclear facilities · [Technical analysis: Symantec Stuxnet dossier](https://nsarchive.gwu.edu/sites/default/files/documents/2700124/Document-44.pdf) |
| [WannaCry](../ENHANCED_MASTER_GUIDE.md#wannacry-breakdown) | Global ransomware outbreak · [Source](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware) |
| [EternalBlue / NSA Leak](../ENHANCED_MASTER_GUIDE.md#eternalblue-exploitation) | NSA exploit leaked by Shadow Brokers · [Source](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/) |
| [SolarWinds](../ENHANCED_MASTER_GUIDE.md#solarwinds-attack) | Software supply chain compromise · [Source](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a) |
| [Carbanak](../ENHANCED_MASTER_GUIDE.md#carbanak-apt-campaign) | APT banking theft campaign · [Source](https://cloud.google.com/blog/topics/threat-intelligence/behind-the-carbanak-backdoor) |
| [NotPetya](../ENHANCED_MASTER_GUIDE.md#notpetya-ransomware) | Destructive malware disguised as ransomware · [Microsoft technical analysis](https://www.microsoft.com/en-us/security/blog/2017/10/03/advanced-threat-analytics-security-research-network-technical-analysis-notpetya/) · [UK Government attribution](https://www.gov.uk/government/news/foreign-office-minister-condemns-russia-for-notpetya-attacks) |
| [Edward Snowden / NSA](../ENHANCED_MASTER_GUIDE.md#edward-snowden-revelations) | Mass surveillance program revelations · [Source](https://www.theguardian.com/world/edward-snowden) |

<a id="hardware-rfid--embedded-security"></a>
## 🔧 Hardware, RFID & Embedded Security

| Case Study | Published | Primary Failure | Related Guides |
|---|---|---|---|
| [Unsaflok: Three Million Hotel-Lock Exposure](hardware/unsaflok-3m-hotel-locks.md) | March 2024 | RFID keycard and lock authorization weaknesses | [RFID & NFC](../SDR/rfid.md), [Hardware Hacking](../HardwareHacking/README.md) |
| [Onity Hotel-Lock Research](hardware/onity-locks-2012.md) | 2012 | Physical maintenance-port trust boundary | [Hardware Threat Modeling](../HardwareHacking/Chapter1.md) |
| [Tesla Model S Key-Fob Cloning Research](hardware/tesla-model-s-key-fob-2018.md) | September 2018 | Weak proprietary RF immobilizer authentication | [SDR Security](../SDR/README.md) |
| [EUCLEAK: YubiKey/Infineon Side Channel](hardware/eucleak-yubikey-2024.md) | September 2024 | Non-constant-time ECDSA processing | [Side Channels](../HardwareHacking/Chapter4.md), [Security Keys](../Cryptography/security-keys-passkeys.md) |
| [DirecTV DSS Cards & Black Sunday](./hardware/directv-dss-smart-card-black-sunday.md) | January 2001 event | Altered smart-card authorization & operator countermeasures | [Threat Modeling](../HardwareHacking/Chapter1.md) |
| [Xerox DocuColor MIC Decoding](./hardware/xerox-docucolor-machine-identification-code.md) | October 2005 | Undisclosed identifying metadata in physical output | [OPSEC](../OPSEC/README.md) |

The term **“3M hack”** is used here to mean the **approximately three million Saflok doors** reported in Unsaflok research, **not a confirmed incident involving 3M Company**. If a different 3M incident was intended, that needs a separate verified case study.

<a id="reading-the-visuals"></a>
## 🖼️ Reading The Visuals

Each case includes an original conceptual diagram beside the relevant explanation.
The Xerox case also includes owner-supplied images. Captions identify provenance,
source material, scope, and limits.

| Visual Element | How To Read It |
|---|---|
| Boxes and arrows | A simplified relationship or mechanism; not measured timing or a universal attack sequence. |
| Trust boundaries | Where authority or information crosses between components; not a guarantee about a product. |
| Parallel routes | Different mechanisms that may require different defensive controls. |
| Historical dates and versions | Scope of the cited research; verify the actual deployment before making a present-day claim. |
| Illustrations and synthetic examples | Teaching aids, not incident evidence or laboratory measurements. |

The [image asset index](../assets/README.md) records where these figures are used.
For deeper study, follow each case's source links and distinguish researcher findings,
vendor advisories, court records, and later reporting.

<a id="case-study-review-checklist"></a>
## ✅ Case Study Review Checklist

1. Distinguish **disclosed research** from confirmed criminal exploitation; do not imply the latter unless evidence exists.
2. Record which exact devices, deployments, firmware and date were covered by the original research; avoid universal claims.
3. Separate lab reproduction from real-world incident statistics.
4. Attribute dates and versions to the original source. An old patch-deployment percentage is **not** a current compliance rate.
5. Link to related defensive and threat-modeling guides; never publish unauthorized entry techniques, live access credentials or card-cloning recipes.

<a id="related-guides"></a>
## 📎 See Also

| Guide | Use It For |
|---|---|
| [Hardware Hacking](../HardwareHacking/README.md) | Device trust boundaries, physical interfaces, and side channels. |
| [Incident Response](../IncidentResponse/README.md) | Containment, evidence handling, investigation, and recovery. |
| [Reverse Engineering](../ReverseEngineering/README.md) | Understanding implementation behavior and analysis limits. |
| [OPSEC](../OPSEC/README.md) | Identity exposure and information handling. |
| [RFID & NFC](../SDR/rfid.md) | Credential systems and authorized access-control assessment context. |

- **Fictional security literature:** [Stealing the Network study companion](./Stealing-the-Network/README.md) distinguishes fictional narratives from documented incidents, maps historical topics to modern defensive controls and supplies original reading prompts.

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
