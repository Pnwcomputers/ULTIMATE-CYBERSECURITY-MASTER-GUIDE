<a id="stealing-the-network--cybersecurity-study-companion"></a>

# 📚 Stealing the Network — Cybersecurity Study Companion

<!-- section-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Reading guide, control mapping and offline labs for the book series**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-CaseStudies-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-15. Independent commentary on fictional scenarios and historical technology; not a documented incident, complete text review or reproduction of the books._

## 🎯 Purpose

Study companion for the *Stealing the Network* book series. It connects the themes of the stories to current security practice.

Ryan Russell, Johnny Long and Timothy Mullen are credited on the Syngress collector's edition, published April 10, 2009 (ISBN 9781597492997). The edition collects four earlier volumes, a concluding chapter and behind-the-scenes DVD material. The stories are fiction, even where the underlying technologies and vulnerabilities are real.

## ⚙️ Function

Provides a chapter reading matrix, comparisons of historical and modern tools, a map of tactics and controls, and offline labs that use synthetic evidence.

## 🏆 Goal

Learn from the stories without treating them as documented incidents: record only supported claims, then map the controls that would prevent or detect each weakness.

## 📋 When To Use

- Reading the series and looking for study questions
- Running an offline detection, forensics or response exercise
- Comparing older tools and techniques with current ones
- Looking for real incidents instead: use the [Case Studies index](../README.md)

## 📑 Table Of Contents

- [Reading Path](#️-reading-path)
- [Four Volumes, One Learning Journey](#-four-volumes-one-learning-journey)
- [Where This Connects To The Guide](#-where-this-connects-to-the-guide)
- [Primary Reading Sources](#-primary-reading-sources)
- [See Also](#-see-also)

<a id="reading-path"></a>
## 🗺️ Reading Path

| Companion | Purpose |
|---|---|
| [Series and chapter reading matrix](./chapter-reading-matrix.md) | Four volumes, 42 numbered chapters, evidence status and study questions |
| [Historical and modern tools](./tools-and-technologies.md) | Distinguish indexed historical technology from current study options |
| [Tactics, techniques and defensive controls](./tactics-and-controls.md) | Modern ATT&CK crosswalk, architecture, identity, physical and network risks |
| [Security principles revisited](./laws-of-security.md) | Interpret the historical appendix against contemporary security engineering |
| [Authorized practice and response labs](./defensive-labs.md) | Offline exercises, telemetry, containment, recovery and evidence |
| [Historical tool verification & lineage](./historical-tool-verification.md) | Dated release evidence, direct project renames and functional alternatives |
| [Reproducible offline labs](./reproducible-labs.md) | Twelve executed synthetic policy, identity, inventory, evidence and recovery tests |
| [Foundational books & incident comparisons](./foundational-reading-and-incidents.md) | Five book references, six documented incidents, comparative evidence workflow |
| [Synthetic packet capture & detection lab](./packet-detection-lab.md) | Deterministic DNS PCAPs, packet analysis and four complementary detection rules |
| [Purple team exercise](./purple-team-exercise.md) | Assessment, visibility, correlation, mitigation, recovery and evidence scorecard |
| [Expanded protocol, detection & forensic evidence labs](./expanded-evidence-labs.md) | Protocol captures, Zeek policy, five detection engines and synthetic FAT12 recovery |
| [Native evidence validation and offline restoration](./native-evidence-validation.md) | Snort 3, malformed and duplicate controls, TSK, genuine memory references and dependency restoration |
| [Dependency maintenance](./dependency-maintenance.md) | Version constraints, dependency inventory, artifact retention and restore requirements |

> [!IMPORTANT]
> Public publisher descriptions, tables of contents and selected excerpts are the historical evidence available for this companion. Full chapter bodies and DVD contents were not available for review. A chapter title or topic is not proof that a particular tool, technique, configuration or outcome appears in its text. No fictional event is treated as a real incident.

<a id="four-volumes-one-learning-journey"></a>
## 📚 Four Volumes, One Learning Journey

| Original Volume | Collector's Chapters | Study Emphasis |
|---|---|---|
| How to Own the Box | 1–10 | System and network exposure; public headings identify scanning, DNS, VPN, worms, human trust and reverse engineering |
| How to Own a Continent | 11–20 | Interconnected infrastructure and organizational risk; use as a dependency and resilience reading lens |
| How to Own an Identity | 21–33 | Identity theft and trust; includes behind-the-scenes material |
| How to Own a Shadow | 34–41 | Investigative and device-security perspectives; public headings identify rootkits, HTTP cookies and RFID |
| Collector's conclusion | 42 | Narrative resolution; no unsupported technical claims |

<a id="where-this-connects-to-the-guide"></a>
## 🧩 Where This Connects To The Guide

| Subject | Canonical Resource |
|---|---|
| Physical, logical and redundant networks | [Network architecture handbook](../../Documentation/Network-Architecture/README.md) |
| VLANs, ACLs, DMZs | [Network segmentation](../../Documentation/network-segmentation-dmz-acl-vlan.md) |
| Device inspection and protocol troubleshooting | [Network CLI](../../Documentation/Network-CLI/README.md) |
| Public information and source verification | [OSINT](../../OSINT/README.md) |
| Identity, trust and secure administration | [Cloud security](../../Cloud/README.md), [Hardening](../../Hardening/README.md) |
| HTTP and browser trust | [Web application security](../../WebAppSecurity/README.md) |
| Physical devices and RFID | [Hardware hacking](../../HardwareHacking/README.md) |
| Cryptographic assurance | [Cryptography](../../Cryptography/README.md) |
| Malware and binary analysis | [Reverse engineering](../../ReverseEngineering/README.md) |
| Privacy and information handling | [OPSEC](../../OPSEC/README.md) |
| Evidence, detection and incident response | [Incident response](../../IncidentResponse/README.md) |
| Operational procedures | [Security playbooks](../../PlayBooks/README.md) |
| Real historical investigation comparison | [Stalking the Wily Hacker](../stalking-the-wily-hacker.md) |

Read a story, identify its trust boundaries, record only supported claims, map the controls that should prevent or detect the weakness, and verify those controls in an authorized lab. See [Legal Notice](../../LEGAL.md). This companion is not an intrusion playbook or a substitute for the copyrighted books.

<a id="primary-reading-sources"></a>
## 📚 Primary Reading Sources

- [Elsevier collector's edition](https://shop.elsevier.com/books/stealing-the-network-the-complete-series-collectors-edition-final-chapter-and-dvd/russell/978-1-59749-299-7)
- [O'Reilly collector's edition contents](https://www.oreilly.com/library/view/stealing-the-network/9781597492997/toc.xhtml)
- [Original Box volume contents](https://www.oreilly.com/library/view/stealing-the-network/9781931836876/OEBPS/9780080481111_toc.htm)
- [Continent contents (licensed reference listing)](https://www.globalspec.com/reference/46609/203279/stealing-the-network-how-to-own-a-continent)
- [Identity volume](https://www.oreilly.com/library/view/stealing-the-network/9781597490061/)
- [Shadow volume contents](https://www.oreilly.com/library/view/stealing-the-network/9781597490818/xhtml/9780080517759_toc.htm)

## 📎 See Also

- [Cybersecurity Case Studies](../README.md)
- [Stalking the Wily Hacker](../stalking-the-wily-hacker.md)
- [Detection Engineering](../../IncidentResponse/DetectionEngineering/README.md)
- [Security Playbooks](../../PlayBooks/README.md)

---

<!-- section-footer -->
[Networking Hub](../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
