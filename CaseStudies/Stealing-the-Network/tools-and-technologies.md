# 🕰️ Historical Tools & Modern Study Equivalents

_Reviewed: 2026-12-15. Historical source evidence and contemporary study suggestions are separate._

**Evidence supplement:** [Historical tool verification & lineage](./historical-tool-verification.md) verifies Paketto/Scanrand release history and distinguishes Nmap, Ethereal/Wireshark and Bro/Zeek relationships from book occurrences.

## 🎯 Purpose

List the historical tools in the series beside modern equivalents for study.

<a id="historical-evidence"></a>
## 🧾 Historical Evidence

| Item | Evidence | Interpretation |
|---|---|---|
| Paketto | Box volume chapter 9 subheadings | Historical packet research toolkit; do not assume current maintenance or compatibility |
| Scanrand | Box volume chapter 9 subheadings | Historical scanning utility; a heading does not establish version or operational steps |
| Cisco equipment | Box chapter 1 subheading | Network infrastructure configuration and access-control context |
| DNS, VPN | Box chapter 5 subheadings | Name resolution and remote-access trust boundaries |
| Worms | Box chapter 2 title and headings | Malware propagation and containment study |
| Reverse engineering / zero-days | Box chapter 7 subheadings | Software analysis and vulnerability lifecycle |
| JavaScript | Collector chapter 26 title | Specific browser behavior requires full-text review |
| Rootkit | Collector chapter 37 title | Specific implementation and behavior unverified |
| HTTP POST and cookies | Shadow original chapter 6 subheadings | Application request and session security |
| RFID | Shadow original chapter 7 subheading | Physical identification/access-control trust |

Source: [Box contents](https://www.oreilly.com/library/view/stealing-the-network/9781931836876/OEBPS/9780080481111_toc.htm), [Shadow contents](https://www.oreilly.com/library/view/stealing-the-network/9781597490818/xhtml/9780080517759_toc.htm), [collector contents](https://www.oreilly.com/library/view/stealing-the-network/9781597492997/toc.xhtml).

Nmap was discussed in the earlier thematic overview, but its exact occurrence/version was not established by the inspected headings; treat it as a modern study option until confirmed. Do not infer that any tool below appears in the book.

<a id="modern-study-catalog"></a>
## 🎓 Modern Study Catalog

| Discipline | Example Tools | Authorized Study Output |
|---|---|---|
| Network inventory | [Nmap](https://nmap.org/), NetAlertX | Owner-approved inventory compared with known baseline |
| Packet analysis | [Wireshark/TShark](https://www.wireshark.org/), tcpdump | Offline capture analysis, protocol and flow observations |
| Mapping and monitoring | NetBox, LibreNMS | Documented assets, interfaces, relationships and alert thresholds |
| Public-source verification | SpiderFoot, Maltego, search engines | Consented or synthetic organizational research, corroborated claims |
| Vulnerability management | Nessus, Greenbone/OpenVAS | Validated findings and remediation records for approved assets |
| Web security | Burp Suite, OWASP ZAP | Test results from intentionally vulnerable or owned applications |
| Malware analysis | REMnux, FLARE-VM, CAPE Sandbox | Static analysis and approved inert/synthetic fixtures; isolated analysis |
| Binary inspection | Ghidra, Cutter, Radare2 | Documented observations of authorized benign binaries |
| Memory and disk forensics | Volatility 3, Autopsy, The Sleuth Kit | Evidence hashes, findings and confidence levels from approved images |
| Endpoint telemetry | Sysmon, osquery, Velociraptor | Host baseline and correlated event evidence |
| Network detection | Snort, Suricata, Zeek, Kismet | Analysis of authorized traffic or synthetic captures |
| Central monitoring | Wazuh, Security Onion | Alert triage and multi-source correlation |
| Decoy services | OpenCanary, Cowrie, T-Pot | Isolated decoy telemetry with approved access and no uncontrolled egress |
| Simulation | GNS3, EVE-NG, Containerlab | Isolated topology, permitted/denied flows and teardown evidence |
| Web training | OWASP Juice Shop, WebGoat | Purpose-built local lab with synthetic users and no public exposure |

These are functional study alternatives, not exact replacements or a verified version/support matrix. Use installed-version documentation; review licenses, provenance and security advisories before installing. No live tool execution or compatibility testing was performed here. See [OSINT catalog](../../OSINT/OSINT_TOOLS_CATALOG.md), [network CLI](../../Documentation/Network-CLI/README.md), [reverse engineering](../../ReverseEngineering/README.md) and [incident response](../../IncidentResponse/README.md) for existing tool guides.

<a id="historical-to-modern-technology-shifts"></a>
## 🕰️ Historical-to-Modern Technology Shifts

Early perimeter-centric designs now coexist with cloud services, federated identity and distributed applications. Password-only login is increasingly supplemented or replaced by MFA and passkeys; endpoint and network signatures are supplemented by behavioral telemetry; cloud, container and API boundaries require additional inventory and policy. Legacy systems persist, so identify the actual asset rather than assuming modern protections are present.

## 📎 See Also

- [Historical Tool Verification & Lineage](historical-tool-verification.md)
- [Core OSINT Toolkit](../../OSINT/OSINT_TOOLS_CATALOG.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
