# 🛡️ Curated GitHub Cybersecurity Collections: Source Map & Integration Decisions

_Reviewed November 24, 2026 · [Documentation](README.md) · [Main guide](../README.md)._

**Upstream collection roles:** [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) is a broad index of specialized security lists. [h4cker](https://github.com/The-Art-of-Hacking/h4cker) organizes references, labs, tools, certifications and AI security material by domain. Use this page's topic routing to find the related PNWC guide, then evaluate each downstream project, release, license and scope independently.

## 🎯 Purpose

Route readers from three large link collections to the matching guides in this repository.

This directory is a **de-duplicated gateway** to relevant projects found in three major indexes, not a copied mega-list, malware collection or automatic installer. A listing alone does not establish maintenance, safe operation, licensing of downstream projects or compatibility with PNWC labs.

![A four-step workflow for routing from curated cybersecurity collections to a verified project used within an authorized scope](../assets/diagrams/curated-security-collection-evaluation.svg)

*Original conceptual workflow. A collection helps readers discover resources; it does not validate downstream maintenance, licensing, safety, or permission to use a project.*

| Original collection | Contribution | Root license |
| --- | --- | --- |
| [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) | Index of 80+ security collections across technical domains | CC0-1.0 |
| [The-Art-of-Hacking/h4cker](https://github.com/The-Art-of-Hacking/h4cker) | Omar Santos' organized security domain taxonomy, AI security, cyber ranges, Proxmox lab and training references | MIT |
| [vitalysim/Awesome-Hacking-Resources](https://github.com/vitalysim/Awesome-Hacking-Resources) | Training sites, CTFs, reversing, malware, OSINT, AI red teaming and a separate tools index | GPL-3.0 |

Root repository licensing does **not** supersede the licenses, privacy policies or terms of independently linked projects.

<a id="curated-topic-routing-to-existing-pnwc-chapters"></a>
## 🌐 Curated Topic Routing To Existing PNWC Chapters

| Topic | Additional upstream reference directories/projects | Main PNWC entry |
| --- | --- | --- |
| Web/app/API security | [Awesome AppSec](https://github.com/paragonie/awesome-appsec) · [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) · [Awesome Web Hacking](https://github.com/infoslack/awesome-web-hacking) · [Asset Discovery](https://github.com/redhuntlabs/Awesome-Asset-Discovery) | [WebAppSecurity](../WebAppSecurity/README.md) |
| Cloud/Kubernetes/CI | [awesome-devsecops](https://github.com/devsecops/awesome-devsecops) · [CI/CD attacks](https://github.com/TupleType/awesome-cicd-attacks) · [static analysis tools](https://github.com/analysis-tools-dev/static-analysis) · [h4cker cloud resources](https://github.com/The-Art-of-Hacking/h4cker/tree/master/cybersecurity-domains/cloud-container-security) | [Cloud](../Cloud/README.md) · [Container Security](../ContainerSecurity/README.md) |
| Threat hunting/detection | [Detection Engineering](https://github.com/infosecB/awesome-detection-engineering) · [ThreatHunter Playbook](https://github.com/OTRF/ThreatHunter-Playbook) · [Suricata resources](https://github.com/satta/awesome-suricata) · [h4cker threat hunting](https://github.com/The-Art-of-Hacking/h4cker/tree/master/cybersecurity-domains/defensive-security/threat-hunting) | [SIEM](../IncidentResponse/SIEM/README.md) · [detection validation](../IncidentResponse/SIEM/detection-content-validation.md) |
| Incident response, memory and malware | [Incident Response resources](https://github.com/meirwah/awesome-incident-response) · [Awesome Forensics](https://github.com/Cugu/awesome-forensics) · [Malware Analysis](https://github.com/rshipp/awesome-malware-analysis) · [YARA tools](https://github.com/InQuest/awesome-yara) | [DFIR](../IncidentResponse/Digital-Forensics/README.md) · [Malware/REMnux](../ReverseEngineering/remnux-malware-analysis-guide.md) |
| IoT/RF/embedded | [Embedded and IoT](https://github.com/fkie-cad/awesome-embedded-and-iot-security) · [IoT Hardware](https://github.com/kayranfatih/awesome-iot-and-hardware-security) · [RFSec toolkit](https://github.com/cn0xroot/RFSec-ToolKit) · [Cellular Hacking](https://github.com/W00t3k/Awesome-Cellular-Hacking) | [Hardware Hacking](../HardwareHacking/README.md) · [SDR](../SDR/README.md) |
| Networking/PCAP | [PCAP tools](https://github.com/caesar0301/awesome-pcaptools) · [WebRTC/VoIP security](https://github.com/EnableSecurity/awesome-rtc-hacking) · [Vehicle Security](https://github.com/jaredthecoder/awesome-vehicle-security) | [Wireshark filters](wireshark-master-filters.md) · [Network playbooks](../PlayBooks/README.md) |
| OSINT/threat intel | [Threat Intelligence](https://github.com/hslatman/awesome-threat-intelligence) · [Awesome OSINT](https://github.com/jivoi/awesome-osint) · [h4cker OSINT](https://github.com/The-Art-of-Hacking/h4cker/tree/master/cybersecurity-domains/offensive-security/osint) | [OSINT](../OSINT/README.md) · [curated OSINT](../OSINT/awesome-osint-list-curated.md) |
| AI/LLM defense | [Prompt Injection](https://github.com/Joe-B-Security/awesome-prompt-injection) · [h4cker AI security](https://github.com/The-Art-of-Hacking/h4cker/tree/master/ai/ai-security) · [Awesome AI Security](https://github.com/DeepSpaceHarbor/Awesome-AI-Security) | [AI](../AI/README.md) · [Promptfoo](../AI/llm-security-evaluation-promptfoo.md) |
| Reversing/fuzzing | [Reversing](https://github.com/HACKE-RC/awesome-reversing) · [Executable Packing](https://github.com/packing-box/awesome-executable-packing) · [Fuzzing](https://github.com/secfigo/Awesome-Fuzzing) | [Reverse Engineering](../ReverseEngineering/README.md) · [Ghidra](../ReverseEngineering/ghidra-guide-index.md) |
| CTF, legal pentest learning | [Awesome CTF](https://github.com/apsdehal/awesome-ctf) · [Cyber Security University](https://github.com/brootware/awesome-cyber-security-university) · [Cyber Skills](https://github.com/joe-shenouda/awesome-cyber-skills) · [h4cker labs](https://github.com/The-Art-of-Hacking/h4cker/tree/master/cybersecurity-domains/labs-practice) | [PNWC training pathways](../PlayBooks/security-training-lab-pathways.md) |
| Hardening/governance | [Awesome Security](https://github.com/sbilly/awesome-security) · [Annual Reports](https://github.com/jacobdjwilson/awesome-annual-security-reports) · [API Security Checklist](https://github.com/shieldfy/API-Security-Checklist) | [Compliance](../Compliance/README.md) · [OPSEC](../OPSEC/README.md) |

<a id="source-specific-strengths-and-limitations"></a>
## ⚠️ Source-Specific Strengths & Limitations

**Awesome-Hacking:** it links to separate repositories with separate maintainers. Additional specialized indices include [ICS](https://github.com/hslatman/awesome-industrial-control-system-security), [drones](https://github.com/nicholasaleks/Awesome-Drone-Hacking), [mainframes](https://github.com/samanL33T/Awesome-Mainframe-Hacking), [Web3](https://github.com/Anugrahsr/Awesome-web3-Security), [Node.js](https://github.com/lirantal/awesome-nodejs-security) and [physical security](https://github.com/DavidProbinsky/RedTeam-Physical-Tools). These are research branches, **not** claims of PNWC operational coverage or validated real-world capability.

**h4cker:** starts from the organized [security domains](https://github.com/The-Art-of-Hacking/h4cker/tree/master/cybersecurity-domains), [AI topics](https://github.com/The-Art-of-Hacking/h4cker/tree/master/ai), [certification roadmaps](https://github.com/The-Art-of-Hacking/h4cker/tree/master/certifications), [organized tools](https://github.com/The-Art-of-Hacking/h4cker/tree/master/training-reference/organized-tools) and [build-your-own labs](https://github.com/The-Art-of-Hacking/h4cker/tree/master/build-your-own-lab). Its [Security Onion / Proxmox](https://github.com/The-Art-of-Hacking/h4cker/blob/master/build-your-own-lab/security-onion-proxmox.md) guide is useful background, but OVS on a host does not magically mirror the physical unmanaged switch. Our [sensor-visibility checklist](../Homelab/proxmox-security-monitoring-visibility.md) preserves that limitation.

**Awesome-Hacking-Resources:** has a [learning and challenge directory](https://github.com/vitalysim/Awesome-Hacking-Resources#-sharpening-your-skills), [reverse engineering study material](https://github.com/vitalysim/Awesome-Hacking-Resources#-reverse-engineering-buffer-overflow-and-exploit-development), [AI red-teaming references](https://github.com/vitalysim/Awesome-Hacking-Resources#-ai-security--ai-red-teaming) and [tool list](https://github.com/vitalysim/Awesome-Hacking-Resources/blob/master/tools.md). Treat deprecated links, Python 2 snippets and post-exploitation tooling as historical until verified. [Training playbook](../PlayBooks/security-training-lab-pathways.md) identifies practical, permitted alternatives.

<a id="maintenance-and-safety-requirements"></a>
## ⚠️ Maintenance & Safety Requirements

Before using any linked project: verify the downstream owner, status, license, release/version, checksums, dependencies, disclosures, and scope of authorization. Never import entire wordlists, malicious samples, unreviewed binaries, phishing templates, botnet code, live credential corpora or radio jamming procedures simply because a directory mentions them. Prefer maintained defensive standards, passive evidence, isolated fixtures and clearly documented expected outcomes.

If a source appears in two or more lists (e.g. SecLists, Suricata, Promptfoo, OSINT Framework), retain **one PNWC home guide** and cross-link it from other categories; do not duplicate implementation instructions. These links are **documentation integration**, not tested installations.

## 📎 See Also

- [Source register](upstream-security-projects-register.md)
- [GitHub security playbooks & DevSecOps resources](../PlayBooks/GitHubPlaybooks.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
