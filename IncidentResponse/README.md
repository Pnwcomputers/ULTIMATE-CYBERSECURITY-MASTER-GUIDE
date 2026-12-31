# 🚨 Incident Response & Log Aggregation

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Blue Team operations, threat detection, digital forensics, and standardized response procedures**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Blue Team](https://img.shields.io/badge/Operations-Blue_Team-blue?style=for-the-badge)
![DFIR](https://img.shields.io/badge/Framework-DFIR-darkred?style=for-the-badge)
![SIEM](https://img.shields.io/badge/Tools-SIEM_%7C_EDR-orange?style=for-the-badge)

</div>

---

## 🎯 Purpose

Index for the Incident Response section - covering blue team operations, log aggregation infrastructure, network intrusion detection and response, DFIR processes, and SIEM integration guides.

## ⚙️ Function

Links to log aggregation and visibility setup (log_agg.md), wireless/network intrusion response procedures (network_intrusion.md), and provides an attack taxonomy, tool ecosystem reference, playbook overview, and SIEM configuration guidance.

## 🏆 Goal

Enable blue team operators to quickly find the right IR procedure, log source configuration, or detection rule for an active or suspected incident.

## 📋 When To Use

- Starting incident response work: find the right playbook or log configuration file
- Setting up a new SIEM or log aggregation infrastructure from scratch
- Responding to a wireless intrusion, rogue AP, or physical plant hack scenario

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Overview](#-overview)
- [Tool & Infrastructure Categories](#️-tool--infrastructure-categories)
- [PNWC Field-Response Toolkit: JWrapper & ScreenConnect Abuse](#-pnwc-field-response-toolkit-jwrapper--screenconnect-abuse)
- [Deployment & Operations Workflow](#-deployment--operations-workflow)
- [Critical Security, Privacy & Legal Warning](#️-critical-security-privacy--legal-warning)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [Repository Statistics](#-repository-statistics)
- [See Also](#-see-also)

## 🚀 Start Here

| Resource | Best for |
|---|---|
| [Digital forensics](./Digital-Forensics/README.md) | Evidence acquisition and triage |
| [Stalking the Wily Hacker](../CaseStudies/stalking-the-wily-hacker.md) | Historical incident analysis and offline response tabletop |
| [Stealing the Network defensive exercises](../CaseStudies/Stealing-the-Network/defensive-labs.md) | Fictional event correlation, evidence limits and response tabletop |
| [Stealing the Network reproducible labs](../CaseStudies/Stealing-the-Network/reproducible-labs.md) | Executed synthetic evidence, integrity, telemetry and recovery model tests |
| [Historical Investigations](../CaseStudies/history-of-cybersecurity.md) | Compare worm outbreaks, espionage, coordinated response and vendor breaches |
| [Endpoint visibility](./Endpoint-Visibility/README.md) | Host telemetry |
| [SIEM & log analysis](./SIEM/README.md) | Centralized monitoring and detection |
| [Detection engineering](./DetectionEngineering/README.md) | Engine-verified synthetic labs |
| [Threat hunting](./threat-hunting.md) | PEAK hunt types, ABLE hypotheses, starter hunt library, ATT&CK v19/v20 tactic changes |
| [IDS & IPS](./IDS%26IPS/readme.md) | Network and wireless monitoring |

### Packet Capture & Triage

| Reference | Description |
|---|---|
| [Wireshark Master Filter List](../Documentation/wireshark-master-filters.md) | Indexed display/capture filters for packet triage |
| [Wireshark Field Cheat Sheet](../Documentation/wireshark-cheatsheet.md) | Protocol-focused display filter reference |
| [Advanced Capture Guide](../Documentation/wireshark.md) | Deeper packet capture analysis and troubleshooting |

Capture scope and evidence interpretation are separate from Wazuh detection rules.

### Honeypots & Wireless Monitoring

| Reference | Description |
|---|---|
| [Endpoint Visibility Index](./Endpoint-Visibility/README.md) | Windows/Linux host telemetry, Sysmon, auditd and osquery |
| [IDS & IPS Index](./IDS%26IPS/readme.md) | Wired and wireless detection setup, sensor visibility and verification |
| [Honeypot Index](./HoneyPot/readme.md) | Select a deception platform and review deployment constraints |
| [Raspberry Pi Lab](./HoneyPot/raspberry-pi-honeypot-lab.md) | Small dedicated decoy sensor |
| [Proxmox Lab](./HoneyPot/proxmox-vm-honeynet.md) | Isolated virtualized decoys |
| [ESP32-S3 Lab](./HoneyPot/esp32-s3-honeypots.md) | Microcontroller-based deception examples |
| [Honeypot → Wazuh](./HoneyPot/wazuh-honeypot-integration.md) | Export decoy telemetry to SIEM |
| [Kismet + Wazuh](./IDS%26IPS/kismet-wazuh-wireless-lab.md) | Correlate wireless findings with SIEM alerts |
| [nzyme + Wazuh](./IDS%26IPS/nzyme-wazuh-integration.md) | Wireless monitoring and log correlation |

### Evidence Collection & Detection Validation

| Reference | Description |
|---|---|
| [Velociraptor/ForensicArtifacts Triage](Digital-Forensics/velociraptor-artifact-triage.md) | Authorized evidence collection and triage |
| [PNWC WinPE Recovery & Triage](./Digital-Forensics/pnwc-winpe-recovery-triage.md) | Offline Windows recovery after the live-evidence decision; source disks are not automatically write-protected |
| [Sigma/Elastic/Wazuh Validation](SIEM/detection-content-validation.md) | Verify detection rules and event mappings |
| [Atomic Red Team Lab Verification](../PlayBooks/purple-team-detection-validation.md) | Confirm detections with controlled simulations |
| [Detection Engineering Labs](./DetectionEngineering/README.md) | Engine-verified Suricata, Wazuh logtest, Sigma and YARA-X canary fixtures with CI evidence manifests |
| [Incident Timeline Template](../Templates/incident-timeline.md) | UTC event timeline, response actions log, root cause and after-action summary (NIST SP 800-61r3) |
| [Evidence & Chain-Of-Custody Template](../Templates/evidence-and-chain-of-custody.md) | Evidence inventory, hashes and contemporaneous custody transfers (NIST SP 800-86, SWGDE) |
| [Detection Validation Report Template](../Templates/detection-validation-report.md) | Six-dimension observed/failed/not-tested scoring for detection tests |

Scope collection and simulations before using any client environment.

## 🧭 Overview

For incident interpretation and source-backed historical research, see [Case Studies](../CaseStudies/README.md), including physical access control and security-token incidents.

![Incident response preparation detection containment recovery and improvement](../assets/diagrams/incident-response-cycle.svg)

*Coordinate containment with business needs and preserve evidence before destructive changes.*

Welcome to the **Incident Response (IR)** and Digital Forensics section. This directory focuses strictly on **visibility, detection, and defense**. It provides the architecture, configurations, and standard operating procedures (SOPs) required to ingest telemetry, hunt for adversaries, and respond to active threats systematically.

**Core Objectives:**
* **[Centralize Logs](./log_agg.md):** Ingest data from endpoints, servers, and network devices into a SIEM.
* **[Detect Threats](./SIEM):** Write SIGMA rules and custom alerts to catch malicious activity generated in your environment.
* **[Analyze Artifacts](./Digital-Forensics):** Perform digital forensics on memory (RAM) and disk images to establish timelines and indicators of compromise (IoCs).
* **[Standardize Response](../PlayBooks/BlueTeam_IncResp_Enhanced.md):** Utilize playbooks to handle specific incidents (e.g., Ransomware, Insider Threat) consistently and thoroughly.

## 🗂️ Tool & Infrastructure Categories

### 📊 Log Aggregation & SIEM

Central nervous systems for security telemetry.

| Platform / Guide | Description | Deployment Complexity |
|------------------|-------------|-----------------------|
| **[ELK Stack (Elastic)](./SIEM/elk_stack.md)** | Docker compose files and configs for Elasticsearch, Logstash, and Kibana. | 🟡 MEDIUM |
| **[Wazuh](./SIEM/wazuh.md)** | Deployment guides for the Wazuh manager, agent registration, and rule tuning. | 🟡 MEDIUM |
| **[Splunk](./SIEM/splunk.md)** | Setup for Splunk Free/Enterprise trial and creating optimal data indexes. | 🟢 LOW |
| **[Graylog](./SIEM/graylog.md)** | Configuration for lightweight, scalable log management and parsing. | 🟡 MEDIUM |

---

### 👁️ Endpoint Visibility (EDR)

Instrumentation for host-level telemetry.

| Tool / OS | Description | Integration |
|-----------|-------------|-------------|
| **[Windows (Sysmon)](./Endpoint-Visibility/Windows/sysmon.md)** | Installation scripts and configs (SwiftOnSecurity/Olaf Hartong) for granular event tracing (Process creation, network connections). | High |
| **[Linux (Auditd/Syslog)](./Endpoint-Visibility/Linux/auditd_syslog.md)** | Hardening logging configurations for Linux servers and standardizing syslog output. | Medium |
| **[Osquery](./Endpoint-Visibility/Linux/osquery.md)** | SQL-powered operating system instrumentation for proactive threat hunting. | High |

---

### 🕸️ Network Security Monitoring (NSM)

**[Kismet + Wazuh Wireless IDS Lab](./IDS%26IPS/kismet-wazuh-wireless-lab.md):** Deploy a fixed-channel 802.11 intrusion sensor, forward alerts into Wazuh, classify deauthentication events and build correlation/timeline dashboards. This is complementary to Ethernet-layer Snort/Suricata. The [nzyme + Wazuh integration](./IDS%26IPS/nzyme-wazuh-integration.md) adds per-network disconnection thresholds, webhook/syslog forwarding and multi-sensor investigation guidance.

Visibility into East/West and North/South traffic flows.

| Technology | Focus Area | Common Tools |
|------------|------------|--------------|
| **Zeek (Bro)** | Connection logging, protocol analysis, and metadata extraction. | Zeek, RITA |
| **IDS / IPS** | Signature-based network threat detection and prevention. | Suricata, Snort |
| **Packet Capture** | Workflows for capturing and analyzing raw `.pcap` files. | Wireshark, TShark, TCPDump |
| **[Wi-Fi Deauthentication Detection](../Documentation/wifi-deauthentication-detection.md)** | Analyze legitimate vs spoofed 802.11 disconnects; PMF, monitor-mode capture, Kismet WIDS alerts and SIEM triage | Kismet, Wireshark, TShark, AP/controller logs |

---

### 🔥 Firewalls & Network Enforcement

| Guide | Use |
|---|---|
| [OpenBSD PF Firewall](./Firewalls/openbsd_pf.md) | PF rulesets, NAT, network-edge deployments, high availability, and logging |

Pair firewall enforcement with [network intrusion response](./network_intrusion.md) and [log aggregation](./log_agg.md). For analysis of an acquired binary, use the [Reverse Engineering index](../ReverseEngineering/README.md) after the sample is contained. For a dedicated, isolated malware-triage workstation, see the [REMnux Malware Analysis Guide](../ReverseEngineering/remnux-malware-analysis-guide.md).

---

### 📘 IR Playbooks & SOPs

Step-by-step containment, eradication, and recovery guides.

| Playbook | Scenario | Focus |
|----------|----------|-------|
| **[Ransomware Response](../PlayBooks/ransomware-response-playbook.md)** | Ransomware / Worms | Full response from first sign to recovery; [short checklist](../PlayBooks/cybersecurity_playbooks.md#playbook-2-ransomware-incident). |
| **[Incident Recovery & Ransomware Resilience](./Recovery/README.md)** | Recovery After Destructive Events | Backup isolation, dependency order, identity & DNS recovery, clean rebuild, RPO/RTO, exercises and dated decision records. |
| **[Backup & Restore Recovery Lab](./Recovery/labs/backup-restore/README.md)** | Ransomware Resilience (CI lab) | Append-only backup, simulated destructive event, pre-event restore verified by SHA-256, `restic check --read-data`. |
| **[Phishing Analysis](../PlayBooks/sop_phishing_analysis.md)** | Malicious Emails | Header analysis, attachment detonation, URL scanning. |
| **[Unauthorized Access](../PlayBooks/unauth_access.md)** | Compromised Credentials | Investigating brute force and impossible travel alerts. |
| **[Wireless Intrusion](./network_intrusion.md)** | Rogue APs / Network Breaches | Investigating unauthorized access to local/private networks. |

---

### 🔎 Digital Forensics

Post-incident artifact extraction and timeline reconstruction.

| Domain | Description | Primary Tools |
|--------|-------------|---------------|
| **[Memory Analysis](./Digital-Forensics/Memory)** | Cheatsheets for extracting malware, processes, and keys from RAM. | Volatility 3, MemProcFS |
| **[Disk Forensics](./Digital-Forensics/Disks)** | Guides for parsing NTFS artifacts, registry hives, and event logs. | Autopsy, KAPE (not for paid engagements), FTK Imager |
| **[Live Response](./Digital-Forensics/LiveData/live_data_collection.md)** | Scripts for gathering volatile data safely from a compromised host. | KAPE (not for paid engagements), Custom Scripts |
| **[Tsurugi Bento Portable DFIR](./Digital-Forensics/tsurugi-bento-portable-dfir-guide.md)** | Windows-first field response USB, triage workflows, evidence export and verification. | Bento / SyMenu, Sysinternals, imaging and hashing tools |

<a id="pnwc-field-response-toolkit-jwrapper-and-screenconnect-abuse"></a>
<a id="pnwc-field-response-toolkit-jwrapper--screenconnect-abuse"></a>
## 🧰 PNWC Field-Response Toolkit: JWrapper & ScreenConnect Abuse

![Illustrative JWrapper remote access abuse attack path](../assets/jwrapper_attack.png)

*Case-study attack-path diagram illustrating a possible remote-access software abuse chain. This is **not** proof that a JWrapper or ScreenConnect installation is malicious; verify the installation and client authorization using read-only triage first.*

The [PNWC JWrapper & ScreenConnect RAT Remediation Toolkit](https://github.com/Pnwcomputers/JWrapper-ScreenConnect-RAT-Remediation-Toolkit) documents investigation and remediation of a specific remote-access-software abuse pattern observed in PNWC field cases. Use its **read-only detection workflow first** and preserve evidence before considering the state-changing remediation functions. A ScreenConnect installation alone is not evidence of malware; validate the installer, publisher, customer authorization, persistence mechanisms, timeline and network indicators. Verify the current IOCs and attribution independently rather than treating a dated campaign description as a current threat advisory.

Cross-reference the [live-response guide](./Digital-Forensics/LiveData/live_data_collection.md) for evidence acquisition, and the [phishing analysis SOP](../PlayBooks/sop_phishing_analysis.md) for initial delivery-vector triage.

## 🚀 Deployment & Operations Workflow

### Building The Lab & Testing

Start with an isolated, disposable lab and a documented test plan. Prefer vendor-provided simulators or benign test events that exercise the detection path without opening a shell or touching systems outside the lab.

```mermaid
flowchart LR
    A["Isolated test host"] --> B["Approved benign event"]
    B --> C["Endpoint and network telemetry"]
    C --> D["SIEM ingestion and detection"]
    D --> E["Analyst verifies alert and evidence"]
    E --> F["Restore test host and document gaps"]
```

1. **Prepare:** Select an isolated host, confirm scope, and record the expected event, alert, and cleanup steps.
2. **Ingest:** Install the required endpoint agent and confirm the relevant logs arrive in the SIEM.
3. **Simulate:** Use a vendor-supported simulator or a harmless, purpose-built test event. Do not use a reverse shell, run an unbounded scan, or introduce malware into a shared environment. Use EICAR only where the product vendor and lab policy explicitly support it.
4. **Validate:** Check event fields, alert timing, and analyst response; distinguish missing telemetry from a rule that did not match.
5. **Restore:** Remove test artifacts, return the host to its known-good state, and document the result.

## ⚠️ Critical Security, Privacy & Legal Warning

### 🔴 Blue Team Legal & Ethical Guidelines

```text
═══════════════════════════════════════════════════════════════
                    ⚠️ CRITICAL WARNING ⚠️
═══════════════════════════════════════════════════════════════

While this section focuses on DEFENSE, mishandling incident data, logs, 
and malware carries significant legal, regulatory, and operational risks.

1. DATA PRIVACY & COMPLIANCE (PII/PHI)
   ► Log aggregators often capture highly sensitive data (Passwords, PII, PHI).
   ► DO NOT upload sensitive organizational data to public log repositories.
   ► Violating data handling procedures can breach GDPR, HIPAA, CCPA, and PCI-DSS.
   ► Always anonymize or sanitize logs before sharing for educational purposes.

2. MALWARE HANDLING
   ► Analyzing live malware (Phishing attachments, Ransomware binaries) is dangerous.
   ► NEVER detonate malware on a production or host-connected network.
   ► DO NOT upload proprietary, targeted malware to public sandboxes (e.g., VirusTotal) 
     as it alerts the attacker that they have been detected.
   ► Only analyze malware in strictly isolated, host-only virtual environments.

3. CHAIN OF CUSTODY (For Professional Responders)
   ► If analyzing a real-world breach that may involve law enforcement:
   ► DO NOT use standard live-response scripts that overwrite volatile memory.
   ► Follow strict Chain of Custody (CoC) procedures.
   ► Ensure write-blockers are used for disk imaging.
   ► Poor handling can undermine evidence integrity, authenticity, or reliability and may affect its admissibility or weight. Requirements depend on the jurisdiction and proceeding; follow the applicable rules and consult counsel.

4. EDUCATIONAL USE ONLY
   ► These resources are for learning defensive security in authorized environments.
   ► Use forensic tools only under documented authority and within the approved scope. Monitoring and evidence collection may also raise privacy, interception, notice, or consent requirements depending on jurisdiction, system ownership, agreements, and the activity performed; obtain appropriate legal guidance.

═══════════════════════════════════════════════════════════════
```

## 🤝 Contributing

We welcome contributions from SOC Analysts, Threat Hunters, and Incident Responders. 

**What We Accept:**
- ✅ Custom SIGMA rules or SIEM queries (Splunk SPL, KQL, Elastic Lucene).
- ✅ DFIR cheatsheets and artifact mapping (e.g., Windows Registry persistence locations).
- ✅ Playbooks for emerging threats.
- ✅ Hardening configs for endpoints.

**Submission Guidelines:**
1. Fork the repository.
2. Ensure any shared logs or PCAPs are completely sanitized of real-world PII/credentials.
3. Document prerequisites and tool versions for SIEM configurations.
4. Submit a Pull Request with a clear description of the defensive value.

## 📚 Resources

### Frameworks & Methodologies
- **NIST SP 800-61 Rev. 3:** [Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (final, April 2025; supersedes Rev. 2).
- **MITRE ATT&CK:** [Adversary Tactics, Techniques, and Common Knowledge](https://attack.mitre.org/)
- **SANS IR Poster:** [Incident Response & Digital Forensics](https://www.sans.org/posters/)

### Tools & Communities
- **Sigma Rules:** [Generic Signature Format for SIEM Systems](https://github.com/SigmaHQ/sigma)
- **The DFIR Report:** [Real-world attack timelines and artifact analysis](https://thedfirreport.com/)
- **Blue Team Labs Online:** [BTLO Defensive Cyber Range](https://blueteamlabs.online/)

## 🔗 Quick Links

### Internal Links
- [🏠 Main Repository](../README.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)
- [🏠 Homelab Setup](../Homelab/README.md)
- [✅ Security Checklists](../Checklists/README.md)
- [📚 Documentation](../Documentation/README.md)
- [🔒 OPSEC Guidelines](../OPSEC/README.md)

## 📊 Repository Statistics

```text
📁 Categories: SIEM, EDR, NSM, Forensics, Playbooks
🔍 Focus: Threat Hunting, Log Aggregation, Artifact Analysis
💻 Core Platforms: Windows, Linux, ELK, Wazuh, Splunk
🔄 Last Updated: June 2026
👥 Maintained by: Pacific Northwest Computers (PNWC)
📝 Status: Active - Defensive Operations Ready
```

<a id="related-files"></a>
## 📎 See Also

- [../Templates/README.md](../Templates/README.md) - Report templates for incident timelines, chain of custody and detection validation, with filled examples
- [log_agg.md](log_agg.md) - Log aggregation and SIEM feed configuration (the visibility prerequisite for all IR work)
- [network_intrusion.md](network_intrusion.md) - Wireless intrusion / rogue AP / plant hack IR procedure (Scenario IR-NET-001)
- [Recovery/README.md](Recovery/README.md) - Incident recovery and ransomware resilience guides (section hub for the recovery phase)
- [Recovery/labs/backup-restore/README.md](Recovery/labs/backup-restore/README.md) - CI-verified restore test: restic with an append-only rest-server on synthetic files
- [../Documentation/wireshark.md](../Documentation/wireshark.md) - Wireshark filters for the PCAP analysis referenced in network_intrusion.md
- [../Documentation/bjorn_pi.md](../Documentation/bjorn_pi.md) - Bjorn Pi is exactly the kind of "plant" device described in IR-NET-001
- [../Homelab/](../Homelab/) - Homelab lab setup where this IR infrastructure would be deployed and tested
- **More defensive resources:** [Curated detection, DFIR, Suricata and YARA research](../Documentation/awesome-hacking-collections-integration.md) maps external source projects to existing PNWC field guides.
- **Threat-intelligence and vulnerability API reference:** [Security API Catalog](../Documentation/security-public-api-catalog.md) covers NVD CVE 2.0, the official CISA KEV feed, GHSA, URLhaus, VirusTotal, GreyNoise and safe enrichment workflows. See the [OSINT threat-feed script](../OSINT/Playbook/scripts/threat_feed_check.sh) for existing provider integrations. The current checker sends configured Auth-Key credentials to URLhaus, ThreatFox and MalwareBazaar; a missing key or failed request leaves that feed unverified.

---

<div align="center">

**🛡️ Use These Resources Responsibly: Authorization is MANDATORY**

*Visibility is the foundation of security - use these tools ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate law, contract, or policy depending on conduct, authorization, and jurisdiction. Obtain the authorization required for your activity and follow the agreed scope.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
