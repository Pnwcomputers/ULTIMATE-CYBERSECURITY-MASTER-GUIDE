# 🎯 Threat Hunting

*Part of [Incident Response](./README.md) · [Detection Engineering](./DetectionEngineering/README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

<a id="purpose"></a>
## 🎯 Purpose

A repeatable way to look for intrusions your alerts missed, and to turn what you find into new detections.

> [!NOTE]
> **ATT&CK version check.** MITRE ATT&CK is on v20 (October 2026). v19 (April 2026) split the old *Defense Evasion* tactic (TA0005) into **Stealth** (keeps TA0005) and **Defense Impairment** (new TA0112). v18 (October 2025) replaced the free-text "Detection" notes with **Detection Strategies** and **Analytics**. Update any hunt or rule that maps to "Defense Evasion" ([v19 notes](https://attack.mitre.org/resources/updates/updates-april-2026/), [version history](https://attack.mitre.org/resources/versions/)).

<a id="what-hunting-is"></a>
## 🚨 What Hunting Is

Hunting is a human-led search for threats that automated detection did not catch. Each hunt either finds something, proves something is absent with evidence, or exposes a visibility gap. All three outcomes are useful.

<a id="three-hunt-types-peak-framework"></a>
## 🚨 Three Hunt Types (PEAK Framework)

Splunk's SURGe team published [PEAK](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html) ("Prepare, Execute, and Act with Knowledge"), which builds on the earlier Sqrrl model and the Dutch [TaHiTI](https://www.betaalvereniging.nl/en/safety/tahiti/) methodology:

| Type | Starts From | Example |
|---|---|---|
| **Hypothesis-driven** | A specific, testable guess about attacker behavior | "An attacker may be using rclone to copy file-share data to cloud storage" |
| **Baseline** (exploratory) | Learning what normal looks like, then looking for outliers | Every scheduled task created across all hosts in 30 days |
| **Model-assisted (M-ATH)** | A statistical or machine-learning model that ranks oddities for a human to review | Rare parent-child process pairs |

<a id="the-hunt-loop"></a>
## 🚨 The Hunt Loop

```mermaid
flowchart LR
    A[Prepare: topic, hypothesis, data check] --> B[Execute: query, pivot, analyze]
    B --> C[Act: document, escalate if found, build detection]
    C --> D[Knowledge: update hunt library & gaps]
    D --> A
```

*Original conceptual diagram based on PEAK.*

### Writing A Good Hypothesis (ABLE)

PEAK uses **ABLE** to make hypotheses specific:

| Element | Example |
|---|---|
| **A**ctor | Ransomware affiliate |
| **B**ehavior | Uses a legitimate remote-management tool for persistence |
| **L**ocation | Workstations in the finance group |
| **E**vidence | Process creation (Sysmon Event ID 1, EDR), new services, outbound connections to RMM vendor domains |

<a id="starter-hunt-library"></a>
## 🚨 Starter Hunt Library

| Hunt | Data Needed | Look For | ATT&CK (v20 naming) |
|---|---|---|---|
| New or unusual remote-access tools | Process creation, software inventory | AnyDesk, ScreenConnect, Atera, etc. not approved by IT | Command and Control: Remote Access Tools |
| Credential dumping | Sysmon Event ID 10 (process access) on `lsass.exe` | Non-security tools opening LSASS | Credential Access: OS Credential Dumping |
| Log clearing or security tool tampering | Windows Event ID 1102, 104; EDR health | Logs cleared; Defender disabled | **Defense Impairment** (TA0112) |
| Living-off-the-land binaries | Command lines | `certutil -urlcache`, `mshta`, `rundll32` with URLs | Stealth / Execution; see [LOLBins](../Tradecraft/lolbins-lolbas.md) |
| Inbox forwarding rules | Microsoft 365 audit log | New rules forwarding externally | Collection: Email Forwarding Rule |
| Impossible travel / new-country sign-ins | Identity-provider sign-in logs | Same user, distant locations, short interval | Initial Access: Valid Accounts; see [Identity log sources](../Cloud/Identity/identity-log-sources.md) |
| Large outbound transfers | Firewall/proxy, NetFlow | Unusual volume to cloud storage at night | Exfiltration |

Verify each technique's current name and ID in ATT&CK before publishing mappings; names move between releases.

### Example Query: LSASS Access (Sysmon In A SIEM)

```text
# Pseudocode; adapt to your SIEM's query language
event_id = 10
AND target_image ENDS WITH "\\lsass.exe"
AND source_image NOT IN (approved_security_tools)
| count by source_image, host
```

For engine-specific, tested rules, use the repository's [Detection Engineering labs](./DetectionEngineering/README.md) and [Sigma rule conversion guide](./DetectionEngineering/rule-conversion-and-field-mapping.md).

<a id="tools"></a>
## 🛠️ Tools

| Tool | Use |
|---|---|
| [Velociraptor](./Digital-Forensics/velociraptor-artifact-triage.md) | Query many endpoints at once with artifacts |
| SIEM ([Wazuh](./SIEM/wazuh.md), [Splunk](./SIEM/splunk.md), [ELK](./SIEM/elk_stack.md)) | Search centralized logs |
| Sysmon, osquery ([Endpoint Visibility](./Endpoint-Visibility/README.md)) | Collect the telemetry hunts need |
| Zeek, Suricata | Network evidence |
| ATT&CK Navigator | Track which techniques you have hunted |

<a id="measuring-hunting"></a>
## 🚨 Measuring Hunting

| Metric | Why |
|---|---|
| Hunts completed and documented | Shows the program runs |
| New detections created from hunts | The main return on investment |
| Visibility gaps found and fixed | Data you didn't know you lacked |
| Incidents found by hunting | Rare but important; zero is a normal result |

<a id="sources"></a>
## 📚 References

- [Splunk: Introducing PEAK](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html) · [Hypothesis-driven hunting with PEAK](https://www.splunk.com/en_us/blog/security/peak-hypothesis-driven-threat-hunting.html) · [Baseline hunting with PEAK](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting)
- [MITRE ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/) · [ATT&CK v18 release notes](https://attack.mitre.org/resources/updates/updates-october-2025/) · [ATT&CK version history](https://attack.mitre.org/resources/versions/)

<a id="related-guides"></a>
## 📎 See Also

- [Detection Engineering](./DetectionEngineering/README.md) · [Telemetry & Blind Spots](./DetectionEngineering/telemetry-and-blind-spots.md)
- [Purple Team Detection Validation](../PlayBooks/purple-team-detection-validation.md)
- [Ransomware Response Playbook](../PlayBooks/ransomware-response-playbook.md)
- [Dynamic Malware Analysis](../ReverseEngineering/dynamic-malware-analysis.md), for turning a suspicious sample into new hunt hypotheses

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
