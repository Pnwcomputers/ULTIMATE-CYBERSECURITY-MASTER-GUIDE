# 🛡️ Tactics, Techniques & Defensive Controls

_Reviewed: 2026-12-15. Independent contemporary interpretation, not a verified chapter-by-chapter attack reconstruction._

**⚡ Jump to:** [Defensive Review Procedure](#️-defensive-review-procedure)

**Control verification:** [Explicit trust-boundary model and reproducible tests](./reproducible-labs.md) and [comparative incident evidence](./foundational-reading-and-incidents.md) provide independent exercises and illustrations.

## 🎯 Purpose

Match the tactics shown in the series to the defensive controls that address them today.

<a id="a-framework-for-reading-fiction-critically"></a>
## 🏗️ A Framework For Reading Fiction Critically

![Conceptual defense-in-depth model linking exposed information, configuration weaknesses and trust-boundary failures to independent preventive and detective controls and recovery evidence](../../assets/diagrams/stealing-network-defense-in-depth.svg)

A security incident is not necessarily a linear sequence. An exposed service, misplaced trust or configuration flaw may interact with existing privileges and service dependencies. Assess each boundary independently and verify controls rather than assuming the presence of a security product establishes protection.

The [MITRE ATT&CK enterprise matrix](https://attack.mitre.org/matrices/enterprise/) organizes adversary behavior by tactical objective. This crosswalk is for defensive coverage and investigation, not an operational intrusion sequence. ATT&CK terminology changes with releases; the current matrix distinguishes Stealth and Defense Impairment, previously grouped under Defense Evasion. The book predates ATT&CK; no tactic assignment below is an observed chapter finding.

| ATT&CK tactic or related topic | Defensive interpretation | Candidate evidence | Control and verification |
|---|---|---|---|
| Reconnaissance | Exposure of public infrastructure information | Approved public asset inventory; DNS records | Reconcile records with asset owners; remove obsolete exposure |
| Resource Development | External resources may support malicious operations | Threat-intelligence records with provenance | Validate indicators and avoid attributing solely by hosting provider |
| Initial Access | Unauthorized access through a service or identity | Authentication and application records | Patch and enforce scoped MFA; review exposed services |
| Execution | Unexpected software activity | Process creation and approved application baseline | Application controls and endpoint telemetry |
| Persistence | Unauthorized configuration or software changes | Startup/service inventory and integrity changes | Compare against approved baseline and investigate changes |
| Privilege Escalation | Unexpected privilege changes | Role and privilege audit events | Least privilege; validate access reviews |
| Stealth | Activity may be difficult to observe | Independent host/network records | Compare multiple evidence sources; protect telemetry |
| Defense Impairment | Security controls may become unavailable | Health, policy and log-delivery status | Alert on missing telemetry; restrict control administration |
| Credential Access | Sensitive authentication material at risk | Identity alerts and account activity | Protect secrets; revoke affected sessions under response plan |
| Discovery | Unexpected enumeration of local resources | Network flow and endpoint events | Inventory approved management tools; correlate with owner and change window |
| Lateral Movement | Unexpected cross-zone activity | Firewall flow and authentication logs | Default-deny inter-zone access; test denied flows |
| Collection | Unapproved access to sensitive information | File/application audit records | Data access reviews and classification |
| Command and Control | Unexpected external communications | DNS, proxy and network flow records | Approved egress policy; investigate unknown destinations |
| Exfiltration | Unapproved data transfer | Transfer metadata and application audit | Restrict egress and validate data-protection controls |
| Impact | Disruption or loss of integrity | Service health, backups and audit records | Measured recovery and business continuity |
| Attribution (not an ATT&CK tactic) | Correlating events with actors | Time, independent corroboration, provenance | Document alternative explanations and confidence |

A tactic is not a technique or procedure. Assign a technique identifier only when an actual observed behavior matches the technique definition; record framework version and evidence locator. Do not label an event malicious based on a tactic name alone.

<a id="network-and-telecommunications-security"></a>
## 🛡️ Network & Telecommunications Security

Network designs must document routing ownership, remote-access trust, management planes, allowed paths, independent power and recovery. A firewall at the WAN edge does not automatically enforce inter-VLAN policy when routing occurs elsewhere. Voice and telecommunications infrastructure introduces identity, billing, availability and privacy dependencies; isolate voice/control services where appropriate and verify approved SIP/RTP flows with the service owner. Do not intercept other people's communications.

See [network architecture](../../Documentation/Network-Architecture/README.md), [segmentation](../../Documentation/network-segmentation-dmz-acl-vlan.md), [WAN/5G redundancy](../../Documentation/redundant-network-architecture.md), and [network visibility](../../Documentation/network-taps-and-packet-visibility.md).

<a id="identity-social-engineering-and-physical-security"></a>
## 👥 Identity, Social Engineering & Physical Security

Treat identity claims as distinct from authorization. Verify sensitive requests through an independently established contact path, separate approval from execution, use phishing-resistant authentication where supported and remove stale permissions. Audit account enrollment, recovery, helpdesk overrides and badge issuance/revocation. A badge identifier is not proof of personhood or permission; physical-access records require corroboration. Avoid collecting real personal records for exercises.

See [OSINT](../../OSINT/README.md), [cloud security](../../Cloud/README.md), [OPSEC](../../OPSEC/README.md), [hardware security](../../HardwareHacking/README.md), and [hardening](../../Hardening/README.md).

<a id="software-malware-and-evidence"></a>
## 🧾 Software, Malware & Evidence

Unknown binaries require controlled handling. Prefer static examination of approved inert fixtures, then isolate any authorized dynamic analysis. Rootkits can undermine confidence in host observations; independent telemetry and known-good recovery media may be appropriate. Preserve originals, hash authorized evidence, record the tool version and collection context, distinguish observed facts from hypotheses, and limit data retention according to applicable policy. Encryption protects confidentiality only within its actual key and trust model.

See [reverse engineering](../../ReverseEngineering/README.md), [web security](../../WebAppSecurity/README.md), [cryptography](../../Cryptography/README.md) and [incident response](../../IncidentResponse/README.md).

<a id="defensive-review-procedure"></a>
## 🛡️ Defensive Review Procedure

1. Define scope, assets, owner and permitted testing.
2. Collect approved configuration and telemetry baselines.
3. Identify trust boundaries and dependencies; record known gaps.
4. Validate both permitted and denied paths using synthetic or authorized test data.
5. Correlate evidence and assess alternative explanations.
6. Prioritize containment, remediation and recovery with service owners.
7. Retest controls, record residual risk and update documentation.

References: [ATT&CK introduction](https://attack.mitre.org/resources/enterprise-introduction/), [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [NIST zero trust](https://csrc.nist.gov/pubs/sp/800/207/final).

[Companion index](./README.md)

<a id="see-also"></a>
## 📎 See Also

- [Series & Chapter Reading Matrix](./chapter-reading-matrix.md)
- [The Laws of Security — Modern Interpretation](./laws-of-security.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
