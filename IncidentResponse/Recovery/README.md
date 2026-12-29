# 🔁 Incident Recovery & Ransomware Resilience

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Return systems, identity and data to a trusted state**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-IncidentResponse-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-29 (sources checked against the primary documents listed below; the backup/restore lab and offline dependency-plan validator have automated tests)_

> [!NOTE]
> This section is the repository's reference set for the **recovery** part of incident response: getting systems, identity and data back to a trusted state after a destructive event such as ransomware. Detection, containment and forensics live elsewhere in [Incident Response](../README.md) and are linked rather than repeated.

**Prerequisites:** [Incident Response index](../README.md) · [Ransomware Response Playbook](../../PlayBooks/ransomware-response-playbook.md) · [Cybersecurity playbooks: ransomware incident](../../PlayBooks/cybersecurity_playbooks.md#playbook-2-ransomware-incident) · [Blue Team incident response (enhanced)](../../PlayBooks/BlueTeam_IncResp_Enhanced.md)

## 🎯 Purpose

Collect, in one place, recovery guidance tied to named primary sources (NIST, CISA, Microsoft, AWS, the restic project) and reproducible labs, instead of generic advice that "backups exist".

## ⚙️ Function

Each guide below covers one part of recovery. Every standard is cited with its identifier and date, quoted text is marked as a quote, and anything that was not verified is labelled as such. The [backup & restore lab](./labs/backup-restore/README.md) executes a synthetic restore. The [dependency-plan lab](./labs/dependency-plan/README.md) validates only an offline JSON graph; it does not contact or recover infrastructure. Other procedures are assembled from documentation and were **not** exercised against a real environment.

## 🏆 Goal

Let a responder or planner answer four questions with evidence: Is the restoration source clean? In what order do services come back? How do we know a restored system is trustworthy? What did we decide, when, and on whose authority?

## 📋 When To Use

- Writing or reviewing the recovery phase of an incident response plan or ransomware playbook.
- Planning backup isolation, restore tests or recovery exercises.
- During recovery, as a checklist of what to verify before a restored system returns to production. For an active incident, follow your own approved plan; NIST SP 800-184 states that it "is not intended to be used by organizations responding to an active cyber event".

## 📑 Table Of Contents

- [Guides In This Section](#-guides-in-this-section)
- [Recovery Outcomes (NIST CSF 2.0)](#-recovery-outcomes-nist-csf-20)
- [Primary Sources Used](#-primary-sources-used)
- [See Also](#-see-also)

<a id="️-guides-in-this-section"></a>
## 📂 Guides In This Section

| Guide | Description |
| --- | --- |
| [Backup isolation & restore testing](./backup-isolation-and-restore-testing.md) | 3-2-1 copies, append-only, offline and object-lock storage, and how to prove a restore works |
| [Recovery dependency mapping](./recovery-dependency-mapping.md) | What has to come back first (identity, DNS, keys, build systems), how to record it, and an executable graph validator |
| [Identity & DNS recovery](./identity-and-dns-recovery.md) | Active Directory forest recovery and Microsoft Entra Backup and Recovery, linking the cloud identity playbooks |
| [Known-clean rebuild](./known-clean-rebuild.md) | Golden images, infrastructure as code and checks before a rebuilt system rejoins production |
| [Destructive-event evidence collection](./destructive-event-evidence-collection.md) | What to preserve before restoring over the evidence |
| [RPO & RTO validation](./rpo-rto-validation.md) | Measuring recovery point and recovery time, with the lab as a worked example |
| [Tabletop & functional exercises](./exercises-tabletop-and-functional.md) | Exercising the recovery plan with NIST SP 800-84 and CISA exercise packages |
| [Decision records: legal, insurance & regulatory](./decision-records-legal-insurance-regulatory.md) | Dated, jurisdiction-labelled reporting and payment facts and a decision-record template; not legal advice |
| [Backup & restore recovery lab](./labs/backup-restore/README.md) | CI-verified restic and append-only rest-server lab on synthetic files |
| [Recovery dependency-plan lab](./labs/dependency-plan/README.md) | Offline schema and graph checks, deterministic recovery waves, acceptance gates and planning-only critical-path estimates |

## 🧭 Recovery Outcomes (NIST CSF 2.0)

The NIST Cybersecurity Framework 2.0 ([NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf), February 26, 2024) has two Recover categories: RC.RP Incident Recovery Plan Execution and RC.CO Incident Recovery Communication. CSF 2.0 has no RC.CO-01 or RC.CO-02.

| Subcategory | CSF 2.0 text | Main guide here |
| --- | --- | --- |
| RC.RP-01 | "The recovery portion of the incident response plan is executed once initiated from the incident response process" | [Exercises](./exercises-tabletop-and-functional.md) |
| RC.RP-02 | "Recovery actions are selected, scoped, prioritized, and performed" | [Dependency mapping](./recovery-dependency-mapping.md) |
| RC.RP-03 | "The integrity of backups and other restoration assets is verified before using them for restoration" | [Backup isolation & restore testing](./backup-isolation-and-restore-testing.md) |
| RC.RP-04 | "Critical mission functions and cybersecurity risk management are considered to establish post-incident operational norms" | [Dependency mapping](./recovery-dependency-mapping.md) |
| RC.RP-05 | "The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed" | [Known-clean rebuild](./known-clean-rebuild.md) |
| RC.RP-06 | "The end of incident recovery is declared based on criteria, and incident-related documentation is completed" | [Decision records](./decision-records-legal-insurance-regulatory.md) |
| RC.CO-03 | "Recovery activities and progress in restoring operational capabilities are communicated to designated internal and external stakeholders" | [Decision records](./decision-records-legal-insurance-regulatory.md) |
| RC.CO-04 | "Public updates on incident recovery are shared using approved methods and messaging" | [Decision records](./decision-records-legal-insurance-regulatory.md) |

[NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025) is a CSF 2.0 Community Profile for incident response. Its Table 3 gives every RC subcategory a priority of High and adds recommendations, for example RC.RP-03 R1: "Check restoration assets for indicators of compromise, file corruption, and other integrity issues before use."

## 📚 Primary Sources Used

| Source | Identifier & date | Used for |
| --- | --- | --- |
| [NIST SP 800-61 Rev. 3](https://doi.org/10.6028/NIST.SP.800-61r3) | April 2025; supersedes Rev. 2 | RC recommendations and priorities |
| [NIST CSF 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) | CSWP 29, February 26, 2024 | RC.RP and RC.CO outcomes, PR.DS-11 |
| [NIST IR 8374 Rev. 1](https://doi.org/10.6028/NIST.IR.8374r1) | Ransomware Community Profile, final, PDF dated June 2026 | Ransomware-specific backup and recovery guidance |
| [NIST SP 800-184](https://doi.org/10.6028/NIST.SP.800-184) | Guide for Cybersecurity Event Recovery, December 2016 | Tactical and strategic recovery phases, playbook checklist |
| [NIST SP 800-209](https://doi.org/10.6028/NIST.SP.800-209) | Security Guidelines for Storage Infrastructure, October 2020 | Isolation, immutability and restoration assurance |
| [NIST SP 800-84](https://doi.org/10.6028/NIST.SP.800-84) | Test, Training & Exercise Programs, September 2006 | Tabletop and functional exercises |
| [CISA #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide) | CISA, MS-ISAC, NSA, FBI; PDF cover "Publication: October 2023" | Backup, rebuild and response checklist |
| [Microsoft AD Forest Recovery Guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide) | Microsoft Learn | Directory recovery order |
| [restic documentation](https://github.com/restic/restic/tree/v0.20.0/doc) | `doc/` at tag v0.20.0 | Backup checks, exit codes, append-only caveats |

> [!NOTE]
> **CISA guide versioning.** The landing page calls it "#StopRansomware Guide (September 2023)" and the PDF cover says "Publication: October 2023". The PDF contains two change records: the first lists version 2.0 as February 2023, the second lists 2.0 as May 2023 and adds a 3.0 entry dated October 2023. This section cites it by the PDF cover date.

<a id="related-files"></a>
## 📎 See Also

- [../README.md](../README.md) - Incident Response section index
- [labs/backup-restore/README.md](labs/backup-restore/README.md) - CI-verified restore test used as the worked example throughout this section
- [labs/dependency-plan/README.md](labs/dependency-plan/README.md) - Offline dependency-plan validator and synthetic evidence report
- [../../Cloud/Identity/identity-incident-response.md](../../Cloud/Identity/identity-incident-response.md) - Cloud identity incident playbook
- [../Digital-Forensics/README.md](../Digital-Forensics/README.md) - Digital forensics index
- [../../PlayBooks/cybersecurity_playbooks.md](../../PlayBooks/cybersecurity_playbooks.md) - Operational playbooks, including the ransomware incident playbook

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
