# 🛡️ Hardening & Defensive Baselines

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Secure defaults, patching discipline and the everyday controls that stop most intrusions**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Focus](https://img.shields.io/badge/Focus-Defensive_Baselines-blue?style=for-the-badge)
![Audience](https://img.shields.io/badge/Audience-SMB_%7C_IT_Admins-green?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-How--To_%26_Reference-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-10_

## 🎯 Purpose

The defensive counterpart to [Checklists](../Checklists/README.md), which are written from the tester's side. This section covers what an administrator configures so those checks fail: email authentication, vulnerability and patch management, and endpoint baselines.

## ⚙️ Function

Each guide explains why a control matters, how to check its current state with built-in tools, how to roll it out without breaking production, and how to prove it works. Commands are read-only audits unless a step is clearly marked as a change.

## 🏆 Goal

Give a small IT team or a consultant a repeatable baseline they can apply to a new client or a new device, then measure drift against it.

## 📋 When To Use

- Onboarding a new client or taking over an unmanaged environment
- Preparing for a cyber-insurance questionnaire or a compliance review
- Turning findings from an assessment into fixes
- Building a standard image or device-management policy

## 📑 Table Of Contents

- [Guides In This Section](#-guides-in-this-section)
- [Suggested Order For A New Environment](#-suggested-order-for-a-new-environment)
- [See Also](#-see-also)

## 📂 Guides In This Section

| Guide | What It Covers |
|---|---|
| [Email Authentication & BEC Defense](./email-authentication-and-bec.md) | SPF, DKIM, DMARC (RFC 9989), MTA-STS, bulk-sender rules and payment-change controls |
| [Vulnerability & Patch Management](./vulnerability-and-patch-management.md) | Asset inventory, CVSS 4.0, EPSS v4, CISA KEV, SSVC, patch timelines and the 2026 NVD changes |
| [Windows Endpoint Hardening](./windows-endpoint-hardening.md) | Microsoft security baselines, Windows LAPS, ASR rules, BitLocker, Administrator protection and Defender |
| [Linux & macOS Endpoint Hardening](./linux-and-macos-hardening.md) | CIS benchmarks, Ubuntu Security Guide, SSH, updates, mSCP, FileVault and Gatekeeper |
| [Zero Trust Architecture](./zero-trust-architecture.md) | NIST SP 800-207 and SP 1800-35, CISA maturity model, a practical path for small organizations |
| [Security Awareness & Phishing Simulation](./security-awareness-and-phishing-simulation.md) | What the evidence says, behaviors to train, simulation ethics and better metrics |
| [Deepfake & Voice-Clone Defense](./deepfake-and-voice-clone-defense.md) | AI impersonation cases, callback and two-person controls, tabletop |
| [Vendor & Third-Party Risk](./vendor-and-third-party-risk.md) | Tiering, evidence, contract clauses and vendor access control |
| [Small-Business Security Program](./small-business-security-program.md) | CSF 2.0 on one page, first 30 days, insurer evidence, FTC Safeguards Rule, WA/OR breach laws |
| [OT, ICS & SCADA Security](./ot-ics-security.md) | OT vs IT, Purdue model, NIST 800-82r3, ISA/IEC 62443, CISA's five primary OT mitigations, passive assessment |

## 🧭 Suggested Order For A New Environment

| Step | Guide / Activity |
|---|---|
| 1 | Build an asset inventory ([Vulnerability & Patch Management](./vulnerability-and-patch-management.md#1-know-what-you-have)) |
| 2 | Lock down email spoofing ([Email Authentication](./email-authentication-and-bec.md)) |
| 3 | Turn on automatic updates and a patch cadence |
| 4 | Apply the endpoint baseline for each operating system |
| 5 | Verify with an audit tool and record exceptions |

```mermaid
flowchart TB
    A[Inventory] --> B[Email authentication]
    B --> C[Patch cadence]
    C --> D[Endpoint baselines]
    D --> E[Audit & record exceptions]
    E --> A
```

*Original conceptual diagram. The loop shows that a baseline is maintained, not finished.*

<a id="-related-sections"></a>
## 📎 See Also

| Section | Use It For |
|---|---|
| [Checklists](../Checklists/README.md) | Offensive review checklists that test these controls |
| [Cloud Identity](../Cloud/Identity/README.md) | Conditional access, phishing-resistant MFA and token theft |
| [M365 SCuBA Assessment](../Cloud/m365-scuba-assessment.md) | CISA baselines for Microsoft 365 tenants |
| [Incident Response Recovery](../IncidentResponse/Recovery/README.md) | Backups, isolation and restore testing |
| [Compliance & GRC](../Compliance/README.md) | Mapping these controls to frameworks |

- **Security engineering principles:** [Stealing the Network — Laws of Security revisited](../CaseStudies/Stealing-the-Network/laws-of-security.md) translates historical propositions into modern control verification.

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
