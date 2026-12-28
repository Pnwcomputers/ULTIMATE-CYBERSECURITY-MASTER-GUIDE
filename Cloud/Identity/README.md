# 🪪 Cloud Identity Security

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Identity attack patterns, investigation and response across cloud providers**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-Cloud-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-28 (provider documentation only; no tenant, account or organization was queried)_

> [!CAUTION]
> **Authorized use only.** These guides describe identity attack patterns, investigation and response for Microsoft Entra ID, AWS and Google Cloud / Google Workspace. Run queries and response actions only in tenants, accounts and organizations you own or are explicitly authorized to administer or assess. Some response steps (disabling accounts, revoking sessions, removing grants) interrupt users and services. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Cloud security index](../README.md) · [Applied cryptography: MFA](../../Cryptography/applied-crypto.md#multi-factor-authentication-mfa2fa) · [Security keys & passkeys](../../Cryptography/security-keys-passkeys.md)

## 🎯 Purpose

This is the canonical home for cloud identity provider (IdP) security in this repository: how people and workloads authenticate to Microsoft Entra ID, AWS (IAM and IAM Identity Center) and Google Cloud / Google Workspace, how those identities are abused, and how to detect, contain and recover.

## ⚙️ Function

The section is split into task-focused guides. Each guide compares the three providers side by side and cites the provider's own documentation for every event name, setting, command and limit. The [detections](detections/README.md) folder holds Sigma rules for a subset of the events described here.

## 🏆 Goal

Give defenders one cross-provider reference so they can apply the same identity controls (phishing-resistant sign-in, least privilege, short-lived workload credentials, monitored emergency access, fast revocation) consistently across clouds, and know where each provider's controls stop.

## 📋 When To Use

- Designing or reviewing identity controls for a multi-cloud estate
- Rolling out phishing-resistant MFA or Conditional Access style policies
- Replacing long-lived CI/CD secrets with workload identity federation
- Investigating a suspected account takeover, illicit OAuth consent or token theft
- Checking which identity logs exist, how long they are kept and what licence they need

## 📑 Table Of Contents

- [Guides In This Section](#-guides-in-this-section)
- [Cross-Provider Identity Model](#-cross-provider-identity-model)
- [Evidence Tiers](#️-evidence-tiers)
- [See Also](#-see-also)

## 📂 Guides In This Section

| Guide | What it covers |
| --- | --- |
| [Identity lifecycle & privileged access](identity-lifecycle-and-privileged-access.md) | Joiner/mover/leaver, separate admin accounts, just-in-time elevation, break-glass design and testing |
| [Phishing-resistant authentication](phishing-resistant-authentication.md) | FIDO2/WebAuthn and passkeys, synced vs device-bound, CISA and NIST SP 800-63B-4 guidance, per-provider enforcement |
| [Conditional access & workload identities](conditional-access-and-workload-identities.md) | Entra Conditional Access and authentication strengths, AWS SCP/RCP/permissions boundaries, GCP context-aware access, GitHub Actions OIDC trust |
| [OAuth consent & app investigation](oauth-consent-and-app-investigation.md) | Illicit consent grants: detection, investigation, remediation; Google Workspace third-party app controls |
| [Token theft & session revocation](token-theft-and-session-revocation.md) | Token and session replay, SAML token-signing certificate abuse, per-provider revocation and its limits |
| [Identity log sources](identity-log-sources.md) | Entra vs CloudTrail vs Cloud Audit Logs / Workspace: event names, key fields, retention, licensing |
| [Identity incident response](identity-incident-response.md) | Triage, containment, eradication, recovery and lessons learned for identity incidents |
| [Identity detections](detections/README.md) | Nine experimental Sigma rules with CI-checked conversions and synthetic sqlite evaluation |

## 🌐 Cross-Provider Identity Model

The three providers use different words for similar objects. This table maps them; it is a reading aid, not an equivalence claim.

| Concept | Microsoft Entra ID | AWS | Google Cloud / Workspace |
| --- | --- | --- | --- |
| Human directory | Entra users (cloud-only or synced from AD) | IAM users per account; IAM Identity Center users and groups (identity store) for the organization | Cloud Identity / Workspace users |
| Admin privilege | Entra directory roles (for example Global Administrator), Azure RBAC for resources | IAM policies on users/roles; Identity Center permission sets | Workspace admin roles (super admin); IAM roles on organization, folder, project |
| Elevation on demand | Privileged Identity Management (PIM) eligible assignments | Short-lived role sessions; Identity Center sessions | Privileged Access Manager (PAM) entitlements and grants |
| Workload identity | App registrations / service principals, managed identities | IAM roles assumed through STS | Service accounts |
| Keyless federation | Federated identity credentials (workload identity federation) | IAM OIDC identity provider + `sts:AssumeRoleWithWebIdentity` | Workload Identity Federation pools and providers |
| Guardrails above the identity | Conditional Access policies | Service control policies (SCPs), resource control policies (RCPs), permissions boundaries | Organization policies, IAM Conditions, Access Context Manager |
| Emergency access | Emergency access accounts | Root user (or centralized root access), dedicated emergency account | Separate super admin account |

Two lessons apply to every provider:

- **Workload credentials are identities.** User MFA does nothing for a leaked access key, client secret or service account key. Prefer federation and short-lived tokens.
- **Revocation is not instant everywhere.** Each provider documents tokens or sessions that survive a disable or reset for some time. The [token theft guide](token-theft-and-session-revocation.md) lists those limits.

<a id="-evidence-tiers"></a>
## 🏷️ Evidence Tiers

These guides follow the evidence vocabulary used by the [Detection Engineering section](../../IncidentResponse/DetectionEngineering/README.md).

| Tier | What it means here |
| --- | --- |
| Documented | The claim, event name, setting or command comes from a cited provider or standards page. Most of this section is at this tier. |
| Synthetic, engine-checked | The [detections](detections/README.md) were checked with sigma-cli, converted with pinned pySigma backends and their sqlite queries were run against synthetic events in CI. |
| Live | Not claimed anywhere in this section. No rule or procedure here was run against a real tenant, account, organization or SIEM. |

> [!IMPORTANT]
> A passing detection run shows that a rule converts and matches the synthetic events it ships with. It does not show that a provider emits exactly those records in your environment, or that your SIEM alerts on them. Read each rule against your own log schema first.

<a id="related-files"></a>
<a id="see-also"></a>
## 📎 See Also

- [Cloud security index](../README.md)
- [Incident Response index](../../IncidentResponse/README.md)
- [Glossary](../../GLOSSARY.md)
- [identity-lifecycle-and-privileged-access.md](identity-lifecycle-and-privileged-access.md) - Lifecycle, privileged access and break-glass
- [phishing-resistant-authentication.md](phishing-resistant-authentication.md) - FIDO2, passkeys and enforcement
- [conditional-access-and-workload-identities.md](conditional-access-and-workload-identities.md) - Access policies and workload federation
- [oauth-consent-and-app-investigation.md](oauth-consent-and-app-investigation.md) - Consent abuse investigation
- [token-theft-and-session-revocation.md](token-theft-and-session-revocation.md) - Token theft and revocation limits
- [identity-log-sources.md](identity-log-sources.md) - Identity log comparison
- [identity-incident-response.md](identity-incident-response.md) - Identity IR playbook
- [detections/README.md](detections/README.md) - Identity Sigma rules and CI evidence
- [../README.md](../README.md) - Cloud Security section index
- **Historical identity trust studies:** [Mitnick investigation](../../CaseStudies/kevin-mitnick-investigation.md) · [RSA SecurID breach](../../CaseStudies/rsa-securid-breach-2011.md).

<a id="-related-material-elsewhere"></a>
### Related Material Elsewhere

| Resource | Description |
| --- | --- |
| [Azure & Entra ID security](../azure.md) | Entra roles vs Azure RBAC, enumeration tooling, logging coverage figures |
| [AWS security](../aws.md#hardening--detection) | IAM policy evaluation, IMDS and resource privilege escalation |
| [GCP security](../gcp.md) | Resource hierarchy, service-account privilege escalation, audit coverage |
| [CISA ScubaGear assessment](../m365-scuba-assessment.md) | Microsoft 365 / Entra configuration baseline assessment |
| [Unauthorized access playbook](../../PlayBooks/unauth_access.md) | Broader unauthorized-access investigation, including Windows and Linux |
| [Active Directory tradecraft](../../Tradecraft/active-directory.md) | On-premises AD and Kerberos context for hybrid identity |

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
