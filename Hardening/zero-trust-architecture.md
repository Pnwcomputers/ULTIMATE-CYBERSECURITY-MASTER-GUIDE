# 🏗️ Zero Trust Architecture

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

<a id="purpose"></a>
## 🎯 Purpose

Explain what "zero trust" means in the NIST sense, separate it from marketing, and lay out a practical path for a small or mid-sized organization.

<a id="what-it-is-and-is-not"></a>
## ❓ What It Is (And Is Not)

Zero trust removes **implicit** trust based on network location. Being on the office LAN or VPN no longer grants access by itself; every request is decided on identity, device health and context, and access is limited to what the task needs.

| Zero Trust Is | Zero Trust Is Not |
|---|---|
| An architecture and a set of principles ([NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), 2020) | A single product you can buy |
| Incremental: you improve one resource or pillar at a time | A project with a finish date |
| Identity- and device-centric | "No VPN" (VPNs can still be one enforcement point) |

NIST followed up in June 2025 with [SP 1800-35, *Implementing a Zero Trust Architecture*](https://csrc.nist.gov/pubs/sp/1800/35/final), a practice guide documenting 19 example builds with 24 industry collaborators and mappings to CSF 2.0 and SP 800-53 ([NIST news](https://nist.gov/news-events/news/2025/06/nist-offers-19-ways-build-zero-trust-architectures)).

<a id="core-tenets-paraphrasing-sp-800-207"></a>
## 🛡️ Core Tenets (Paraphrasing SP 800-207)

1. Every data source and service is a resource, wherever it is hosted.
2. All communication is secured regardless of network location.
3. Access is granted per session, with least privilege.
4. Access policy is dynamic: identity, device state, behavior and environment all count.
5. The organization monitors the integrity and posture of every asset it owns.
6. Authentication and authorization happen before access and are re-evaluated.
7. The organization collects telemetry and uses it to improve policy.

<a id="logical-components"></a>
## 🔌 Logical Components

![Zero trust separates policy decisions and enforcement commands from permitted bidirectional application traffic through the enforcement point](../assets/diagrams/hardening-zero-trust-policy-and-enforcement.svg)

*Original conceptual diagram based on [NIST SP 800-207, Section 3](https://csrc.nist.gov/pubs/sp/800/207/final), showing logical roles, not a deployed topology.*

The policy decision point (PDP) comprises the policy engine (PE), which evaluates policy, identity, device posture and activity signals, and the policy administrator (PA), which coordinates execution of the decision. The policy enforcement point (PEP) forwards access requests to the PA and receives instructions to permit or terminate access. In the control plane, dashed arrows show decision and enforcement signals; in the data plane, solid two-way arrows show permitted application traffic between a subject and a resource via the PEP. Access can be denied or revoked, and the logical roles need not be separate physical systems.

<a id="the-cisa-maturity-model"></a>
## 🤖 The CISA Maturity Model

CISA's [Zero Trust Maturity Model v2.0](https://www.cisa.gov/zero-trust-maturity-model) (2023) organizes work into five pillars (Identity, Devices, Networks, Applications & Workloads, Data) and three cross-cutting capabilities (Visibility & Analytics, Automation & Orchestration, Governance), each rated Traditional → Initial → Advanced → Optimal. It is written for federal agencies but works as a self-assessment for anyone.

<a id="a-practical-path-for-a-small-organization"></a>
## 🔄 A Practical Path For A Small Organization

Most small businesses already own the building blocks through Microsoft 365 or Google Workspace licensing.

| Step | Pillar | Action | Related Guide |
|---|---|---|---|
| 1 | Identity | One identity provider for every app (SSO); phishing-resistant MFA for admins first, then everyone | [Phishing-Resistant Authentication](../Cloud/Identity/phishing-resistant-authentication.md) |
| 2 | Identity | Remove standing admin rights; separate admin accounts; just-in-time elevation | [Identity Lifecycle & Privileged Access](../Cloud/Identity/identity-lifecycle-and-privileged-access.md) |
| 3 | Devices | Enroll devices in MDM; require a compliant device for access to sensitive apps | [Windows](./windows-endpoint-hardening.md) · [Linux & macOS](./linux-and-macos-hardening.md) |
| 4 | Identity + Devices | Conditional access: block legacy authentication; require MFA + compliant device; block risky countries if the business allows | [Conditional Access](../Cloud/Identity/conditional-access-and-workload-identities.md) |
| 5 | Networks | Segment the LAN (staff, guest, IoT, servers); replace broad VPN access with per-app access where possible | [Network Segmentation](../Documentation/network-segmentation-dmz-acl-vlan.md) |
| 6 | Applications | Publish internal apps through an identity-aware proxy instead of opening firewall ports | — |
| 7 | Data | Label sensitive data; restrict external sharing defaults | — |
| 8 | Visibility | Send identity, endpoint and firewall logs to one place and alert on anomalies | [SIEM](../IncidentResponse/SIEM/README.md) |

<a id="validation"></a>
## ✅ Validation

| Test | Pass Criterion |
|---|---|
| Sign in from an unmanaged device to a sensitive app | Blocked or limited to browser-only access |
| Use a legacy protocol (IMAP/POP basic auth) | Blocked |
| Plug an unknown laptop into a staff network port | Lands on a quarantine/guest VLAN or gets no access |
| Admin role assigned permanently | None found in a quarterly access review |

<a id="sources"></a>
## 📚 References

- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) · [NIST SP 1800-35 (June 2025)](https://csrc.nist.gov/pubs/sp/1800/35/final) · [NIST: 19 ways to build ZTAs](https://nist.gov/news-events/news/2025/06/nist-offers-19-ways-build-zero-trust-architectures)
- [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model)

<a id="related-guides"></a>
## 📎 See Also

- [Cloud Identity](../Cloud/Identity/README.md)
- [Token Theft & Session Revocation](../Cloud/Identity/token-theft-and-session-revocation.md)
- [Unified Network Visibility Architecture](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md)
- [OAuth 2.0 & OpenID Connect Implementation](../WebAppSecurity/oauth-oidc-implementation.md)
- [Hardware Security Keys, FIDO2, Passkeys, and Certification Levels](../Cryptography/security-keys-passkeys.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
