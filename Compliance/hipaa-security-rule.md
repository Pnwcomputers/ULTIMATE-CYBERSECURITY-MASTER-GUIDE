# ⚕️ HIPAA Security Rule: Current Requirements & The Proposed Update

*Part of [Compliance & GRC](./README.md) · [Regulations](./regulations.md#hipaa-us-healthcare) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!WARNING]
> **Status as of December 2026:** HHS proposed a major Security Rule overhaul in January 2025, but it is **not final and not enforceable**. In 2026 HHS moved it to its "long-term actions" agenda with final action targeted no earlier than July 2027 ([Fierce Healthcare](https://www.fiercehealthcare.com/health-tech/feds-push-back-hipaa-security-rule-overhaul-july-2027), [Clark Hill](https://www.clarkhill.com/news-events/news/hipaa-security-rule-update-delayed-until-2027/)). The current 2003/2013 rule applies. This page is not legal advice.

<a id="purpose"></a>
## 🎯 Purpose

A practical view of what the HIPAA Security Rule requires today for small practices and their IT providers, what the proposal would change, and what to do now. For HIPAA scope and breach-notification basics, see [Regulations](./regulations.md#hipaa-us-healthcare).

<a id="who-must-comply"></a>
## ⚖️ Who Must Comply

- **Covered entities:** health plans, clearinghouses and providers that bill electronically (most clinics, dentists, therapists, pharmacies)
- **Business associates:** vendors that handle electronic protected health information (ePHI) for them. **An MSP or IT consultant with access to a clinic's systems is usually a business associate** and needs a Business Associate Agreement (BAA)

<a id="current-rule-45-cfr-part-164-subpart-c"></a>
## 🗂️ Current Rule (45 CFR Part 164, Subpart C)

Safeguards are grouped into three categories. Each specification is either **required** or **addressable**. "Addressable" means implement it, or document why an equivalent alternative is reasonable; it does not mean optional.

| Category | Key Standards | Practical Meaning |
|---|---|---|
| Administrative (§164.308) | Risk analysis and risk management; security officer; workforce training; access management; contingency plan; evaluation; BAAs | A written, current risk analysis is the most-cited gap in HHS enforcement |
| Physical (§164.310) | Facility access; workstation use and security; device and media controls | Lock server closets; encrypt and track laptops; wipe drives before disposal |
| Technical (§164.312) | Access control (unique IDs, automatic logoff, encryption *addressable*); audit controls; integrity; authentication; transmission security | Unique logins, logs, encryption in transit and at rest |

### Breach Notification (Current)

| Notify | When |
|---|---|
| Affected individuals | Without unreasonable delay, no later than **60 days** after discovery |
| HHS | Breaches affecting **500 or more**: within 60 days. Fewer than 500: log and report within 60 days after the end of the calendar year |
| Media | If more than 500 residents of one state or jurisdiction are affected |

Encrypted data that meets HHS guidance is generally not "unsecured PHI", so losing an encrypted laptop is usually not a reportable breach.

<a id="the-proposed-update-nprm-january-6-2025"></a>
## 🆕 The Proposed Update (NPRM, January 6, 2025)

If finalized as proposed, the rule would ([HHS NPRM](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm)):

| Proposal | Effect |
|---|---|
| Remove the required/addressable distinction | Nearly every specification becomes mandatory |
| Mandatory **MFA** | For access to ePHI systems, with limited exceptions |
| Mandatory **encryption** of ePHI at rest and in transit | Limited exceptions |
| Written **technology asset inventory** and **network map** | Updated at least annually |
| Vulnerability scanning and penetration testing | Scans at least every 6 months; penetration test at least annually |
| Restore critical systems within **72 hours** | Tested contingency plans |
| Annual compliance audit | Documented |
| Business associates verify safeguards | Annual written verification |

<a id="what-to-do-now-useful-under-either-rule"></a>
## ❓ What To Do Now (Useful Under Either Rule)

| Action | Guide |
|---|---|
| Update the risk analysis and keep it current | — |
| Inventory every system, device and cloud service that touches ePHI, including connected medical devices | [Vulnerability & Patch Management](../Hardening/vulnerability-and-patch-management.md#1-know-what-you-have) · [Medical Device Security](../HardwareHacking/medical-device-security.md) |
| MFA on email, EHR, remote access and admin accounts | [Phishing-Resistant Authentication](../Cloud/Identity/phishing-resistant-authentication.md) |
| Encrypt laptops, phones and backups | [Windows](../Hardening/windows-endpoint-hardening.md) · [Linux & macOS](../Hardening/linux-and-macos-hardening.md) |
| Signed BAAs with every vendor touching ePHI | [Vendor & Third-Party Risk](../Hardening/vendor-and-third-party-risk.md) |
| Tested backups with a realistic restore time | [Backup Isolation & Restore Testing](../IncidentResponse/Recovery/backup-isolation-and-restore-testing.md) |
| Incident and breach response plan | [Ransomware Response Playbook](../PlayBooks/ransomware-response-playbook.md) |

Free help: the HHS/ONC **Security Risk Assessment Tool** for small practices, and the Health Sector Coordinating Council's resources.

<a id="sources"></a>
## 📚 References

- [HHS: HIPAA regulatory initiatives](https://www.hhs.gov/hipaa/for-professionals/regulatory-initiatives) · [NPRM in the Federal Register (January 6, 2025)](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm)
- [Fierce Healthcare: Security Rule overhaul pushed to July 2027](https://www.fiercehealthcare.com/health-tech/feds-push-back-hipaa-security-rule-overhaul-july-2027) · [Clark Hill analysis (July 2026)](https://www.clarkhill.com/news-events/news/hipaa-security-rule-update-delayed-until-2027/)
- [HHS: Breach Notification Rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html)

<a id="related-guides"></a>
## 📎 See Also

- [Regulations: HIPAA overview](./regulations.md#hipaa-us-healthcare)
- [Small-Business Security Program](../Hardening/small-business-security-program.md)
- [Medical Device Security](../HardwareHacking/medical-device-security.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
