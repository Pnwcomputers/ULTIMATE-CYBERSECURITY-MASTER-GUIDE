# 🎯 Vendor & Third-Party Risk

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

<a id="purpose"></a>
## 🎯 Purpose

Decide which suppliers can reach your data or systems, how much to check them, and what to require in writing, scaled to a small organization.

<a id="why-it-matters"></a>
## ❓ Why It Matters

Your IT provider, payroll service, line-of-business SaaS and remote-support tools often hold more access than any employee. A breach at one of them becomes your incident. NIST CSF 2.0 made supply chain risk a named category under the new **Govern** function (GV.SC), and its small-business guide asks you to assess suppliers *before* entering formal relationships (GV.SC-06) ([NIST SP 1300](https://csrc.nist.gov/pubs/sp/1300/final)).

<a id="1-inventory--tier-your-vendors"></a>
## 🗂️ 1. Inventory & Tier Your Vendors

![Vendor relationship lifecycle: tier vendors, review evidence and contracts, grant controlled access only if needed, monitor and reassess, and remove affected access on departure](../assets/diagrams/hardening-vendor-access-lifecycle.svg)

*Original conceptual vendor relationship and access lifecycle, based on the risk tiers and steps in this guide.*

Inventory the vendor and classify its risk before engagement. Match evidence and contract review to the tier; where access is needed, grant named accounts with multi-factor authentication (MFA), preferably approved just-in-time access, and log approved remote-support sessions. Review critical vendors yearly and after disclosed breaches, review access quarterly and monitor advisories continuously. Reassess the tier as conditions change. When a contract ends or a vendor employee leaves, remove the affected access the same day; apply contractual data-return and deletion terms when the relationship ends.

| Tier | Typical Vendors | Review Depth |
|---|---|---|
| **Critical** | MSP/IT provider, remote-access tools, identity provider, email host, backup provider, payment processor | Full review at onboarding and yearly; contract clauses required |
| **High** | SaaS holding customer or employee personal data (CRM, payroll, practice management, tax software) | Questionnaire or SOC 2 report; MFA and breach-notice clauses |
| **Moderate** | Tools with limited internal data | Short checklist |
| **Low** | No data or system access | Record only |

For each vendor record: owner, data shared, access type (none / user / admin / network), contract end date, and how to cut off access quickly.

<a id="2-ask-for-evidence-not-promises"></a>
## 🧾 2. Ask For Evidence, Not Promises

| Evidence | What It Tells You |
|---|---|
| SOC 2 Type II report | An auditor tested controls over a period; read the exceptions and the "complementary user entity controls" you must do yourself |
| ISO/IEC 27001 certificate | A managed security program exists; check the scope covers the service you buy |
| Completed questionnaire (CAIQ, SIG Lite, or your own short list) | Self-reported; verify key answers |
| Penetration-test summary | Recent independent testing |
| Public security page, vulnerability disclosure policy | Maturity and willingness to receive reports |

### A Short Questionnaire For Small Vendors

1. Is MFA required for all of your staff and admin access to our data?
2. Do you encrypt our data in transit and at rest?
3. Who at your company can access our data, and is that access logged?
4. Do you use subcontractors who can access our data? Which ones?
5. How fast will you notify us of a breach affecting our data, and how?
6. How do you back up our data, and how do we get it back if we leave?
7. When was your last independent security assessment?

<a id="3-put-it-in-the-contract"></a>
## 💼 3. Put It In The Contract

| Clause | Why |
|---|---|
| Breach notification within a fixed time (e.g. 72 hours) | You may have your own legal deadlines, such as the FTC Safeguards Rule's 30-day notice for covered financial institutions |
| Minimum controls (MFA, encryption, logging) | Makes expectations enforceable |
| Right to audit or to receive annual reports | Ongoing assurance |
| Subcontractor flow-down | Same obligations apply downstream |
| Data return and deletion at termination | Avoid orphaned copies |
| Cyber-insurance requirement for critical vendors | Someone can pay for their mistakes |

<a id="4-control-their-access"></a>
## 🛡️ 4. Control Their Access

- Give vendors named accounts, never shared credentials.
- Require MFA on every vendor account; prefer just-in-time access that you approve.
- Restrict remote-support tools to approved vendors and log sessions. Remote management tools are a frequent attack path when an MSP is compromised.
- Remove access the same day a contract ends or a vendor employee leaves.

<a id="5-monitor--re-review"></a>
## 🚨 5. Monitor & Re-Review

| Activity | Cadence |
|---|---|
| Critical vendor review | Yearly, and after any breach they disclose |
| Access review (who from which vendor has what) | Quarterly |
| Watch vendor security advisories and breach news | Continuous |
| Include critical vendors in incident-response contact lists and tabletop exercises (GV.SC-08) | Yearly |

<a id="sources"></a>
## 📚 References

- [NIST SP 1300: CSF 2.0 Small Business Quick-Start Guide (2024)](https://csrc.nist.gov/pubs/sp/1300/final) · [NIST SP 1305: CSF 2.0 C-SCRM Quick-Start Guide (October 2024)](https://csrc.nist.gov/pubs/sp/1305/final)
- [NIST small-business supply chain resources](https://www.nist.gov/itl/smallbusinesscyber/guidance-topic/supply-chain)
- [FTC: Safeguards Rule notification amendment](https://www.ftc.gov/node/85367)

<a id="related-guides"></a>
## 📎 See Also

- [Small-Business Security Program](./small-business-security-program.md)
- [Compliance Frameworks](../Compliance/frameworks.md)
- [Identity Lifecycle & Privileged Access](../Cloud/Identity/identity-lifecycle-and-privileged-access.md)
- [CMMC (Cybersecurity Maturity Model Certification)](../Compliance/cmmc.md)
- [HIPAA Security Rule: Current Requirements & The Proposed Update](../Compliance/hipaa-security-rule.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
