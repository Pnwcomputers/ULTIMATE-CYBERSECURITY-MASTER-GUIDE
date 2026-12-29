# ⚖️ CMMC (Cybersecurity Maturity Model Certification)

*Part of [Compliance & GRC](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!WARNING]
> **Status as of December 2026:** On July 13, 2026, the Department of War suspended **Phase 2** of CMMC (mandatory third-party Level 2 assessments, originally due to start November 10, 2026), put later milestones on hold, and formed a CMMC Reform Task Force for a 60-day review ([DoD CIO](https://dodcio.defense.gov/CMMC/About/), [Holland & Knight](https://hklaw.com/en/insights/publications/2026/07/dow-suspends-cmmc-phase-ii-requirements)). **Phase 1 self-assessments and annual affirmations remain in force**, as do the underlying DFARS cybersecurity clauses. No new Phase 2 date had been published when this page was reviewed. Check the DoD CIO site before advising a client. This page is not legal advice.

<a id="purpose"></a>
## 🎯 Purpose

Explain what CMMC requires of Department of Defense (now styled Department of War) contractors and subcontractors, where the rollout stands, and how a small supplier prepares.

<a id="who-it-applies-to"></a>
## ⚖️ Who It Applies To

Any company in the defense supply chain, prime or subcontractor, that handles:

- **Federal Contract Information (FCI):** information provided by or generated for the government under a contract and not intended for public release, or
- **Controlled Unclassified Information (CUI):** sensitive information that law, regulation or policy requires to be protected (for example, export-controlled technical drawings).

Contracts solely for commercially available off-the-shelf (COTS) items are excluded.

<a id="the-three-levels"></a>
## ⚖️ The Three Levels

| Level | Protects | Requirements | How Assessed | Frequency |
|---|---|---|---|---|
| **Level 1** | FCI | 15 basic safeguarding requirements from FAR 52.204-21 (numbered 52.240-93 in contracts using the 2026 FAR overhaul text) | Self-assessment, affirmed in SPRS | Annual |
| **Level 2** | CUI | 110 requirements of NIST SP 800-171 Rev. 2 | Self-assessment **or** third-party (C3PAO) certification, as the contract states | Every 3 years, with annual affirmation |
| **Level 3** | CUI facing advanced threats | Level 2 plus 24 selected requirements from NIST SP 800-172 | Government assessment (DCMA DIBCAC) | Every 3 years, with annual affirmation |

SPRS = Supplier Performance Risk System. A senior official must affirm continuing compliance; inaccurate affirmations create False Claims Act risk.

<a id="rollout-timeline"></a>
## 🕰️ Rollout Timeline

| Phase | Planned Start | What It Adds | Status (December 2026) |
|---|---|---|---|
| 1 | November 10, 2025 | Level 1 and Level 2 self-assessments as a condition of award | **In effect** |
| 2 | November 10, 2026 | Level 2 C3PAO certification as a condition of award | **Suspended** July 13, 2026 |
| 3 | November 10, 2027 | Certification for option exercises; Level 3 at award | On hold |
| 4 | November 10, 2028 | Full implementation | On hold |

Rules: 32 CFR Part 170 (program rule, effective December 2024) and the DFARS acquisition rule at 48 CFR (effective November 10, 2025), which added clause 252.204-7021 ([Cooley](https://www.cooley.com/news/insight/2025/2025-09-25-dod-releases-long-awaited-final-rule-implementing-cybersecurity-maturity-model-certification-contract-clause)).

<a id="how-a-small-supplier-prepares"></a>
## 💼 How A Small Supplier Prepares

| Step | Action | Related Guide |
|---|---|---|
| 1 | Find out from your prime or contracting officer whether you handle FCI only (Level 1) or CUI (Level 2) | — |
| 2 | Draw the **scope**: which people, systems, cloud services and facilities store, process or transmit FCI/CUI. Shrinking scope (an enclave) shrinks cost | [PCI scoping concepts](./pci-dss-scoping.md) apply by analogy |
| 3 | Write the System Security Plan (SSP) describing how each requirement is met | — |
| 4 | Score yourself with the DoD Assessment Methodology and enter the score in SPRS when your contract or a CMMC self-assessment calls for it. Since February 1, 2026, 252.204-7019 is gone and 7020 is renumbered 252.240-7997 without the old basic self-assessment upload; older contracts can still carry the old clauses ([Summit 7](https://www.summit7.us/blog/why-the-rfo-ended-dfars-7019-and-7020)) | — |
| 5 | Close gaps; keep a Plan of Action & Milestones (POA&M) only for items the rule allows | [Hardening section](../Hardening/README.md) |
| 6 | Use cloud services that meet FedRAMP Moderate (or equivalent) for CUI; for email, this usually means a government cloud tenant | — |
| 7 | Affirm annually; prepare evidence as if a C3PAO assessment were coming | — |

### Common Gaps In Small Firms

- MFA missing for local and network access (800-171 control 3.5.3)
- No FIPS-validated encryption for CUI at rest and in transit
- CUI in personal email, consumer cloud storage or on unmanaged phones
- No audit logging or log review
- Shared accounts; no access reviews
- Incident reporting: DFARS 252.204-7012 already requires reporting cyber incidents to DoD within **72 hours**

<a id="sources"></a>
## 📚 References

- [DoD CIO: About CMMC](https://dodcio.defense.gov/CMMC/About/)
- [Cooley: DFARS CMMC final rule and phases (2025)](https://www.cooley.com/news/insight/2025/2025-09-25-dod-releases-long-awaited-final-rule-implementing-cybersecurity-maturity-model-certification-contract-clause)
- [Holland & Knight: Phase II suspension (July 2026)](https://hklaw.com/en/insights/publications/2026/07/dow-suspends-cmmc-phase-ii-requirements) · [DLA Piper: what the suspension does and does not change](https://www.dlapiper.com/en/insights/publications/2026/08/department-of-war-suspends-cmmc-phase-2-assessment-requirements-top-points) · [SC Media: no new Phase 2 date](https://www.scworld.com/perspective/cmmc-phase-2-suspended-what-defense-contractors-need-to-know)
- [NIST SP 800-171 Rev. 2](https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final)

<a id="related-guides"></a>
## 📎 See Also

- [Compliance Frameworks](./frameworks.md) (NIST SP 800-171 overview)
- [Small-Business Security Program](../Hardening/small-business-security-program.md)
- [Vendor & Third-Party Risk](../Hardening/vendor-and-third-party-risk.md)
- [macOS mSCP baselines include CMMC Level 1 & 2](../Hardening/linux-and-macos-hardening.md#macos-baseline)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
