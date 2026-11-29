# 🧾 Security Assessment Report Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md) · [Network audit playbook, Section 7](../PlayBooks/NetworkAuditPlayBook.md#section-7-post-testing-analysis--reporting).

> [!CAUTION]
> **Authorized use only.** Fill this template only for testing you were authorized in writing to perform. A finished report describes weaknesses in a real environment: treat it as sensitive, as the NIST SP 800-115 rules-of-engagement template advises for test results. See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

A full technical report for an authorized security assessment or penetration test. It follows the section layout of the OWASP Web Security Testing Guide v4.2 reporting chapter and the internal-report contents NIST SP 800-115 section 8.2 lists: methodology, results, analysis and a plan of action and milestones (POA&M).

## ⚙️ Function

Gives fixed headings, double-brace placeholders and short `<!-- -->` guidance for each part of the report. Individual findings are written with the [vulnerability finding template](./vulnerability-finding.md); the executive audience gets the [executive summary template](./executive-summary.md); follow-up goes in the [remediation tracker](./remediation-tracker.md) and the [retest and closure report](./retest-and-closure-report.md).

## 🏆 Goal

A reader who was not on the engagement can tell what was authorized, what was tested and how, what was found, how severe it is and on what basis, and what happens next.

## 📋 When To Use

- Writing the technical deliverable at the end of an authorized assessment.
- Checking that a draft report has scope, limitations, methodology and a remediation plan before review.
- Producing a report that `tools/validate_report_templates.py` can check for structure.

## 🧭 How To Fill This Template

1. Copy everything from **Document Control** down to **Appendices** into a new private file. Keep client reports out of public repositories.
2. Replace every double-brace placeholder. Write `Not applicable` instead of deleting a row, so reviewers can see the field was considered.
3. Delete the `<!-- -->` guidance comments once each section is complete.
4. Compare with the [filled example](./examples/security-assessment-report-example.md), then run `python3 -B tools/validate_report_templates.py` if you keep your copy in this layout.

**Canonical reference:** [Network audit playbook 7.1 vulnerability classification](../PlayBooks/NetworkAuditPlayBook.md#71-vulnerability-classification) defines the severity bands and [the findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md#end-to-end-case-process) the case states. This template is a summary and does not redefine either.

---

## 📄 Document Control

<!-- WSTG 4.2 section 1.1 asks for version control. Add a row for every issued revision; never overwrite an issued version. -->

| Field | Value |
| --- | --- |
| Report title (`report_title`) | {{report_title}} |
| Engagement ID (`engagement_id`) | {{engagement_id}} |
| Client (`client_name`) | {{client_name}} |
| Report version (`report_version`) | {{report_version}} |
| Report date (`report_date`) | {{report_date}} |
| Classification (`classification`) | {{classification}} |
| Distribution list (`distribution`) | {{distribution}} |

| Version | Description | Date | Author |
| --- | --- | --- | --- |
| {{version}} | {{change_description}} | {{change_date}} | {{change_author}} |

## 👥 Team & Contacts

<!-- WSTG 4.2 section 1.3: list the testers and the client contacts, including the emergency contact named in the rules of engagement. -->

| Role | Name | Contact |
| --- | --- | --- |
| {{team_role}} | {{team_name}} | {{team_contact}} |

## 🎯 Scope & Rules Of Engagement

<!-- Copy scope from the signed authorization; do not paraphrase it. NIST SP 800-115 Appendix B item 6 lets the rules of engagement fix the report content and delivery schedule. -->

| Field | Value |
| --- | --- |
| Authorization reference (`authorization_reference`) | {{authorization_reference}} |
| Rules of engagement reference (`roe_reference`) | {{roe_reference}} |
| In scope (`in_scope`) | {{in_scope}} |
| Out of scope (`out_of_scope`) | {{out_of_scope}} |
| Testing started (UTC) (`test_start_utc`) | {{test_start_utc}} |
| Testing ended (UTC) (`test_end_utc`) | {{test_end_utc}} |
| Permitted methods (`permitted_methods`) | {{permitted_methods}} |
| Stop conditions (`stop_conditions`) | {{stop_conditions}} |

## ⚠️ Limitations & Disclaimer

<!-- WSTG 4.2 sections 1.5 and 1.7. Name what could not be tested and why: time, access, fragile systems, excluded hosts. An untested area is not a clean result. -->

| Field | Value |
| --- | --- |
| Limitations (`limitations`) | {{limitations}} |
| Disclaimer (`disclaimer`) | {{disclaimer}} |

## 🗓️ Timeline

<!-- WSTG 4.2 section 1.6. One row per test phase or notable event, such as a paused test or an emergency notification. -->

| Date | Activity |
| --- | --- |
| {{activity_date}} | {{activity}} |

## 🧾 Executive Summary

<!-- Two or three sentences here; the full summary for leadership uses executive-summary.md. NIST SP 800-115 section 8.2 notes that one report may need several formats for different audiences. -->

| Field | Value |
| --- | --- |
| Executive summary document (`executive_summary_reference`) | {{executive_summary_reference}} |
| Overall posture (`overall_posture`) | {{overall_posture}} |

## 🧪 Methodology

<!-- Name standards with versions, tools with exact versions, and how severity was assigned. Severity follows the playbook's CVSS bands; CVSS measures severity, not risk (FIRST CVSS v3.1 User Guide section 2.1). -->

| Field | Value |
| --- | --- |
| Standards and versions (`methodology_standards`) | {{methodology_standards}} |
| Tools and versions (`tools_and_versions`) | {{tools_and_versions}} |
| Severity and prioritization method (`severity_method`) | {{severity_method}} |

## 📊 Findings Summary

<!-- WSTG 4.2 section 3.1 columns: Ref. ID, Title, Risk Level. Risk Level is one of Critical, High, Medium, Low or Informational, from the playbook bands. -->

| Ref. ID | Title | Risk Level |
| --- | --- | --- |
| {{finding_id}} | {{finding_title}} | {{risk_level}} |

## 🔍 Findings Details

<!-- One vulnerability-finding.md record per finding, linked or appended here. Combine scanner alerts that share a root cause into one finding (lifecycle step 5). -->

| Field | Value |
| --- | --- |
| Finding records (`finding_records`) | {{finding_records}} |

## 🛠️ Remediation Plan

<!-- SP 800-115 section 8.2: internal reports include a POA&M. Its footnote, citing SP 800-37, lists tasks, resources, milestones and scheduled completion dates. Keep the POA&M in remediation-tracker.md. -->

| Field | Value |
| --- | --- |
| POA&M / remediation tracker (`poam_reference`) | {{poam_reference}} |
| Retest plan (`retest_plan`) | {{retest_plan}} |

## 📎 Appendices

<!-- Evidence manifest with hashes, tool output excerpts, and the scope letter. Store raw evidence privately and reference it by ID; see the playbook's evidence manifest columns. -->

| Field | Value |
| --- | --- |
| Evidence manifest (`evidence_manifest_reference`) | {{evidence_manifest_reference}} |

---

## 📚 Sources

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) (September 2008): sections 8.1 to 8.3 and Appendix B.
- [OWASP WSTG v4.2 Reporting](https://wstg.owasp.org/v4.2/5-Reporting/): report structure and table columns.
- [PTES Reporting](https://pentest-standard.readthedocs.io/en/latest/reporting.html): read-the-docs mirror with no version or date. The canonical site refused connections when this template was reviewed.
- [FIRST CVSS v3.1 User Guide](https://www.first.org/cvss/v3.1/user-guide), section 2.1 "CVSS Measures Severity, not Risk".

## See also

- [Vulnerability finding template](./vulnerability-finding.md)
- [Network audit playbook 7.3 report structure](../PlayBooks/NetworkAuditPlayBook.md#73-report-structure)
- [Network audit playbook 6.4 evidence organization](../PlayBooks/NetworkAuditPlayBook.md#64-evidence-organization)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/security-assessment-report-example.md](./examples/security-assessment-report-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
