# 📈 Executive Summary Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Security assessment report template](./security-assessment-report.md) · [Network audit playbook 7.3 report structure](../PlayBooks/NetworkAuditPlayBook.md#73-report-structure).

## 🎯 Purpose

A short summary of an assessment for leadership and other non-technical readers, written after the technical report and drawn from it.

## ⚙️ Function

Follows the executive summary sections of the Penetration Testing Execution Standard (PTES): background, overall posture, risk ranking or profile, general findings, recommendation summary and strategic roadmap. Every number in it must trace back to the findings summary of the technical report.

## 🏆 Goal

A decision-maker can see how exposed the organization is, which few issues matter most and why, and what decision or funding is being asked for.

## 📋 When To Use

- Delivering the leadership section of an assessment report.
- Briefing an executive on retest progress.
- Replacing a summary that only lists finding counts.

## 🧭 Writing Rules

- NIST SP 800-86 section 3.4 notes that senior management "might simply want a high-level overview". Keep technical detail in the main report.
- NIST SP 800-115 section 8.2 notes that one report may have several audiences and so may need several formats.
- Count findings after deduplication (lifecycle step 5), and make each row of the risk profile add up: Count = Open + Closed.
- Do not promise fix dates in this summary. SSVC gives relative urgency without day counts, and SP 800-115 sets no remediation deadline either. Dates agreed with each owner live in the [remediation tracker](./remediation-tracker.md).

---

## 🗂️ Engagement Context

<!-- PTES Background: why the assessment was done, who asked for it, and what it covered, in plain language. -->

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | {{engagement_id}} |
| Client (`client_name`) | {{client_name}} |
| Report date (`report_date`) | {{report_date}} |
| Audience (`audience`) | {{audience}} |
| Scope summary (`scope_summary`) | {{scope_summary}} |
| Background (`background`) | {{background}} |

## 📈 Overall Posture

<!-- PTES Overall Posture: one or two sentences, and the evidence they rest on. -->

| Field | Value |
| --- | --- |
| Overall posture (`overall_posture`) | {{overall_posture}} |
| Basis (`posture_basis`) | {{posture_basis}} |

## 📊 Risk Profile

<!-- PTES Risk Ranking/Profile. One row per Risk Level that has findings, using the playbook bands. -->

| Risk Level | Count | Open | Closed |
| --- | --- | --- | --- |
| {{profile_level}} | {{profile_count}} | {{profile_open}} | {{profile_closed}} |

| Field | Value |
| --- | --- |
| How findings were counted (`risk_counts_basis`) | {{risk_counts_basis}} |

## 🔑 Key Findings

<!-- PTES General Findings. The few findings that matter most, in business terms. Ref. ID matches the technical report. -->

| Ref. ID | Business Impact | Status |
| --- | --- | --- |
| {{key_finding_id}} | {{business_impact}} | {{key_finding_status}} |

## 🧭 Recommendation Summary

<!-- PTES Recommendation Summary: themes and root causes rather than a list of patches. -->

| Field | Value |
| --- | --- |
| Recommendation summary (`recommendation_summary`) | {{recommendation_summary}} |

## 🗺️ Strategic Roadmap

<!-- PTES Strategic Roadmap. State the decision you need from this audience. -->

| Field | Value |
| --- | --- |
| Near term (`roadmap_near_term`) | {{roadmap_near_term}} |
| Longer term (`roadmap_long_term`) | {{roadmap_long_term}} |
| Decision requested (`decision_requested`) | {{decision_requested}} |

---

## 📚 Sources

- [PTES Reporting](https://pentest-standard.readthedocs.io/en/latest/reporting.html): read-the-docs mirror with no version or date. The canonical site refused connections when this template was reviewed.
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), section 3.4, and [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final), section 8.2.
- [CISA SSVC](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

## See also

- [Executive summary template in the master guide](../ultimate_cybersecurity_master_guide.md#report-writing)
- [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/executive-summary-example.md](./examples/executive-summary-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
