# 🛠️ Remediation Tracker Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md#end-to-end-case-process) · [Vulnerability finding template](./vulnerability-finding.md).

## 🎯 Purpose

A plan of action and milestones (POA&M) for the findings of one engagement, kept up to date until every item is closed or formally accepted.

## ⚙️ Function

Records the four POA&M elements that NIST SP 800-115 cites from SP 800-37 (tasks, resources, milestones and scheduled completion dates), the SP 800-115 section 8.3 status of each item, its retest result and its SSVC decision. [`remediation-tracker.csv`](./remediation-tracker.csv) holds the same columns for spreadsheets and ticket imports.

## 🏆 Goal

Every item has one owner, an agreed date, a current status and a retest result, so the tracker can serve as what SP 800-115 section 8.2 calls a benchmark for tracking progress.

## 📋 When To Use

- After the report is delivered, to plan remediation with the client.
- At each status review, to update items as pending, partially accomplished or accomplished (SP 800-115 section 8.3).
- When importing findings into a ticketing or findings platform.

## 🧭 Tracker Rules

- **POA&M Status** is `pending`, `partially accomplished` or `accomplished`. **Retest Result** is `not retested`, or one of the lifecycle's retest states: `fixed`, `mitigated`, `accepted`, `still open` or `inconclusive`. An accomplished item is not closed until it has been retested.
- **SSVC Decision** is `Track`, `Track*`, `Attend`, `Act` or `Not assessed`. CISA describes Track as remediation "within standard update timelines", Attend as "sooner than standard update timelines" and Act as "as soon as possible". SSVC gives no day counts, so the scheduled date is agreed with the owner.
- SP 800-115 section 8.3: test the fix in a replica environment where possible, get the system owner's approval through change control, then put the fix in place and verify it.
- The CSV header is `finding_id,asset,task,owner,resources,milestone,scheduled_completion,poam_status,retest_result,ssvc_decision,notes`, one column for each column of the table below, in the same order. For later imports, build an idempotent key from engagement, asset and finding ID (lifecycle integration guardrails).

**Canonical reference:** [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md#integration-guardrails) owns the import and retest workflow. This section is a summary.

---

## 🗂️ Tracker Record

<!-- One tracker per engagement. csv_companion names the CSV file kept in step with this table. -->

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | {{engagement_id}} |
| Tracker owner (`tracker_owner`) | {{tracker_owner}} |
| Last updated (`last_updated_date`) | {{last_updated_date}} |
| CSV companion (`csv_companion`) | {{csv_companion}} |

## 📋 Remediation Items

<!-- One row per finding, or per task when a finding needs several. Resources names the people, budget or change window the task needs. -->

| Finding ID | Asset | Task | Owner | Resources | Milestone | Scheduled Completion | POA&M Status | Retest Result | SSVC Decision | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| {{item_finding_id}} | {{item_asset}} | {{item_task}} | {{item_owner}} | {{item_resources}} | {{item_milestone}} | {{item_scheduled_completion}} | {{item_poam_status}} | {{item_retest_result}} | {{item_ssvc_decision}} | {{item_notes}} |

## 🧾 Change Log

<!-- Record every status or date change: what changed, when, and who changed it. Never silently rewrite a past date. -->

| Date | Change | By |
| --- | --- | --- |
| {{log_date}} | {{log_change}} | {{log_by}} |

---

## 📚 Sources

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final), sections 8.2 and 8.3 and footnote 38.
- [CISA SSVC Guide](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf) (November 2022): decision outcomes.

## See also

- [Retest and closure report](./retest-and-closure-report.md)
- [Cloud configuration assessment action plan](./cloud-configuration-assessment.md)

## Related Files

- [README.md](./README.md) - Templates index
- [remediation-tracker.csv](./remediation-tracker.csv) - CSV companion
- [examples/remediation-tracker-example.md](./examples/remediation-tracker-example.md) - filled example, with [CSV](./examples/remediation-tracker-example.csv)
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
