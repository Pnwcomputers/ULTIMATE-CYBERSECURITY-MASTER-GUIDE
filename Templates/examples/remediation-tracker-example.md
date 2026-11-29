# 🛠️ Example: Remediation Tracker

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [remediation tracker template](../remediation-tracker.md) for the findings in the [assessment report example](./security-assessment-report-example.md). The owners, dates and change windows are invented; the retest results match the [retest example](./retest-and-closure-report-example.md). The same rows are in [remediation-tracker-example.csv](./remediation-tracker-example.csv).

## 🗂️ Tracker Record

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | PNWC-EX-2026-001 |
| Tracker owner (`tracker_owner`) | Security Lead D (synthetic), security-lead@example.test |
| Last updated (`last_updated_date`) | 2026-11-29 |
| CSV companion (`csv_companion`) | `Templates/examples/remediation-tracker-example.csv` |

## 📋 Remediation Items

| Finding ID | Asset | Task | Owner | Resources | Milestone | Scheduled Completion | POA&M Status | Retest Result | SSVC Decision | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F-001 | fixtures/python-vulnerable/requirements.txt | Pin PyYAML 5.4 or later and keep the grype gate | Developer B | One developer hour; normal change window | Patched pin merged | 2026-12-04 | accomplished | fixed | Not assessed | Retest used lab case vuln-negative-pyyaml-5.4.1 |
| F-002 | fixtures/workflows/bad-workflow.yml | Pass the pull request title through an environment variable; pin actions by commit; reduce permissions | Developer B | Two developer hours; pipeline owner review | Hardened workflow merged | 2026-12-11 | accomplished | fixed | Not assessed | Retest used the hardened sample good-workflow.yml |

## 🧾 Change Log

| Date | Change | By |
| --- | --- | --- |
| 2026-11-29 | Tracker opened with F-001 and F-002 as pending | Security Lead D |
| 2026-11-29 | F-001 and F-002 set to accomplished and retest results recorded as fixed | Assessor A |

## Related Files

- [../remediation-tracker.md](../remediation-tracker.md) - the template this example fills
- [remediation-tracker-example.csv](./remediation-tracker-example.csv) - the same rows as CSV
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
