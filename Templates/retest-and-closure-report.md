# 🔁 Retest & Closure Report Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md#end-to-end-case-process) · [Remediation tracker template](./remediation-tracker.md).

## 🎯 Purpose

Records a retest of reported findings and the decision that follows: which findings are closed, which stay open, and which risks the owner has formally accepted.

## ⚙️ Function

Puts before and after evidence side by side for each finding, records how closely the retest repeated the original test, and uses the lifecycle's retest states: fixed, mitigated, accepted, still open and inconclusive.

## 🏆 Goal

A finding is closed only on fresh evidence from a repeat of the original test. An accepted risk carries an approval reference and a review date.

## 📋 When To Use

- When remediation items in the tracker are marked accomplished.
- Before telling a client that a finding is resolved.
- At a scheduled review of accepted risks.

## 🧭 Retest Rules

- NIST SP 800-115 section 8.3: the test team "will be able to verify its implementation only if a mirror copy of the original test is performed". A documentation review alone carries risk. Record it as `documentation review only` and choose the outcome accordingly.
- **Method parity** is `full repeat of original test`, `partial repeat` or `documentation review only`.
- **Outcome** is `fixed`, `mitigated`, `accepted`, `still open` or `inconclusive`. If any outcome is `accepted`, record the risk acceptance reference. The validator rejects `Not applicable` there.
- **Closure decision** is `closed`, `partially closed` or `not closed`.
- Update the [remediation tracker](./remediation-tracker.md) so its Retest Result matches this report.

---

## 🗂️ Retest Record

<!-- Link the original report and the authorization that covers the retest. A retest outside the original window needs its own approval. -->

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | {{engagement_id}} |
| Original report (`original_report_reference`) | {{original_report_reference}} |
| Retest ID (`retest_id`) | {{retest_id}} |
| Retest started (UTC) (`retest_start_utc`) | {{retest_start_utc}} |
| Retest ended (UTC) (`retest_end_utc`) | {{retest_end_utc}} |
| Tester (`tester`) | {{tester}} |
| Authorization reference (`authorization_reference`) | {{authorization_reference}} |

## 🔁 Retest Method

<!-- Name the environment and tool versions, and say whether they match the original test. A changed tool version is a parity gap. -->

| Field | Value |
| --- | --- |
| Method parity (`method_parity`) | {{method_parity}} |
| Environment (`environment`) | {{environment}} |
| Tool versions (`tool_versions`) | {{tool_versions}} |
| Evidence reference (`evidence_reference`) | {{evidence_reference}} |

## 📋 Finding Outcomes

<!-- One row per finding retested. Before and After Evidence reference evidence IDs or test cases, not screenshots pasted here. -->

| Ref. ID | Original Risk Level | Retest Procedure | Before Evidence | After Evidence | Outcome |
| --- | --- | --- | --- | --- | --- |
| {{outcome_finding_id}} | {{original_risk_level}} | {{retest_procedure}} | {{before_evidence}} | {{after_evidence}} | {{outcome}} |

## 🔒 Closure Decision

<!-- The approver is the system owner or the person the engagement names, not the tester. next_review_date is required for accepted risks; otherwise write Not scheduled. -->

| Field | Value |
| --- | --- |
| Closure decision (`closure_decision`) | {{closure_decision}} |
| Residual risk (`residual_risk`) | {{residual_risk}} |
| Risk acceptance reference (`risk_acceptance_reference`) | {{risk_acceptance_reference}} |
| Next review date (`next_review_date`) | {{next_review_date}} |
| Approver (`approver`) | {{approver}} |

---

## 📚 Sources

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final), section 8.3.
- [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md): retest states and closure step.

## See also

- [Vulnerability finding template](./vulnerability-finding.md)
- [Security assessment report template](./security-assessment-report.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/retest-and-closure-report-example.md](./examples/retest-and-closure-report-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
