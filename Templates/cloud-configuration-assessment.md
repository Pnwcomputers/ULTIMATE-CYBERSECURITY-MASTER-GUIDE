# ☁️ Cloud Configuration Assessment Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Microsoft 365 assessment with CISA ScubaGear](../Cloud/m365-scuba-assessment.md) · [Cloud index](../Cloud/README.md).

> [!CAUTION]
> **Authorized use only.** Run configuration collection only with written permission from an authorized tenant administrator. ScubaGear output describes tenant architecture, policies and users: store it privately. See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

Reports a configuration compliance assessment of a cloud tenant against a published baseline, with a reviewer's triage kept apart from the tool's own results.

## ⚙️ Function

Uses the per-control fields of CISA ScubaGear v2.0.0 output (Control ID, Requirement, Result, Criticality, Details) and the extra columns its `ActionPlan.csv` adds for each control whose Result is `Fail`, that is, each failed `Shall` control (Non-Compliance Reason, Remediation Completion Date, Justification). Reviewer dispositions follow the four triage outcomes in the repository's [SCuBA guide](../Cloud/m365-scuba-assessment.md#client-report-fields).

## 🏆 Goal

Every result that is not `Pass` is triaged, and tool errors, omissions and manual checks stay visible rather than being counted as passes.

## 📋 When To Use

- Writing up a ScubaGear assessment of Microsoft 365.
- Recording any baseline assessment that produces per-control pass and fail results. Rename the result values to match the tool you used.
- Preparing the action plan for failed requirements.

## 🧭 Result & Triage Values

- **ScubaGear Result** values in v2.0.0 output: `Pass`, `Fail`, `Warning`, `N/A` (usually a manual check), `Omitted`, `Incorrect Result`, `Error - Test results missing` and `Error`. In ScubaGear's report code, a failed `Should` control shows as `Warning`, and a control whose criticality ends in `3rd Party` or `Not-Implemented` shows as `N/A`.
- **Criticality** values documented in the v2.0.0 output schema: `Shall`, `Should`, `Shall/3rd Party`, `Should/3rd Party`, `Shall/Not-implemented` and `Should/Not-implemented`. The v2.0.0 Rego policies and sample `ScubaResults.csv` spell the last two `Shall/Not-Implemented` and `Should/Not-Implemented`; copy whichever spelling your output contains.
- **Reviewer disposition** for each non-pass result: `verified noncompliance`, `approved exception`, `not applicable` or `inconclusive`. These are reviewer decisions, not ScubaGear output.
- ScubaGear writes each run to a new time-stamped folder. Keep the whole folder, because a summary CSV alone does not hold all the exported evidence.

---

## 🗂️ Pre-Assessment Record

<!-- From the SCuBA guide's pre-assessment record: tenant, approved scope, baseline version, account privileges and where the output will be stored. -->

| Field | Value |
| --- | --- |
| Tenant reference (`tenant_reference`) | {{tenant_reference}} |
| Organization (`organization`) | {{organization}} |
| Authorization reference (`authorization_reference`) | {{authorization_reference}} |
| Assessment started (UTC) (`assessment_start_utc`) | {{assessment_start_utc}} |
| Assessment ended (UTC) (`assessment_end_utc`) | {{assessment_end_utc}} |
| Baseline version (`baseline_version`) | {{baseline_version}} |
| Products assessed (`products_assessed`) | {{products_assessed}} |
| Account privileges (`account_privileges`) | {{account_privileges}} |
| Output storage (`output_location`) | {{output_location}} |

## 🧰 Tool & Output Record

<!-- Record the exact release and the output files kept: BaselineReports.html, ScubaResults_{UUID}.json, ScubaResults.csv, ActionPlan.csv and IndividualReports/. -->

| Field | Value |
| --- | --- |
| Tool release (`tool_release`) | {{tool_release}} |
| Run time (UTC) (`run_utc`) | {{run_utc}} |
| Output folder (`output_folder`) | {{output_folder}} |
| Result files kept (`results_files`) | {{results_files}} |
| Exceptions or configuration file (`exceptions_file`) | {{exceptions_file}} |

## 📋 Control Results

<!-- Copy the tool's values unchanged. Scrub tenant-identifying details from Details before sharing. -->

| Control ID | Requirement | Result | Criticality | Details |
| --- | --- | --- | --- | --- |
| {{control_id}} | {{requirement}} | {{scuba_result}} | {{criticality}} | {{details}} |

## 🧮 Reviewer Triage

<!-- One row for every result that is not Pass, including Warning, N/A, Omitted and Error. -->

| Control ID | Disposition | Reviewer Note | Evidence Ref |
| --- | --- | --- | --- |
| {{triage_control_id}} | {{disposition}} | {{reviewer_note}} | {{triage_evidence_ref}} |

## 🛠️ Action Plan

<!-- The first four columns are taken from ScubaGear's ActionPlan.csv, which also repeats every ScubaResults.csv column; Owner is added here. Remediation Completion Date is agreed with the owner, or Not scheduled. -->

| Control ID | Non-Compliance Reason | Remediation Completion Date | Justification | Owner |
| --- | --- | --- | --- | --- |
| {{plan_control_id}} | {{noncompliance_reason}} | {{remediation_completion_date}} | {{justification}} | {{plan_owner}} |

---

## 📚 Sources

- [ScubaGear reports documentation](https://github.com/cisagov/ScubaGear/blob/main/docs/execution/reports.md) and the [v2.0.0 tool output schema](https://github.com/cisagov/ScubaGear/blob/v2.0.0/docs/misc/tooloutputschema.md).
- [ScubaGear v2.0.0 source](https://github.com/cisagov/ScubaGear/tree/v2.0.0): `CreateReport.psm1` result mapping and `Orchestrator.psm1` action plan columns.

## See also

- [Remediation tracker](./remediation-tracker.md)
- [Conditional Access and workload identities](../Cloud/Identity/conditional-access-and-workload-identities.md)
- [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/cloud-configuration-assessment-example.md](./examples/cloud-configuration-assessment-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
