# 🧪 Detection Validation Report Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Lab verification matrix](../Documentation/LAB-VERIFICATION-MATRIX.md#repeatable-test-sequence) · [Detection testing and fixtures](../IncidentResponse/DetectionEngineering/testing-and-fixtures.md).

## 🎯 Purpose

Reports one detection validation run: which rules were tested, with which fixtures, on which engine versions, and what was observed.

## ⚙️ Function

Turns the [copyable per-test record](../Documentation/LAB-VERIFICATION-MATRIX.md#copyable-per-test-record-fill-privately-for-client-systems) from the lab verification matrix into a report. It has a case table (positive, negative, malformed and duplicate cases, as the repository's detection lab uses) and a score for each of the matrix's six dimensions.

## 🏆 Goal

Each dimension is marked `observed`, `failed` or `not-tested`, as the matrix requires, "instead of manufacturing a composite detection percentage". Fixture results are not reported as production coverage.

## 📋 When To Use

- Reporting a purple-team or lab validation of detection rules.
- Recording a CI run of a detection lab in a form an analyst can read.
- Checking that a rule change was tested with both positive and negative cases.

## 🧭 Scoring Rules

- Score each of the six dimensions separately: sensor visibility, telemetry completeness, rule trigger, correlation/context, latency, and false-positive behavior.
- Replaying a fixture through an engine does not test the sensor. Mark sensor visibility `not-tested` unless a live sensor saw the traffic.
- A positive alert with no negative case is not enough to rate a rule effective (matrix step 4).
- Case results use the detection lab's evidence states: `pass`, `fail`, `error` and `not-run`.

---

## 🗂️ Test Record

<!-- guide_commit is the exact 40-character commit under test. evidence_origin is ci-observed for a CI run, or operator-observed for a run a named operator watched. -->

| Field | Value |
| --- | --- |
| Test ID (`test_id`) | {{test_id}} |
| Authorization and scope (`authorization_scope`) | {{authorization_scope}} |
| Guide commit (`guide_commit`) | {{guide_commit}} |
| Operator (`operator`) | {{operator}} |
| Test date (`test_date`) | {{test_date}} |
| Evidence reference (`evidence_reference`) | {{evidence_reference}} |
| Evidence origin (`evidence_origin`) | {{evidence_origin}} |

## 🧱 Baseline

<!-- Matrix step 2: platform, engine release, rule IDs and revisions, and fixture checksums. Use RFC 5737 addresses and example.test names in anything published. -->

| Field | Value |
| --- | --- |
| Platform (`platform`) | {{platform}} |
| Engine versions (`engine_versions`) | {{engine_versions}} |
| Rule identifiers and revisions (`rule_identifiers`) | {{rule_identifiers}} |
| Fixture set and checksums (`fixture_set`) | {{fixture_set}} |

## 🧪 Test Cases

<!-- One row per case. Kind is positive, negative, malformed or duplicate. Expected comes from the rule, not from a guess; Observed is what the engine actually returned. -->

| Case ID | Engine | Kind | Expected | Observed | Result |
| --- | --- | --- | --- | --- | --- |
| {{case_id}} | {{case_engine}} | {{case_kind}} | {{case_expected}} | {{case_observed}} | {{case_result}} |

## 📐 Dimension Scores

<!-- List all six dimensions once each. Result is observed, failed or not-tested. Basis names the cases or the reason the dimension was not tested. -->

| Dimension | Result | Basis |
| --- | --- | --- |
| {{dimension}} | {{dimension_result}} | {{dimension_basis}} |

## ⚠️ Gaps & Limitations

<!-- Copy the evidence's scope statement word for word, then list telemetry gaps, vendor or API limits, and anything that failed. -->

| Field | Value |
| --- | --- |
| Scope statement (`scope_statement`) | {{scope_statement}} |
| Gaps (`gaps`) | {{gaps}} |

## ✅ Cleanup & Sign-Off

<!-- Matrix step 6: final state, removed test artifacts, rolled-back rule changes, and a person's approval or a blocked status. -->

| Field | Value |
| --- | --- |
| Cleanup (`cleanup`) | {{cleanup}} |
| Approval (`approval`) | {{approval}} |
| Next action (`next_action`) | {{next_action}} |

---

## 📚 Sources

- [Lab verification matrix](../Documentation/LAB-VERIFICATION-MATRIX.md): test sequence, scoring dimensions and per-test record.
- [Wazuh and Suricata detection lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md): case kinds and evidence format.

## See also

- [Purple team detection validation](../PlayBooks/purple-team-detection-validation.md)
- [Rule lifecycle](../IncidentResponse/DetectionEngineering/rule-lifecycle.md)
- [Tuning and false positives](../IncidentResponse/DetectionEngineering/tuning-and-false-positives.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/detection-validation-report-example.md](./examples/detection-validation-report-example.md) - filled example from the detection lab's CI evidence
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
