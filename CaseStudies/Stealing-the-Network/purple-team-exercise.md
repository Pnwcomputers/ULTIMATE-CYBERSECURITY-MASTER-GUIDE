# 👥 Purple Team: From Assessment To Recovery

_Reviewed: 2026-12-16. Original benign canary exercise plan and scorecard; live purple-team execution NOT_RUN._

**Additional evidence:** [Expanded protocol, detection and forensic labs](./expanded-evidence-labs.md) provides additional inputs for the same scorecard.

[Packet and detection lab](./packet-detection-lab.md) · [Canonical purple-team validation playbook](../../PlayBooks/purple-team-detection-validation.md)

<a id="goal--roles"></a>
## 🎯 Purpose

Run a purple-team exercise that takes a harmless marker from assessment through detection to recovery.

## 👥 Roles

Validate whether a known, harmless marker traverses an approved evidence pipeline, whether each control has the right visibility and whether the team can document a remediation and restore normal operations. Use a disposable offline workstation/VM; no real intrusion, attack payload, credential handling or live network replay is required.

| Role | Responsibility |
|---|---|
| Assessment lead | Define expected observations, test scope, control and negative controls |
| Detection engineer | Version rules, map fields, run native engines and retain evidence |
| Analyst | Triage alert, verify source, identify uncertainty and record case decision |
| Service owner | Approve mitigation, restoration and acceptance |
| Observer | Record times, deviations and independent checks |

A single person can perform all roles in a lab, but mark that independence is limited. Keep assessment and operational response decisions distinct.

<a id="exercise-1--network-visibility--siem-correlation"></a>
## 🏋️ Exercise 1 — Network Visibility & SIEM Correlation

**Hypothesis:** the exact DNS marker in the positive capture is visible to the packet analyzer and native network detection engine; a near-miss must not produce the lab alert.

- Assessment: generate the fixed PCAP pair and verify SHA-256 and expected packet fields.
- Detection: compare Wireshark/TShark and Zeek query records; replay both PCAPs offline in Suricata. Feed the real positive EVE alert into the disposable Wazuh manager's logtest; submit the documented other-SID negative control.
- Triage: associate results by fixture name, address tuple and transaction context. Do not equate a DNS answer with successful communication or a canary with malicious behavior.
- Mitigation: in a paper change plan, specify an approved DNS policy exception or rule correction if evidence is missing or noisy. Never block a production DNS service based on this marker.
- Recovery: remove the proposed test policy from the exercise plan, rerun both fixtures and confirm the intended lab rule remains narrow. Verify container teardown and preservation of the baseline evidence.

<a id="exercise-2--endpoint-telemetry--file-integrity"></a>
## 🏋️ Exercise 2 — Endpoint Telemetry & File Integrity

**Hypothesis:** synthetic process and inert file markers are identified in separate channels with correct near-miss behavior.

- Assessment: inspect the JSON and text fixtures; record that no process was executed.
- Detection: run the Sigma check, convert to SQLite and evaluate both events; compile the YARA rule in YARA-X and scan both inert files.
- Triage: distinguish a matching process record from a matching file; do not infer process execution from text bytes.
- Mitigation: review field mapping, case behavior and rule specificity. Propose narrowly scoped tuning in a disposable branch if either positive or negative expectation fails.
- Recovery: restore the source baseline, rerun both inputs and record revised versus original outputs.

<a id="exercise-3--detection-gap--response-tabletop"></a>
## 🏋️ Exercise 3 — Detection Gap & Response Tabletop

**Hypothesis:** analysts identify missing telemetry without inventing successful detection.

- Assessment: deliberately omit one evidence channel from the analyst worksheet (do not disable a real sensor or delete original evidence).
- Detection: record that the omitted channel is unavailable, not negative; check expected versus supplied log schema and time coverage.
- Triage: document at least two plausible causes and an independent next check.
- Mitigation: propose an owner-approved correction, for example restoring a synthetic log input or clarifying a field mapping.
- Recovery: supply the original evidence again and repeat the worksheet; record the remaining gap and closure criteria.

<a id="exercise-scorecard--evidence-record"></a>
## 🧾 Exercise Scorecard & Evidence Record

| Checkpoint | Expected outcome | Observed / status |
|---|---|---|
| Scope and isolation | All inputs synthetic, no network transmission | NOT_RUN |
| Fixture integrity | Hashes match; corrupt input rejected | NOT_RUN for exercise |
| Positive visibility | Expected frame and query selected | NOT_RUN |
| Negative visibility | Exact query not selected | NOT_RUN |
| Native rules | Expected IDs or file/query match only | NOT_RUN |
| Correlation | Wazuh alert linked to actual Suricata EVE input | NOT_RUN |
| Analyst decision | Evidence and uncertainty documented | NOT_RUN |
| Mitigation | Owner-reviewed change plan with rollback | NOT_RUN |
| Recovery | Baseline and negative retest confirmed, lab cleaned up | NOT_RUN |

Do not count missing telemetry as a true negative. For a binary positive/negative pair, record TP, FP, FN and TN for each explicitly defined rule, not a combined score across incompatible tools. Recall = TP/(TP+FN) and precision = TP/(TP+FP) when denominators are nonzero; report undefined values as N/A. A two-case fixture is not a reliable production false-positive or detection-rate estimate.

For each checkpoint record operator, UTC timestamp, scope/approval, tool and rule versions, fixture SHA-256, expected and observed results, evidence reference, case decision, owner, rollback and residual risk. Only time an alert if the full time path is measured; offline replay duration is not production MTTD or MTTR.

<a id="close-the-loop"></a>
## 💻 Close The Loop

```mermaid
flowchart TD
    A[Approved hypothesis and scope] --> B[Generate benign positive and negative fixtures]
    B --> C[Observe packet and rule evidence]
    C --> D[Triage and record gaps]
    D --> E[Owner-approved mitigation plan]
    E --> F[Restore baseline and retest]
    F --> G[Evidence and residual risk]
    G --> A
```

This is an educational tabletop, not a claim of live sensor collection or analyst performance. Use the [assessment findings lifecycle](../../PlayBooks/assessment-findings-lifecycle.md), [detection tuning guide](../../IncidentResponse/DetectionEngineering/tuning-and-false-positives.md), and [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) for formal handoff and response.

## 📎 See Also

- [Expanded Protocol, Detection & Forensic Evidence Labs](expanded-evidence-labs.md)
- [Synthetic Packet Capture & Complementary Detection Lab](packet-detection-lab.md)
- [Purple Team Detection Validation: Atomic Red Team, Sigma & Wazuh](../../PlayBooks/purple-team-detection-validation.md)
- [Client Assessment Findings: DefectDojo & Retesting Workflow](../../PlayBooks/assessment-findings-lifecycle.md)
- [Tuning & False Positives](../../IncidentResponse/DetectionEngineering/tuning-and-false-positives.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
