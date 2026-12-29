# ⚠️ Authorized Defensive Practice & Response Exercises

_Reviewed: 2026-12-15. Original exercises; tabletop and test specifications, not executed or verified hardware labs._

**⚡ Jump to:** [Evidence & Acceptance Worksheet](#-evidence--acceptance-worksheet)

**Runnable supplement:** [Reproducible offline defensive labs](./reproducible-labs.md) includes twelve executed synthetic Python tests and a version/hash evidence record. The six tabletop exercises below remain unexecuted.

## 🎯 Purpose

Turn the themes of the series into authorized defensive exercises with outcomes you can measure.

These exercises translate the series' themes into measurable defensive outcomes. Use fictional identities, inert files, sanitized logs or isolated systems you administer. No public scanning, credential collection, badge cloning, malware deployment or connection to third-party systems is required.

<a id="lab-boundary-and-stop-conditions"></a>
## ⚠️ Lab Boundary & Stop Conditions

Use an offline workstation or isolated VM network without bridged adapters or public egress. Before any networked test verify the route table, interface mode and approved local targets. Snapshot test systems and retain only synthetic data. Stop if an unapproved route, real personal record, unexpected outbound connection or production dependency appears. Restore the baseline and document the failure.

<a id="exercise-1--exposure-and-configuration-review"></a>
## 🏋️ Exercise 1 — Exposure & Configuration Review

Provide a fictional inventory: a gateway, staff workstation, server, guest AP and management device. Compare the documented intended services to a synthetic service inventory and firewall export. Identify undocumented service exposure, obsolete entries and missing owner information. Output a corrected inventory, proposed remediation, and expected positive/negative test cases. Do not infer an exploit from an open port.

<a id="exercise-2--network-boundaries"></a>
## ⚠️ Exercise 2 — Network Boundaries

Use the existing [network practice labs](../../Documentation/Network-CLI/labs/README.md) with authorized local addresses. Document staff-to-application access, guest-to-internal deny, and management-only administrative access. Observe the approved lab connectivity tests, compare firewall counters and record actual versus expected behavior. If supported, simulate a local path failure and verify security policy remains intact. Never connect redundant links without the documented loop-prevention or routing configuration.

<a id="exercise-3--identity-and-human-trust"></a>
## 🏋️ Exercise 3 — Identity & Human Trust

Use fictional helpdesk tickets: an ordinary password reset, a request to change a payment destination, and an expired vendor access request. Define independent verification, approval and escalation for each. Record authorized versus denied actions and how to preserve privacy. No deceptive calls or real-user impersonation are part of this exercise.

<a id="exercise-4--software-and-rootkit-concepts"></a>
## 🏋️ Exercise 4 — Software & Rootkit Concepts

Use a benign locally authored text fixture or executable from an approved training repository. Record its hash, provenance, file format and expected behavior. Compare a modified synthetic fixture to its baseline; label differences without claiming malware. Review [reverse engineering](../../ReverseEngineering/README.md) and [endpoint visibility](../../IncidentResponse/Endpoint-Visibility/README.md). Do not download or execute an unknown sample merely because it is named in historical fiction.

<a id="exercise-5--packet-and-log-correlation"></a>
## 🏋️ Exercise 5 — Packet & Log Correlation

The following records are fictional and deliberately incomplete:

| UTC | Source | Event |
|---|---|---|
| 2026-01-01 12:00:00 | Gateway | Guest to internal service denied |
| 2026-01-01 12:00:03 | Identity service | Test account login rejected |
| 2026-01-01 12:01:00 | Endpoint | Approved maintenance process started |
| 2026-01-01 12:03:00 | Collector | Endpoint heartbeat missing |
| 2026-01-01 12:04:00 | Gateway | Approved staff application allowed |

Build a timeline and list at least two explanations for the missing heartbeat (for example a collector outage or endpoint network problem). Determine what additional evidence would distinguish them. Do not conflate events merely because timestamps are close. Expected output: event timeline, hypotheses, evidence gaps, control owner and next safe check. See [detection engineering](../../IncidentResponse/DetectionEngineering/README.md).

<a id="exercise-6--incident-response-and-recovery-tabletop"></a>
## 🏋️ Exercise 6 — Incident Response & Recovery Tabletop

A fictional office reports unexpected service exposure and a suspicious login. Establish severity, preserve approved records, notify responsible owners, consider scoped isolation and session revocation, and verify service restoration. Use [NIST incident response recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final) and [security playbooks](../../PlayBooks/README.md). Record decision rationale and avoid premature attribution. Contrast the tabletop with the evidence-based [Wily Hacker case study](../stalking-the-wily-hacker.md).

<a id="evidence-and-acceptance-worksheet"></a>
## 🧾 Evidence & Acceptance Worksheet

| Field | Required record |
|---|---|
| Scope and approval | Lab owner, approved systems, allowed traffic |
| Baseline | Version, topology, config/fixture hash where applicable |
| Expected behavior | Allowed and denied actions and evidence source |
| Observed behavior | Actual result, UTC timestamp, evidence locator |
| Status | NOT_RUN, PASS, FAIL or BLOCKED |
| Limitations | Missing telemetry, unsupported hardware, alternate explanations |
| Recovery | Snapshot/restore result and teardown verification |

Every exercise is NOT_RUN at publication. These are educational tasks rather than claims of demonstrated exploitability. Record actual results before marking any exercise passed.

## 📎 See Also

- [Reproducible Offline Defensive Labs](reproducible-labs.md)
- [Stalking The Wily Hacker — The Cuckoo's Egg (1986–1987)](../stalking-the-wily-hacker.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
