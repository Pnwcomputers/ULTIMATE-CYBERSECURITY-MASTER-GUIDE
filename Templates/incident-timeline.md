# 🕰️ Incident Timeline Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Incident Response playbook (enhanced)](../PlayBooks/BlueTeam_IncResp_Enhanced.md) · [Alert-to-case correlation](../IncidentResponse/DetectionEngineering/alert-to-case-correlation.md#-minimum-case-record).

## 🎯 Purpose

A timeline and action log for one incident or exercise, kept while the response is under way and finished as the after-action record.

## ⚙️ Function

Records the documentation items from NIST SP 800-61 Rev. 3: the sequence of events, the assets involved and the root cause (RS.AN-03); a record of actions taken whose integrity and provenance are preserved (RS.AN-06); the estimated and validated magnitude (RS.AN-08); triage, categorization and prioritization (RS.MA-02, RS.MA-03); and an after-action report covering the incident, the response and recovery actions, and lessons learned (RC.RP-06).

## 🏆 Goal

Each event and action has a UTC time, a source and a confidence label, so a reviewer can tell what was observed from what was inferred or reported.

## 📋 When To Use

- Opening an incident record as soon as an incident is declared.
- Running a tabletop or lab exercise that should leave the same record as a real incident.
- Preparing the after-action review.

## 🧭 Recording Rules

- Write times in UTC with a trailing `Z`. Record each source's own time zone and any clock skew in **Time Basis** before converting.
- **Confidence** is `observed` (seen in a log, capture or system), `inferred` (concluded from other events) or `reported` (told by a person or third party). These labels are this repository's convention, not an SP 800-61 term.
- Record actions as they happen. Paper logbooks, audio or video, and session logging can all serve, as long as access is limited and the records are protected (RS.AN-06).
- Evidence collected for the timeline goes in the [evidence and chain-of-custody record](./evidence-and-chain-of-custody.md).

---

## 🗂️ Incident Record

<!-- Category and priority come from your incident response plan (RS.MA-02 and RS.MA-03). record_location is where the authoritative copy of this record lives. -->

| Field | Value |
| --- | --- |
| Incident ID (`incident_id`) | {{incident_id}} |
| Title (`incident_title`) | {{incident_title}} |
| Status (`incident_status`) | {{incident_status}} |
| Declared (UTC) (`declared_utc`) | {{declared_utc}} |
| Incident lead (`incident_lead`) | {{incident_lead}} |
| Record location (`record_location`) | {{record_location}} |
| Category (`triage_category`) | {{triage_category}} |
| Priority (`priority`) | {{priority}} |

## 🕒 Time Basis

<!-- Name every clock the timeline depends on, its time zone, and how skew was measured. A timeline built on unchecked clocks needs a stated limitation. -->

| Field | Value |
| --- | --- |
| Time zone basis (`time_zone_basis`) | {{time_zone_basis}} |
| Clock sources (`clock_sources`) | {{clock_sources}} |
| Clock skew notes (`clock_skew_notes`) | {{clock_skew_notes}} |

## 🧭 Event Timeline

<!-- One row per event, in time order. Confidence is observed, inferred or reported. Evidence Ref points to an evidence ID or a log query; never paste raw sensitive data. -->

| Time (UTC) | Source | Event | Asset | Confidence | Evidence Ref |
| --- | --- | --- | --- | --- | --- |
| {{event_utc}} | {{event_source}} | {{event_description}} | {{event_asset}} | {{event_confidence}} | {{event_evidence_ref}} |

## 🖥️ Assets Involved

<!-- RS.AN-03 asks which assets were involved. Owner and criticality come from the asset inventory, not from memory. -->

| Asset | Role | Owner | Impact |
| --- | --- | --- | --- |
| {{asset_name}} | {{asset_role}} | {{asset_owner}} | {{asset_impact}} |

## 🔎 Root Cause & Magnitude

<!-- RS.AN-03 and RS.AN-08. Say how the magnitude was validated, or that it was not. NIST SP 800-86 section 3.4 asks the report to consider alternative explanations. -->

| Field | Value |
| --- | --- |
| Root cause (`root_cause`) | {{root_cause}} |
| Magnitude estimate (`magnitude_estimate`) | {{magnitude_estimate}} |
| Magnitude validation (`magnitude_validation`) | {{magnitude_validation}} |

## 🧾 Response Actions Log

<!-- RS.AN-06: every action performed during the investigation, who did it, and where the record of it is kept. -->

| Time (UTC) | Actor | Action | Record |
| --- | --- | --- | --- |
| {{action_utc}} | {{action_actor}} | {{action_taken}} | {{action_record}} |

## 📘 After-Action Summary

<!-- RC.RP-06: document the incident, the response and recovery actions, and lessons learned. Each improvement action needs an owner. -->

| Field | Value |
| --- | --- |
| Lessons learned (`lessons_learned`) | {{lessons_learned}} |
| Improvement actions (`improvement_actions`) | {{improvement_actions}} |
| After-action owner (`after_action_owner`) | {{after_action_owner}} |

---

## 📚 Sources

- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): RS.AN-03, RS.AN-06, RS.AN-07, RS.AN-08, RS.MA-02, RS.MA-03 and RC.RP-06.
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) (August 2006), section 3.4 reporting factors.

## See also

- [Evidence and chain-of-custody record](./evidence-and-chain-of-custody.md)
- [Unauthorized access playbook](../PlayBooks/unauth_access.md)
- [Wireshark case report template](../Documentation/wireshark-defensive-investigations.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/incident-timeline-example.md](./examples/incident-timeline-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
