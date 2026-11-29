# 🕰️ Example: Canary Alert Tabletop Timeline

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [incident timeline template](../incident-timeline.md) for a tabletop exercise built on the detection lab's HTTP canary alert. Rows whose source is the lab come from [ci-run-46219831976.json](../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json) (cases `suricata-http-positive` and `chain-suricata-http-to-wazuh`). Rows whose source is the exercise script, and all people and response actions, are invented for the exercise. No real incident took place.

## 🗂️ Incident Record

| Field | Value |
| --- | --- |
| Incident ID (`incident_id`) | IR-EX-2026-001 |
| Title (`incident_title`) | Tabletop: canary URI request detected on lab web server |
| Status (`incident_status`) | Closed (exercise) |
| Declared (UTC) (`declared_utc`) | 2026-11-29T15:00:00Z |
| Incident lead (`incident_lead`) | Incident Lead F (synthetic), ir-lead@example.test |
| Record location (`record_location`) | Exercise case folder `IR-EX-2026-001` in the team's restricted case store (synthetic) |
| Category (`triage_category`) | Exercise: suspicious web request |
| Priority (`priority`) | Low (scripted canary; no sensitive asset) |

## 🕒 Time Basis

| Field | Value |
| --- | --- |
| Time zone basis (`time_zone_basis`) | All times converted to UTC. Suricata wrote the alert timestamp as `2025-11-24T16:00:00.060000+0000` |
| Clock sources (`clock_sources`) | Packet timestamps inside the lab capture (fixed when the fixture was generated); exercise facilitator's clock for exercise steps |
| Clock skew notes (`clock_skew_notes`) | Capture times are fixture values, not wall-clock time. Wazuh logtest output carries no processing time, so the Wazuh row uses the EVE event time |

## 🧭 Event Timeline

| Time (UTC) | Source | Event | Asset | Confidence | Evidence Ref |
| --- | --- | --- | --- | --- | --- |
| 2025-11-24T16:00:00.060Z | Suricata 8.0.8 EVE (lab) | Alert sid 1007001 "PNWC LAB canary HTTP URI request", TCP 192.0.2.10:40000 to 198.51.100.20:80, app_proto http | web-01 (198.51.100.20) | observed | Lab case suricata-http-positive; capture EV-EX-001 |
| 2025-11-24T16:00:00.060Z | Wazuh v4.14.11 logtest (lab) | Rule 100601 level 10 "PNWC lab: Suricata HTTP canary signature 1007001 observed" on the same EVE line | wazuh-manager (lab container) | observed | Lab case chain-suricata-http-to-wazuh |
| 2026-11-29T15:00:00Z | Exercise script | Facilitator presents the Wazuh alert; incident declared | web-01 (198.51.100.20) | reported | Exercise inject 1 |
| 2026-11-29T15:10:00Z | Exercise script | Analyst confirms one flow and one HTTP event in the same EVE output, from a single source | client-01 (192.0.2.10) | inferred | Lab case suricata-http-positive event counts |

## 🖥️ Assets Involved

| Asset | Role | Owner | Impact |
| --- | --- | --- | --- |
| web-01 (198.51.100.20) | Lab web server for example.test | Lab owner (synthetic) | None: request for a canary path only |
| client-01 (192.0.2.10) | Lab client that sent the request | Lab owner (synthetic) | None |

## 🔎 Root Cause & Magnitude

| Field | Value |
| --- | --- |
| Root cause (`root_cause`) | Scripted canary request in a lab fixture; no malicious activity |
| Magnitude estimate (`magnitude_estimate`) | One request from one source to one host |
| Magnitude validation (`magnitude_validation`) | Checked against Suricata's event counts for the case: one alert, one flow and one HTTP event |

## 🧾 Response Actions Log

| Time (UTC) | Actor | Action | Record |
| --- | --- | --- | --- |
| 2026-11-29T15:02:00Z | Incident Lead F | Opened case IR-EX-2026-001 and assigned the analyst | Case log entry 1 (synthetic) |
| 2026-11-29T15:05:00Z | Analyst E | Preserved the capture and EVE output as EV-EX-001 and EV-EX-002 | [Custody example](./evidence-and-chain-of-custody-example.md) |
| 2026-11-29T15:20:00Z | Incident Lead F | Closed the exercise case as benign | Case log entry 2 (synthetic) |

## 📘 After-Action Summary

| Field | Value |
| --- | --- |
| Lessons learned (`lessons_learned`) | The alert carried enough fields (flow tuple, application protocol, signature ID and message) to scope the event without other data. Wazuh logtest gave no processing time, so detection latency could not be measured |
| Improvement actions (`improvement_actions`) | Add a live-sensor test that records alert delivery time (owner: Analyst E) |
| After-action owner (`after_action_owner`) | Incident Lead F (synthetic) |

## Related Files

- [../incident-timeline.md](../incident-timeline.md) - the template this example fills
- [evidence-and-chain-of-custody-example.md](./evidence-and-chain-of-custody-example.md) - custody record for this exercise
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
