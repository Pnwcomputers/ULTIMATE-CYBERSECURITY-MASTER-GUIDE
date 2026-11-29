# 🧪 Example: Detection Lab Validation Report

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [detection validation report template](../detection-validation-report.md) from the [Wazuh and Suricata detection lab](../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md) evidence file [ci-run-46219831976.json](../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json). Every expected and observed value below is copied from that file. The fixtures are synthetic benign canaries; the operator and approver are invented roles.

## 🗂️ Test Record

| Field | Value |
| --- | --- |
| Test ID (`test_id`) | DV-EX-2026-001 |
| Authorization and scope (`authorization_scope`) | Repository CI on synthetic canary fixtures only; no production systems or client data |
| Guide commit (`guide_commit`) | `5e1572992445e668782d285d4e7dc5dd2260f9f8` |
| Operator (`operator`) | Detection lab CI workflow; reviewed by Analyst E (synthetic role) |
| Test date (`test_date`) | 2026-11-29 |
| Evidence reference (`evidence_reference`) | `IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json` |
| Evidence origin (`evidence_origin`) | ci-observed |

## 🧱 Baseline

| Field | Value |
| --- | --- |
| Platform (`platform`) | GitHub-hosted runner, Python 3.12.16, Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 |
| Engine versions (`engine_versions`) | Suricata 8.0.8; Wazuh manager v4.14.11 (image pinned by digest); sigma-cli 4.0.1 with pySigma 2.1.2; YARA-X 1.25.0 |
| Rule identifiers and revisions (`rule_identifiers`) | Suricata sid 1007001 rev 1 and sid 1007002 rev 1; Wazuh rules 100601, 100602 and 100603; Sigma rule `proc_creation_win_pnwc_lab_canary.yml`; YARA rule `PNWC_Lab_Canary_Text` |
| Fixture set and checksums (`fixture_set`) | Lab fixtures listed in the evidence `inputs`; every recorded SHA-256 matched the manifest (`input_hashes_match: true`) |

## 🧪 Test Cases

| Case ID | Engine | Kind | Expected | Observed | Result |
| --- | --- | --- | --- | --- | --- |
| suricata-http-positive | suricata | positive | sid 1007001 | sid 1007001 | pass |
| suricata-http-negative | suricata | negative | no alert | no alert | pass |
| suricata-dns-positive | suricata | positive | sid 1007002 | sid 1007002 | pass |
| suricata-dns-negative | suricata | negative | no alert | no alert | pass |
| suricata-http-malformed-checksum | suricata | malformed | no alert | no alert; one anomaly event | pass |
| suricata-http-duplicate | suricata | duplicate | sid 1007001 once | sid 1007001 once across two flows | pass |
| wazuh-http-positive | wazuh | positive | rule 100601 level 10 | rule 100601 level 10 | pass |
| wazuh-dns-positive | wazuh | positive | rule 100602 level 10 | rule 100602 level 10 | pass |
| wazuh-negative-other-sid | wazuh | negative | built-in rule 86601 level 3 only | rule 86601 level 3 | pass |
| wazuh-malformed-truncated | wazuh | malformed | no alert from Suricata or lab rules | no alert | pass |
| wazuh-http-duplicate | wazuh | duplicate | rule 100601 then rule 100603 level 12 | rule 100601 then rule 100603 level 12 | pass |
| chain-suricata-http-to-wazuh | wazuh | positive | rule 100601 level 10 from the real Suricata EVE line | rule 100601 level 10 | pass |
| sigma-check-valid | sigma | positive | exit 0, no validation issues | exit 0, no validation issues | pass |
| sigma-convert-splunk | sigma | positive | exit 0, Splunk query | exit 0, Splunk query | pass |
| sigma-convert-without-pipeline | sigma | negative | exit 2, pipeline required | exit 2, pipeline required | pass |
| sigma-check-malformed | sigma | malformed | exit 1, missing_identifier | exit 1, missing_identifier | pass |
| yara-positive | yara_x | positive | PNWC_Lab_Canary_Text, one marker match | PNWC_Lab_Canary_Text, one marker match | pass |
| yara-negative | yara_x | negative | no match | no match | pass |
| yara-duplicate | yara_x | duplicate | rule matches once, two marker matches | rule matches once, two marker matches | pass |
| yara-malformed-rule | yara_x | malformed | compile error E025 | compile error E025 | pass |

## 📐 Dimension Scores

| Dimension | Result | Basis |
| --- | --- | --- |
| sensor visibility | not-tested | Captures were replayed with `suricata -r`; no live sensor saw traffic |
| telemetry completeness | not-tested | Wazuh events were sent through logtest, not through an agent or log pipeline |
| rule trigger | observed | All positive cases fired the expected rule IDs on every engine |
| correlation/context | observed | The chain case decoded Suricata's own EVE alert line into Wazuh rule 100601, and the duplicate case escalated to frequency rule 100603 |
| latency | not-tested | The lab records no alert delivery times |
| false-positive behavior | observed | Every near-miss and malformed fixture produced no lab-rule alert. This covers the fixtures only, not real traffic volumes |

## ⚠️ Gaps & Limitations

| Field | Value |
| --- | --- |
| Scope statement (`scope_statement`) | Observed engine output for synthetic benign canary fixtures only. Not evidence of production coverage, alert delivery, dashboards, or analyst response. |
| Gaps (`gaps`) | No live sensor, agent, alert forwarding or dashboard was tested. Negative cases are single near-misses, so they do not measure a false-positive rate |

## ✅ Cleanup & Sign-Off

| Field | Value |
| --- | --- |
| Cleanup (`cleanup`) | The workflow's final step removes the `pnwc-wazuh-lab` container with `docker rm -f`; the GitHub-hosted runner, with its temporary log directories, is discarded after the job |
| Approval (`approval`) | Analyst E (synthetic role) approved the rules for further lab use only |
| Next action (`next_action`) | Test sensor visibility and latency on an isolated lab sensor before any production rollout |

## Related Files

- [../detection-validation-report.md](../detection-validation-report.md) - the template this example fills
- [incident-timeline-example.md](./incident-timeline-example.md) - tabletop exercise built on the same lab alerts
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
