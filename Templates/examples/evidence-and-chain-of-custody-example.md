# 🔏 Example: Evidence & Chain-Of-Custody Record

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [evidence and chain-of-custody template](../evidence-and-chain-of-custody.md) for the [tabletop timeline example](./incident-timeline-example.md). The two items and their SHA-256 values come from the detection lab's [CI evidence](../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json). The people, transfers, signature forms and storage are invented. Hashes alone are not a custody record; the signature column names the signed form for each transfer.

## 🗂️ Case Record

| Field | Value |
| --- | --- |
| Case ID (`case_id`) | IR-EX-2026-001 |
| Authorization reference (`authorization_reference`) | Exercise plan EXP-EX-2026-001, approved by the lab owner (synthetic) |
| Collection lead (`collection_lead`) | Analyst E (synthetic), analyst-e@example.test |
| Collection started (UTC) (`collection_start_utc`) | 2026-11-29T15:05:00Z |
| Collection ended (UTC) (`collection_end_utc`) | 2026-11-29T15:08:00Z |
| Collection notes (`collection_notes_reference`) | Collection notes CN-EX-001, kept with the case (synthetic) |

## 📦 Evidence Inventory

| Evidence ID | Description | Source | Collected (UTC) | Collector | Tool & Version | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| EV-EX-001 | Packet capture `fixtures/pcap/suricata_http_positive.pcap` | Detection lab fixture generator | 2026-11-29T15:05:00Z | Analyst E | Lab `tools/gen_pcaps.py`; hash recorded by `run_lab.py` | `0710a087e450bb84d3690a1aba875cb8451f27161445851f7564467eb3b9ec71` |
| EV-EX-002 | Suricata EVE alert line for sid 1007001, as replayed into Wazuh logtest | Suricata 8.0.8 output for case suricata-http-positive | 2026-11-29T15:06:00Z | Analyst E | Suricata 8.0.8; hash recorded by `run_lab.py` | `1e5835c069f53dd6f16cf24f3738ef7ed1ca56acecbe160856a2dad617e0867d` |

## 🔁 Custody Transfers

| Evidence ID | Date/Time (UTC) | Released By | Received By | Purpose | Location | Signatures |
| --- | --- | --- | --- | --- | --- | --- |
| EV-EX-001 | 2026-11-29T15:10:00Z | Analyst E | Evidence Custodian G (synthetic) | Storage after collection | Restricted evidence share `IR-EX-2026-001` (synthetic) | Custody form CF-EX-001, signed by both |
| EV-EX-002 | 2026-11-29T15:10:00Z | Analyst E | Evidence Custodian G (synthetic) | Storage after collection | Restricted evidence share `IR-EX-2026-001` (synthetic) | Custody form CF-EX-002, signed by both |

## 🔐 Integrity Verification

| Field | Value |
| --- | --- |
| Verification method (`verification_method`) | SHA-256 recomputed and compared with the values recorded at collection; for EV-EX-001 the lab also compares the hash with its manifest |
| Verified (UTC) (`verification_utc`) | 2026-11-29T15:12:00Z |
| Result (`verification_result`) | match |
| Verifier (`verifier`) | Evidence Custodian G (synthetic) |

## 🗄️ Storage, Retention & Disposal

| Field | Value |
| --- | --- |
| Storage location (`storage_location`) | Encrypted, access-logged evidence share for exercise cases (synthetic) |
| Access control (`access_control`) | Read access for the incident lead and custodian only; write access for the custodian only |
| Retention basis (`retention_basis`) | Exercise records policy: keep until the after-action review closes (synthetic) |
| Disposal review date (`disposal_review_date`) | 2027-02-28 |
| Legal hold (`legal_hold`) | no |

## Related Files

- [../evidence-and-chain-of-custody.md](../evidence-and-chain-of-custody.md) - the template this example fills
- [incident-timeline-example.md](./incident-timeline-example.md) - the exercise timeline
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
