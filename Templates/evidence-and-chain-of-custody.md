# 🔏 Evidence & Chain-Of-Custody Template

_Last reviewed: 2026-11-29_

**Prerequisites:** [Templates index](./README.md) · [Live data collection: chain of custody form](../IncidentResponse/Digital-Forensics/LiveData/live_data_collection.md#chain-of-custody-form) · [Velociraptor evidence capture worksheet](../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md#evidence-capture-worksheet).

## 🎯 Purpose

An evidence inventory and custody log for an investigation or assessment, from collection through storage to disposal.

## ⚙️ Function

Records what NIST SP 800-86 describes as chain of custody: who had custody of each item, what they did with it and when, where it is stored, that examination uses a copy, and that the integrity of the original and the copy was verified. The transfer log carries the elements SWGDE's evidence collection best practices ask custody records to hold.

## 🏆 Goal

Every item has a unique ID and a hash, and every change of custody is recorded when it happens, with the people involved identifiable by name and signature.

## 📋 When To Use

- Collecting endpoint, network or cloud evidence during an incident.
- Keeping assessment evidence (captures, screenshots, exports) for a client report.
- Handing evidence to another team, a lab or counsel.

## 🧭 Custody Rules

- Fill the custody record at the time of collection, not afterwards. SWGDE asks for records "contemporaneous to the collection".
- A hash list on its own is not a signed custody record. The Tsurugi Bento guide in this repository makes the same point.
- SP 800-86: examine and analyse copies only. When it is unclear whether evidence must be preserved, preserve it.
- SP 800-61 Rev. 3 RS.AN-07: a formal chain of custody "might not be performed for every incident", but collected data is still evidence. Keep it under the organization's retention policy.
- Record the collection tool, its version and its licensing, and for drives the model, serial number and capacity (SP 800-86).
- Treat ISO/IEC 27037:2012 as the international reference for identifying, collecting, acquiring and preserving digital evidence. It is a paid standard, and this template does not reproduce its clauses.

---

## 🗂️ Case Record

<!-- Link the authorization that allowed the collection. collection_notes_reference points to the contemporaneous notes, such as the collection notes template in the live data guide. -->

| Field | Value |
| --- | --- |
| Case ID (`case_id`) | {{case_id}} |
| Authorization reference (`authorization_reference`) | {{authorization_reference}} |
| Collection lead (`collection_lead`) | {{collection_lead}} |
| Collection started (UTC) (`collection_start_utc`) | {{collection_start_utc}} |
| Collection ended (UTC) (`collection_end_utc`) | {{collection_end_utc}} |
| Collection notes (`collection_notes_reference`) | {{collection_notes_reference}} |

## 📦 Evidence Inventory

<!-- One row per item. The ID must be unique and must never be reused. Hash the item at collection with a named tool, and record that tool and its version. -->

| Evidence ID | Description | Source | Collected (UTC) | Collector | Tool & Version | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| {{evidence_id}} | {{evidence_description}} | {{evidence_source}} | {{collected_utc}} | {{collector}} | {{collection_tool}} | {{evidence_sha256}} |

## 🔁 Custody Transfers

<!-- SWGDE: record every transfer, the date and time of receipt, and each person taking possession by name and signature. Signatures names the signed form or signature record, not a typed name. -->

| Evidence ID | Date/Time (UTC) | Released By | Received By | Purpose | Location | Signatures |
| --- | --- | --- | --- | --- | --- | --- |
| {{transfer_evidence_id}} | {{transfer_utc}} | {{released_by}} | {{received_by}} | {{transfer_purpose}} | {{transfer_location}} | {{transfer_signatures}} |

## 🔐 Integrity Verification

<!-- Re-hash before analysis, at each transfer and before disposal. The result is match, mismatch or not verified. Record a mismatch; do not overwrite it. -->

| Field | Value |
| --- | --- |
| Verification method (`verification_method`) | {{verification_method}} |
| Verified (UTC) (`verification_utc`) | {{verification_utc}} |
| Result (`verification_result`) | {{verification_result}} |
| Verifier (`verifier`) | {{verifier}} |

## 🗄️ Storage, Retention & Disposal

<!-- Storage must be secure, with access limited to authorized people. Retention follows organizational policy and any legal hold. legal_hold is yes or no. -->

| Field | Value |
| --- | --- |
| Storage location (`storage_location`) | {{storage_location}} |
| Access control (`access_control`) | {{access_control}} |
| Retention basis (`retention_basis`) | {{retention_basis}} |
| Disposal review date (`disposal_review_date`) | {{disposal_review_date}} |
| Legal hold (`legal_hold`) | {{legal_hold}} |

---

## 📚 Sources

- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) (August 2006): chain of custody and data collection logging.
- [SWGDE Best Practices for Digital Evidence Collection](https://www.swgde.org/18-f-002-2-0/), 18-F-002-2.0 (2025-11-20, Final Approved Document; approved by SWGDE vote 2025-11-18). It replaces [version 1.0](https://www.swgde.org/documents/published-complete-listing/18-f-002-swgde-best-practices-for-digital-evidence-collection/) (2018-07-11); both versions carry the chain-of-custody wording quoted here (section 14 in 2.0, section 7 in 1.0). This template paraphrases SWGDE and does not imply SWGDE endorsement.
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025), RS.AN-06 and RS.AN-07.
- [ISO/IEC 27037:2012](https://www.iso.org/standard/44381.html): title and scope only.

## See also

- [Incident timeline](./incident-timeline.md)
- [Drive assessment and write blocking](../IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md)
- [Tsurugi Bento portable DFIR guide](../IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md)

## Related Files

- [README.md](./README.md) - Templates index
- [examples/evidence-and-chain-of-custody-example.md](./examples/evidence-and-chain-of-custody-example.md) - filled example
- [schema.json](./schema.json) - machine-checkable structure

---

[⬅️ Templates index](./README.md) | [Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
