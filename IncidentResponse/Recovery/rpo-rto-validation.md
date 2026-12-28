# ⏱️ RPO & RTO Validation

_Last reviewed: 2026-11-29 (definitions from the NIST glossary and SP 800-209; the worked example is the lab's [CI run 46244151474](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46244151474) on synthetic data and is not an RPO or RTO for any real system)_

**Prerequisites:** [Recovery index](./README.md) · [Recovery dependency mapping](./recovery-dependency-mapping.md) · [Backup & restore recovery lab](./labs/backup-restore/README.md)

## 🎯 Purpose

Turn recovery point and recovery time objectives from numbers in a plan into measurements taken during restore tests.

## ⚙️ Function

Defines the two objectives from NIST sources, lists what a measurement must include, and walks through how the lab records the same quantities on a small synthetic dataset.

## 🏆 Goal

For each critical service: an agreed RPO and RTO, a dated test result for each, and a gap list where the result misses the objective.

## 📋 When To Use

- Agreeing objectives with a service owner.
- Designing a restore test or a [functional exercise](./exercises-tabletop-and-functional.md).
- Reviewing whether a backup schedule and medium can meet the objectives.

---

## 📖 Definitions

| Term | Definition | Source |
| --- | --- | --- |
| Recovery point objective (RPO) | "The point in time to which data must be recovered after an outage." | [NIST glossary](https://csrc.nist.gov/glossary/term/recovery_point_objective), from SP 800-34 Rev. 1 |
| Recovery time objective (RTO) | "The overall length of time an information system's components can be in the recovery phase before negatively impacting the organization's mission or mission/business processes." | [NIST glossary](https://csrc.nist.gov/glossary/term/recovery_time_objective), from SP 800-34 Rev. 1 |

NIST SP 800-209 adds working rules:

- **RA-SS-R6:** "Set a recovery point objective (RPO) for each data asset, which is the amount of data that can be lost following a failure, expressed in time."
- **RA-SS-R4:** RTO is "a Key Performance Indicator (KPI) used to define the expected recovery speed", and the ability to meet RTOs "should be examined holistically, including all dependent and related components (e.g., restoration of data, configuration files, encryption keys)".
- **RA-SS-R5:** "Perform a periodic test restore to ensure that it is completed successfully and that it meets the required timeframe."

## 📏 What To Measure

| Quantity | How to measure | Compared with |
| --- | --- | --- |
| Data age at the event | Time from the last **clean** restore point to the event | RPO |
| Restore duration | Time for the restore command or job alone | Part of RTO |
| Event to restored | Time from the event (or the decision to restore) to verified, usable data | RTO, together with rebuild and dependency time |
| What was lost | Files or records written after the restore point | RPO impact statement |
| Verification result | Files or records that matched the pre-event manifest | Pass or fail of the test itself |

Two cautions:

- **The clean restore point is not the latest backup.** If backups kept running after the event, the latest one contains damage. The data age that counts is from the last snapshot taken **before** the event.
- **Restore duration is not RTO.** The RTO covers every dependent component (RA-SS-R4): identity, DNS, keys, rebuild, verification and owner sign-off. Measure the chain, not only the copy.

## 🧪 Worked Example From The Lab

The [backup & restore lab](./labs/backup-restore/README.md) records these values in its `measure-restore-and-data-age` case. From the committed evidence [`ci-run-46244151474.json`](./labs/backup-restore/evidence/ci-run-46244151474.json):

| Field | Observed value |
| --- | --- |
| `baseline_snapshot_time` | 2026-11-29T08:46:28.581903813Z |
| `event_time` | 2026-11-29T08:46:29.985775+00:00 |
| `restore_finished` | 2026-11-29T08:46:35.488507+00:00 |
| `data_age_at_event_seconds` | 1.404 |
| `restore_duration_seconds` | 0.671 |
| `outage_to_restored_seconds` | 5.503 |
| `recovered_files` | 10 |
| `lost_files` | `late/written-after-baseline.txt` |

How to read it:

- The lab writes one file after the baseline snapshot and before the event. That file is the RPO impact: it is in no clean snapshot, so it is reported as lost.
- The restore that counts is of the baseline (pre-event) snapshot; its 10 files matched their SHA-256 values. The latest snapshot, taken after the event, restored 11 damaged files and 0 verified ones.
- `outage_to_restored_seconds` runs from `event_time` to `restore_finished`, which `run_lab.py` records when the baseline `restic restore` command returns, before the SHA-256 comparison. It also includes the lab's other steps between the event and that restore (the post-event backup, the refused `forget` attempts and the restore of the latest snapshot), so it is not a restore-only figure and does not include verification time.
- The evidence labels these numbers "lab-only numbers on synthetic data; not an RPO or RTO for any real system". Ten files and about 4 MiB on loopback say nothing about restore speed at real scale.

## 📝 Objective Record

| Field | Meaning |
| --- | --- |
| Service & owner | From the [dependency map](./recovery-dependency-mapping.md) |
| RPO / RTO agreed | Values and who agreed them, with date |
| Backup frequency & medium | Must support the RPO (RA-SS-R6) |
| Last test date | With evidence link |
| Measured data age / restore duration / event to restored | As defined above |
| Gap & action | Where measurement missed the objective, the change and its owner |

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Backup isolation & restore testing](./backup-isolation-and-restore-testing.md)
- [Tabletop & functional exercises](./exercises-tabletop-and-functional.md)
- [README.md](README.md) - Recovery section index
- [labs/backup-restore/README.md](labs/backup-restore/README.md) - Lab that produced the worked example
- [../README.md](../README.md) - Incident Response section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
