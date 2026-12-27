<a id="recovery-dependency-plan-lab"></a>

# 🗺️ Recovery Dependency Plan Lab

<!-- section-navigation -->
[Parent Section](../../README.md) · [Master Index](../../../../README.md) · [Start Here](../../../../START_HERE.md) · [Documentation Index](../../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Offline check of restore order and dependencies**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../../README.md)*

![Section](https://img.shields.io/badge/Section-IncidentResponse-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-29 (stdlib validator and synthetic example executed locally; no infrastructure, backup, identity provider, DNS service, or production system was contacted)_

<a id="purpose"></a>
## 🎯 Purpose

Turn a recovery dependency map into a machine-checked plan before an exercise. The validator catches references to missing services, self-dependencies, cycles, duplicate identifiers, later-tier prerequisites, incomplete restore-source records, and services without both functional and security acceptance checks.

It then produces deterministic recovery waves and a critical-path **planning estimate**. The estimate is the sum of operator-supplied durations along the longest dependency path. It is not a measured RTO and does not prove that any service can be restored.

## ⚙️ Function

A standard-library validator reads a JSON recovery plan, checks it against the documented contract and orders the services by their dependencies.

## 🏆 Goal

Find missing or circular dependencies in a recovery plan on paper, before an outage.

## 📋 When To Use

- Preparing a recovery tabletop exercise
- Reviewing the order in which services should be restored
- Testing real restores: use the [backup and restore lab](../backup-restore/README.md) instead

## 📑 Table Of Contents

- [Evidence Boundary](#-evidence-boundary)
- [Files](#️-files)
- [Contract](#-contract)
- [Run](#️-run)
- [Using It In An Exercise](#️-using-it-in-an-exercise)
- [See Also](#-see-also)

<a id="evidence-boundary"></a>
## 🚧 Evidence Boundary

This lab is deliberately offline and non-operational:

- It reads JSON and writes a report; it has no socket, subprocess, cloud SDK, or infrastructure code.
- All services, IDs, durations, owners, credentials, checks, and evidence references in `plan.example.json` are synthetic illustrations.
- A valid graph proves only that the documented dependencies are internally consistent under this schema.
- An exercise must still execute each restore procedure, preserve the evidence named in the plan, and obtain the service owner's acceptance.
- Parallel work within a wave is an ordering possibility, not a claim that staff, hardware, licences, network capacity, or restore media are available concurrently.

The contract operationalizes two primary-source requirements without claiming more than they say:

- [NIST SP 800-61 Rev. 3](https://doi.org/10.6028/NIST.SP.800-61r3), RC.RP-04 R1: validate that essential services are restored in the appropriate order. RC.RP-04 R2/R3 and RC.RP-05 require owner confirmation, monitoring, integrity and correctness checks.
- [NIST SP 800-209](https://doi.org/10.6028/NIST.SP.800-209), RA-SS-R2/R4: protect dependent components such as directory, DNS, external key management and build systems, and evaluate RTOs with all related components.

<a id="files"></a>
## 🗂️ Files

| File | Role |
|---|---|
| [`plan.example.json`](plan.example.json) | Nine-service synthetic plan using reserved example descriptions |
| [`validate_plan.py`](validate_plan.py) | Non-executing schema, graph, wave and estimate validator |
| [`evidence/example-plan-report.json`](evidence/example-plan-report.json) | Deterministic report regenerated and compared by unit tests |
| [`tools/tests/test_recovery_dependency_plan.py`](../../../../tools/tests/test_recovery_dependency_plan.py) | Positive, negative, CLI and evidence-regression tests |

<a id="contract"></a>
## 📐 Contract

Each service records:

| Field | Validation |
|---|---|
| `id`, `name`, `owner`, `tier` | Stable lowercase ID, named owner and integer tier 0–9 |
| `dependencies` | Existing service IDs only; no duplicates, self-reference, cycles or later-tier dependency |
| `estimated_restore_minutes` | Positive planning input; never described as an observation |
| `target_rto_minutes` | Positive business target; an estimate over target produces a warning |
| `restore_source` | Type, precise reference and integrity-record reference |
| `credentials` | Recovery mechanism and separately managed location; no secret values belong in the plan |
| `acceptance_checks` | Unique checks with procedure and evidence; at least one functional and one security check per service |
| `evidence_required` | Artifacts needed to support the eventual exercise result |

Dependencies point from a service to what it needs first. A service appears in wave 0 only when it has no dependencies. Later waves contain services whose dependencies are all in earlier waves.

<a id="run"></a>
## ▶️ Run

From the repository root:

```bash
python3 -B IncidentResponse/Recovery/labs/dependency-plan/validate_plan.py \
  IncidentResponse/Recovery/labs/dependency-plan/plan.example.json \
  --format markdown
```

Write a new JSON evidence file (the command refuses to overwrite an existing path):

```bash
python3 -B IncidentResponse/Recovery/labs/dependency-plan/validate_plan.py \
  IncidentResponse/Recovery/labs/dependency-plan/plan.example.json \
  --output /tmp/recovery-dependency-report.json
```

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | Contract and graph are valid; warnings may still require action |
| 2 | Plan parsed, but validation failed |
| 3 | Input/output, encoding, JSON or overwrite error |

Run the offline regression suite:

```bash
python3 -B -m unittest tools.tests.test_recovery_dependency_plan -v
```

<a id="using-it-in-an-exercise"></a>
## 🏋️ Using It In An Exercise

1. Copy the example and replace every synthetic row with an approved service record; do not put passwords, tokens, recovery keys or private client evidence in Git.
2. Review dependencies with identity, network, application, backup, security and business owners. The tool cannot discover an omitted dependency.
3. Run the validator and resolve every error. Review warnings rather than suppressing them.
4. During the exercise, do not start a service merely because its wave is ready. Confirm every dependency's acceptance checks passed and retain the named evidence.
5. Record observed start/end times separately. Compare observed results with targets in [RPO & RTO validation](../../rpo-rto-validation.md); never replace the planning estimates in this file with an unsupported claim.
6. Feed missing dependencies, failed checks and resource conflicts back into the plan and rerun it.

---

[Recovery dependency mapping](../../recovery-dependency-mapping.md) · [Recovery index](../../README.md) · [Verification protocol](../../../../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)

## 📎 See Also

- [Recovery dependency mapping](../../recovery-dependency-mapping.md)
- [Incident Recovery & Ransomware Resilience](../../README.md)
- [Backup & Restore Recovery Lab](../backup-restore/README.md)

---

<!-- section-footer -->
[Parent Section](../../README.md) | [Master Index](../../../../README.md) | [Start Here](../../../../START_HERE.md) | [Documentation Index](../../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../../LEGAL.md)
<!-- /section-footer -->
