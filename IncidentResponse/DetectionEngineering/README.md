# 🧪 Detection Engineering

<!-- section-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Write, test and maintain detections with evidence**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-IncidentResponse-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-29 (release metadata rechecked; one engine-verified lab; see its evidence section for what CI observed)_

**Prerequisites:** [Incident Response index](../README.md) · [Detection content validation](../SIEM/detection-content-validation.md) · [Wazuh deployment](../SIEM/wazuh.md).

## 🎯 Purpose

This is the section hub for detection engineering in this repository. It covers how detection content is written, tested, converted, tuned and handed to incident response for Sigma, YARA/YARA-X, Suricata, Zeek and Wazuh. It also holds reproducible labs that run the real engines.

## ⚙️ Function

- Defines the evidence tiers used to describe what a detection claim is based on.
- Links the lifecycle, telemetry, testing, conversion, tuning and alert-to-case guides in this section.
- Shows where the existing engine-specific procedures elsewhere in the repository fit into those tiers.

## 🏆 Goal

Every detection claim in a guide or report should name its evidence tier and point at the artifact behind it: a source file, a fixture, a CI evidence manifest or a live-lab record.

## 📋 When To Use

- You are writing or changing a Sigma, YARA-X, Suricata, Zeek or Wazuh rule and need the review and test steps.
- You need to say how far a detection has been verified without overstating it.
- You are wiring a new fixture or lab into CI.

## 📑 Table Of Contents

- [Section Guides](#-section-guides)
- [Labs](#-labs)
- [How The Pieces Fit](#-how-the-pieces-fit)
- [Evidence Tiers](#️-evidence-tiers)
- [Where Existing Procedures Sit](#-where-existing-procedures-sit)
- [Evidence Boundary](#-evidence-boundary)
- [See Also](#-see-also)

<a id="️-section-guides"></a>
## 📂 Section Guides

| Guide | Covers |
| --- | --- |
| [Rule lifecycle](./rule-lifecycle.md) | Author, review, test, deploy, tune and retire; IDs, versions and peer review per engine |
| [Telemetry & blind spots](./telemetry-and-blind-spots.md) | Required telemetry per rule type, a blind-spot register and data-source health checks |
| [Testing & fixtures](./testing-and-fixtures.md) | Positive, negative, malformed and duplicate fixtures; PCAP and log replay; expectation and evidence manifests; CI |
| [Rule conversion & field mapping](./rule-conversion-and-field-mapping.md) | pySigma backends and pipelines, field-mapping pitfalls and verifying converted queries |
| [Tuning & false positives](./tuning-and-false-positives.md) | Measurement method, tuning record template and suppression versus exclusion risks |
| [Alert-to-case correlation](./alert-to-case-correlation.md) | Enrichment, deduplication and grouping, ownership and evidence links into the IR playbooks |

## 🧪 Labs

| Lab | Engines | What it proves |
| --- | --- | --- |
| [Wazuh + Suricata canary lab](./labs/wazuh-suricata/README.md) | Suricata 8.0.8, Wazuh manager 4.14.11 (`wazuh-logtest` socket), sigma-cli 4.0.1, YARA-X 1.25.0 | The engines fire, or stay silent, as expected on synthetic positive, near-miss negative, malformed and duplicate fixtures |
| [STN packet & detection companion](../../CaseStudies/Stealing-the-Network/packet-detection-lab.md) | Sigma, YARA-X, Suricata, Wazuh and TShark | Five local fixture tests passed, native engine CI pending |
| [STN expanded evidence suite](../../CaseStudies/Stealing-the-Network/expanded-evidence-labs.md) | Five detection engines and Zeek | Regression procedures; new native results pending |
| [STN native evidence regression](../../CaseStudies/Stealing-the-Network/native-evidence-validation.md) | Native Snort 3 and filesystem validation | Expanded negative, duplicate and malformed checks; new CI pending |
| [Cloud identity detections](../../Cloud/Identity/detections/README.md) | sigma-cli 4.0.1 with the splunk, sqlite and loki backends; Python `sqlite3` | Nine Entra ID, CloudTrail and GCP audit rules pass `sigma check`, convert to committed goldens, and the sqlite queries select exactly the synthetic `match` events |

Each lab ships its detection content, synthetic fixtures, an expectation manifest, a runner and a CI workflow that runs the real engines and keeps an evidence manifest.

Two non-detection labs follow the same evidence pattern: the [software supply-chain tooling lab](../../ContainerSecurity/labs/supply-chain/README.md) and the [Kubernetes admission, RBAC & NetworkPolicy lab](../../ContainerSecurity/labs/k8s-admission/README.md).

## 🧭 How The Pieces Fit

```mermaid
flowchart LR
    A[Author rule] --> B[Peer review]
    B --> C[Fixtures and expectation manifest]
    C --> D[Engine run in CI]
    D --> E[Evidence manifest]
    E --> F[Live-lab verification]
    F --> G[Deploy and tune]
    G --> H[Alert to case]
    H -->|missed or noisy detection| A
```

The CI step proves engine behavior on synthetic input. The live-lab step is still needed to prove sensor visibility, ingestion, alert delivery and analyst handling.

## 🏷️ Evidence Tiers

Use the lowest tier that is actually true, and name the artifact.

| Tier | What it shows | What it does not show | Example artifact |
| --- | --- | --- | --- |
| **Static** | The rule or procedure was read against upstream source or docs; syntax may be parsed | That any engine accepted it or that it matches anything | [YARA-X rule lab](../../ReverseEngineering/yara-x-rule-lab.md) commands (source-reviewed, never run) |
| **Synthetic (offline)** | Repository code agrees with fixtures: rule structure, ID ranges, verdict logic | That the real engine behaves the same way | [`tools/tests/test_wazuh_rule_contracts.py`](../../tools/tests/test_wazuh_rule_contracts.py), [canary validator](../../Documentation/CANARY-DETECTION-VALIDATOR.md) with `--evidence-origin fixture` |
| **Engine-verified in CI** | The pinned engine produced the recorded output for each synthetic fixture, with input hashes recorded | Sensor placement, collection, indexing, dashboards, analyst response or production coverage | [`evidence/ci-run-46219831976.json`](./labs/wazuh-suricata/evidence/ci-run-46219831976.json) |
| **Live lab** | A real sensor saw the activity, the event was ingested, the native rule fired and the alert was delivered, with a benign negative control | Coverage in environments that were not tested | A record filled from the [Lab verification matrix](../../Documentation/LAB-VERIFICATION-MATRIX.md) |

The canary validator's levels map onto these tiers: `fixture` is synthetic, `imported-unverified` is no stronger than synthetic until someone checks the source, and independently verified live-lab evidence is the live-lab tier. The validator always reports `real_siem_validated: false`.

## 📍 Where Existing Procedures Sit

| Procedure | Canonical for | Current tier |
| --- | --- | --- |
| [Detection content validation](../SIEM/detection-content-validation.md) | Upstream sources by role and the generic promotion checklist | Static (source mapping) |
| [Wazuh synthetic rule validation](../../Documentation/WAZUH-SYNTHETIC-RULE-VALIDATION.md) | `wazuh-logtest` steps and SID tables for the Kismet, nzyme and honeypot rules | Synthetic; its real-manager results are marked not tested |
| [Canary detection validator](../../Documentation/CANARY-DETECTION-VALIDATOR.md) | The `tools/lab_detection_validator.py` CLI, input contracts and verdicts | Synthetic |
| [Lab verification matrix](../../Documentation/LAB-VERIFICATION-MATRIX.md) | Repository-wide evidence ledger and live-lab record template | Tracks every tier; most entries are lab blocked |
| [Suricata + Zeek validation](../IDS%26IPS/suricata+zeek.md#-validation--testing) | Suricata deployment and offline `suricata -r` replay | Static |
| [YARA-X rule lab](../../ReverseEngineering/yara-x-rule-lab.md) | YARA-X rule design and fixture prediction | Static |
| [Purple team detection validation](../../PlayBooks/purple-team-detection-validation.md) | Atomic Red Team safety and the emulation loop | Live-lab procedure; no recorded result |
| [Wazuh + Suricata canary lab](./labs/wazuh-suricata/README.md) | Engine-verified fixtures for four engines | Engine-verified in CI |
| [Cloud identity detections](../../Cloud/Identity/detections/README.md) | Identity Sigma rules, goldens and synthetic events for Entra ID, AWS and GCP | Engine-verified in CI for Sigma check, conversion and sqlite3 evaluation only; no SIEM or tenant |

## 🚧 Evidence Boundary

A lab result here means the engines produced the recorded output for synthetic canary inputs, as stated in that lab's evidence manifest. It does not show production coverage, that alerts reach a dashboard or indexer, or that an analyst responds. Those still need the live-lab steps in the [Lab verification matrix](../../Documentation/LAB-VERIFICATION-MATRIX.md) and the [Canary detection validator](../../Documentation/CANARY-DETECTION-VALIDATOR.md).

<a id="related-files"></a>
<a id="see-also"></a>
## 📎 See Also

- [OWASP Cheat Sheet Series](../../WebAppSecurity/owasp-cheat-sheet-series.md#logging-errors--monitoring): logging and the application logging vocabulary to build detections on
- [Wazuh synthetic rule validation](../../Documentation/WAZUH-SYNTHETIC-RULE-VALIDATION.md): the manual `wazuh-logtest` procedure for the Kismet, nzyme and honeypot rules
- [Suricata + Zeek validation and testing](../IDS%26IPS/suricata+zeek.md#-validation--testing): offline `suricata -r` replay guidance
- [YARA-X rule lab](../../ReverseEngineering/yara-x-rule-lab.md): YARA-X rule design and fixture prediction
- [Purple team detection validation](../../PlayBooks/purple-team-detection-validation.md): authorized behavioral emulation
- [../README.md](../README.md) - Incident Response section index
- [labs/wazuh-suricata/README.md](./labs/wazuh-suricata/README.md) - engine-verified canary lab
- [../SIEM/README.md](../SIEM/README.md) - SIEM platform guides
- [../../.github/workflows/detection-lab.yml](../../.github/workflows/detection-lab.yml) - CI workflow that runs the lab
- **Related:** [Threat Hunting](../threat-hunting.md) turns hunt findings into detections.

---

<!-- section-footer -->
[Networking Hub](../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
