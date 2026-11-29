# 🧾 Example: Supply-Chain Fixture Assessment Report

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [security assessment report template](../security-assessment-report.md) for an imaginary engagement whose "targets" are the fixtures of the repository's [supply-chain lab](../../ContainerSecurity/labs/supply-chain/README.md). Every tool result comes from that lab's [CI evidence](../../ContainerSecurity/labs/supply-chain/evidence/ci-run-46226817429.json). The client, people and contacts are invented and use reserved `example.test` names.

## 📄 Document Control

| Field | Value |
| --- | --- |
| Report title (`report_title`) | Supply-chain fixture assessment, technical report |
| Engagement ID (`engagement_id`) | PNWC-EX-2026-001 |
| Client (`client_name`) | Example Org (synthetic), example.test |
| Report version (`report_version`) | 1.0 |
| Report date (`report_date`) | 2026-11-29 |
| Classification (`classification`) | Confidential: client and assessor only (example marking) |
| Distribution list (`distribution`) | Client security lead (security-lead@example.test); assessment lead (assessor-a@example.test) |

| Version | Description | Date | Author |
| --- | --- | --- | --- |
| 0.1 | Draft for internal quality review | 2026-11-29 | Assessor A |
| 1.0 | Issued to client | 2026-11-29 | Assessor A |

## 👥 Team & Contacts

| Role | Name | Contact |
| --- | --- | --- |
| Assessment lead | Assessor A (synthetic) | assessor-a@example.test |
| Quality reviewer | Reviewer C (synthetic) | reviewer-c@example.test |
| Client security lead and emergency contact | Security Lead D (synthetic) | security-lead@example.test |

## 🎯 Scope & Rules Of Engagement

| Field | Value |
| --- | --- |
| Authorization reference (`authorization_reference`) | AUTH-EX-2026-001 (synthetic signed authorization) |
| Rules of engagement reference (`roe_reference`) | ROE-EX-2026-001 v1 (synthetic) |
| In scope (`in_scope`) | Files under `ContainerSecurity/labs/supply-chain/fixtures/` at commit `711221d71ce3358b43d35fef30f98881a5b4457c` |
| Out of scope (`out_of_scope`) | Any real project, image, registry or pipeline; online zizmor audits; public Sigstore services |
| Testing started (UTC) (`test_start_utc`) | 2026-11-29T04:54:27Z |
| Testing ended (UTC) (`test_end_utc`) | 2026-11-29T04:55:42Z |
| Permitted methods (`permitted_methods`) | Offline static analysis with pinned Syft, Grype, Cosign, zizmor and actionlint inside a network namespace with no interfaces up |
| Stop conditions (`stop_conditions`) | Any network egress from the tool sandbox, or a tool version that differs from its pin |

## ⚠️ Limitations & Disclaimer

| Field | Value |
| --- | --- |
| Limitations (`limitations`) | Grype results depend on the vulnerability database recorded in the evidence (schema v6.1.10, built 2026-11-28T06:20:09Z). zizmor's online audits were not run. No deployed system exists, so SSVC and CVSS Environmental metrics were not assessed |
| Disclaimer (`disclaimer`) | Findings describe the fixtures at the recorded commit only. An untested area is not evidence of absence |

## 🗓️ Timeline

| Date | Activity |
| --- | --- |
| 2026-11-29 | CI run 46226817429 executed all 26 lab cases; the evidence summary reports 26 pass and overall pass |
| 2026-11-29 | Findings reviewed, deduplicated and written up |

## 🧾 Executive Summary

| Field | Value |
| --- | --- |
| Executive summary document (`executive_summary_reference`) | [executive-summary-example.md](./executive-summary-example.md) |
| Overall posture (`overall_posture`) | Two findings: a Critical vulnerable dependency pin and a High workflow injection pattern. Both have fixed versions available in the same fixture set |

## 🧪 Methodology

| Field | Value |
| --- | --- |
| Standards and versions (`methodology_standards`) | NIST SP 800-115 (September 2008) sections 8.1-8.3; OWASP WSTG v4.2 reporting structure; FIRST CVSS v4.0 specification v1.2 |
| Tools and versions (`tools_and_versions`) | Syft 1.57.2, Grype 0.122.1, Cosign 3.1.6, zizmor 1.33.1, actionlint 1.7.12 (all matching the lab pins) |
| Severity and prioritization method (`severity_method`) | Risk Level from the network audit playbook 7.1 CVSS bands where a CVSS vector exists; otherwise the tool's own severity with the basis stated in the finding |

## 📊 Findings Summary

| Ref. ID | Title | Risk Level |
| --- | --- | --- |
| F-001 | PyYAML 5.3.1 pinned below the first patched release for GHSA-8q59-q68h-6hv4 | Critical |
| F-002 | Pull request title expanded directly inside a workflow run step | High |

## 🔍 Findings Details

| Field | Value |
| --- | --- |
| Finding records (`finding_records`) | F-001: [vulnerability-finding-example.md](./vulnerability-finding-example.md). F-002: zizmor reported `template-injection` with four other planted audits and exited 14 (highest finding high); actionlint flagged the untrusted `github.event.pull_request.title` expression at line 16 of `fixtures/workflows/bad-workflow.yml` |

## 🛠️ Remediation Plan

| Field | Value |
| --- | --- |
| POA&M / remediation tracker (`poam_reference`) | [remediation-tracker-example.md](./remediation-tracker-example.md) |
| Retest plan (`retest_plan`) | Repeat the same lab cases on the remediated fixtures; see [retest-and-closure-report-example.md](./retest-and-closure-report-example.md) |

## 📎 Appendices

| Field | Value |
| --- | --- |
| Evidence manifest (`evidence_manifest_reference`) | Input hashes in `ContainerSecurity/labs/supply-chain/evidence/ci-run-46226817429.json` (`inputs`, all matching the manifest) |

## Related Files

- [../security-assessment-report.md](../security-assessment-report.md) - the template this example fills
- [executive-summary-example.md](./executive-summary-example.md) - leadership summary of this engagement
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
