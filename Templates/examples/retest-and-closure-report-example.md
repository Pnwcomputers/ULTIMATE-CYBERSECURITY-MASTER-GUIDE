# 🔁 Example: Retest & Closure Report

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [retest and closure report template](../retest-and-closure-report.md) for the findings in the [assessment report example](./security-assessment-report-example.md). The lab's patched pin and hardened workflow sample stand in for the client's fixes. The before and after results are the paired cases in the supply-chain lab's [CI evidence](../../ContainerSecurity/labs/supply-chain/evidence/ci-run-46226817429.json), which ran in the same job, so this example is a demonstration of the format rather than a retest weeks later. People and approvals are invented.

## 🗂️ Retest Record

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | PNWC-EX-2026-001 |
| Original report (`original_report_reference`) | [security-assessment-report-example.md](./security-assessment-report-example.md), version 1.0 |
| Retest ID (`retest_id`) | RT-EX-2026-001 |
| Retest started (UTC) (`retest_start_utc`) | 2026-11-29T04:54:27Z |
| Retest ended (UTC) (`retest_end_utc`) | 2026-11-29T04:55:42Z |
| Tester (`tester`) | Assessor A (synthetic), using supply-chain lab CI run 46226817429 |
| Authorization reference (`authorization_reference`) | AUTH-EX-2026-001 (synthetic; covers the retest) |

## 🔁 Retest Method

| Field | Value |
| --- | --- |
| Method parity (`method_parity`) | full repeat of original test |
| Environment (`environment`) | GitHub-hosted runner; tools run inside a network namespace with no interfaces up |
| Tool versions (`tool_versions`) | Syft 1.57.2, Grype 0.122.1 (database schema v6.1.10, built 2026-11-28T06:20:09Z), zizmor 1.33.1, actionlint 1.7.12: identical to the original test |
| Evidence reference (`evidence_reference`) | `ContainerSecurity/labs/supply-chain/evidence/ci-run-46226817429.json` |

## 📋 Finding Outcomes

| Ref. ID | Original Risk Level | Retest Procedure | Before Evidence | After Evidence | Outcome |
| --- | --- | --- | --- | --- | --- |
| F-001 | Critical | syft SBOM of the remediated pin, then grype with --fail-on critical | Case vuln-positive-pyyaml-5.3.1: GHSA-8q59-q68h-6hv4 reported, exit 2 | Case vuln-negative-pyyaml-5.4.1: no GHSA-8q59-q68h-6hv4 match, exit 0 | fixed |
| F-002 | High | zizmor --offline and actionlint on the remediated workflow | Cases lint-zizmor-bad-workflow (five audits, exit 14) and lint-actionlint-bad-workflow (exit 1) | Cases lint-zizmor-good-workflow (no findings, exit 0) and lint-actionlint-good-workflow (exit 0) | fixed |

## 🔒 Closure Decision

| Field | Value |
| --- | --- |
| Closure decision (`closure_decision`) | closed |
| Residual risk (`residual_risk`) | zizmor's online audits were not run, so action-reference findings that need network access remain untested |
| Risk acceptance reference (`risk_acceptance_reference`) | Not applicable |
| Next review date (`next_review_date`) | Not scheduled |
| Approver (`approver`) | Security Lead D (synthetic system owner) |

## Related Files

- [../retest-and-closure-report.md](../retest-and-closure-report.md) - the template this example fills
- [remediation-tracker-example.md](./remediation-tracker-example.md) - tracker updated from this retest
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
