# 📈 Example: Executive Summary

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [executive summary template](../executive-summary.md) for the imaginary engagement in the [assessment report example](./security-assessment-report-example.md). The findings come from the repository's supply-chain lab fixtures. The client, people and decisions are invented.

## 🗂️ Engagement Context

| Field | Value |
| --- | --- |
| Engagement ID (`engagement_id`) | PNWC-EX-2026-001 |
| Client (`client_name`) | Example Org (synthetic), example.test |
| Report date (`report_date`) | 2026-11-29 |
| Audience (`audience`) | Example Org leadership and the engineering manager who owns the build pipeline |
| Scope summary (`scope_summary`) | Review of one set of dependency pins and two GitHub Actions workflow samples, done offline with pinned tools |
| Background (`background`) | Example Org asked whether its build inputs contain known vulnerable components or unsafe workflow patterns before it adopts them more widely |

## 📈 Overall Posture

| Field | Value |
| --- | --- |
| Overall posture (`overall_posture`) | Two issues need action before these inputs are reused. Both have known fixes |
| Basis (`posture_basis`) | One Critical and one High finding in the technical report; the patched pin and the hardened workflow sample both scanned clean in the same run |

## 📊 Risk Profile

| Risk Level | Count | Open | Closed |
| --- | --- | --- | --- |
| Critical | 1 | 1 | 0 |
| High | 1 | 1 | 0 |

| Field | Value |
| --- | --- |
| How findings were counted (`risk_counts_basis`) | One finding per root cause. zizmor's five planted audits and actionlint's warning on the same workflow are counted as one finding (F-002) |

## 🔑 Key Findings

| Ref. ID | Business Impact | Status |
| --- | --- | --- |
| F-001 | A build that parsed untrusted YAML with this library version could let an attacker run code on the build host | open |
| F-002 | Anyone who can open a pull request could try to run commands in the pipeline through the pull request title | open |

## 🧭 Recommendation Summary

| Field | Value |
| --- | --- |
| Recommendation summary (`recommendation_summary`) | Make dependency and workflow scanning a required check before merge, and pass untrusted event data to scripts through environment variables rather than inline expressions |

## 🗺️ Strategic Roadmap

| Field | Value |
| --- | --- |
| Near term (`roadmap_near_term`) | Update the pin and the workflow, then retest both findings |
| Longer term (`roadmap_long_term`) | Add an SBOM and advisory gate to every repository's CI, and review workflow permissions and triggers |
| Decision requested (`decision_requested`) | Approve making the scan a required check for all build repositories |

## Related Files

- [../executive-summary.md](../executive-summary.md) - the template this example fills
- [security-assessment-report-example.md](./security-assessment-report-example.md) - the technical report it summarizes
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
