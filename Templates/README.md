# 🗂️ Report Templates

_Last reviewed: 2026-11-29_

**Prerequisites:** [Assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md) · [Network audit playbook, Section 7](../PlayBooks/NetworkAuditPlayBook.md#section-7-post-testing-analysis--reporting) · [Lab verification matrix](../Documentation/LAB-VERIFICATION-MATRIX.md).

## 🎯 Purpose

Report templates for authorized assessments, incident response, evidence handling, detection validation and remediation follow-up, with a filled example of each and a CI check on their structure.

## ⚙️ Function

Each template has fixed headings, double-brace field placeholders, and `<!-- -->` guidance comments that cite their primary source. [`schema.json`](./schema.json) lists the required headings, fields, tables and allowed values for every template. [`tools/validate_report_templates.py`](../tools/validate_report_templates.py) checks the templates and the examples against it, and checks every CVSS v4.0 and v3.1 vector against the FIRST grammar.

## 🏆 Goal

Reports that state their scope, method, evidence and basis for severity, and that link to the repository's canonical procedures instead of redefining severity bands or case states.

## 📋 When To Use

- Starting a client deliverable, incident record or custody log.
- Reviewing a draft report for missing sections.
- Teaching report writing with worked examples drawn from this repository's own lab evidence.

## 📄 Templates

| Template | Description |
| --- | --- |
| [Security assessment report](./security-assessment-report.md) | Full technical report: scope, limitations, methodology, findings and POA&M |
| [Vulnerability finding](./vulnerability-finding.md) | One finding with CVSS v4.0, optional v3.1, SSVC, CWE and CAPEC fields |
| [Executive summary](./executive-summary.md) | Leadership summary with posture, risk profile and roadmap |
| [Remediation tracker](./remediation-tracker.md) | POA&M table with a [CSV companion](./remediation-tracker.csv) |
| [Retest and closure report](./retest-and-closure-report.md) | Before and after evidence, retest outcome and closure decision |
| [Incident timeline](./incident-timeline.md) | Event timeline, action log and after-action summary |
| [Evidence and chain of custody](./evidence-and-chain-of-custody.md) | Evidence inventory, custody transfers and integrity checks |
| [Detection validation report](./detection-validation-report.md) | Test cases and six-dimension scores for detection rules |
| [Cloud configuration assessment](./cloud-configuration-assessment.md) | Baseline results, reviewer triage and action plan for ScubaGear-style output |

## 🧪 Filled Examples

| Example | Derived from |
| --- | --- |
| [Assessment report](./examples/security-assessment-report-example.md) | Supply-chain lab CI evidence |
| [Vulnerability finding F-001](./examples/vulnerability-finding-example.md) | Supply-chain lab CI evidence and GitHub advisory GHSA-8q59-q68h-6hv4 |
| [Executive summary](./examples/executive-summary-example.md) | The assessment report example |
| [Remediation tracker](./examples/remediation-tracker-example.md) | The assessment report example, with a [CSV copy](./examples/remediation-tracker-example.csv) |
| [Retest and closure](./examples/retest-and-closure-report-example.md) | Paired vulnerable and patched supply-chain lab cases |
| [Incident timeline](./examples/incident-timeline-example.md) | Detection lab canary alert, used as a tabletop exercise |
| [Evidence and chain of custody](./examples/evidence-and-chain-of-custody-example.md) | Detection lab input and event hashes |
| [Detection validation](./examples/detection-validation-report-example.md) | Detection lab CI evidence, all 20 cases |
| [Cloud configuration assessment](./examples/cloud-configuration-assessment-example.md) | SCuBA baseline text from ScubaGear v2.0.0; results are invented |

## ✅ Validation

Run the check from the repository root. It uses only the Python standard library and makes no network requests:

```bash
python3 -B tools/validate_report_templates.py
python3 -B -m unittest tools/tests/test_report_templates.py -v
```

The [guide tests workflow](../.github/workflows/guide-tests.yml) runs both on every change under `Templates/` or `tools/`. The validator checks structure and grammar only. It does not compute CVSS scores, judge whether a finding is real, or check that a report's prose is accurate.

> [!NOTE]
> The examples use reserved values only: `example.test` names and addresses from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. The validator rejects other addresses, e-mail domains and URL hosts outside a short list of primary-source sites.

## ⚠️ Known Conflict

The [network audit playbook 7.1 bands](../PlayBooks/NetworkAuditPlayBook.md#71-vulnerability-classification) attach fixed remediation windows to each severity (for example, High "within 30 days"). Neither NIST SP 800-115 nor CISA SSVC sets day counts, so these templates take the severity band from the playbook but record remediation dates as agreed with each owner.

## See also

- [Checklists](../Checklists/README.md)
- [Playbooks](../PlayBooks/README.md)
- [Glossary](../GLOSSARY.md)

## Related Files

- [schema.json](./schema.json) - required headings, fields and value rules
- [../tools/validate_report_templates.py](../tools/validate_report_templates.py) - validator
- [../tools/tests/test_report_templates.py](../tools/tests/test_report_templates.py) - regression tests

---

[⬅️ Back to Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
