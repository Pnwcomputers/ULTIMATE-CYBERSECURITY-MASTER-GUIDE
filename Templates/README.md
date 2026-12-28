# 🗂️ Report Templates

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Assessment reports, evidence worksheets and operational templates**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

**Section:** Templates · **Type:** Reference

</div>

---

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

## 📑 Table Of Contents

- [Templates](#-templates)
- [Filled Examples](#-filled-examples)
- [Choosing A Template](#-choosing-a-template)
- [How The Templates Connect](#-how-the-templates-connect)
- [Severity & Prioritization](#-severity--prioritization)
- [Writing Guidance](#️-writing-guidance)
- [Validation](#-validation)
- [Limits](#-limits)
- [Sources](#-sources)
- [See Also](#-see-also)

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

## 🧭 Choosing A Template

| Situation | Start with | Then |
| --- | --- | --- |
| Authorized test or assessment, full deliverable | [Security assessment report](./security-assessment-report.md) | One [vulnerability finding](./vulnerability-finding.md) per issue, an [executive summary](./executive-summary.md) for leadership |
| A single issue to hand to an owner | [Vulnerability finding](./vulnerability-finding.md) | Add it to the [remediation tracker](./remediation-tracker.md) |
| Fixes are in progress or due | [Remediation tracker](./remediation-tracker.md) | [Retest and closure report](./retest-and-closure-report.md) once fixes are in place |
| Suspected or confirmed incident | [Incident timeline](./incident-timeline.md) | [Evidence and chain of custody](./evidence-and-chain-of-custody.md) for every item collected |
| Proving a detection rule works | [Detection validation report](./detection-validation-report.md) | A finding for each failed dimension that needs a fix |
| Microsoft 365 or other baseline scan output | [Cloud configuration assessment](./cloud-configuration-assessment.md) | Its action plan feeds the [remediation tracker](./remediation-tracker.md) |

## 🔗 How The Templates Connect

```text
Assessment path
  security-assessment-report ──> vulnerability-finding (F-001, F-002, ...)
                         │                │
                         v                v
               executive-summary   remediation-tracker (POA&M rows keyed by finding ID)
                                          │
                                          v
                               retest-and-closure-report ──> tracker Retest Result updated

Incident path
  incident-timeline (events, actions) <──> evidence-and-chain-of-custody (items, transfers, hashes)
                         │
                         v
               incident report (e.g. PlayBooks/unauth_access.md 8.2)

Detection path
  detection lab evidence (ci-run-<id>.json) ──> detection-validation-report
```

- **Finding to closure.** The finding ID is the join key. Each finding becomes one or more tracker rows; the retest report records an outcome for each ID and the tracker's Retest Result must match it. Retest outcomes (`fixed`, `mitigated`, `accepted`, `still open`, `inconclusive`) are the [assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md#end-to-end-case-process) states, so nothing here adds a new case state.
- **Incident records.** The timeline holds what happened and what responders did; the custody record holds what was collected, who held it and how its integrity was checked. Timeline rows point to an evidence ID or a log query in their Evidence Ref column rather than pasting raw data. Both feed the incident report, for example the [unauthorized access playbook technical report](../PlayBooks/unauth_access.md#82-technical-report-template), and the after-action report that NIST SP 800-61 Rev. 3 RC.RP-06 describes as documenting "the incident itself, the response and recovery actions taken, and lessons learned."
- **Detection evidence.** The detection validation report is filled from a lab evidence file, not from memory. The [filled example](./examples/detection-validation-report-example.md) copies its cases from [ci-run-46219831976.json](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json) in the [Wazuh and Suricata detection lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md). Scores follow the [lab verification matrix](../Documentation/LAB-VERIFICATION-MATRIX.md#repeatable-test-sequence): observed, failed or not-tested per dimension.

## 📏 Severity & Prioritization

**CVSS v4.0 is the primary score.** FIRST published v4.0 on 2023-11-01; the current specification is Document Version 1.2 (2024-06-18). Record the full vector, which starts `CVSS:4.0`, and label every displayed score CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE so readers know which metric groups went into it.

**CVSS v3.1 is optional and legacy.** Record a `CVSS:3.1` vector when an upstream advisory publishes one or a consumer still requires it. The versions use different metrics (v3.1 has Scope and a two-value User Interaction; v4.0 adds Attack Requirements and splits impact into vulnerable-system and subsequent-system groups), so a v3.1 score is not a v4.0 score. Keep each with its own prefix and never relabel one as the other. Both versions share the same qualitative scale: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.

**Severity is not risk.** The FIRST v3.1 User Guide section 2.1 is titled "CVSS Measures Severity, not Risk", and the v4.0 User Guide says Base scores "should not be used alone to assess risk." Use the finding's severity basis field to say what else was weighed: exposure, compensating controls, data sensitivity, business impact.

**SSVC as an alternative.** CISA's Stakeholder-Specific Vulnerability Categorization prioritizes by decision rather than by number. Its decision points (Exploitation, Technical Impact, Automatable, Mission & Well-being) lead to Track, Track\*, Attend or Act. Use it when the question is "how urgently do we act?" rather than "how severe is this?", and record it next to CVSS, not instead of the vector. Use the [CISA SSVC calculator](https://www.cisa.gov/ssvc-calculator) and its guide rather than a copied tree, time-stamp the Exploitation answer, and write `Not assessed` when there is no mission context to judge (as in the lab-based examples).

**Canonical reference:** [Network audit playbook 7.1 vulnerability classification](../PlayBooks/NetworkAuditPlayBook.md#71-vulnerability-classification) — this section is a summary. Risk Level bands come from the playbook; the full field rules are in the [vulnerability finding template](./vulnerability-finding.md).

## ✍️ Writing Guidance

- **Separate observation from conclusion.** State what was seen, with its source, before what it means. The incident timeline marks each event `observed`, `inferred` or `reported` (a repository convention). NIST SP 800-86 section 3.4 asks that when an event "has two or more plausible explanations, each should be given due consideration in the reporting process", so list the explanations you ruled out and how.
- **Reference evidence, do not paste it.** Every claim in a finding or timeline row should point to an evidence ID, file name and SHA-256 recorded in the [custody record](./evidence-and-chain-of-custody.md) or an evidence manifest such as the [network audit playbook Section 6](../PlayBooks/NetworkAuditPlayBook.md#section-6-evidence-collection--screenshot-requirements) layout. A hash file shows whether a file changed after it was hashed; as the [Tsurugi Bento guide](../IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md) warns, it is not a signed custody record.
- **Make it reproducible.** Write reproduction steps another tester could repeat: tool name and version, exact command, target (reserved values in anything published), time in UTC, and expected versus actual result. NIST SP 800-115 section 8.3 notes the team can verify a fix "only if a mirror copy of the original test is performed", so the original steps are also the retest plan.
- **Write for each audience.** SP 800-115 section 8.2 says "a report may have multiple audiences, multiple report formats may be required". Keep the executive summary free of exploit detail and the technical findings free of sales language. SP 800-86 section 3.4 adds that senior management "might simply want a high-level overview".
- **Privacy and redaction.** SP 800-115 section 7.4.2 warns that assessment data would give an adversary "a blueprint and roadmap" and limits access to those who need it for their roles. Before a report leaves the engagement team, remove or mask credentials, session tokens, personal data and customer identifiers in screenshots and logs, and keep the raw evidence in controlled storage referenced by ID. For anything published in this repository, follow the [lab evidence and publication policy](../Documentation/LAB-VERIFICATION-MATRIX.md#evidence--publication-policy) and use only reserved names and addresses.
- **Say what was not tested.** Limitations, out-of-scope assets and `not-tested` dimensions belong in the report body, not a footnote. A clean result only covers what was actually tested.

## ✅ Validation

Run the check from the repository root. It uses only the Python standard library and makes no network requests:

```bash
python3 -B tools/validate_report_templates.py
python3 -B -m unittest tools/tests/test_report_templates.py -v
```

The [guide tests workflow](../.github/workflows/guide-tests.yml) runs both on every change under `Templates/` or `tools/`. The validator checks structure and grammar only. It does not compute CVSS scores, judge whether a finding is real, or check that a report's prose is accurate.

> [!NOTE]
> The examples use reserved values only: `example.test` names and addresses from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. The validator rejects other addresses, e-mail domains and URL hosts outside a short list of primary-source sites.

## 🚧 Limits

> [!IMPORTANT]
> These templates are documentation aids, not legal advice. Authorization, rules of engagement, evidence admissibility, breach notification and retention duties depend on contracts, jurisdiction and organizational policy. Get those reviewed by counsel or the responsible authority before relying on any record made with these templates.

- **Remediation deadlines are organizational.** Neither NIST SP 800-115 nor CISA SSVC sets day counts; SSVC describes relative urgency only. Record scheduled dates as agreed with each owner and cite the policy that set them.
- **Known conflict.** The [network audit playbook 7.1 bands](../PlayBooks/NetworkAuditPlayBook.md#71-vulnerability-classification) attach fixed remediation windows to each severity (for example, High "within 30 days"). These templates take the severity band from the playbook but not its deadlines.
- **Forensic standards.** The custody template follows NIST SP 800-86 and SWGDE practice, but it does not make a process conform to ISO/IEC 27037 or any accreditation scheme. Use the standard or scheme your organization or court requires.
- **Validation scope.** The validator checks structure and grammar only (see [Validation](#-validation)). A report that passes can still be wrong.

## 📚 Sources

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) (September 2008): sections 7.4.2, 8.2 and 8.3.
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) (August 2006): section 3.4 reporting factors.
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): RC.RP-06.
- [FIRST CVSS v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document) (Document Version 1.2, 2024-06-18) and [User Guide](https://www.first.org/cvss/v4.0/user-guide).
- [FIRST CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document) and [User Guide](https://www.first.org/cvss/v3.1/user-guide), section 2.1.
- [CISA SSVC](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc) and the [SSVC guide](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf) (November 2022).

<a id="related-files"></a>
<a id="see-also"></a>
## 📎 See Also

- [OWASP Cheat Sheet Series finding → fix lookup](../WebAppSecurity/owasp-cheat-sheet-series.md#finding--fix-quick-lookup): remediation references for report findings
- [Checklists](../Checklists/README.md)
- [Playbooks](../PlayBooks/README.md)
- [Glossary](../GLOSSARY.md)
- [schema.json](./schema.json) - required headings, fields and value rules
- [../tools/validate_report_templates.py](../tools/validate_report_templates.py) - validator
- [../tools/tests/test_report_templates.py](../tools/tests/test_report_templates.py) - regression tests

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
