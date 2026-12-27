# ⚖️ Decision Records: Legal, Insurance & Regulatory

_Last reviewed: 2026-11-29 (facts as of that date, each labelled with its jurisdiction and source; later amendments, guidance and court decisions are not tracked here)_

> [!CAUTION]
> **Not legal advice.** This page lists dated facts from official sources so a response team knows which questions to put to counsel. It does not say whether any obligation applies to your organization, and it covers only the instruments listed. State, sector, contractual and non-US obligations beyond those named here are not covered. Decisions about notification, disclosure and payment belong to authorized decision-makers advised by qualified counsel. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Recovery index](./README.md) · [Tabletop & functional exercises](./exercises-tabletop-and-functional.md)

## 🎯 Purpose

Give recovery leads a decision-record format, and a dated reference of the reporting, disclosure, sanctions and insurance facts that most often shape decisions during a destructive incident.

## ⚙️ Function

Each fact is quoted or paraphrased from the primary source named next to it, with its date and jurisdiction. The decision-record template captures who decided what, when, on which facts and with which advice, which also supports CSF 2.0 RC.RP-06 (end of recovery declared on criteria, documentation completed) and the RC.CO communication outcomes.

## 🏆 Goal

Every significant recovery decision is written down at the time it is made, with the authority, facts and advice behind it, so that later reviews, regulators and insurers can see the basis for it.

## 📋 When To Use

- Preparing the incident response plan's decision and notification sections.
- During an incident, from the first "is this material / notifiable?" question to the declaration that recovery has ended.
- In [tabletop exercises](./exercises-tabletop-and-functional.md), to practise who decides.

---

## 🗂️ Decision Record Template

| Field | Content |
| --- | --- |
| Decision ID & title | For example "D-07 Restore finance file shares from snapshot taken before the event" |
| Date & time (UTC) | When the decision was made |
| Decision-maker & authority | Name, role, and the plan section or delegation that gives the authority |
| Facts relied on | What was known at the time, with evidence references |
| Options considered | Including "do nothing" and "wait for more information" |
| Advice received | Counsel, insurer, law enforcement, regulator contact, with dates |
| Decision & rationale | What was decided and why |
| Notifications triggered | Who must be told, by when, and when it was actually sent |
| Review date | When the decision is re-examined as facts change |

Typical decisions to record: declaring the incident; choosing the restore point; rebuild versus restore for directory services; each notification or disclosure determination; any contact about a ransom demand; declaring the end of recovery against written criteria.

## 📣 Recovery Communication (NIST)

| Outcome | Recommendation (NIST SP 800-61r3, Table 3) |
| --- | --- |
| RC.CO-03 | R1: "Securely share recovery information, including restoration progress, consistent with response plans and information sharing agreements." R2: regularly update senior leadership on recovery status for major incidents. R3 and R4: follow supplier contract rules for incident information sharing and coordinate crisis communication with critical suppliers |
| RC.CO-04 | R1: "Follow the organization's breach notification procedures for recovering from a data breach incident." R2: "Explain the steps being taken to recover from the incident and to prevent a recurrence." |
| RC.RP-06 | R1: "Prepare an after-action report that documents the incident itself, the response and recovery actions taken, and lessons learned." |

## 🇺🇸 United States (Federal)

### SEC Form 8-K Item 1.05 (Public Companies)

Source: SEC final rule, [Release No. 33-11216](https://www.sec.gov/files/rules/final/2023/33-11216.pdf), dated July 26, 2023; amendments effective September 5, 2023.

- "An Item 1.05 Form 8-K must be filed within four business days of determining an incident was material."
- Companies "must make their materiality determinations 'without unreasonable delay.'"
- Filing may be delayed if the Attorney General determines that disclosure would pose a substantial risk to national security or public safety and notifies the Commission in writing: initially up to 30 days, extendable by up to 30 more, and in extraordinary circumstances up to a final 60 days for national security.
- Information not determined or unavailable at filing time goes in an amendment to the Form 8-K.
- Compliance dates for Item 1.05: December 18, 2023 for registrants other than smaller reporting companies; June 15, 2024 for smaller reporting companies.

Whether the rule has since been amended or rescinded was not confirmed from an official SEC source for this review; check [sec.gov](https://www.sec.gov/) before relying on it.

### OFAC Sanctions Risk Of Ransom Payments

Source: U.S. Treasury OFAC, [Updated Advisory on Potential Sanctions Risks for Facilitating Ransomware Payments](https://ofac.treasury.gov/media/912981/download?inline=), dated September 21, 2021. It "updates and supersedes" OFAC's October 1, 2020 advisory.

- "The U.S. government strongly discourages all private companies and citizens from paying ransom or extortion demands".
- "OFAC may impose civil penalties for sanctions violations based on strict liability", meaning liability can arise even without knowing the transaction was prohibited.
- Licence applications for ransomware payments are reviewed "on a case-by-case basis with a presumption of denial."
- A self-initiated, complete report to law enforcement or relevant agencies such as CISA "made as soon as possible after discovery of an attack", and full ongoing cooperation, are each treated as "a significant mitigating factor" in OFAC's enforcement response.
- The advisory names companies that facilitate payments, "including financial institutions, cyber insurance firms, and companies involved in digital forensics and incident response", as also potentially at risk.

The CISA #StopRansomware Guide (PDF cover "Publication: October 2023") states: "The authoring organizations do not recommend paying ransom."

### CIRCIA (Critical Infrastructure Reporting)

Source: [CISA CIRCIA page](https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/cyber-incident-reporting-critical-infrastructure-act-2022-circia), read 2026-11-29.

- Status: "CISA continues to work on the final rule." Until the final rule takes effect, "organizations are not required to submit covered cyber incident or ransom payment reports under CIRCIA."
- Once in force, the statute's deadlines are: covered cyber incidents "no later than 72 hours from the time the entity reasonably believes the incident occurred", and ransom payments "within 24 hours" of payment.
- The proposed rule was published in the Federal Register on April 4, 2024 (89 FR 23644), with comments accepted through July 3, 2024.

## 🇪🇺 European Union

### GDPR Articles 33 & 34 (Personal Data Breaches)

Source: Regulation (EU) 2016/679, [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj). The EUR-Lex text could not be retrieved during this review; the wording below was checked against the article text reproduced in the EDPB's [Guidelines 9/2022 on personal data breach notification under GDPR](https://www.edpb.europa.eu/system/files/2023-04/edpb_guidelines_202209_personal_data_breach_notification_v2.0_en.pdf), version 2.0, adopted 28 March 2023.

- **Article 33(1), to the supervisory authority:** the controller notifies "without undue delay and, where feasible, not later than 72 hours after having become aware of it", "unless the personal data breach is unlikely to result in a risk to the rights and freedoms of natural persons."
- **Article 34(1), to data subjects:** when the breach is "likely to result in a high risk to the rights and freedoms of natural persons, the controller shall communicate the personal data breach to the data subject without undue delay."

The EDPB guidelines treat loss of availability as a breach type; one of their examples of loss is "where the only copy of a set of personal data has been encrypted by ransomware". They also note that ransomware "could lead to a temporary loss of availability if the data can be restored from backup", while the intrusion itself may still require notification. Ask counsel how this applies to your case.

## 🛡️ Insurance

- NIST IR 8374r1 (June 2026) recommends: "Consider Ransomware Insurance. Cyber insurance, especially for small and medium size businesses, can help alleviate the financial pressure of a ransomware event, helping to keep organizations operational during response and recovery. (GV.RM-03)"
- Policy terms (notification windows, approved responder panels, consent before paying costs) are contractual and vary by policy. Record the policy's notice requirements and contacts in the plan before an incident, and log each insurer contact as a decision-record entry.
- The OFAC advisory above lists cyber insurance firms among the facilitators that may face sanctions risk.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Known-clean rebuild](./known-clean-rebuild.md): the end-of-incident declaration in CISA step 18
- [Cybersecurity playbooks: data breach response](../../PlayBooks/cybersecurity_playbooks.md#playbook-3-data-breach-response)
- [Legal notice](../../LEGAL.md)
- [README.md](README.md) - Recovery section index
- [exercises-tabletop-and-functional.md](exercises-tabletop-and-functional.md) - Practising these decisions
- [../README.md](../README.md) - Incident Response section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
