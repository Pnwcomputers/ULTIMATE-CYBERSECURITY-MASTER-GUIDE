# 📡 HackRF RF Audit: Engagement Run Sheet

**⚡ Jump to:** [Engagement At A Glance](#-engagement-at-a-glance) · [Section 2: Pre-Engagement Checklist](#️-section-2-pre-engagement-checklist) · [Section 6: Protocol & Device Audit Procedures](#-section-6-protocol--device-audit-procedures) · [Section 12: Troubleshooting & Quick Reference](#-section-12-troubleshooting--quick-reference)

## 🎯 Purpose

Run sheet for an authorized HackRF engagement: what to agree, do, record and deliver at each phase. The commands, settings and explanations live in the [HackRF guide](../SDR/hackrf.md). It follows the same engagement-oriented format as the [Wireless & Network Security Audit Playbook](NetworkAuditPlayBook.md): preparation, testing, evidence, analysis, and reporting.

## ⚙️ Function

Each section is one phase: a short checklist to work through on the job, then a table linking to the exact procedure in the full guide. Section numbers match the guide.

## 🏆 Goal

Finish with a signed-off scope, complete evidence, findings the client can act on and a retest date, without missing a step on site.

## 📋 When To Use

- Troubleshooting intermittent wireless connectivity or suspected interference.
- Establishing an RF baseline for an office, home lab, or client facility.
- Auditing owned sensors, wireless peripherals, remotes, and telemetry devices.
- Measuring relative RF leakage outside a designated area.
- Checking whether known devices emit unexpected or identifying information.
- Comparing equipment before and after repair, relocation, or configuration changes.
- Investigating proprietary protocols and testing an isolated development receiver.
- Performing portable surveys using HackRF with PortaPack.

**Scope note:** Commands in the full guide were checked against upstream documentation and source. No HackRF hardware was available to execute them during authoring, so validate each one on your own kit first.

![Conceptual receive-only survey and evidence workflow, with controlled bench transmission shown separately](../assets/diagrams/hackrf-audit-evidence-workflow.svg)

*Conceptual workflow; actual capability depends on the receiver chain, software, target protocol, and assessment scope.*

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Field Surveys, Signal Analysis, Device Audits & Controlled Bench Testing](#-field-surveys-signal-analysis-device-audits--controlled-bench-testing)
- [Engagement At A Glance](#-engagement-at-a-glance)
- [Section 1: Capabilities & Limits](#️-section-1-capabilities--limits)
- [Section 2: Pre-Engagement Checklist](#️-section-2-pre-engagement-checklist)
- [Section 3: Equipment, Software & Validation](#-section-3-equipment-software--validation)
- [Section 4: Spectrum Discovery & Baseline Surveys](#-section-4-spectrum-discovery--baseline-surveys)
- [Section 5: Focused IQ Capture & Signal Analysis](#-section-5-focused-iq-capture--signal-analysis)
- [Section 6: Protocol & Device Audit Procedures](#-section-6-protocol--device-audit-procedures)
- [Section 7: Interference, Leakage & Monitoring](#-section-7-interference-leakage--monitoring)
- [Section 8: Controlled Bench Security Tests](#-section-8-controlled-bench-security-tests)
- [Section 9: PortaPack / Mayhem Field Workflow](#-section-9-portapack--mayhem-field-workflow)
- [Section 10: Documentation & Evidence](#-section-10-documentation--evidence)
- [Section 11: Analysis, Remediation & Reporting](#-section-11-analysis-remediation--reporting)
- [Section 12: Troubleshooting & Quick Reference](#-section-12-troubleshooting--quick-reference)
- [Section 13: References & Document Control](#️-section-13-references--document-control)
- [Section 14: Repository Cross-Reference & Consistency Review](#️-section-14-repository-cross-reference--consistency-review)
- [End Of Playbook](#-end-of-playbook)
- [See Also](#-see-also)

<a id="hackrf-rf-spectrum--wireless-security-audit-playbook"></a>
<a id="field-surveys-signal-analysis-device-audits--controlled-bench-testing"></a>
## 🧪 Field Surveys, Signal Analysis, Device Audits & Controlled Bench Testing

**Version 2.0**  
**Last Updated: December 25, 2026**

> [!CAUTION]
> **Authorized use only.** Field work in this playbook is receive-only. A client can authorize testing of their own
> equipment; that does not authorize transmitting on a frequency or intercepting third-party communications.
> Transmit tests belong on an isolated bench under Section 8. See [LEGAL.md](../LEGAL.md).

<a id="engagement-at-a-glance"></a>
## ⚡ Engagement At A Glance

| Phase | Done When |
|---|---|
| [Scope](#section-2-pre-engagement-checklist) | Written scope, handling rules and stop conditions are agreed |
| [Prepare](#section-3-equipment-software--validation) | The receive chain detects a known owned source |
| [Survey](#section-4-spectrum-discovery--baseline-surveys) | Agreed bands, locations and periods are covered or listed as gaps |
| [Capture & Analyze](#section-5-focused-iq-capture--signal-analysis) | Each question has labelled evidence or a stated limitation |
| [Bench Test](#section-8-controlled-bench-security-tests) (only if in scope) | Results have positive controls and independent observation |
| [Report](#section-11-analysis-remediation--reporting) | Findings, limitations, owners and a retest date are delivered |

<a id="section-1-capabilities--limits"></a>
## ⚠️ Section 1: Capabilities & Limits

Confirm HackRF can answer the client's question before quoting the work.

- [ ] Match each requested item to the capability matrix; note anything that needs a different receiver, decoder or calibrated instrument.
- [ ] Agree which evidence level the report will claim: energy detected, signal characterized, decoded, attributed or receiver-tested.

| Topic | Full Procedure |
|---|---|
| <a id="11-understand-the-hardware"></a>Understand the Hardware | [HackRF guide 1.1](../SDR/hackrf.md#11-understand-the-hardware) |
| <a id="12-audit-capability-matrix"></a>Audit Capability Matrix | [HackRF guide 1.2](../SDR/hackrf.md#12-audit-capability-matrix) |
| <a id="13-follow-the-evidence-ladder"></a>Follow the Evidence Ladder | [HackRF guide 1.3](../SDR/hackrf.md#13-follow-the-evidence-ladder) |

<a id="section-2-pre-engagement-checklist"></a>
## ☑️ Section 2: Pre-Engagement Checklist

Nothing is collected until this phase is signed off.

- [ ] Get written scope: sites, owned devices, bands, collection locations and time windows.
- [ ] Record whether the job is spectrum-only, includes payload decoding, or includes bench transmission.
- [ ] Agree handling, retention and deletion rules for incidental third-party signals.
- [ ] Record the emergency contact, stop conditions and business-critical devices.
- [ ] Turn the client's concerns into questions with a stated evidence requirement, then plan locations and durations to match.

| Topic | Full Procedure |
|---|---|
| <a id="21-scope--authorization"></a>Scope & Authorization | [HackRF guide 2.1](../SDR/hackrf.md#21-scope--authorization) |
| <a id="22-define-the-questions-before-scanning"></a>Define the Questions Before Scanning | [HackRF guide 2.2](../SDR/hackrf.md#22-define-the-questions-before-scanning) |
| <a id="23-plan-coverage"></a>Plan Coverage | [HackRF guide 2.3](../SDR/hackrf.md#23-plan-coverage) |

<a id="section-3-equipment-software--validation"></a>
## ✅ Section 3: Equipment, Software & Validation

Prepare and prove the kit before arriving on site.

- [ ] Pack against the field kit list and record serials, firmware and tool versions.
- [ ] Create the case workspace so every file has a home before the first capture.
- [ ] Validate the receive chain with a known owned source. If this fails, stop: nothing recorded afterwards is reliable.

| Topic | Full Procedure |
|---|---|
| <a id="31-field-kit"></a>Field Kit | [HackRF guide 3.1](../SDR/hackrf.md#31-field-kit) |
| <a id="32-host-software"></a>Host Software | [HackRF guide 3.2](../SDR/hackrf.md#32-host-software) |
| <a id="repository-setup-references"></a>Repository Setup References | [HackRF guide](../SDR/hackrf.md#repository-setup-references) |
| <a id="33-create-an-engagement-workspace"></a>Create an Engagement Workspace | [HackRF guide 3.3](../SDR/hackrf.md#33-create-an-engagement-workspace) |
| <a id="34-validate-the-receive-chain"></a>Validate the Receive Chain | [HackRF guide 3.4](../SDR/hackrf.md#34-validate-the-receive-chain) |

<a id="section-4-spectrum-discovery--baseline-surveys"></a>
## 📡 Section 4: Spectrum Discovery & Baseline Surveys

Survey broadly, receive-only.

- [ ] Sweep the agreed bands at each location with the planned antenna.
- [ ] Repeat at the agreed operating periods and keep the original CSV and tool log.
- [ ] List candidate signals for focused capture; record bands, areas and times you did not observe.

| Topic | Full Procedure |
|---|---|
| <a id="41-broad-discovery"></a>Broad Discovery | [HackRF guide 4.1](../SDR/hackrf.md#41-broad-discovery) |
| <a id="42-focused-band-examples"></a>Focused Band Examples | [HackRF guide 4.2](../SDR/hackrf.md#42-focused-band-examples) |
| <a id="43-interpret-sweep-csv-correctly"></a>Interpret Sweep CSV Correctly | [HackRF guide 4.3](../SDR/hackrf.md#43-interpret-sweep-csv-correctly) |
| <a id="44-occupancy--baseline-comparisons"></a>Occupancy & Baseline Comparisons | [HackRF guide 4.4](../SDR/hackrf.md#44-occupancy--baseline-comparisons) |

<a id="section-5-focused-iq-capture--signal-analysis"></a>
## 📡 Section 5: Focused IQ Capture & Signal Analysis

Capture only what a question needs.

- [ ] Capture a known owned device first as a positive control.
- [ ] Check storage headroom, then record short, labelled captures with metadata.
- [ ] Keep the original IQ untouched; do analysis on copies.

| Topic | Full Procedure |
|---|---|
| <a id="51-capture-a-known-owned-device"></a>Capture a Known Owned Device | [HackRF guide 5.1](../SDR/hackrf.md#51-capture-a-known-owned-device) |
| <a id="52-storage-planning"></a>Storage Planning | [HackRF guide 5.2](../SDR/hackrf.md#52-storage-planning) |
| <a id="53-import-without-corrupting-interpretation"></a>Import Without Corrupting Interpretation | [HackRF guide 5.3](../SDR/hackrf.md#53-import-without-corrupting-interpretation) |
| <a id="54-analysis-checklist"></a>Analysis Checklist | [HackRF guide 5.4](../SDR/hackrf.md#54-analysis-checklist) |
| <a id="55-metadata"></a>Metadata | [HackRF guide 5.5](../SDR/hackrf.md#55-metadata) |

<a id="section-6-protocol--device-audit-procedures"></a>
## 📜 Section 6: Protocol & Device Audit Procedures

Pick the procedure for the device in scope.

- [ ] Follow the matching row below, and skip device classes that are out of scope.
- [ ] Attribute every decoded device to an owned asset, or label it incidental.

| Topic | Full Procedure |
|---|---|
| <a id="61-sub-ghz-sensors-weather-stations--telemetry"></a>Sub-GHz Sensors, Weather Stations & Telemetry | [HackRF guide 6.1](../SDR/hackrf.md#61-sub-ghz-sensors-weather-stations--telemetry) |
| <a id="62-owned-remotes-buttons--simple-controllers"></a>Owned Remotes, Buttons & Simple Controllers | [HackRF guide 6.2](../SDR/hackrf.md#62-owned-remotes-buttons--simple-controllers) |
| <a id="63-wi-fi-spectrum--coexistence-audit"></a>Wi-Fi Spectrum & Coexistence Audit | [HackRF guide 6.3](../SDR/hackrf.md#63-wi-fi-spectrum--coexistence-audit) |
| <a id="64-bluetooth--ble"></a>Bluetooth & BLE | [HackRF guide 6.4](../SDR/hackrf.md#64-bluetooth--ble) |
| <a id="65-zigbee-thread--ieee-802154"></a>Zigbee, Thread & IEEE 802.15.4 | [HackRF guide 6.5](../SDR/hackrf.md#65-zigbee-thread--ieee-802154) |
| <a id="66-lora--lorawan--other-lpwan-telemetry"></a>LoRa / LoRaWAN & Other LPWAN Telemetry | [HackRF guide 6.6](../SDR/hackrf.md#66-lora--lorawan--other-lpwan-telemetry) |
| <a id="67-z-wave--other-homebuilding-automation"></a>Z-Wave & Other Home/Building Automation | [HackRF guide 6.7](../SDR/hackrf.md#67-z-wave--other-homebuilding-automation) |
| <a id="68-wireless-peripherals-microphones--audio-equipment"></a>Wireless Peripherals, Microphones & Audio Equipment | [HackRF guide 6.8](../SDR/hackrf.md#68-wireless-peripherals-microphones--audio-equipment) |
| <a id="69-nfc-hf-rfid--uhf-rfid"></a>NFC, HF RFID & UHF RFID | [HackRF guide 6.9](../SDR/hackrf.md#69-nfc-hf-rfid--uhf-rfid) |
| <a id="610-gnss-receiver-interference-investigation"></a>GNSS Receiver Interference Investigation | [HackRF guide 6.10](../SDR/hackrf.md#610-gnss-receiver-interference-investigation) |
| <a id="611-cellular-dect--other-managed-radio-systems"></a>Cellular, DECT & Other Managed Radio Systems | [HackRF guide 6.11](../SDR/hackrf.md#611-cellular-dect--other-managed-radio-systems) |
| <a id="612-broadcast-aviationmarine-telemetry--satellite-reception"></a>Broadcast, Aviation/Marine Telemetry & Satellite Reception | [HackRF guide 6.12](../SDR/hackrf.md#612-broadcast-aviationmarine-telemetry--satellite-reception) |
| <a id="613-proprietary-24-ghz-peripherals--nrf24-class-devices"></a>Proprietary 2.4 GHz Peripherals & nRF24-Class Devices | [HackRF guide 6.13](../SDR/hackrf.md#613-proprietary-24-ghz-peripherals--nrf24-class-devices) |

<a id="section-7-interference-leakage--monitoring"></a>
## 🚨 Section 7: Interference, Leakage & Monitoring

Use this phase for interference, leakage or repeat-visit work.

- [ ] Correlate RF captures with affected-system logs; a coincident peak is not a cause.
- [ ] Match antenna, gain, location and settings before comparing two visits.
- [ ] Report leakage as relative reception under stated conditions, not as a calibrated measurement.

| Topic | Full Procedure |
|---|---|
| <a id="71-interference-investigation"></a>Interference Investigation | [HackRF guide 7.1](../SDR/hackrf.md#71-interference-investigation) |
| <a id="72-approximate-source-localization"></a>Approximate Source Localization | [HackRF guide 7.2](../SDR/hackrf.md#72-approximate-source-localization) |
| <a id="73-rf-leakage--boundary-survey"></a>RF Leakage / Boundary Survey | [HackRF guide 7.3](../SDR/hackrf.md#73-rf-leakage--boundary-survey) |
| <a id="74-equipment-noise--emc-pre-compliance-checks"></a>Equipment Noise / EMC Pre-Compliance Checks | [HackRF guide 7.4](../SDR/hackrf.md#74-equipment-noise--emc-pre-compliance-checks) |
| <a id="75-antenna-filter--placement-comparisons"></a>Antenna, Filter & Placement Comparisons | [HackRF guide 7.5](../SDR/hackrf.md#75-antenna-filter--placement-comparisons) |
| <a id="76-repeated-monitoring--baseline-drift"></a>Repeated Monitoring & Baseline Drift | [HackRF guide 7.6](../SDR/hackrf.md#76-repeated-monitoring--baseline-drift) |
| <a id="77-unintentional-information-leakage--em-research-triage"></a>Unintentional Information Leakage & EM Research Triage | [HackRF guide 7.7](../SDR/hackrf.md#77-unintentional-information-leakage--em-research-triage) |

<a id="section-8-controlled-bench-security-tests"></a>
## 🧪 Section 8: Controlled Bench Security Tests

Only with explicit active-test scope, on an isolated bench.

- [ ] Do not start until every bench precondition is ticked.
- [ ] Test an owned development device with an inert output, never an operational access, vehicle, alarm, medical or safety system.
- [ ] Observe the result independently: HackRF is half duplex and cannot watch the reply while it transmits.

| Topic | Full Procedure |
|---|---|
| <a id="81-bench-preconditions"></a>Bench Preconditions | [HackRF guide 8.1](../SDR/hackrf.md#81-bench-preconditions) |
| <a id="82-freshness--replay-resistance-assessment"></a>Freshness / Replay-Resistance Assessment | [HackRF guide 8.2](../SDR/hackrf.md#82-freshness--replay-resistance-assessment) |
| <a id="83-message-integrity--authentication"></a>Message Integrity / Authentication | [HackRF guide 8.3](../SDR/hackrf.md#83-message-integrity--authentication) |
| <a id="84-state-counter--restart-behavior"></a>State, Counter & Restart Behavior | [HackRF guide 8.4](../SDR/hackrf.md#84-state-counter--restart-behavior) |
| <a id="85-receiver-robustness"></a>Receiver Robustness | [HackRF guide 8.5](../SDR/hackrf.md#85-receiver-robustness) |
| <a id="86-findings--remediation"></a>Findings & Remediation | [HackRF guide 8.6](../SDR/hackrf.md#86-findings--remediation) |

<a id="section-9-portapack--mayhem-field-workflow"></a>
## 🔄 Section 9: PortaPack / Mayhem Field Workflow

For portable work without a laptop.

- [ ] Match firmware and SD card assets before leaving the bench.
- [ ] Hand captures to the host workflow for analysis and hashing the same day.

| Topic | Full Procedure |
|---|---|
| <a id="91-preparation"></a>Preparation | [HackRF guide 9.1](../SDR/hackrf.md#91-preparation) |
| <a id="92-field-procedure"></a>Field Procedure | [HackRF guide 9.2](../SDR/hackrf.md#92-field-procedure) |
| <a id="93-host-handoff"></a>Host Handoff | [HackRF guide 9.3](../SDR/hackrf.md#93-host-handoff) |

<a id="section-10-documentation--evidence"></a>
## 🧾 Section 10: Documentation & Evidence

Log as you go, not from memory.

- [ ] Fill one activity log entry per observation and give it an evidence ID.
- [ ] Check each activity against the minimum-evidence table before leaving site.
- [ ] Hash the finished evidence set, then restrict access to raw files.

| Topic | Full Procedure |
|---|---|
| <a id="101-activity-log-template"></a>Activity Log Template | [HackRF guide 10.1](../SDR/hackrf.md#101-activity-log-template) |
| <a id="102-evidence-requirements-by-activity"></a>Evidence Requirements by Activity | [HackRF guide 10.2](../SDR/hackrf.md#102-evidence-requirements-by-activity) |
| <a id="103-hash-finalized-evidence"></a>Hash Finalized Evidence | [HackRF guide 10.3](../SDR/hackrf.md#103-hash-finalized-evidence) |
| <a id="104-minimize-incidental-collection"></a>Minimize Incidental Collection | [HackRF guide 10.4](../SDR/hackrf.md#104-minimize-incidental-collection) |

<a id="section-11-analysis-remediation--reporting"></a>
## 📝 Section 11: Analysis, Remediation & Reporting

Turn observations into findings the client can act on.

- [ ] Classify each result as confirmed, probable, unresolved or not observed under tested conditions.
- [ ] Write findings with the template, stating limitations and untested assumptions.
- [ ] Deliver the report, assign owners and dates, and book the retest.

| Topic | Full Procedure |
|---|---|
| <a id="111-classify-results"></a>Classify Results | [HackRF guide 11.1](../SDR/hackrf.md#111-classify-results) |
| <a id="112-finding-template"></a>Finding Template | [HackRF guide 11.2](../SDR/hackrf.md#112-finding-template) |
| <a id="113-final-report-structure"></a>Final Report Structure | [HackRF guide 11.3](../SDR/hackrf.md#113-final-report-structure) |
| <a id="114-retest-checklist"></a>Retest Checklist | [HackRF guide 11.4](../SDR/hackrf.md#114-retest-checklist) |

<a id="section-12-troubleshooting--quick-reference"></a>
## 🩹 Section 12: Troubleshooting & Quick Reference

Before packing up and before sending the report.

- [ ] Work through the field completion checklist.
- [ ] Return to the problems table if a capture looks wrong.

| Topic | Full Procedure |
|---|---|
| <a id="121-common-problems"></a>Common Problems | [HackRF guide 12.1](../SDR/hackrf.md#121-common-problems) |
| <a id="122-command-reminders"></a>Command Reminders | [HackRF guide 12.2](../SDR/hackrf.md#122-command-reminders) |
| <a id="123-field-completion-checklist"></a>Field Completion Checklist | [HackRF guide 12.3](../SDR/hackrf.md#123-field-completion-checklist) |

<a id="section-13-references--document-control"></a>
## 🛡️ Section 13: References & Document Control

Sources, version and ownership for the full procedure.

| Topic | Full Procedure |
|---|---|
| <a id="primary-references"></a>Primary References | [HackRF guide](../SDR/hackrf.md#primary-references) |
| <a id="document-control"></a>Document Control | [HackRF guide](../SDR/hackrf.md#document-control) |
| <a id="related-files"></a>Related Files | [HackRF guide](../SDR/hackrf.md#related-files) |

<a id="section-14-repository-cross-reference--consistency-review"></a>
## 🖼️ Section 14: Repository Cross-Reference & Consistency Review

Repository consistency notes kept with the full guide.

| Topic | Full Procedure |
|---|---|
| <a id="141-review-scope"></a>Review Scope | [HackRF guide 14.1](../SDR/hackrf.md#141-review-scope) |
| <a id="142-companion-document-map"></a>Companion Document Map | [HackRF guide 14.2](../SDR/hackrf.md#142-companion-document-map) |
| <a id="143-corrections--compatibility-notes"></a>Corrections & Compatibility Notes | [HackRF guide 14.3](../SDR/hackrf.md#143-corrections--compatibility-notes) |
| <a id="144-additional-mentions--navigation"></a>Additional Mentions & Navigation | [HackRF guide 14.4](../SDR/hackrf.md#144-additional-mentions--navigation) |
| <a id="145-revision-history"></a>Revision History | [HackRF guide 14.5](../SDR/hackrf.md#145-revision-history) |

<a id="end-of-playbook"></a>
## 🏁 End Of Playbook

Change procedures in the [HackRF guide](../SDR/hackrf.md), not here. Review this run sheet when the guide's section numbering or the engagement process changes.

| Version | Change |
|---|---|
| 1.0 – 1.1 | September 2026: full standalone procedure. That text now lives in the [HackRF guide](../SDR/hackrf.md), including the parts that were unique to this copy. |
| 2.0 | December 25, 2026: reduced to an engagement run sheet. Every earlier section address on this page still works. |

<a id="see-also"></a>
## 📎 See Also

- [HackRF RF Spectrum & Wireless Security Audit Guide](../SDR/hackrf.md) — canonical procedures, commands and templates
- [Wireless & Network Security Audit Playbook](./NetworkAuditPlayBook.md)
- [Report Templates](../Templates/README.md)
- [Assessment Findings Lifecycle](./assessment-findings-lifecycle.md)
- [SDR Index](../SDR/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
