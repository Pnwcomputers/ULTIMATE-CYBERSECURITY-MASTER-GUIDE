# 📡 Telemetry Requirements & Blind Spots

_Last reviewed: 2026-11-28_

**Prerequisites:** [Detection Engineering index](./README.md) · [Endpoint visibility](../Endpoint-Visibility/README.md) · [IDS & IPS index](../IDS%26IPS/readme.md).

## 🎯 Purpose

A rule can only fire on data that reaches it. This guide lists the telemetry each rule type in this section depends on, how to record a known blind spot, and how to check that a data source is still delivering.

## ⚙️ Function

Gives a per-engine telemetry table, a blind-spot register template and a set of data-source health checks.

## 🏆 Goal

Missing telemetry is recorded as **not observable**, never as "no detections" or "secure".

## 📋 When To Use

- Before writing a rule, to confirm that the fields it needs are collected.
- When a positive fixture passes in CI but nothing fires in the lab or in production.
- When a sensor, agent or log pipeline changes.

## 📋 Required Telemetry Per Rule Type

| Rule type | Needs | Known failure modes |
| --- | --- | --- |
| Sigma `process_creation` (Windows) | Process creation events carrying the image path and command line. With the `sysmon` pipeline the lab rule converts to `source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1` (observed) | Sysmon not installed or its config excludes the process; the index or source name differs from the pipeline's assumption |
| Suricata signatures | Packet visibility on the monitored segment (SPAN, TAP or router mirror), both directions of the flow, and EVE output | Stream `midstream` defaults to false, so a TCP flow without a three-way handshake is not picked up. Checksums matter: replayed with `-k all`, the lab PCAP whose HTTP request segment has a bad TCP checksum produced no alert, only one `anomaly` and one `http` EVE record (observed) |
| Zeek scripts and notices | The same packet visibility as Suricata, plus the scripts and log streams the rule reads (for example `notice.log`) | Bad or offloaded checksums (Zeek's `-C` flag ignores checksums); scripts not loaded |
| Wazuh rules on Suricata EVE | Each `eve.json` line collected as JSON. The `json` decoder prematch is `^{\s*"` (an opening brace, optional whitespace, then a quote; `ruleset/decoders/0006-json_decoders.xml` at v4.14.11), and built-in rule 86600 needs `timestamp` and `event_type` | A truncated line was still attributed to the `json` decoder but matched no Suricata rule and raised no alert (observed in the lab) |
| YARA/YARA-X | Read access to the file or memory content in scope | Files outside the scanned paths, encrypted or packed content, size limits set by the scanning tool |

Endpoint data sources are covered in the [Endpoint visibility index](../Endpoint-Visibility/README.md) ([Sysmon](../Endpoint-Visibility/Windows/sysmon.md), [auditd](../Endpoint-Visibility/Linux/auditd_syslog.md), [osquery](../Endpoint-Visibility/Linux/osquery.md)). Sensor placement is in the [IDS & IPS index](../IDS%26IPS/readme.md) and [Network detection](../../Tradecraft/network-detection.md). A VM on an unmanaged switch does not see other hosts' traffic without SPAN, TAP or router mirroring.

## 🕳️ Blind-Spot Register

Keep one row per gap, next to the rule or data source it affects.

```text
Blind spot ID:      BS-<YYYY>-<NNN>
Affected rules:     <rule IDs / Sigma UUIDs>
Data source:        <sensor, agent, log channel>
Gap:                <what is not observed, and where>
How found:          <fixture result, lab test, incident, review>
Effect:             not observable | partially observable | delayed
Compensating view:  <other source that still sees it, or "none">
Owner:              <role>
Review by:          <YYYY-MM-DD>
Evidence:           <link to record or evidence manifest>
```

Report coverage with the register attached. A rule whose required source has an open blind spot is reported as not observable for that scope.

## 🩺 Data-Source Health Checks

| Check | How | Failure means |
| --- | --- | --- |
| Last event seen | For each source and host, query the newest event timestamp and alert when it is older than the expected interval | Source silent; treat dependent rules as not observable |
| Scheduled canary | Generate a benign canary at a fixed interval in an authorized lab, for example the lab's `PNWC-LAB-CANARY-7F3A` marker, and expect exactly one alert per run | Collection, parsing or rule failure somewhere on the path |
| Sensor statistics | Suricata writes `stats` records to EVE by default (`stats: enabled: yes`, `interval: 8` in the 8.0.8 `suricata.yaml.in`); trend the capture and decoder counters | Packet loss or a stalled capture |
| Parser health | Track events that reach the SIEM without the expected decoder or fields | Format change upstream; rules silently stop matching |
| Agent or sensor offline | Disconnect a lab agent and confirm a health alert or an acknowledged loss of visibility | Outages are invisible to the SOC |

The "sensor offline" and "missing field" rows match the test table in [Detection content validation](../SIEM/detection-content-validation.md#repeatable-test-and-promotion-workflow). The canary lab does not run these health checks; they need a live lab.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Testing & fixtures](./testing-and-fixtures.md)
- [Alert-to-case correlation](./alert-to-case-correlation.md)
- [Lab verification matrix](../../Documentation/LAB-VERIFICATION-MATRIX.md)
- [README.md](./README.md) - Detection Engineering index
- [../Endpoint-Visibility/README.md](../Endpoint-Visibility/README.md) - host telemetry sources
- [../IDS%26IPS/suricata+zeek.md](../IDS%26IPS/suricata+zeek.md) - Suricata and Zeek deployment
- [Persistence Checklist](../../Checklists/Persistence.md)
- [Evasion Engineering — Defensive Analysis](../../Tradecraft/evasion.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
