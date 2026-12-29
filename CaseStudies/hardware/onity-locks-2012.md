# 🏨 Onity Hotel-Lock Physical Interface Research (2012)

**Source review:** November 24, 2026. Historical reporting and a court record were checked; no current lock or vendor deployment record was examined.

**Case type:** Hardware security disclosure; later public reporting documented misuse of hotel-lock weaknesses. **Original publication:** 2012.

## 🎯 Purpose

Summarize the 2012 Onity hotel-lock research, the vendor response and the lessons for physical access systems.

<a id="what-researchers-found"></a>
## 👥 What Researchers Found

At Black Hat USA 2012, researcher Cody Brocious presented security problems in widely deployed Onity electronic hotel locks. Public accounts describe abuse of an externally accessible maintenance interface and inadequate separation between technician functions and room-access authorization. The result was a serious **physical trust-boundary failure**. Reliability was not deterministic: PCWorld reported that, in tests conducted for *Forbes*, the device opened one of three locks, and only after a second attempt on the one that opened; timing affected communication. That limitation does not make the exposure harmless, but it matters when describing the demonstration. Historical reports estimated deployment in millions of doors; they do not determine whether an individual modern lock is vulnerable.

Do not confuse the Onity research with the unrelated 2024 **Unsaflok** RFID/key-management disclosures. The attack prerequisites and vendor remediation paths differ.

![An external servicing interface crosses into lock maintenance functions and the protected door-authorization decision](../../assets/diagrams/onity-maintenance-trust-boundary.svg)

*Original conceptual diagram: physical proximity is not authorization. It shows the trust boundary, not connector details or a tested lock. Context: [2014 court opinion, factual allegations on PDF pages 2–3](https://www.govinfo.gov/content/pkg/USCOURTS-mnd-0_13-cv-02847/pdf/USCOURTS-mnd-0_13-cv-02847-0.pdf); this record is not an independent laboratory test.*

<a id="historical-vendor-response"></a>
## 🕰️ Historical Vendor Response

In August 2012, Onity described two remediation tracks: a mechanical cap and security screw for affected HT locks, and a firmware/control-board upgrade for HT and ADVANCE locks. These were different levels of remediation. A shipment of a mechanical cap or the existence of an upgrade program does not establish that a particular lock received the board/firmware change or is secure today. [Onity's August 2012 notice, reproduced by SecurityInfoWatch](https://www.securityinfowatch.com/access-identity/access-control/news/10766203/onity-releases-firmware-upgrade-mechanical-cap-for-its-locks-to-address-hacking-vulnerability-concerns).

<a id="defensive-analysis"></a>
## 🛡️ Defensive Analysis

| Architectural Area | Failure Mode | Protective Review |
|---|---|---|
| External servicing connector | Powerful maintenance operations reachable outside the trusted enclosure | Authenticated service mode, restricted service interface and tamper resistance |
| Firmware trust | Operational functions treated physical proximity as authorization | Threat-model direct equipment access, not just Internet access |
| Fleet lifecycle | Updates must reach thousands of independently managed devices | Model/firmware inventory, vendor upgrade verification and replacement planning |
| Hotel security operations | Lock telemetry may be incomplete or susceptible to manipulation | Independent incident evidence and guest safety practices |

<a id="evidence--limits"></a>
## ⚠️ Evidence & Limits

This is an account of **published historical research**, not an endorsement of replicating an intrusion. This repository does not provide connector pinouts, attack firmware or instructions for opening third-party doors. Verify exact model and current dormakaba/Onity advisory before describing a particular installation as impacted.

**Sources:** [PCWorld — 2012 Initial Disclosure Reporting](https://www.pcworld.com/article/460140/50_hacking_device_opens_millions_of_hotel_room_locks.html); [Onity's 2012 two-tier remediation notice](https://www.securityinfowatch.com/access-identity/access-control/news/10766203/onity-releases-firmware-upgrade-mechanical-cap-for-its-locks-to-address-hacking-vulnerability-concerns); [WIRED — Unsaflok comparison and reported criminal misuse of Onity weaknesses](https://www.wired.com/story/saflok-hotel-lock-unsaflok-hack-technique/).

## 📎 See Also

- [Hardware Interfaces](../../HardwareHacking/Chapter2.md)
- [Hardware Threat Model](../../HardwareHacking/Chapter1.md)
- [Unsaflok Comparison](unsaflok-3m-hotel-locks.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
