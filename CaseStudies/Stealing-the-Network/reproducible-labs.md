# 🧪 Reproducible Offline Defensive Labs

_Reviewed: 2026-12-16. Executed synthetic model tests; no real network, firewall, identity service or incident was tested._

**Packet and rule supplement:** [Synthetic packet detection lab](./packet-detection-lab.md) adds actual generated PCAP bytes and engine replay; [purple team exercise](./purple-team-exercise.md) adds the response and recovery worksheet.

## 🎯 Purpose

Run small offline labs that reproduce the defensive lessons of the series, including a negative control.

![Synthetic network policy model: permitted staff-to-app, app-to-data, guest-to-internet and admin-to-management flows; all unlisted flows denied by the model](../../assets/diagrams/stn-trust-boundaries.svg)

<a id="run-the-lab"></a>
## 🧪 Run The Lab

Requires Python 3.10 or newer (tested with Python 3.13.5). No third-party dependencies, downloads, sockets, privileges or production inputs. From the repository root:

```bash
python -B CaseStudies/Stealing-the-Network/labs/test_defensive_models.py
```

On Windows use the installed Python launcher if needed. The [source file](./labs/test_defensive_models.py) contains all fictional fixtures and unit tests. Run from a disposable offline workspace if required by local policy. It does not create a network, write files, make configuration changes or simulate an intrusion.

<a id="exercise-matrix"></a>
## 🏋️ Exercise Matrix

| Lab | Fixture and procedure | Expected outcome |
|---|---|---|
| Policy enforcement model | Compare staff, app, guest and admin tuples with the explicit allow set | Staff HTTPS to app and admin SSH to management allowed; guest internal access, direct staff DB, unknown services denied |
| Inventory drift | Compare observed service tuples with intended baseline | Report unexpected app service and missing approved HTTPS; clean baseline returns no differences |
| Human trust | Evaluate verified identity, independent approval and expiry booleans | Accept only verified, approved, unexpired request |
| Integrity | Compute SHA-256 of inert baseline and modified bytes | Same content matches; modified content differs |
| Timeline and telemetry | Sort UTC synthetic events and check heartbeat markers | Correct chronological order; missing telemetry identified without assuming malicious cause |
| Recovery | Compare candidate bytes to known-good digest in memory | Return baseline when candidate differs; retain matching bytes |

All policy tuple names are fictional labels, not IPs or firewall rules. The model implements exact-match default deny only; real firewalls may have state, rule ordering, NAT, IPv6, routing and implicit policies. The identity model is not a real authentication system. The integrity model does not establish provenance unless the reference digest is protected. The recovery model is not a backup/restore implementation.

<a id="reproduce-a-negative-control"></a>
## 🛡️ Reproduce A Negative Control

Work on a disposable copy of the source. Remove the permitted staff HTTPS tuple, rerun and observe the allowed-application test fail. Restore the original file and rerun. This exercise is a suggested mutation check; the mutation has not been executed in the recorded baseline run. Do not change the upstream test to conceal a failure.

<a id="recorded-verification"></a>
## ✅ Recorded Verification

| Evidence | Result |
|---|---|
| Interpreter | Python 3.13.5 |
| Test command | `python -B test_defensive_models.py` |
| Source SHA-256 | `770290b315f3353ac71ed23ddb431b0047a69b1dbd5ef22fd7acea372f777acf` |
| Git blob SHA-1 | `e0823eb84b799a4fc75466942866ef93bdf053d2` |
| Execution | 12 tests, all passed in the assistant's isolated execution environment |
| Scope | Synthetic Python models only; no third-party tool execution or physical equipment |

Verify the file hash locally if comparing this record with a different revision. Record UTC time, interpreter, source hash, actual test result, deviations and recovery evidence for your own run. A successful run proves the checked model assertions, not the effectiveness of production controls.

<a id="next-level-existing-network-labs"></a>
## 🧪 Next Level: Existing Network Labs

For actual isolated packet forwarding and routing, use the repository's [reproducible network CLI labs](../../Documentation/Network-CLI/labs/README.md), which document their own environment and test evidence. For detection validation use [detection engineering](../../IncidentResponse/DetectionEngineering/README.md). Follow their isolation and cleanup instructions. Their existing test records are independent of this new lab.

For human incident response exercises return to the [defensive tabletop guide](./defensive-labs.md); those exercises retain their original NOT_RUN status.

## 📎 See Also

- [Synthetic Packet Capture & Complementary Detection Lab](packet-detection-lab.md)
- [Purple Team: From Assessment To Recovery](purple-team-exercise.md)
- [Authorized Defensive Practice & Response Exercises](defensive-labs.md)
- [Foundational Books & Historical Incident Comparisons](foundational-reading-and-incidents.md)
- [Tactics, Techniques & Defensive Controls](tactics-and-controls.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
