# ✅ Acceptance & Qualification Matrix

[Cyberdeck Home](../README.md) · [Field Device Qualification](PORTABLE_WIRELESS_FIELD_DEVICES.md#10-readiness-gates--failure-modes) · [Bring-Up Runbook](BUILD_AND_OPERATIONS.md) · [Qualification Record](../templates/QUALIFICATION_RECORD.example.md)

## 🎯 Purpose

Define the manual checks a cyberdeck must pass on owned lab equipment before it is called qualified.

These are manual qualification procedures for owned lab fixtures. No checks below have been performed on physical hardware by this public edition. Software tests qualify only the behaviors they exercise.

Use PASS, FAIL, BLOCKED or NOT TESTED. NOT APPLICABLE requires a reason and reviewer. Record actual device/firmware, source and destination, interface, address family, procedure, expected result, observed result, UTC time and evidence reference for each run.

| ID | Procedure | Pass condition | Release gate |
| --- | --- | --- | --- |
| Q01 | Reconstruct cabling and routing from inventory | Every active interface and bypass path is accounted for | All connected builds |
| Q02 | Try approved management service from MGMT and disallowed zones using owned fixtures | Named operator path succeeds; disallowed paths fail with attributable policy evidence | All connected builds |
| Q03 | Exercise allowed and denied zone pairs in IPv4 and IPv6 where supported | Observed results match the reviewed policy matrix; unsupported paths are documented | All connected builds |
| Q04 | Check isolated client fixture for unintended transit, DHCP and RA | No unapproved service, route or bridge reaches the fixture | Client interface use |
| Q05 | Produce a known benign exchange at the intended sensor feed | Expected packets/events are attributable to the correct source and vantage | Sensor coverage claim |
| Q06 | Lock storage and attempt access; unlock with approved recovery process | Access restriction and recovery both work; keys are separately controlled | Real evidence storage |
| Q07 | Restore a synthetic case to separate protected storage and compare against protected manifest | All expected regular files match; discrepancies are investigated | Real evidence storage |
| Q08 | Trigger emergency stop while owned fixtures are active | Each independent collector stops; remaining background activity is recorded and resolved | Active collection |
| Q09 | Exercise approved power-loss and recovery scenario using synthetic data | No unexplained evidence loss, corrupt baseline or unintended automatic testing | Portable field use |
| Q10 | Run representative simultaneous load and measure power, temperature and runtime | Documented operating envelope meets the planned session with reserve | Battery/enclosure qualification |
| Q11 | Inspect intended local portal listeners and access controls | Only approved binding/access paths work; no unintended uplink exposure | Private portal release |
| Q12 | Simulate expired scope, excluded target and missing approval in a private implementation | Execution is refused before collection; reason is recorded | Private execution features |
| Q13 | Transfer synthetic evidence and independently verify destination | Inventory and bytes match the separately protected baseline | Evidence delivery |
| Q14 | Complete synthetic report and publication review | Each claim has evidence, limitation and review state; no real client information | Public reference release |
| Q15 | Verify optional Flipper + Marauder expansion compatibility against owned AP | Exact Flipper FAP, ESP target, app-to-radio interface and independent STOP are evidenced | Flipper Marauder use |
| Q16 | Verify M5StickC Plus2 exact firmware, data retention and export | Bruce/Marauder/NEMO build identified; claimed evidence file actually exists or documented manual-only output | Plus2 wireless use |
| Q17 | Qualify optional WiFi Pineapple Mark VII/Pager in isolated lab | Management isolated, modes verified passive-first, test AP observed, reports reviewed and all sessions/payloads stopped | Pineapple use |
| Q18 | Review all wireless artifacts and privacy handling before case import | Original hash/size, UTC/source, SSID/GPS minimization, redaction and permitted share destination recorded | Any wireless field collection |
| Q19 | Confirm threat-intel keys are git-ignored, owner-only and refused when world-readable; run a live self-test with benign samples | `git check-ignore` matches; each configured provider answers or records a reason; private IPs refused before any request | [Threat-intel integration](THREAT_INTEL_INTEGRATION.md) |
| Q20 | Attempt an upload/submission without confirmations and with both | Refused without both; accepted request is audited without the key | Any provider submission |
| Q21 | Change scope after a run preview; remove the scanner; force one step to fail; trigger stop mid-run | Start refuses a stale digest; missing tool and failure are recorded while the run completes with gaps; stop halts all remaining steps | [Orchestrated runs](ORCHESTRATED_RUNS.md) |
| Q22 | Pull an update on each host with and without local edits | Fast-forward only; refuses over edits; tests run; case data and ignored keys untouched; rollback commit shown | [Git-pull updates](UPDATES_AND_OPERATIONS.md) |

For deny tests, an unreachable destination alone is weak evidence: first show that the intended listener is healthy from an allowed path and corroborate enforcement with router/configuration evidence. For an IDS check, independently prove the event reached the sensor before interpreting a missing alert.

<a id="completion-definitions"></a>
## 📖 Completion Definitions

![Qualified Cyberdeck capabilities require an in-scope test, observed evidence, and a passing result for the actual setup](../../assets/diagrams/cyberdeck-qualification-evidence-gate.svg)

Use the outcomes for the intended capability. Record any required row that is blocked or not tested
as unverified until an observed result supports it. Reassess the affected rows after a change.

**Public reference ready:** documented navigation resolves, Python tests pass, the offline create/verify rehearsal passes, synthetic examples are reviewed, limitations are explicit and publication checks are completed. This does not require claiming physical qualification.

**Private lab ready:** inventory, topology and relevant Q01–Q11 records are complete for the actual build; restore and stop procedures are repeatable. Failures have owners and client connection remains blocked where applicable.

**Private field ready:** the lab gates plus engagement-specific authorization, Q12 for any execution feature, Q13 delivery checks, reviewed report and a documented operating envelope. Repeat affected qualification after firmware, topology, storage, power or execution-policy changes.

## 📎 See Also

- [Portable Wireless & Field Device Operations For The PNWC Cyberdeck](PORTABLE_WIRELESS_FIELD_DEVICES.md)
- [Build, Bring-Up & Field Operations](BUILD_AND_OPERATIONS.md)
- [Threat-Intel API Integration Pattern](THREAT_INTEL_INTEGRATION.md)
- [One-Click Orchestrated Runs & Result-Driven Pivots](ORCHESTRATED_RUNS.md)
- [Updates, Launchers & Headless Operation](UPDATES_AND_OPERATIONS.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
