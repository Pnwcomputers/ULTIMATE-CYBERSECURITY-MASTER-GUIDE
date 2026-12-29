# ✅ Lab, SIEM/EDR & Hardware Verification Matrix

_Opened: November 11, 2026 · This is an evidence ledger and reproducible acceptance plan, **not** proof that these deployments work in a current environment._

**⚡ Jump to:** [Initial Procedure Inventory](#-initial-procedure-inventory)

## 🎯 Purpose

Track which lab, SIEM and hardware procedures have been tested, with what evidence, and what is still open.

<a id="interpretation--evidence-tiers"></a>
## 🧾 Interpretation & Evidence Tiers

**Static only** means syntax, documentation or a specific isolated fixture may be checked; **lab blocked** means no real device/SIEM/provider outcome has been provided; **external provider required** means an authorized API tenant, version and credentials are required. Do not copy a successful source parser status onto network coverage, a physical radio, a live endpoint agent or a customer device.

This matrix inventories high-use **canonical guides** and separates observed, supported evidence from still-required experiments. Dates below refer to *inventory review*, not runtime verification. For a live test to count, use the record template below and link the sanitized evidence **only** if it contains no private deployment details. Keep client names, internal IPs, raw alerts and credentials in secure engagement records.

<a id="repeatable-positivenegative-assessment-tool"></a>
## 🛠️ Repeatable Positive/Negative Assessment Tool

The [Offline Canary Detection Evidence Validator](CANARY-DETECTION-VALIDATOR.md) now provides a JSONL input contract, positive/benign-negative fixtures, and machine-readable true-positive/true-negative/false-positive/false-negative/unassessable outcomes. It checks case IDs, source, timezones, duplicate/missing telemetry, rule IDs and latency. The [Python tool](../tools/lab_detection_validator.py) **never contacts any SIEM**, and its `real_siem_validated` flag remains false even when user-supplied exports are accepted. It is a building block for **future** authorized hardware/manager evidence, not a substitute for that test.

<a id="observed-automated-fixture-evidence--november-11-2026"></a>
## 🧾 Observed Automated Fixture Evidence — November 11, 2026

The [Wireless IDS CI workflow](../.github/workflows/wids-lab-tests.yml) and [Guide Fixture CI workflow](../.github/workflows/guide-tests.yml) exercise **offline Python unit tests, synthetic event normalization, a localhost-only HTTP decoy/webhook, and structural/regex-only Wazuh rule contracts** on an ephemeral GitHub-hosted Ubuntu runner. The full [PR #195 CI results](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/195/checks) are the record for the actual commit, runner and success/failure outcomes; do not transfer these claims to a different Wazuh version or device.

The audit identified and corrected malformed Wazuh XML: rule `100340` had been placed inside the grouping label of rule `100300`, and `100402` inside the grouping label of `100400`. The [new offline tests](../tools/tests/test_wazuh_rule_contracts.py) assert root-level rule structure, unique IDs, local ancestry, and **synthetic positive and benign-negative field patterns**; they explicitly do **not** run `/var/ossec/bin/wazuh-logtest` or simulate Wazuh frequency/timeframe/grouping logic.

| Scope | Positive Synthetic Expectation | Benign/Negative Expectation | Actual Evidence Available |
|---|---|---|---|
| Kismet normalizer + Wazuh candidate rules | `wids.integration=kismet`, `DEAUTHFLOOD` => structural candidate `100301`; correlation => `100340` | `CHANCHANGE` must not match the deauth child; other integration must not match | GitHub Python fixture result only — no actual manager alert |
| nzyme webhook + candidate rules | `disconnect_anomaly` => structural candidate `100352` | `system_event` must not match `100352`; instead `100354` | Loopback webhook status/JSONL and regex fixture tests; actual nzyme provider API not exercised |
| DIY HTTP honeypot + candidate rules | `GET` => `100400`; `POST` => `100400` + `100401`; ESP32 serial => `100402` | GET must not match elevated write-method `100401` | Localhost-only HTTP and schema fixtures; actual Pi/ESP32 and Wazuh ingestion not exercised |

**Observed detection score:** Not available. A passing code fixture demonstrates test-contract consistency, not actual sensor visibility, analyst detection, low false-positive rates, or an approved deployment. Log the real manager's match/level and non-match results with `wazuh-logtest` on a separately authorized Wazuh 4.x environment; record the exact installed release and ruleset commit, then check event ingestion and dashboard alert correlation. **Do not deploy candidate rules directly to production from CI.**

<a id="initial-procedure-inventory"></a>
## 🔄 Initial Procedure Inventory

| Canonical Procedure | Evidence Available | Unverified Condition / Acceptance Experiment | Current Status |
|---|---|---|---|
| [OSINT Case Investigator](../OSINT/Playbook/README.md) | Isolated shell fixtures in [hardening tests](../tests/hardening/test_osint_investigator.py) cover named behavior | Current registry/API network response, rate limits, actual report quality and consent | Static fixture only |
| [Kismet → Wazuh Wireless Alerts](../IncidentResponse/IDS&IPS/kismet-wazuh-wireless-lab.md) | Source/configuration, synthetic bridge fixtures and XML group/regex contract tests exist | Kismet release, capture chipset, firmware, monitor mode, real 802.11 frames, end-to-end Wazuh ingestion and rule firing | Lab blocked |
| [nzyme → Wazuh](../IncidentResponse/IDS&IPS/nzyme-wazuh-integration.md) | Guide and local adapter/config content | nzyme version, webhook semantics, signature, TLS, observed source/destination timestamps, false-positive handling | External provider / lab blocked |
| [Suricata & Zeek](../IncidentResponse/IDS&IPS/suricata+zeek.md) | Documentation and example detection configuration | Verified TAP/SPAN visibility, sensor interface, IDS ruleset revision, PCAP replay and actual alert + Zeek log correlation | Lab blocked |
| [Wazuh deployment](../IncidentResponse/SIEM/wazuh.md) | PR #596 (2026-11-21) reviewed the tagged 4.14.10 Compose configuration, parsed the guide's 13 Bash and 6 PowerShell blocks without execution, and ran synthetic rule-contract tests. On 2026-11-28 the guide was re-pinned to 4.14.11 (released 2026-11-25); upstream wazuh-docker v4.14.10...v4.14.11 changes single-node/docker-compose.yml only in the three image tags, so the documented ports are unchanged. The 4.14.11 blocks were not re-parsed. [PR #596](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/596) | Start the pinned containers, enroll a disposable endpoint, confirm alert delivery and test recovery | Source and fixtures only; lab blocked |
| [Wazuh & Suricata canary detection lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md) | [CI run 46219831976](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46219831976) at `5e15729` (PR #802 merge ref) ran Suricata 8.0.8 PCAP replay, `wazuh/wazuh-manager:4.14.11` logtest (pinned by digest), sigma-cli 4.0.1 and YARA-X 1.25.0: 20 of 20 synthetic fixtures matched, input hashes matched ([evidence manifest](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/evidence/ci-run-46219831976.json)). Earlier runs [46217905792](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46217905792) and [46218097128](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46218097128) gave the same result before the review fixes | Wazuh agents, `<localfile>` collection, Filebeat, indexer, dashboard and REST API; real sensor traffic; a SIEM executing the converted Sigma query | Engine-verified in CI (synthetic canaries only); ingestion and delivery lab blocked |
| [Software supply-chain tooling lab](../ContainerSecurity/labs/supply-chain/README.md) | [CI run 46226817429](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226817429) at `711221d` ran Syft 1.57.2, Grype 0.122.1 (database schema v6.1.10, built 2026-11-28T06:20:09Z), Cosign 3.1.6, zizmor 1.33.1 and actionlint 1.7.12 inside `unshare -rn`: 26 of 26 cases passed, input hashes and tool pins matched ([evidence manifest](../ContainerSecurity/labs/supply-chain/evidence/ci-run-46226817429.json)). [CI run 46227021806](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46227021806) on the evidence commit `79fc799` also passed | Keyless signing through Fulcio and Rekor; slsa-verifier; verifying the upstream `*.sigstore.json` checksum signatures; `docker:`, `registry:` and `docker-archive:` sources; zizmor online audits; a pinned Grype database (each run downloads the current one) | Tool-verified in CI (synthetic fixtures only) |
| [Kubernetes admission, RBAC & NetworkPolicy lab](../ContainerSecurity/labs/k8s-admission/README.md) | [CI run 46226561778](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226561778) at `25a96e0` ran kind v0.33.0, kubectl v1.37.3 and node image `kindest/node:v1.37.0` (pinned by digest) with kindnetd: 24 of 24 cases passed for PSA, ValidatingAdmissionPolicy, RBAC and ingress NetworkPolicy, input hashes and tool pins matched ([evidence manifest](../ContainerSecurity/labs/k8s-admission/evidence/ci-run-46226561778.json)). [CI run 46226836093](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226836093) passed again after the evidence commit, and guide-tests [run 46226975131](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226975131) passed the committed-evidence check | Managed clusters (EKS, GKE, AKS); other CNIs; multi-node routing; egress and DNS NetworkPolicy; PSA `audit` mode; image-signature admission | Cluster-verified in CI (disposable single-node kind cluster, synthetic workloads only) |
| [Backup & restore recovery lab](../IncidentResponse/Recovery/labs/backup-restore/README.md) | [CI run 46244151474](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46244151474) at `fc03734` ran restic 0.20.0 and rest-server 0.15.0 inside `unshare -rn` on loopback only: 18 of 18 cases passed, input hashes and tool pins matched ([evidence manifest](../IncidentResponse/Recovery/labs/backup-restore/evidence/ci-run-46244151474.json)). Observed: `restic forget` against the `--append-only` server exited 3 and raw DELETE returned 403; the pre-event snapshot restored 10 of 10 files with matching SHA-256; `check --read-data` exited 1 on a one-byte-corrupted pack while a plain `check` exited 0. [CI run 46241187216](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241187216) on the evidence commit `b10966f` also passed | rest-server authentication (`.htpasswd`), `--private-repos` and TLS; offline media; S3 Object Lock or other immutable storage; Active Directory or Entra ID recovery; a separate administrative client for `forget`/`prune`; restic PGP signature verification; real data volumes (timings are lab-only, not an RPO or RTO) | Tool-verified in CI (synthetic files only) |
| [Secure API lab: vulnerable vs fixed](../WebAppSecurity/labs/secure-api/README.md) | [CI run 46241150192](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241150192) at `d013150` ran Python 3.12.16 (expat_2.9.0) on ubuntu-24.04 inside `unshare -rn` (isolation verified: only `lo`, new namespace inode) with every server bound to `127.0.0.1`, with hash-locked PyJWT 2.15.1, cryptography 50.0.2, defusedxml 0.7.1 and graphql-core 3.3.2: 67 of 67 cases passed, including the ten HTTP/1.1 framing cases (raw field-line checks for whitespace before the colon, a bare CR and a lone LF ending the header section; one valid `Host` with a port of at most 65535; no repeated single-value fields; HTTP/1.0 and 1.1 only; no body shorter than `Content-Length`), GraphQL limits counted through fragments, operation selection and variable coercion, disabled-user revocation, a default 16 KiB body cap, a 16 KiB header-section cap, socket timeouts with 10-second head and body deadlines (408), a 64-connection cap (503), `Expect: 100-continue` within the body cap, bounded unauthenticated state (per-client caps), authenticated uploads and imports only, webhook replay refused under concurrency, login throttling (also under a 30-request concurrent burst) and 4xx problem+json answers for client input errors (zip contents, XML encodings, oversized numeric ids, `http.server`'s own errors), input hashes and package pins matched ([evidence manifest](../WebAppSecurity/labs/secure-api/evidence/ci-run-46241150192.json)). [CI run 46241566193](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241566193) passed again after the evidence commit `66818bb`, and guide-tests [run 46241566177](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241566177) passed the committed-evidence check | Real frameworks, browsers and TLS (cookies are checked in `Set-Cookie` only); gRPC, DPoP, mTLS-bound tokens, HTTP token introspection and RFC 7009 revocation (code-reuse revocation is an in-process lookup); a proxy in front of the server (framing cases test one parser, not a front-end/back-end desync); billion-laughs entity expansion; timing of the webhook comparison (instrumented, not measured); lab limits are teaching values, not standards | Behaviour-verified in CI (synthetic, illustrative code on loopback only) |
| [Wi-Fi Disconnect Detection](wifi-deauthentication-detection.md) | Defensive detection guidance and filter examples | 802.11 frame capture, PMF state, negative benign disconnect fixtures, severity fidelity in SIEM | Lab blocked |
| [Graylog Deployment](../IncidentResponse/SIEM/graylog.md) | Historical Docker example (Graylog 5.2; OpenSearch 2.12.0) | Supported version/migration, TLS, secrets, inputs, index writes, alert-to-notification chain | Historical; not deployment-verified |
| [Elastic SIEM/ELK](../IncidentResponse/SIEM/elk_stack.md) | Example compose/health check procedure | Current image compatibility, secure account setup, ingestion, query/rule results and recovery after restart | Lab blocked |
| [Snort/IDS Integration](../IncidentResponse/IDS&IPS/readme.md) | Architectural guides | Actual mirrored traffic reaching monitored interface; rule and SIEM event chain with timestamped capture | Lab blocked |
| [DIY Sensor Honeypot](../IncidentResponse/HoneyPot/diy-sensor-lab.md) | Local-only demo, loopback HTTP fixture and repaired XML rule group with synthetic positive/negative contract tests | Isolated canary health-check, synthetic hit, JSONL/event schema validation, Wazuh intake, cleanup | Lab blocked |
| [Raspberry Pi Honeypot](../IncidentResponse/HoneyPot/raspberry-pi-honeypot-lab.md) | Hardware setup procedure | Specific Pi model, OS kernel, network segmentation, capture, watchdog and SIEM correlation | Hardware blocked |
| [NanoVNA](../SDR/nanovna/README.md) | [Fixture test runner](../SDR/nanovna/testdata/run_tests.sh) for lab files | Actual model, calibration standards, firmware, connection, measured sweep against known reference and RF safe handling | Fixtures only; hardware blocked |
| [ESP32 Security Firmware](esp32-security-firmware-catalog.md) | Catalog/source metadata only | Exact board revision, bootloader/flasher release, backup/recovery, passive receive test, approved RF scope | Hardware blocked |
| [M5StickC Plus2](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) | Source and board guidance | Actual display/IR/RF peripherals, battery, firmware compatibility and reset/recovery | Hardware blocked |
| [PowerShell Port Scanner](../Scripts/PowerShell/port_scanner.ps1) | Source parser checks; bounds corrected | Owned loopback listener, refused/timeout paths, DNS errors, timeouts, outbound-scope control and observed PowerShell version | Static syntax only |
| [AnythingLLM CVE Lookup](../AI/AnythingLLM/flow-cve_lookup.md) | Reviewed reference and risk boundaries | Actual NVD/CISA/FIRST provider responses, valid JSON parsing, stale/unknown values, no invented remediation | External provider required |
| [Data Engineering Fixtures](../Data-Engineering/README.md) | Five local Phase 1 walkthroughs and eight synthetic Phase 2/3 labs ran with Python and SQLite. [PR #601](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/601) and [PR #597](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/597) | External broker/store and real telemetry behavior, ingestion latency, security of credentials and rollback | Local execution and fixtures only |
| [uConsole CM5 setup](../uConsole/CM5-SETUP.md) | Verified the Raspberry Pi source and ran fixture tests for read-only EEPROM reporting. [PR #609](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/609) | Confirm the carrier revision, firmware, EEPROM settings, image and recovery media, then verify NVMe boot on the device | Source and fixtures only; hardware blocked |

<a id="offline-matrix-consistency-check"></a>
## 🔀 Offline Matrix Consistency Check

From the repository root, run the standard-library-only check:

```bash
python3 -B tools/validate_lab_matrix.py
python3 -B -m unittest discover -s tools/tests -p 'test_lab_matrix.py' -v
```

The check validates canonical procedure paths, explicit status labels and required
acceptance limitations. For a CI-verified row, it compares the linked committed
evidence with the lab manifest and the matrix's run URL, tested commit and case
count. A PR's tested merge commit can differ from its branch head. Existing
per-lab tests still own engine-specific rules, tool pins and fixture generation.
CI status labels are bound to the manifest/evidence kind: engine selections,
single-node kind cluster records, isolated tool fixtures, file-recovery records
or loopback behaviour records. A tool fixture cannot acquire a cluster or engine
label merely because both labels are scoped to CI. Where a manifest records its
scope statement, the evidence must retain that exact statement and its limits.
This check reads files only: it does not rerun labs, verify GitHub remotely, test
hardware or contact providers. Blocked and **Not run** records remain valid;
passing this consistency check cannot close issue #190 or grant deployment approval.

<a id="repeatable-test-sequence"></a>
## 🧪 Repeatable Test Sequence

1. **Approve scope:** record named operator, authorization window, written owner approval, isolated lab network, allowed simulated activity, stop conditions, and emergency contact. A fixture is not approval for external or production targeting.
2. **Baseline:** record OS/kernel, device model and revision, firmware/build, SIEM/EDR release, ruleset ID/revision, time sync, listening interfaces, monitoring points, target host, and expected sensor visibility. Use artificial IDs and RFC 5737 documentation addresses in public examples.
3. **Positive test:** feed an approved PCAP or synthetic event into the pipeline; document event/alert time, log fields, source component, collector, rule identifier, rule version, and exact expected/observed detection. Do not automatically execute LLM-generated exploit code.
4. **Negative/benign test:** supply similar harmless activity and empty/invalid input; measure false positives, dropped events, parse errors, crash/retry behavior and missing telemetry. A positive alert with zero negatives is insufficient to rate the rule effective.
5. **Score:** score separately for **sensor visibility**, **telemetry completeness**, **rule trigger**, **correlation/context**, **latency**, and **false-positive behavior**. Use `observed/failed/not-tested` for every dimension instead of manufacturing a composite detection percentage.
6. **Cleanup & sign-off:** record final state, disable test accounts, stop temporary listeners, delete synthetic artifacts per retention policy, roll back agent/rule changes, and have a human approve deployment or mark it blocked.

<a id="copyable-per-test-record-fill-privately-for-client-systems"></a>
## 🧪 Copyable Per-Test Record (Fill Privately For Client Systems)

| Field | Operator Entry |
|---|---|
| Lab/engagement authorization and scope | **Required before executing; store sensitive details privately** |
| Guide path and exact Git commit | **Not recorded — supply commit under test** |
| Test ID, operator and UTC date | **Not tested — fill on execution** |
| Device/VM model, OS, kernel and firmware | **Not tested — identify exact versions** |
| SIEM/EDR and detection rule/version | **Not tested — name product/build and rule ID** |
| Positive synthetic fixture and checksum | **Not recorded — use approved non-sensitive fixture** |
| Benign/negative fixture and checksum | **Not recorded — must be independently reviewed** |
| Expected alert source, fields and severity | **Not recorded — derive from tested rule, not a guess** |
| Observed source/collector/alert timestamps | **Not tested — preserve redacted evidence privately** |
| Detection/false positive/false negative results | **Not tested — specify sample sizes** |
| Telemetry gaps and vendor/API limitations | **Not tested — document failures too** |
| Rollback, data retention and cleanup | **Not performed — document exact completion** |
| Approval and next action | **Awaiting authorized operator review** |

For a client-facing write-up of these records, the [detection validation report template](../Templates/detection-validation-report.md) carries the same six observed/failed/not-tested dimensions, with a [filled example](../Templates/examples/detection-validation-report-example.md) built from a real detection-lab CI run. This per-test record stays the minimum operator entry.

**Canonical reference:** [Detection Validation Report Template](../Templates/detection-validation-report.md) — this section is a summary.

<a id="evidence--publication-policy"></a>
## 🧾 Evidence & Publication Policy

Only anonymized fixture outputs, SHA-256 checksums of synthetic data, public documentation references, scoped test commands and non-sensitive summarized outcomes belong in this repository. Do not publish client log streams, telemetry containing personal data, deployment-specific addresses, tokens, proprietary SIEM rules or detailed exploitation output.

This is the starting work product for [issue #190](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/190). The issue is **not closed** until specific hardware/vendor/SIEM tests have been performed and reviewed by an authorized operator.

## 📎 See Also

- [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)
- [Maintenance Operations](../Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
