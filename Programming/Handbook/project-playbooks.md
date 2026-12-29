# 🛡️ Applied Engineering Playbooks: Security, IT Automation, Firmware & Repositories

**Advanced handbook:** [Compiler optimization & build caching](compiler-optimization-and-caching.md) · [Automated release engineering](release-engineering.md) · [Specification & test-driven AI](spec-and-test-driven-ai.md).

[Handbook](README.md) · [Templates](project-templates.md) · [Testing and delivery](../testing-and-delivery.md)

## 🎯 Purpose

Give starting profiles for common project types, from security tools to ESP32 firmware.

Generic project profiles, not claims that any particular external project implements these features.

<a id="defensive-security-tool"></a>
## 🛡️ Defensive Security Tool

Example: a read-only log parser emitting schema-versioned JSON and a readable summary. Define authorized inputs, maximum file and record size, output destinations and retention. Separate parser from output writer; validate timestamps and malformed records; distinguish incomplete collection from no findings.

Acceptance gates: known positive/negative fixtures, malformed and oversized input, permission failures, exit-code contract, stable schema, no live target required. See [existing programs](../complete-programs.md) and [CLI labs](../../Data-Engineering/CLI-Programming/README.md).

<a id="workstation-deployment-and-system-diagnostics"></a>
## 🩹 Workstation Deployment & System Diagnostics

Use plan/apply/verify with diagnostic-only, selected-component and complete profiles. Detect OS/architecture, reject unsupported platforms, verify prerequisites, preserve configuration. Pin or record reviewed package versions and verify origin. Separate application environments and privileges.

~~~mermaid
flowchart TD
 A[Detect platform and state] --> B[Resolve dependencies]
 B --> C[Dry-run plan]
 C --> D{Approved?}
 D -->|Yes| E[Apply bounded step]
 D -->|No| F[Exit unchanged]
 E --> G[Verify step]
 G -->|Pass| H[Record and continue]
 G -->|Fail| I[Stop dependents and report recovery]
~~~

Acceptance gates: supported OS matrix, partial-install recovery, rerun without duplicate changes, config preservation, diagnostic report on permission denial, version inventory, smoke tests, documented uninstall and rollback limits. Snapshot a disposable VM; not every operation is reversible. Distinguish unsupported, skipped, failed and passed diagnostics.

<a id="business-automation"></a>
## 🤖 Business Automation

Example: synthetic service request becomes a draft response and appointment proposal. Validate sender/schema; store secrets in approved storage and use narrow scopes. Separate drafting from irreversible send/book actions. For delayed operations recheck availability and authorization.

Acceptance gates: duplicate delivery, missing fields, unavailable API, rate limits, retry-safe writes, timezone conversion, redacted error logging, manual override and audit trail. Persist idempotency keys with enough state to reconcile a crash after a provider accepted a request.

<a id="esp32-s3-firmware-and-storage-devices"></a>
## 🗄️ ESP32-S3 Firmware & Storage Devices

Separate transport (USB/BLE), storage, authorization state, UI and hardware adapters. Model locked, unlocking, read-only, read-write and error states; define allowed transitions and fail-closed behavior. Read-only mode must prevent writes at the relevant device/storage interface, not just disable a UI control. Test host requests, disconnects and resets. Firmware write protection is not certification as a forensic write blocker.

For an ESP-IDF project with matching installed SDK and fresh checkout, inspect configuration before:

~~~bash
idf.py --version
idf.py build
idf.py size
~~~

Set the target deliberately in a new project: idf.py set-target can regenerate sdkconfig and clear build output. Flash/monitor only an identified lab board with correct serial port, configuration and backed-up test data.

| Test layer | Examples |
|---|---|
| Host logic | State transitions, bounds, error mapping |
| On-target components | ESP-IDF Unity tests and board fixtures |
| Hardware-in-loop | USB enumeration, BLE disconnect, SD removal, reset |
| Storage safety | Read-only command behavior, controlled power loss, recovery |
| Performance | Unlock-to-mount latency, throughput, heap headroom |
| Release recovery | Signed-image policy when applicable, valid/invalid boot, configured OTA rollback |

ESP-IDF OTA rollback requires suitable partition layout and configuration. A new image must pass required health checks before confirmation; follow the exact SDK version's OTA documentation. Secure boot, flash encryption, eFuse changes and key provisioning can be irreversible or constrain recovery: validate on dedicated hardware before production provisioning. Never log unlock credentials or keys.

<a id="multiple-repositories"></a>
## 💡 Multiple Repositories

Keep milestones per releasable outcome and a dependency map. Separate branches/worktrees; specify interface version, fixtures, ownership, migration and release order. Test compatibility before declaring integrated release. Prefer a small shared contract over copying entire utilities. Review PR status and required checks before merge.

| Gate | Evidence |
|---|---|
| Plan | Issue, scope, acceptance criteria, dependency order |
| Implementation | Focused commits, tests, documented config |
| Review | Diff, security findings, CI |
| Integration | Compatibility matrix, combined smoke test |
| Release | Exact artifact/version, checksums, migration, recovery |

[ESP-IDF command reference](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/tools/idf-py.html) · [ESP32-S3 unit testing](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/unit-tests.html) · [ESP32-S3 OTA](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/ota.html) · [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

## 📎 See Also

- [Hardware testing](../../HardwareTesting/README.md)
- [Circuit design](../../HardwareHacking/CircuitDesign/README.md)
- [Cyberdeck](../../Cyberdeck/README.md)
- [OPSEC](../../OPSEC/README.md)
- [AI milestones](../../AI/milestones-and-acceptance-criteria.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
