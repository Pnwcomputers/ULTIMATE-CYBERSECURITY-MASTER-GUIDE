# 🧪 Network Automation — Offline Drift Lab

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Practice labs](labs/README.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

This lab uses synthetic files and Python's standard library. It does not connect to devices, invoke a shell, deploy configuration or store credentials.

<a id="run"></a>
## 🚀 Run

From the Network-CLI directory, run:

```sh
python -m unittest discover -s labs -p "test_*.py"
python labs/config_drift.py labs/fixtures/intended.txt labs/fixtures/observed.txt
```

The first command discovers every `test_*.py` file in `labs/`, so it now also runs the validator tests for the [reproducible isolated practice labs](labs/README.md) that share the directory. Those tests only read the lab definition files; they do not build a lab.

Python 3.10+ recommended. The example emits a JSON status: 0 means identical, 1 means drift detected, 2 means input unavailable. It reports hashes and line counts but does not print configuration text. This is exact text comparison, not semantic policy validation. Identical input can still describe an unsafe or incorrect configuration.

<a id="exercise"></a>
## 🏋️ Exercise

Copy the two synthetic files into a temporary directory, change a description, and rerun. Verify that drift is detected. Then compare identical files and verify exit 0. Finally pass a missing file and verify exit 2. Inspect test cases for order changes, empty input and invalid encoding.

In a real workflow, first validate data provenance, completeness, device identity and collection time. An empty collection is not a clean result. Never auto-remediate based on this script. See [configuration management](configuration-management.md) for the production lifecycle.

<a id="verification-status"></a>
## ✅ Verification Status

Offline tests are included for CI or local execution; no live equipment is required. Device-specific collection and parsing are out of scope.

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)
- [Network Configuration Management & Drift Detection](configuration-management.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
