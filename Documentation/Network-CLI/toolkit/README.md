<a id="netkit--offline-first-network-review-toolkit"></a>

# 🧰 Netkit — Offline-First Network Review Toolkit

<!-- section-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Offline-first review of saved network evidence**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md) · [Networking & Network Engineering](../../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Netkit-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11_

> [!WARNING]
> Verified with 71 offline unit tests against synthetic fixtures. The collector and the Linux parsers have also run against one real target: an OpenSSH server in the Linux namespace lab, in the `namespace-lab` job of the Network CLI workflow. It has not been run against any vendor device or production equipment, and its text parsers cover a small set of output layouts. Use it on systems you administer or are authorized to assess.

## 🎯 Purpose

Provide a standard-library toolkit for reviewing saved network configuration and telemetry.

Netkit reviews saved network evidence: inventories, command output, configuration text and rule exports that are already on disk. It uses only the Python standard library, changes nothing on any device and treats missing evidence as unknown instead of healthy.

## ⚙️ Function

Document inputs, commands, outputs and the scope of fixture and lab testing.

## 🏆 Goal

Turn saved evidence into reviewable facts without treating missing information as healthy.

## 📋 When To Use

Reviewing snapshots, inventory, routes, VLANs or configuration drift.

## 📑 Table Of Contents

- [Quick Start](#-quick-start)
- [Commands](#️-commands)
- [Exit Codes](#-exit-codes)
- [Snapshot Format](#-snapshot-format)
- [Normalized Facts](#-normalized-facts)
- [Firewall Rule Export](#-firewall-rule-export)
- [Backups](#-backups)
- [Optional Live Collection](#-optional-live-collection)
- [Limits & Verification Status](#️-limits--verification-status)
- [See Also](#-see-also)

<a id="quick-start"></a>
## ⚡ Quick Start

Run from this `toolkit` directory with Python 3.10 or later. No packages are installed.

```sh
python -m unittest discover -s tests -t .
python -m netkit inventory --inventory fixtures/inventory.json
python -m netkit health --inventory fixtures/inventory.json --snapshots fixtures/snapshots --now 2026-12-02T00:00:00Z
python -m netkit report --inventory fixtures/inventory.json --snapshots fixtures/snapshots --rules fixtures/firewall/lab-fw1-rules.json --now 2026-12-02T00:00:00Z
```

The fixture run reports two failures, four warnings and one unknown on purpose, so the health command exits with status 2.

<a id="commands"></a>
## ⌨️ Commands

| Command | What It Reads | What It Reports |
|---|---|---|
| `inventory` | Inventory JSON | Duplicate names or addresses, bad addresses, credential-like keys |
| `interfaces` | Saved interface status and counters | Err-disabled ports, described ports that are down, half duplex, non-zero error counters |
| `vlans` | Saved VLAN tables | Ports in undefined VLANs, VLAN names that differ between devices, inactive VLANs |
| `routes` | Saved routing tables | Summary, `--lookup IP` longest-prefix match, `--baseline DIR` added, removed and changed routes |
| `health` | Inventory plus snapshots | One roll-up: missing, stale, incomplete or mismatched snapshots plus the checks above |
| `topology` | Saved LLDP neighbor detail | Link list as Mermaid, Graphviz DOT or JSON; one-way and uninventoried neighbors |
| `firewall-review` | Normalized rule export | Permit any-any, management ports open to any source, shadowed, conflicting and duplicate rules |
| `backup create` | Configuration text inside snapshots | Hash-indexed copies in a local store; unchanged configurations are not duplicated |
| `backup verify` | Backup store | Files whose content no longer matches the recorded SHA-256 |
| `backup diff` | Two stored backups | Unified diff with secrets masked |
| `report` | Everything above | One Markdown report with no configuration text |
| `collect` | Inventory | The read-only command plan; contacts a device only with `--live` |

Add `--json` to any command for machine-readable output.

<a id="exit-codes"></a>
## 🚦 Exit Codes

| Code | Meaning |
|---|---|
| 0 | Nothing to act on in the evidence supplied |
| 1 | At least one `fail` or `warn` finding |
| 2 | Unknown state: evidence missing, incomplete, unreadable or unparseable, or the input was unusable |

Unknown always wins. A run that has both failures and unknowns exits 2, because a partial picture must not be mistaken for a complete one.

<a id="snapshot-format"></a>
## 📄 Snapshot Format

A snapshot is one directory per device containing `manifest.json` and the files it names.

```json
{
  "schema": 1,
  "device": "lab-sw1",
  "platform": "cisco_ios",
  "collected_at": "2026-12-01T18:00:00Z",
  "complete": true,
  "outputs": {
    "show interfaces status": "show_interfaces_status.txt",
    "show vlan brief": "show_vlan_brief.txt"
  }
}
```

| Platform | Evidence It Understands | Notes |
|---|---|---|
| `cisco_ios` | `show version`, `show interfaces status`, `show interfaces counters errors`, `show vlan brief`, `show ip route`, `show lldp neighbors detail`, `show running-config` | Catalyst-style text layouts. Other layouts are reported as unknown. |
| `linux` | `uname -sr`, `ip -json -details -statistics link show`, `ip -json address show`, `ip -json route show`, `ip -json -6 route show`, `bridge -json vlan show` | iproute2 JSON. No neighbor discovery adapter. |
| `normalized` | `version.json`, `interfaces.json`, `vlans.json`, `routes.json`, `neighbors.json`, `config` | Use for any other platform by exporting to the shapes below. |

File names in a manifest must be plain names inside the snapshot directory. Paths that point elsewhere are refused.

<a id="normalized-facts"></a>
## 🧾 Normalized Facts

Any platform can be reviewed by writing these JSON shapes, for example from a NAPALM getter or a vendor API export. See the [lab-fw1 fixture](fixtures/snapshots/lab-fw1/manifest.json) for a complete example.

```json
{
  "interfaces": [{"name": "wan", "description": "UPLINK", "status": "up", "admin_up": true, "oper_up": true,
                  "vlan": "-", "duplex": "full", "speed": "1000", "errors": {"rx_errors": 0}}],
  "vlans": [{"id": 10, "name": "LAB-USERS", "status": "active", "ports": ["p1", "p2"]}],
  "routes": [{"prefix": "0.0.0.0/0", "protocol": "static", "next_hops": [{"via": "203.0.113.1", "interface": "wan"}]}],
  "neighbors": [{"local_interface": "p1", "remote_device": "lab-sw2", "remote_interface": "p24"}]
}
```

Each top-level key above is stored in its own file. A fact that is absent stays unknown; write an empty list only when the device really has none.

<a id="firewall-rule-export"></a>
## 🧱 Firewall Rule Export

`firewall-review` reads an ordered rule list that you prepare from a device export. See the [intentionally flawed example](fixtures/firewall/lab-fw1-rules.json) and the [clean example](fixtures/firewall/clean-rules.json).

```json
{
  "schema": 1,
  "device": "lab-fw1",
  "default_action": "deny",
  "rules": [
    {"id": "10", "action": "permit", "src": "10.10.10.0/24", "dst": "any",
     "protocol": "tcp", "dst_ports": "80,443", "enabled": true, "log": true}
  ]
}
```

The model is top-down, first match wins. Zones, NAT, application or user identity, schedules and vendor implicit rules are not modelled. A clean result means these specific patterns were not found; it does not show that the policy is safe or that traffic is actually blocked. Confirm with authorized endpoint tests and the vendor's own policy-match tool.

<a id="backups"></a>
## 💾 Backups

`backup create` copies configuration text that a snapshot already holds into `STORE/DEVICE/TIMESTAMP-HASH/`. Stored files are byte-for-byte copies and are never redacted, because a redacted file cannot restore a device. Protect the store like the configurations themselves: encrypt it, restrict access and keep it out of public repositories. Only `backup diff` output is redacted, and redaction is pattern based, so treat diffs as sensitive too.

Netkit does not restore configurations. Restoring is a platform-specific change that needs approval, a recovery path and the vendor procedure. See [configuration management](../configuration-management.md).

<a id="optional-live-collection"></a>
## 📡 Optional Live Collection

`collect` prints a plan and sends nothing unless every condition below is met.

| Guard | Behavior |
|---|---|
| Default | Dry run. Prints the read-only command plan only. |
| `--live` plus `--out DIR` | Required before any connection is attempted. |
| Inventory opt-in | The device entry must contain `"collection": "ssh"`. |
| Fixed allowlist | Only the exact display commands in `netkit/platforms.py` can be sent. Inventory values are never placed in a device command. |
| SSH settings | System OpenSSH client with `BatchMode=yes` and `StrictHostKeyChecking=yes`; no password prompts, no forwarding. The host key must already be trusted. |
| Configuration text | Skipped unless `--include-config` is given. |
| Failures | Any command that fails marks the snapshot `"complete": false`. Existing snapshot directories are never overwritten. |

The collector is covered by mocked tests and by one end-to-end run: [collect-with-netkit.sh](../labs/netns-routed/collect-with-netkit.sh) collects from the router of the [namespace lab](../labs/README.md) over a real OpenSSH session with host-key checking on, and confirms the snapshot is complete and is not overwritten. That exercises the Linux command plan only. Before relying on the collector for another platform, test it in an isolated lab against the exact platform and release, with a least-privilege read-only account.

On that real router, `netkit interfaces` and `netkit health` exit 1 because the lab's interfaces carry a small number of dropped packets. That is a finding, not a failure; exit 2 is the code for evidence the toolkit could not read.

<a id="limits--verification-status"></a>
## ⚠️ Limits & Verification Status

- Results describe saved files at collection time, not the current device state.
- Text parsers were checked against synthetic fixtures. Real output varies by model and release; an unrecognized layout becomes an unknown finding.
- Error counters are cumulative since the last clear and may not include hardware-offloaded traffic. Compare two collections before acting.
- Topology shows LLDP reports only. Links without LLDP, and differing interface name styles at each end, can leave gaps or duplicate edges.
- Route lookup ignores VRFs, policy routing, ECMP hashing and firewall behavior.
- Inventories must not contain credentials. Netkit rejects credential-like keys and never prints their values.

<a id="see-also"></a>
## 📎 See Also

- [Troubleshooting playbooks](../troubleshooting/README.md) for the manual steps behind each check
- [Reproducible isolated labs](../labs/README.md) to generate practice evidence safely
- [Configuration management & drift detection](../configuration-management.md)
- [Network audit playbook](../../../PlayBooks/NetworkAuditPlayBook.md)
- **Nearby pages:** [Offline drift lab](../automation-labs.md) · [Python automation](../python-network-automation.md) · [Troubleshooting playbooks](../troubleshooting/README.md)

---

<!-- section-footer -->
[Networking Hub](../../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
