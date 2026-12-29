# ⌨️ Palo Alto Networks PAN-OS CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the PAN-OS CLI Quick Start and the 11.1 and 11.2 command hierarchies. Commands were read on the cited pages and were not executed on firewalls. A second pass on 2026-12-12 used search-engine extracts of the vendor's documentation and knowledge base because the vendor site could not be opened directly. A PAN-OS 12.1 operational command hierarchy is published, but its contents were not compared, so 12.x parity is unverified.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Palo Alto Networks firewalls.

Scope: PAN-OS next-generation firewalls. Panorama-managed firewalls receive policy and templates from Panorama. Pushed rules cannot be edited locally, and a push made with Force Template Values replaces local overrides of template settings.

<a id="modes"></a>
## 🔄 Modes

| Prompt | Mode | Used For |
|---|---|---|
| `>` | Operational | `show`, `test`, `request`, `debug` |
| `#` | Configuration | `set`, `delete`, `commit`, entered with `configure` |

`run COMMAND` executes an operational command from configuration mode.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

Operational mode.

| Command | Purpose |
|---|---|
| `show system info` | Model, serial, software and content versions, uptime |
| `show system resources` | Management-plane CPU and memory |
| `show running resource-monitor` | Dataplane utilization |
| `show jobs all` | Commit, download and upgrade jobs |
| `show admins` | Administrators currently logged in |
| `show interface all` | Interface state, zone and addresses |
| `show counter global` | Global dataplane counters, including drop reasons |
| `show arp all` | ARP table |
| `show neighbor interface ethernet1/3` | IPv6 neighbors on one interface |
| `show mac all` | MAC table on Layer 2 deployments |
| `show routing route` | Routing table (legacy virtual routers) |
| `show advanced-routing route` | Routing table when Advanced Routing (logical routers) is enabled |
| `show running security-policy` | Security policy as loaded in the dataplane |
| `show running nat-policy` | NAT policy as loaded in the dataplane |
| `show running ippool` | NAT address-pool utilization |
| `show running global-ippool` | Global NAT address-pool utilization |
| `show session info` | Session table size and rates |
| `show session id 12345` | One session in detail, including the matched rule and NAT |
| `show vpn ike-sa` | IKE security associations |
| `show vpn ipsec-sa` | IPsec security associations |
| `show vpn flow` | Tunnel encapsulation and decapsulation counters |
| `show vpn gateway` | Configured IKE gateways |
| `show vpn tunnel` | Configured IPsec tunnels |
| `show high-availability state` | High-availability role and state |
| `show high-availability all` | Full high-availability detail: mode, peer, links and state |
| `show log system` | System log |
| `show config running` | Running configuration (sensitive) |
| `show config diff` | Differences between candidate and running configuration |
| `show commit-locks` | Commit locks held by administrators |
| `show config-locks` | Configuration locks held by administrators |

Session and traffic filters accept many arguments; use `?` after `show session all filter` and `show log traffic` on the firewall for the forms the installed release supports.

<a id="testing-without-sending-traffic"></a>
## 🧪 Testing Without Sending Traffic

The `test` commands (`test security-policy-match`, `test nat-policy-match` and `test routing fib-lookup`) ask the firewall what it would do with a described flow. They generate no packets and change nothing. That is true of these three only. Other `test` commands act on the network: `test vpn ike-sa gateway NAME` and `test vpn ipsec-sa tunnel NAME` start a negotiation with the peer.

```text
test security-policy-match from trust to untrust source 192.0.2.10 destination 198.51.100.20 destination-port 443 protocol 6 application ssl
test nat-policy-match from trust to untrust source 192.0.2.10 destination 198.51.100.20 destination-port 443 protocol 6
test routing fib-lookup virtual-router default ip 198.51.100.20
```

Zone, virtual-router and application names are examples. Type `?` after each command to see the fields the installed release accepts. `test routing fib-lookup` belongs to the legacy virtual-router tree; with Advanced Routing enabled, look under `test advanced-routing` with `?`.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

Every change is written first to the candidate configuration. `commit` applies the candidate to the running configuration, and each commit creates a configuration version.

| Command (Configuration Mode) | Effect |
|---|---|
| `validate full` | Checks the candidate without applying it |
| `commit` | Applies the candidate to the running configuration |
| `save config to NAME` | Saves the candidate to a named file on the firewall |
| `load config version N` | Loads an earlier version into the candidate; a commit is still required |
| `revert config` | Replaces the candidate with the running configuration |

`set cli config-output-format set` is a session display setting; it renders configuration as `set` commands, which is easier to compare and review.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review.

| Command | Effect |
|---|---|
| `commit` | Applies the shared candidate configuration |
| `load config ...`, `revert config` | Overwrites the candidate configuration |
| `save config to NAME` | Writes a named configuration file on the firewall |
| `request commit-lock add comment TEXT` | Blocks other administrators from committing until the lock is released |
| `scp export configuration ...` | Sends a configuration file, including secrets, to another host |
| `test vpn ike-sa gateway NAME`, `test vpn ipsec-sa tunnel NAME` | Starts an IKE or IPsec negotiation with the peer |
| `clear session all` | Drops every session through the firewall |
| `request restart system` | Reboots the firewall |
| `request restart dataplane` | Restarts the dataplane and interrupts traffic |
| `request shutdown system` | Powers the firewall down |
| `request high-availability state suspend` | Takes this member out of the high-availability pair |
| `request system private-data-reset` | Erases logs and configuration |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `save config to NAME` before a change, then export with `scp export configuration from NAME to USER@HOST:PATH`. Store exports as sensitive.
- Reverting to a snapshot or earlier version changes only the candidate. Nothing changes in the dataplane until the next commit.
- Take a commit lock for a planned change so that another administrator cannot commit a half-finished candidate: `request commit-lock add comment TEXT`.

<a id="automation"></a>
## 🤖 Automation

PAN-OS has an XML API and a REST API for objects and policies, both authenticated with API keys. Use a read-only administrator role for collection. `show` output is not designed for parsing; prefer the API for anything scheduled.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- The candidate configuration is shared. A commit applies every administrator's pending changes, and `revert config` discards all of them.
- A commit lock is released automatically when the administrator who set it commits. A config lock stays until its owner or a superuser removes it. Vendor articles differ on the edge cases, so run `show commit-locks` and `show config-locks` when you finish and release what is yours.
- A partial commit from the CLI is expressed by what to exclude. Ctrl+C does not stop a commit that has started; that statement comes from an older knowledge-base article.
- `set system setting target-vsys` does not persist across sessions; confirm the virtual system at the start of each one.
- `show routing ...` and `show advanced-routing ...` are separate command trees. An empty table can mean you are looking at the wrong one.

<a id="not-verified"></a>
## ⚠️ Not Verified

- A `commit confirmed` or timed-rollback form was not found in the pages read.
- The argument to `show arp` (`all` or an interface name) and the full argument list of `test nat-policy-match` were not captured from the hierarchy pages.
- 12.1 and 12.2 command parity.
- Whether `show neighbor interface` accepts `all`; the documented example names one interface.
- The Advanced Routing form of the FIB lookup test.
- `request commit-lock add comment TEXT` was read in the 11.1 hierarchy and was not found again in the 2026-12-12 search extracts.
- Exact API URL formats.

<a id="references"></a>
## 📚 References

- [CLI cheat sheet: device management](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/cli-cheat-sheets/cli-cheat-sheet-device-management)
- [CLI cheat sheet: networking](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/cli-cheat-sheets/cli-cheat-sheet-networking)
- [PAN-OS 11.1 operational command hierarchy](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-cli-ops-command-hierarchy)
- [Change CLI modes](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/get-started-with-the-cli/change-cli-modes)
- [Commit configuration changes](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/commit-configuration-changes)
- [Test policy matches](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/test-the-configuration/test-policy-matches)
- [Troubleshoot site-to-site VPN issues using the CLI](https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/troubleshooting/troubleshooting-site-to-site-vpn-issues-using-cli)
- [Show commands introduced in PAN-OS 12.1](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-changes/new-show-commands-12-1)
- [Manage locks for restricting configuration changes](https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/launch-the-web-interface/manage-locks-for-restricting-configuration-changes)
- [Revert firewall configuration changes](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/firewall-administration/manage-configuration-backups/revert-firewall-configuration-changes)
- [End-of-life summary](https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary)

<a id="see-also"></a>
## 📎 See Also

- [NAT playbook](troubleshooting/nat.md) · [VPN playbook](troubleshooting/vpn.md) · [Connectivity playbook](troubleshooting/connectivity.md)
- [IPsec — IKEv2, ESP & NAT traversal](protocols/ipsec-ike.md)
- [FortiOS](fortios.md) and [Check Point Gaia](check-point-gaia.md) for comparable firewalls

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
