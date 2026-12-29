# ⌨️ Ubiquiti EdgeRouter — EdgeOS CLI Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Backups & Troubleshooting](#-backups--troubleshooting)

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Ubiquiti EdgeRouters running EdgeOS.

Reviewed 2026-12-11; documentation review, no device execution. Scope: EdgeRouter EdgeOS, not EdgeSwitch, UISP Router firmware or UniFi OS. Verify installed release, support status and hardware offload features.

<a id="modes"></a>
## 🔄 Modes

Operational prompt ends in dollar sign; configure enters candidate configuration mode (hash prompt). Use exit to leave; use run before operational commands when in configuration mode. Tab and question mark provide context-sensitive assistance. Do not include prompts when copying commands.

| Command | Purpose |
|---|---|
| `show version` | Firmware and hardware |
| `show interfaces` | Interfaces and status |
| `show ip route` | IPv4 routing table |
| `show ipv6 route` | IPv6 routes where supported |
| `show arp` | IPv4 neighbors |
| `show configuration commands` | Active configuration as commands; sensitive |
| `show configuration` | Active configuration hierarchy; sensitive |
| `show firewall` | Firewall information; use context help for subcommands |
| `show nat rules` | NAT rules where supported |
| `show dhcp leases` | DHCP leases if configured |
| `show log` | System log where supported |
| `show system uptime` | Uptime, if available |
| `ping 192.0.2.2` | Active probe; use context help for count or stop promptly |

Inspect switch0 and VLAN subinterfaces only on models where present. Use operational help to confirm each command. Inspect rule attachment and direction, not just rule presence. Hardware offload can limit counters and packet visibility.

<a id="candidate-configuration-lab"></a>
## 🧪 Candidate Configuration Lab

Use an isolated device and a confirmed spare interface (eth1 is an example only). Record the previous description. In configuration mode, inspect the candidate diff before applying.

```text
configure
set interfaces ethernet eth1 description LAB-REFERENCE
compare
discard
exit
```

This stages and discards a change; it is not a production deployment. For an approved change, review compare, use commit to apply, test reachability and forwarding, and save to persist the active configuration. Save writes the boot configuration; it does not apply an uncommitted candidate. Check release-specific support and recovery behavior for commit-confirm before relying on it.

<a id="backups-and-troubleshooting"></a>
## 🩹 Backups & Troubleshooting

Keep a protected off-device configuration archive through the supported backup workflow. The usual boot configuration is /config/config.boot; it can include secrets. Confirm compatibility before restore. Use the documented archive/rollback process or restore the original setting and commit/save only after approval. Do not assume reboot is a safe rollback. The archive `rollback N` command itself [reboots the router](https://help.uisp.com/hc/en-us/articles/22591188157079-EdgeRouter-Archiving-and-Managing-the-Configuration-Files), so plan an outage window for it.

<a id="official-references"></a>
## 📚 References

- [Operational and configuration modes](https://help.uisp.com/hc/en-us/articles/22591199766551-EdgeRouter-Configuration-and-Operational-Mode)
- [Configuration archive and management](https://help.uisp.com/hc/en-us/articles/22591188157079-EdgeRouter-Archiving-and-Managing-the-Configuration-Files)
- [Interface configuration](https://help.uisp.com/hc/en-us/articles/22591218187543-EdgeRouter-How-to-Configure-an-Interface)
- [Operational commands from scripts](https://help.uisp.com/hc/en-us/articles/22591243128215-EdgeRouter-Run-Operational-Mode-Command-from-Scripts)

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)
- [Ubiquiti UniFi — Gateway & Device CLI Reference](unifi.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
