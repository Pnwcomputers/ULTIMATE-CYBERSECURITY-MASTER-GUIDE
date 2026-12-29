# ⌨️ Netgate pfSense — CE & Plus CLI Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Netgate pfSense.

Reviewed 2026-12-11 and re-checked 2026-12-12; documentation review, no device execution. The re-check read the FreeBSD manual sources for `pfctl`, `pf.conf`, `carp`, `setkey` and `wg`. Scope: pfSense CE and Plus; FreeBSD/PF shell tools supplement the supported appliance UI. Features, versions, DHCP backends and filesystem layout differ.

<a id="access"></a>
## 🔑 Access

Use an approved console or restricted SSH session. The console menu normally offers option 8 for a shell, option 12 for PHP shell/tools and option 15 for recent configuration restore; read the displayed menu rather than assuming fixed numbering. PHP shell can modify the appliance and is not an ordinary read-only CLI.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `uname -a` | Underlying kernel, not appliance release |
| `cat /etc/version` | Appliance version where this file exists |
| `uptime` | System uptime and load |
| `df -h` | Filesystem capacity |
| `ifconfig -a` | Interfaces, VLAN devices and addresses |
| `netstat -rn -f inet` | IPv4 route table |
| `netstat -rn -f inet6` | IPv6 route table |
| `arp -an` | IPv4 neighbor cache |
| `ndp -an` | IPv6 neighbor cache |
| `sockstat -46l` | Listening IPv4 and IPv6 sockets |
| `pfctl -si` | PF status and counters |
| `pfctl -sr` | Active main filter rules |
| `pfctl -sn` | Active main NAT rules |
| `pfctl -ss` | States; potentially large and sensitive |
| `pfctl -vvsr` | Verbose rule counters |
| `pfctl -a '*' -sr` | Filter rules including every anchor, recursively |
| `sysctl net.inet.carp.demotion` | CARP demotion counter; above zero, this node is advertising itself as less preferred |
| `swanctl --list-sas` | IPsec security associations, on releases that use strongSwan's swanctl |
| `swanctl --list-conns` | Loaded IPsec connection definitions |
| `wg show` | WireGuard peers, latest handshake and transfer counters |
| `ping -c 3 192.0.2.2` | Sends traffic; an active probe for an approved lab, not an inspection command |

Use the actual appliance version shown in the dashboard or console banner; /etc/version is not a cross-product guarantee. Inspect DHCP leases and DNS resolver status via the UI rather than assuming a specific backend. PF anchors and generated rules mean main rules alone are not a complete policy audit; `pfctl -a '*' -sr` walks the anchors. On FreeBSD's PF the first matching `nat` or `rdr` rule decides the translation, while for filter rules the last match decides unless the rule uses `quick`. Rules made on the interface tabs are generated with `quick`, which is why they behave top-down; floating rules are `quick` only when that option is ticked. Existing states may continue after a rule change. Do not flush state or counters to diagnose production traffic without approval.

`wg show` prints private and preshared keys as `(hidden)` unless `WG_HIDE_KEYS=never` is set, but `wg show IF dump`, `wg show IF private-key`, `wg show IF preshared-keys` and `wg showconf IF` print them. `setkey -D` lists IPsec associations and can include key material. Keep that output out of tickets.

<a id="configuration-lifecycle"></a>
## ⚙️ Configuration Lifecycle

The appliance configuration is authoritative and generates PF rules and service files. Use the GUI for persistent changes; do not hand-edit generated rules, manually reload PF, disable PF or edit config.xml as a routine method. In Diagnostics > Backup & Restore, export an encrypted configuration and confirm that you can restore it. Configuration revision compatibility matters, not just the version name. Keep recovery access and protect backups from disclosure.

Lab: on a disposable VM, create a disabled test rule using the GUI, inspect the intended config and actual PF rules, then remove the disabled rule. In a separate exercise create narrowly scoped allow/deny policies between two isolated test networks and test both directions using known endpoints. Restore the prior configuration with supported backup tools if needed.

<a id="official-references"></a>
## 📚 References

- [Console menu](https://docs.netgate.com/pfsense/en/latest/config/console-menu.html)
- [Viewing PF rules](https://docs.netgate.com/pfsense/en/latest/firewall/pf-ruleset.html)
- [Firewall troubleshooting](https://docs.netgate.com/pfsense/en/latest/troubleshooting/firewall.html)
- [GUI backups](https://docs.netgate.com/pfsense/en/latest/backup/configuration.html)
- [Restoring backups](https://docs.netgate.com/pfsense/en/latest/backup/restore.html)
- [PHP developer shell](https://docs.netgate.com/pfsense/en/latest/development/php-shell.html)

See [OPNsense](opnsense.md) for the separate API and backend model.

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)
- [OPNsense — CLI, PF & API Reference](opnsense.md)
- [FRRouting CLI](frrouting.md)
- [OpenBSD Networking CLI](openbsd.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
