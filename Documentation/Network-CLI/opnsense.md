# 🛡️ OPNsense — CLI, PF & API Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for OPNsense.

Reviewed 2026-12-11 and re-checked 2026-12-12; documentation review, no device execution. The re-check read the console menu script and the configd action definitions in the public opnsense/core repository (development branch) and the FreeBSD manual sources; a given release can differ. Scope: OPNsense community and business installations; verify actual release and installed plugins. Do not assume pfSense's PHP developer shell, console numbering or API compatibility.

<a id="access-and-inspection"></a>
## 🔑 Access & Inspection

Use the local console or approved SSH access. Choose the shell option from the displayed menu, and use the web UI for normal persistent changes. In the console menu source read for this review, 8 is Shell, 9 is pfTop, 10 is Firewall log and 13 is Restore a backup; read the displayed menu rather than relying on the numbers. The following FreeBSD/PF commands are inspection-oriented, except `ping`, which sends traffic.

| Command | Purpose |
|---|---|
| `uname -a` | Underlying kernel, not appliance release |
| `cat /etc/version` | Not a reliable OPNsense version source; use `opnsense-version` |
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
| `wg show` | WireGuard peers, latest handshake and transfer counters; keys print as `(hidden)` unless `WG_HIDE_KEYS=never` is set |
| `ping -c 3 192.0.2.2` | Sends traffic; an active probe for an approved lab, not an inspection command |
| `opnsense-version` | OPNsense release information |

The Firewall > Diagnostics pages expose rule statistics, states and other PF observations. Main rules and states alone do not establish the complete intended policy. DHCP service and lease location depend on backend. Review actual service configuration in the UI.

<a id="configd-configctl-and-supported-apis"></a>
## ⚙️ configd, configctl & Supported APIs

configd is OPNsense's service/action and template-generation backend. configctl invokes registered actions; some restart services or regenerate configuration. Check the installed action definition and official documentation before invocation, and never treat an arbitrary configctl command as read-only.

Actions that only report, as defined in the repository files read for this review:

| Command | Reports |
|---|---|
| `configctl configd actions` | The actions registered on this installation |
| `configctl filter rule stats` | Per-rule PF statistics |
| `configctl ipsec list status` | IPsec status |
| `configctl ipsec list sad` | IPsec security association database entries |
| `configctl ipsec list spd` | IPsec security policy database entries |
| `configctl wireguard showhandshake` | Latest WireGuard handshake per peer; it runs `wg show all latest-handshakes` |
| `configctl interface list arp` | ARP table |
| `configctl interface list ndp` | IPv6 neighbor table |

The same files define actions that change state, including `configctl filter flush states`, `configctl filter kill states`, `configctl ipsec connect`, `configctl ipsec disconnect`, `configctl ipsec saddelete` and `configctl ipsec spddelete`. Run `configctl configd actions` on the installed release before trusting any name from this page.

OPNsense API uses key/secret credentials tied to local user privileges. Consult the version-specific module/controller/command documentation and HTTP method. Some read searches use POST; do not infer safety from the method alone. Use a scoped service identity, verified TLS and timeouts. Do not disable certificate verification.

<a id="backup-change-and-rollback"></a>
## ♻️ Backup, Change & Rollback

Use System > Configuration > Backups for configuration export and restore. Preserve encrypted off-device copies and verify recovery. Local configuration history may be limited by backup retention settings. Console restore is an emergency workflow, not normal configuration management. Avoid direct PF rule loading or config.xml edits except when following an approved vendor recovery procedure.

Lab: create a disabled test rule on an isolated VM through the GUI, confirm the change in configuration history, remove it and verify the intended state. Practice restoring a known-good backup on a disposable VM before touching production. Never flush states or reload the firewall simply to obtain a diagnostic snapshot.

<a id="official-references"></a>
## 📚 References

- [Configuration backups](https://docs.opnsense.org/manual/backups.html)
- [Console restore](https://docs.opnsense.org/troubleshooting/config_reset.html)
- [Firewall diagnostics](https://docs.opnsense.org/manual/diagnostics_firewall.html)
- [Backend architecture](https://docs.opnsense.org/development/backend.html)
- [configd actions](https://docs.opnsense.org/development/backend/configd.html)
- [API usage](https://docs.opnsense.org/development/how-tos/api.html)
- [API reference](https://docs.opnsense.org/development/api.html)

See [pfSense](pfsense.md) for its distinct management workflow.

<a id="see-also"></a>
## 📎 See Also

- [OpenWrt CLI Instructions & Reference](./openwrt.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
