# OPNsense — CLI, PF and API Reference

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

Reviewed 2026-12-11; documentation review, no device execution. Scope: OPNsense community and business installations; verify actual release and installed plugins. Do not assume pfSense's PHP developer shell, console numbering or API compatibility.

## Access and inspection

Use the local console or approved SSH access. Choose the shell option from the displayed menu, and use the web UI for normal persistent changes. The following FreeBSD/PF commands are inspection-oriented.

| Command | Purpose |
|---|---|
| `uname -a` | Underlying kernel, not appliance release |
| `cat /etc/version` | Not a reliable OPNsense version source; prefer the next command |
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
| `ping -c 3 192.0.2.2` | Active authorized lab probe |
| `opnsense-version` | OPNsense release information |

The Firewall > Diagnostics pages expose rule statistics, states and other PF observations. Main rules and states alone do not establish the complete intended policy. DHCP service and lease location depend on backend. Review actual service configuration in the UI.

## configd, configctl and supported APIs

configd is OPNsense's service/action and template-generation backend. configctl invokes registered actions; some restart services or regenerate configuration. Check the installed action definition and official documentation before invocation, and never treat an arbitrary configctl command as read-only.

OPNsense API uses key/secret credentials tied to local user privileges. Consult the version-specific module/controller/command documentation and HTTP method. Some read searches use POST; do not infer safety from the method alone. Use a scoped service identity, verified TLS and timeouts. Do not disable certificate verification.

## Backup, change and rollback

Use System > Configuration > Backups for configuration export and restore. Preserve encrypted off-device copies and verify recovery. Local configuration history may be limited by backup retention settings. Console restore is an emergency workflow, not normal configuration management. Avoid direct PF rule loading or config.xml edits except when following an approved vendor recovery procedure.

Lab: create a disabled test rule on an isolated VM through the GUI, confirm the change in configuration history, remove it and verify the intended state. Practice restoring a known-good backup on a disposable VM before touching production. Never flush states or reload the firewall simply to obtain a diagnostic snapshot.

## Official references

- [Configuration backups](https://docs.opnsense.org/manual/backups.html)
- [Console restore](https://docs.opnsense.org/troubleshooting/config_reset.html)
- [Firewall diagnostics](https://docs.opnsense.org/manual/diagnostics_firewall.html)
- [Backend architecture](https://docs.opnsense.org/development/backend.html)
- [configd actions](https://docs.opnsense.org/development/backend/configd.html)
- [API usage](https://docs.opnsense.org/development/how-tos/api.html)
- [API reference](https://docs.opnsense.org/development/api.html)

See [pfSense](pfsense.md) for its distinct management workflow.
