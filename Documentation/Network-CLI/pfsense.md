# Netgate pfSense — CE and Plus CLI Reference

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

Reviewed 2026-12-11; documentation review, no device execution. Scope: pfSense CE and Plus; FreeBSD/PF shell tools supplement the supported appliance UI. Features, versions, DHCP backends and filesystem layout differ.

## Access

Use an approved console or restricted SSH session. The console menu normally offers option 8 for a shell, option 12 for PHP shell/tools and option 15 for recent configuration restore; read the displayed menu rather than assuming fixed numbering. PHP shell can modify the appliance and is not an ordinary read-only CLI.

## Inspection cheat sheet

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
| `ping -c 3 192.0.2.2` | Active authorized lab probe |

Use the actual appliance version shown in the dashboard or console banner; /etc/version is not a cross-product guarantee. Inspect DHCP leases and DNS resolver status via the UI rather than assuming a specific backend. PF anchors and generated rules mean main rules alone are not a complete policy audit. Existing states may continue after a rule change. Do not flush state or counters to diagnose production traffic without approval.

## Configuration lifecycle

The appliance configuration is authoritative and generates PF rules and service files. Use the GUI for persistent changes; do not hand-edit generated rules, manually reload PF, disable PF or edit config.xml as a routine method. In Diagnostics > Backup & Restore, export an encrypted configuration and confirm that you can restore it. Configuration revision compatibility matters, not just the version name. Keep recovery access and protect backups from disclosure.

Lab: on a disposable VM, create a disabled test rule using the GUI, inspect the intended config and actual PF rules, then remove the disabled rule. In a separate exercise create narrowly scoped allow/deny policies between two isolated test networks and test both directions using known endpoints. Restore the prior configuration with supported backup tools if needed.

## Official references

- [Console menu](https://docs.netgate.com/pfsense/en/latest/config/console-menu.html)
- [Viewing PF rules](https://docs.netgate.com/pfsense/en/latest/firewall/pf-ruleset.html)
- [Firewall troubleshooting](https://docs.netgate.com/pfsense/en/latest/troubleshooting/firewall.html)
- [GUI backups](https://docs.netgate.com/pfsense/en/latest/backup/configuration.html)
- [Restoring backups](https://docs.netgate.com/pfsense/en/latest/backup/restore.html)
- [PHP developer shell](https://docs.netgate.com/pfsense/en/latest/development/php-shell.html)

See [OPNsense](opnsense.md) for the separate API and backend model.
