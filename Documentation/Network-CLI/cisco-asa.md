# Cisco ASA — Security Appliance CLI

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

Scope: ASA software; FTD managed by FMC/FDM uses a different configuration authority. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

## Inspection cheat sheet

| Command | Purpose |
|---|---|
| `show version` | ASA software version |
| `show inventory` | Hardware inventory |
| `show interface ip brief` | Interface IP status |
| `show interface` | Interface counters |
| `show route` | Routing table |
| `show arp` | ARP cache |
| `show access-list` | ACL contents and hit counts |
| `show access-group` | ACL interface attachments |
| `show nat` | NAT rules |
| `show xlate count` | Translation count |
| `show conn count` | Connection count |
| `show running-config` | Sensitive configuration |
| `show logging` | Log configuration and buffer |

## Policy and change workflow

Verify single/multiple-context mode, active/standby status, interface security levels, ACL direction and NAT rule ordering. Existing connections may behave differently from new connections after a policy change. Use supported inspection before changing anything. Avoid clearing connections or translations.

ASA CLI changes normally take effect in running configuration; write memory persists it. Do not apply IOS XR candidate or NX-OS checkpoint assumptions. Back up configurations using vendor-supported tools, preserve recovery access and test restore on matching lab software. In a lab, record an unused interface description and practice an approved inverse change before saving. FTD's diagnostic CLI is not a substitute for FMC/FDM policy deployment.

## References

- [Cisco ASA support and command references](https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/series.html)
