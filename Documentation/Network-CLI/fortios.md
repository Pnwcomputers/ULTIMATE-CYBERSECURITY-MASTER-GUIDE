# Fortinet FortiGate — FortiOS CLI

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

Scope: FortiOS 7.4, 7.6 and 8.0 documentation families; FortiSwitch and FortiManager differ. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

## Inspection cheat sheet

| Command | Purpose |
|---|---|
| `get system status` | Firmware, model and operating mode |
| `get system performance status` | CPU, memory and sessions |
| `get system interface` | Interface information |
| `get system arp` | IPv4 neighbor cache |
| `get router info routing-table all` | IPv4 routes |
| `diagnose ipv6 route list` | IPv6 kernel routes |
| `get router info ospf neighbor all` | OSPF neighbors |
| `get router info bgp summary` | BGP peers |
| `show system interface` | Configured interfaces |
| `show firewall policy` | IPv4 firewall policy |
| `show firewall central-snat-map` | Central SNAT if configured |
| `diagnose sys session stat` | Session summary |
| `get vpn ipsec tunnel summary` | IPsec overview |
| `execute ping 192.0.2.2` | Active approved lab probe |

## Context and change control

FortiOS uses config, edit, set, next and end; use question mark for contextual syntax. Identify VDOM, VRF, HA role and save mode. In automatic save mode changes normally persist as configuration is finalized; other save modes exist. Do not assume Cisco-style running/startup semantics. Use supported encrypted configuration backups, verify compatibility, and rehearse restoration. Inspect policy attachment and order; hardware offload may limit visibility. Do not clear sessions, reset counters or run unbounded debug in production.

Lab: use a disposable FortiGate VM under appropriate licensing. Record the baseline, create a disabled test policy through the supported UI, review its interfaces and order, remove it and confirm unchanged connectivity. Test permitted and prohibited paths independently.

## References

- [7.6 CLI troubleshooting reference](https://docs.fortinet.com/document/fortigate/7.6.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
- [8.0 CLI troubleshooting reference](https://docs.fortinet.com/document/fortigate/8.0.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
