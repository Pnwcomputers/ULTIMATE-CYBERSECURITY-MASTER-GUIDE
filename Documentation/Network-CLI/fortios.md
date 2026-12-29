# ⌨️ Fortinet FortiGate — FortiOS CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Active Tests & Commands That Change State](#-active-tests--commands-that-change-state)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Fortinet FortiGate firewalls.

Scope: FortiOS 7.4, 7.6 and 8.0 documentation families; FortiSwitch and FortiManager differ. Documentation-based reference, reviewed 2026-12-11 and re-checked 2026-12-12; not executed on devices. The re-check used search-engine extracts of Fortinet's documentation because the vendor site could not be opened directly, so treat exact syntax as needing `?` on the installed release. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `get system status` | Firmware, model and operating mode |
| `get system performance status` | CPU, memory and sessions |
| `get system interface` | Interface information |
| `get system arp` | IPv4 neighbor cache |
| `get router info routing-table all` | IPv4 routes |
| `get router info routing-table database` | Routing database, including routes that are not active |
| `diagnose ipv6 route list` | IPv6 kernel routes |
| `get router info ospf neighbor all` | OSPF neighbors |
| `get router info bgp summary` | BGP peers |
| `show system interface` | Configured interfaces |
| `show firewall policy` | Configured firewall policies; IPv4 and IPv6 policies share this table since FortiOS 6.4 |
| `show firewall central-snat-map` | Central SNAT if configured |
| `diagnose sys session stat` | Session summary |
| `diagnose sys session list` | Session entries, including the policy and translation each one used; set a filter first, because the unfiltered list can be very large |
| `diagnose firewall iprope lookup 192.0.2.10 12345 198.51.100.20 443 tcp port2` | Which policy would match this flow: source IP, source port, destination IP, destination port, protocol, incoming interface. Policy ID 0 means none matched ([Fortinet](https://community.fortinet.com/fortigate-3/technical-tip-firewall-policy-lookups-95196)) |
| `get vpn ipsec tunnel summary` | IPsec overview |
| `diagnose vpn ike gateway list` | IKE (phase 1) gateways |
| `diagnose vpn tunnel list` | IPsec (phase 2) tunnels with selectors, counters and SPIs |
| `get system ha status` | High-availability role, members and whether configuration is in sync |
| `diagnose sys ha checksum cluster` | Configuration checksums for every cluster member; matching values mean the members are in sync |

On a unit with VDOMs enabled, enter `config vdom` and `edit NAME`, or `config global`, first. Most `get`, `show` and `diagnose` output is scoped to the VDOM you are in.

<a id="active-tests-and-commands-that-change-state"></a>
## 🧪 Active Tests & Commands That Change State

None of these belongs in a read-only review.

| Command | Effect |
|---|---|
| `execute ping 192.0.2.2` | Sends traffic from the firewall; an active probe for an approved lab or change window |
| `diagnose sys session filter` | Sets the filter used by the session commands in this CLI session; `diagnose sys session filter clear` resets it |
| `diagnose sys session clear` | Deletes the sessions that match the current filter, and every session when no filter is set |
| `execute cfg save` | In manual or revert save mode, makes the changes made so far persistent |
| `execute cfg reload` | In manual or revert save mode, goes back to the last saved configuration |

<a id="context-and-change-control"></a>
## 🛡️ Context & Change Control

FortiOS uses config, edit, set, next and end; use question mark for contextual syntax. Identify VDOM, VRF, HA role and save mode. The save mode is `cfg-save` under `config system global`. In `automatic` mode, the default, a change persists once the `end` or `next` that completes it is entered. In `manual` mode a change takes effect immediately and survives a reboot only after `execute cfg save`. In `revert` mode a change takes effect and is rolled back after `cfg-revert-timeout` unless it is saved. Do not assume Cisco-style running/startup semantics. Use supported encrypted configuration backups, verify compatibility, and rehearse restoration. Inspect policy attachment and order; hardware offload may limit visibility. Do not clear sessions, reset counters or run unbounded debug in production.

Lab: use a disposable FortiGate VM under appropriate licensing. Record the baseline, create a disabled test policy through the supported UI, review its interfaces and order, remove it and confirm unchanged connectivity. Test permitted and prohibited paths independently.

<a id="references"></a>
## 📚 References

- [7.4 CLI troubleshooting reference](https://docs.fortinet.com/document/fortigate/7.4.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
- [7.6 CLI troubleshooting reference](https://docs.fortinet.com/document/fortigate/7.6.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
- [8.0 CLI troubleshooting reference](https://docs.fortinet.com/document/fortigate/8.0.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
- [Using a session table](https://docs.fortinet.com/document/fortigate/latest/administration-guide/562859/using-a-session-table)
- [Check HA synchronization status](https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/63913/check-ha-synchronization-status)

<a id="not-verified"></a>
## ⚠️ Not Verified

- Whether `execute cfg reload` restarts the unit on a given release.
- The `diagnose sys session clear` behaviour with no filter is long-standing Fortinet guidance and was not re-read on 2026-12-12.
- `diagnose firewall iprope lookup` comes from a Fortinet community article, not the CLI reference. Fortinet notes that older firmware may not match policies that use authentication.
- Hardware-offloaded (NPU) sessions and per-model differences.

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)
- [Check Point Gaia CLI](check-point-gaia.md)
- [Palo Alto Networks PAN-OS CLI](palo-alto-pan-os.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
