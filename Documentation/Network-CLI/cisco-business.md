# ⌨️ Cisco Business 350 & Catalyst 1300 CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the Cisco Business 350 CLI guide (firmware 3.5 family) and the Catalyst 1300 CLI guide (firmware 4.1 family). Commands were read in those guides and were not executed on switches. The CBS250 and Catalyst 1200 guides were not opened separately.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Cisco Business 350 and Catalyst 1300 switches.

Scope: Cisco's small-business managed switches. The CLI looks like Cisco IOS, and that resemblance is the main hazard: several familiar IOS commands do not exist or behave differently. For Catalyst 9000 and IOS routers see [Cisco IOS & IOS XE](cisco-ios-xe.md).

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Active and next-boot firmware image |
| `show system` | System description, uptime and unit information |
| `show inventory` | Product and serial inventory |
| `show interfaces status` | Link state, speed and duplex for every port |
| `show interfaces counters` | Traffic counters |
| `show interfaces configuration` | Administrative port settings |
| `show interfaces description` | Port descriptions |
| `show ip interface` | IP interfaces |
| `show arp` | ARP table |
| `show ip route` | IPv4 routes |
| `show ipv6 route` | IPv6 routes |
| `show ipv6 neighbors` | IPv6 neighbor entries |
| `show vlan` | VLANs and member ports |
| `show interfaces switchport gi1/0/1` | Administrative and operational VLAN state of one port |
| `show mac address-table` | Learned MAC addresses |
| `show spanning-tree` | Spanning-tree state |
| `show spanning-tree detail` | Per-port detail and timers |
| `show spanning-tree blockedports` | Ports currently blocked |
| `show lldp neighbors` | LLDP neighbors |
| `show cdp neighbors` | CDP neighbors |
| `show interfaces port-channel` | Link aggregation groups |
| `show lacp gi1/0/1` | LACP parameters, statistics and state for a port |
| `show access-lists` | ACLs |
| `show logging` | Buffered log |
| `show ip ssh` | SSH server configuration |
| `show running-config` | Running configuration (sensitive) |
| `show startup-config` | Saved configuration (sensitive) |

Interface names take the form unit/slot/port with the slot always 0, for example `gi1/0/1`; port channels are `po1`.

<a id="differences-from-cisco-ios"></a>
## 🖥️ Differences From Cisco IOS

| IOS Habit | On These Switches |
|---|---|
| `show vlan brief` | Not documented. Use `show vlan`, optionally with `tag ID` or `name NAME` |
| `show ip interface brief` | Not documented for IPv4. Use `show ip interface`. IPv6 has `show ipv6 interface brief` |
| `switchport mode` values | `access`, `trunk` or `general`. The default is access |
| `switchport trunk allowed vlan 10,20` | Replaces the trunk's membership with that list. Use `add` or `remove` to adjust it |
| A new trunk port | Belongs to every created VLAN by default |
| OSPF and BGP | The only routing-protocol chapter in either guide is RIP |
| SSH on a new switch | The SSH server and Telnet are both disabled by default; SSH is enabled with `ip ssh server` |

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

Configuration commands change the running configuration immediately. They persist only after `write`, `write memory` or `copy running-config startup-config`. There is no candidate configuration, commit or rollback timer in either guide.

Copying a file to the running configuration adds its commands to what is already there; it does not replace the running configuration. To return to a known state, the saved file has to become the startup configuration and the switch has to reload.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review.

| Command | Effect |
|---|---|
| `write`, `write memory`, `copy running-config startup-config` | Overwrites the startup configuration |
| `copy URL running-config` | Merges a file into the running configuration |
| `delete startup-config` | Deletes the saved configuration |
| `boot config URL` | Installs a file as the startup configuration |
| `switchport trunk allowed vlan LIST` | Replaces trunk VLAN membership; anything not in the list is dropped from the trunk |
| `reload` | Reboots the switch |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `copy running-config URL` or `copy startup-config URL` exports a configuration. The `exclude`, `include-encrypted` and `include-plaintext` keywords control how secrets are written; prefer `exclude` or encrypted output, and store the file as sensitive.
- The switch keeps a mirror configuration; `boot config mirror-config` installs it as the startup configuration.
- With no rollback timer, a change that cuts management access needs console access or a planned reload to recover. Save only after verifying.

<a id="automation"></a>
## 🤖 Automation

The Catalyst 1200 and 1300 series document an XML management interface over HTTP and HTTPS. No equivalent API document was found for CBS350, where SSH and SNMP are the practical options. See [Python network automation](python-network-automation.md) and treat parser output for these switches as unverified until tested against your firmware: IOS templates do not necessarily match.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- A bare VLAN list on `switchport trunk allowed vlan` silently removes every other VLAN from the trunk. Check `show interfaces switchport` first and use `add`.
- General mode ports can carry several untagged VLANs. Read the operational state, not only the configured mode.
- A switch that was configured only through the web interface may have SSH disabled; plan console access.

<a id="not-verified"></a>
## ⚠️ Not Verified

- Behavior on CBS250 and Catalyst 1200 models.
- Whether `show cdp neighbors` matches on Catalyst 1300; only the CBS350 chapter was checked.

<a id="references"></a>
## 📚 References

- [Cisco Business 350 Series CLI Guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-.html)
- [Catalyst 1300 Series CLI Guide](https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/cli/C1300-cli.html)
- [CBS350 VLAN commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/vlan-commands.html)
- [CBS350 file system commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/file-system-commands.html)
- [Catalyst 1200 & 1300 API reference](https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/API-Reference/kmgmt3859-catalyst-1200-1300-api-reference.html)
- [CBS350 release notes](https://www.cisco.com/c/en/us/support/switches/business-350-series-managed-switches/products-release-notes-list.html)

<a id="see-also"></a>
## 📎 See Also

- [VLAN playbook](troubleshooting/vlan.md) · [STP playbook](troubleshooting/stp.md)
- [Ethernet & 802.1Q VLAN tagging](protocols/ethernet-vlan.md)
- [Network segmentation, DMZ, ACL & VLAN design](../network-segmentation-dmz-acl-vlan.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
