# ⌨️ TP-Link Omada CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet — Switches](#️-inspection-cheat-sheet--switches) · [Inspection Cheat Sheet — Gateways & Access Points](#-inspection-cheat-sheet--gateways--access-points) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the Omada switch CLI reference (REV2.0.0, 2026), gateway CLI reference (REV2.0.0, 2025), EAP CLI reference and the controller's CLI-configuration articles, with Omada Software Controller 6.3 current at review time. Commands were read in those documents and were not executed on devices.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for TP-Link Omada devices.

Scope: TP-Link Omada switches, gateways and access points, standalone or adopted by an Omada controller. The controller is the authority for adopted devices, as with [UniFi](unifi.md).

<a id="what-each-device-offers"></a>
## 🔌 What Each Device Offers

| Device | CLI | Notes |
|---|---|---|
| Switches | Full CLI | User EXEC, then `enable`, then `configure`, with interface and VLAN submodes |
| Gateways | Smaller CLI | Console on some models, or SSH. SSH requires Remote Assistance to be enabled in the web interface |
| Access points (EAP) | Inspection only | SSH or the controller's terminal. The documentation states that APs cannot be configured through CLI commands |

<a id="inspection-cheat-sheet--switches"></a>
## ⌨️ Inspection Cheat Sheet — Switches

| Command | Purpose |
|---|---|
| `show system-info` | Model, hardware and firmware version, uptime |
| `show cpu-utilization` | CPU load |
| `show memory-utilization` | Memory use |
| `show interface status` | Link state and speed for ports and port channels |
| `show interface counters` | Port counters |
| `show interface configuration` | Administrative port settings |
| `show interface switchport` | VLAN membership per port |
| `show vlan brief` | VLANs and members |
| `show mac address-table` | Learned MAC addresses |
| `show spanning-tree active` | Spanning-tree state on active ports |
| `show spanning-tree bridge` | Bridge priority and timers |
| `show etherchannel summary` | Link aggregation groups |
| `show lldp neighbor-information interface` | LLDP neighbors |
| `show ip interface brief` | Layer 3 interfaces |
| `show ip route` | IPv4 routes |
| `show ipv6 route` | IPv6 routes |
| `show arp` | ARP table |
| `show access-list bind` | Where ACLs are applied |
| `show ip dhcp snooping` | DHCP snooping state |
| `show power inline` | PoE budget and per-port draw |
| `show logging buffer` | Log buffer |
| `show controller` | Controller binding and status, on supported models |
| `show running-config` | Running configuration (sensitive) |
| `show startup-config` | Saved configuration (sensitive) |

<a id="inspection-cheat-sheet--gateways--access-points"></a>
## 🔑 Inspection Cheat Sheet — Gateways & Access Points

| Device | Commands |
|---|---|
| Gateway | `show system-info`, `show interface status`, `show vlan`, `show ip route static`, `show arp`, `show access-list`, `show crypto ipsec sa map_name` |
| Access point | `show version`, `show network status`, `show routing table`, `show arp table`, `show station info`, `show controller-ip` |

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

Standalone switch: commands change the running configuration, and `copy running-config startup-config` saves it.

Adopted device: the controller owns the configuration.

- On adoption the controller replaces the device's local account with its own device account, and the device's web interface can no longer be used for login.
- The controller applies configuration in the order GUI settings, Site CLI profile, Device CLI profile. Whatever is applied last wins, and the controller does not check the CLI profiles against the GUI settings.
- The same sequence is reapplied after a firmware upgrade.
- CLI profiles are supported for switches only, and they refuse commands that change credentials, manage VLANs, or reboot, reset, upgrade, import or export.
- Forgetting a device in the controller resets it to factory defaults.

For adopted devices, make changes in the controller and use the device CLI to confirm what the device is actually doing.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review.

| Command | Effect |
|---|---|
| `copy running-config startup-config` | Saves the running configuration |
| `copy tftp startup-config ...` | Imports a startup configuration over TFTP |
| `reset` | Returns the switch to factory defaults |
| `reboot` | Restarts the device |
| `firmware upgrade ...` | Replaces the backup firmware image |
| `clear mac address-table dynamic` | Flushes learned MAC addresses |
| `controller inform-url ...` | Changes which controller the device reports to |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- A standalone switch can export its startup configuration with `copy startup-config tftp ...`. TFTP is unauthenticated and unencrypted; use it only on an isolated management network, and treat the file as sensitive.
- For adopted devices, back up the controller. Device-level import and export are blocked in CLI profiles.
- There is no commit or rollback timer. A CLI profile that fails part-way reports an error and continues; earlier commands are not undone.

<a id="automation"></a>
## 🤖 Automation

The Omada Open API is REST, enabled in the controller under Platform Integration, with API-key or OAuth2 authentication. Use a read-only role for inventory and state collection.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- TP-Link warns against using CLI profiles for functions the GUI already provides. VLANs, VLAN interfaces, addresses and ACLs set through CLI profiles can take a device offline.
- Deleting a CLI profile does not remove the settings it applied; they have to be removed with `no` commands.
- Profiles are pushed once. Later edits need "Apply Again".
- Several switch features do not work in controller mode, including MAC, IP and IPv6 ACLs configured on the device, IP-MAC binding and DoS defend.
- `show logging buffer` filter syntax changed between the 2025 and 2026 revisions of the CLI guide.

<a id="not-verified"></a>
## ⚠️ Not Verified

- What happens to changes typed over SSH on an adopted switch; the documentation covers only controller-pushed profiles.
- Controller backup and restore procedures.
- The Open API article names a minimum controller version later than the newest software controller listed at review time.

<a id="references"></a>
## 📚 References

- [Omada switch CLI reference guide](https://support.omadanetworks.com/en/document/4943/)
- [CLI configuration on the Omada controller](https://support.omadanetworks.com/en/document/13121/)
- [Omada EAP CLI reference guide](https://support.omadanetworks.com/en/document/114202)
- [Omada AP CLI limitations](https://support.omadanetworks.com/en/document/116696/)
- [Controller-managed device behavior](https://support.omadanetworks.com/us/document/12908/)
- [Omada Open API overview](https://support.omadanetworks.com/sa/document/139218/)
- [Omada controller downloads](https://support.omadanetworks.com/en/download/software/omada-controller/)

<a id="see-also"></a>
## 📎 See Also

- [UniFi](unifi.md) for another controller-managed family
- [VLAN playbook](troubleshooting/vlan.md) · [STP playbook](troubleshooting/stp.md) · [DNS & DHCP playbook](troubleshooting/dns-dhcp.md)
- [Network segmentation, DMZ, ACL & VLAN design](../network-segmentation-dmz-acl-vlan.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
