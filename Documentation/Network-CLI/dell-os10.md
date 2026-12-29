# ⌨️ Dell SmartFabric OS10 CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the SmartFabric OS10 10.6.1 User Guide. Commands were read on the cited Dell pages and were not executed on switches. Earlier 10.5.x guides were not compared. Confirm the installed release, platform and your privilege level before relying on any command.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Dell switches running SmartFabric OS10.

Scope: Dell PowerSwitch data-center switches running SmartFabric OS10. Enterprise SONiC on Dell hardware is a different operating system; see [SONiC](sonic.md).

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

All commands run in EXEC mode and only display state.

| Command | Purpose |
|---|---|
| `show version` | Software version |
| `show system brief` | Chassis, units and power summary |
| `show interface status` | Link state, speed and VLAN for every port |
| `show interface ethernet 1/1/1` | One port in detail, including error counters |
| `show ip interface brief` | IPv4 interface summary |
| `show ipv6 interface brief` | IPv6 interface summary |
| `show ip route` | IPv4 routes; add `vrf NAME`, `summary`, or a prefix |
| `show ipv6 route` | IPv6 routes |
| `show ip arp` | ARP table |
| `show ipv6 neighbors` | IPv6 neighbor entries |
| `show vlan` | VLANs and member ports |
| `show interface switchport` | Switch-port mode and VLAN membership |
| `show mac address-table` | Learned MAC addresses |
| `show spanning-tree active` | Spanning-tree state on active interfaces |
| `show spanning-tree vlan 10` | Rapid-PVST state for one VLAN |
| `show lldp neighbors` | LLDP neighbors; add `detail` |
| `show port-channel summary` | Link aggregation groups and members |
| `show vlt 1` | VLT domain role, VLTi and peer status (domain ID 1) |
| `show vlt 1 mismatch` | VLT configuration mismatches between peers |
| `show vlt 1 backup-link` | VLT heartbeat status |
| `show ip bgp summary` | BGP peers |
| `show ip ospf neighbor` | OSPF neighbors |
| `show logging log-file` | System log |
| `show running-configuration` | Running configuration (sensitive) |
| `show startup-configuration` | Saved configuration (sensitive) |
| `show candidate-configuration` | Uncommitted transaction content |
| `show diff candidate-configuration running-configuration` | What a commit would change |

The 10.6.1 guide documents `show spanning-tree` only with a qualifier (`active`, `vlan`, `interface`, `mst`, `msti`).

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

OS10 has two behaviors, and it matters which one a session is in.

| Mode | Behavior |
|---|---|
| Default | Each command entered in CONFIGURATION mode is applied to the running configuration at once |
| Transaction | After `start transaction`, changes go to a candidate configuration until `commit`; `discard` drops them. After a commit the session returns to the default behavior |

Persistence is a separate step in both modes: `write memory` or `copy running-configuration startup-configuration`. Until then, a reload returns the switch to the saved configuration.

A transaction is the safer way to make a multi-line change, because the diff can be reviewed before it takes effect:

```text
configure terminal
start transaction
interface ethernet 1/1/10
description lab-uplink
exit
do show diff candidate-configuration running-configuration
do commit
```

Use `discard` instead of `do commit` to abandon the change. The guide documents no commit timer or automatic rollback, so keep console or out-of-band access for changes that could cut management reachability.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. Each needs an approved change window and a tested way back.

| Command | Effect |
|---|---|
| `commit` | Applies the shared candidate configuration to the running configuration |
| `write memory`, `copy running-configuration startup-configuration` | Overwrites the startup configuration |
| `delete startup-configuration` | Restores factory defaults at the next reload |
| `reload` | Reboots the switch |
| `system bash` | Opens a Linux shell underneath the CLI |
| `rest api restconf` | Enables the RESTCONF service, which is off by default |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- Copy the startup configuration to a remote server, or to the local `config:` or `home:` directories, before a change.
- To restore, copy the file to the startup configuration and reload. The restored file does not take effect until the reboot.
- A non-default switch-port profile is not restored with the startup file; it has to be configured, saved and reloaded separately.
- Inside a transaction, `discard` is the only undo. There is no checkpoint command in the 10.6.1 guide.

<a id="automation"></a>
## 🤖 Automation

- RESTCONF (RFC 8040) over HTTPS on port 443 with PAM authentication. It is disabled by default and handles one request at a time.
- `cli mode rest-translate` prints the RESTCONF request that corresponds to a CLI command, which helps when building an API call from a known command.
- The guide includes an Ansible chapter. Keep collection read-only by default; see [Python network automation](python-network-automation.md) and the offline [netkit toolkit](toolkit/README.md).

<a id="pitfalls"></a>
## 🚫 Pitfalls

- `start transaction` applies to one session, but every transaction session shares one candidate configuration. A `commit` from any session applies everything in it, including another administrator's unfinished work.
- If a transaction session ends without a commit, its changes stay in the candidate. Check `show candidate-configuration` before starting.
- `lock` fails while uncommitted candidate changes exist.
- The SSH server is enabled by default. Restrict it to the management network.
- Dell advises `image download`, not `copy`, for OS10 images.

<a id="not-verified"></a>
## ⚠️ Not Verified

- A bare `show spanning-tree` and any `show interface counters` form were not found in the pages read.
- Differences in 10.5.6 and 10.6.0 were not checked.

<a id="references"></a>
## 📚 References

- [SmartFabric OS10 User Guide 10.6.1 — About this guide](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/About-this-guide?guid=guid-3e8f157c-c7cd-4fdc-bb64-c076894628e2&lang=en-us)
- [CLI basics](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/cli-basics?guid=guid-d9918d08-f7f7-46ce-b3ad-2618ece4bb16&lang=en-us)
- [Candidate configuration](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/candidate-configuration?guid=guid-a5016ae7-445f-4466-a3d8-1e55ee07819e&lang=en-us)
- [Restore startup configuration](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/restore-startup-configuration?guid=guid-584074c4-b9ec-430a-a508-1c7fd3cd9fa8&lang=en-us)
- [RESTCONF API](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/restconf-api?guid=guid-3dad08fe-0b97-4b2c-81bd-84cde89beb9b&lang=en-us)
- [show vlt](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-6-1-x/show-vlt?guid=guid-53872a07-5aa9-4052-8813-273f5d68a732&lang=en-us)
- [OS10 manuals listing](https://www.dell.com/support/product-details/en-us/product/smartfabric-os10-emp-partner/resources/manuals)

<a id="see-also"></a>
## 📎 See Also

- [VLAN playbook](troubleshooting/vlan.md) · [STP playbook](troubleshooting/stp.md) · [Routing playbook](troubleshooting/routing.md)
- [LLDP, CDP & LACP](protocols/lldp-lacp.md)
- [Cisco NX-OS](cisco-nx-os.md) and [Arista EOS](arista-eos.md) for comparable data-center switch CLIs

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
