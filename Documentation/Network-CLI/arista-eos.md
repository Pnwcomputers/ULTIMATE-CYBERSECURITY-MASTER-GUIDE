# ⌨️ Arista EOS CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the online EOS 4.37.0F User Manual. Commands were read on the cited Arista pages and were not executed on switches. Feature availability depends on platform and release train.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Arista switches and routers running EOS.

Scope: Arista switches and routers running EOS, and cEOS-lab or vEOS-lab images in a lab. CloudVision-managed devices take configuration from CloudVision; treat the CLI as an inspection tool there.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Model, serial number, system MAC and software version |
| `show inventory` | Hardware components, optics and serial numbers |
| `show interfaces status` | Link state, VLAN, duplex, speed and type |
| `show interfaces counters errors` | Error counters per port |
| `show interfaces description` | Port status with descriptions |
| `show ip interface brief` | Routed interface summary |
| `show ip route` | IPv4 routes |
| `show ip arp` | ARP table |
| `show ipv6 interface` | IPv6 interface addresses and state |
| `show ipv6 route` | IPv6 routes |
| `show ipv6 neighbors` | IPv6 neighbor cache |
| `show vlan` | VLANs and member ports |
| `show interfaces switchport` | Switching mode and VLANs per port |
| `show interfaces trunk` | Trunk ports and allowed, active and forwarding VLANs |
| `show mac address-table` | Learned MAC addresses |
| `show spanning-tree` | Spanning-tree state |
| `show spanning-tree blockedports` | Ports blocked by spanning tree |
| `show lldp neighbors` | LLDP neighbors |
| `show port-channel dense` | Port channels, members and LACP flags |
| `show mlag` | MLAG domain, peer link and state |
| `show mlag config-sanity` | Configuration differences between MLAG peers |
| `show mlag interfaces` | MLAG interface state |
| `show ip bgp summary` | BGP peers |
| `show ip access-lists` | IPv4 ACLs with counters where enabled |
| `show logging` | Logging configuration and buffer |
| `show running-config` | Running configuration (sensitive) |
| `show startup-config` | Saved configuration (sensitive) |
| `show configuration sessions` | Open configuration sessions |
| `show configuration checkpoints` | Saved checkpoints |

The Port Channels chapter documents `show port-channel dense` as the overview; `show port-channel summary` is not on that page.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

`configure terminal` changes the running configuration immediately, as on Cisco IOS. `write` and `copy running-config startup-config` save it.

Configuration sessions are the safer route. A session is a private copy of the running configuration that is applied in one step:

```text
configure session lab-change
interface Ethernet10
description lab-uplink
exit
show session-config
commit timer 00:05:00
```

| Session Command | Effect |
|---|---|
| `show session-config` | Shows what the running configuration would become |
| `commit` | Replaces the running configuration with the session's |
| `commit timer hh:mm:ss` | Commits, then rolls back automatically unless confirmed with `commit` in time |
| `abort` | Discards the session |

Uncommitted sessions are discarded on reboot and time out after 24 hours.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review.

| Command | Effect |
|---|---|
| `commit` in a session | Replaces the running configuration, including changes others made after the session began |
| `configure replace SOURCE` | Replaces the whole running configuration with a file; `clean-config:` is a valid source |
| `rollback clean-config` in a session | Sets the session to factory default |
| `write`, `copy running-config startup-config` | Overwrites the startup configuration |
| `reload` | Restarts the system |
| `bash` | Opens the Linux shell |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `configure checkpoint save NAME` records the running configuration; `configure checkpoint restore NAME` returns to it. EOS keeps 20 checkpoints by default.
- `copy running-config DESTINATION` exports a copy. Store it as sensitive.
- To restore a known-good file, Arista recommends `configure replace`. `copy FILE running-config` appends to the running configuration and leaves existing lines in place.

<a id="automation"></a>
## 🤖 Automation

- eAPI (JSON-RPC over HTTPS) is configured under `management api http-commands`. API management is disabled by default.
- gNMI, NETCONF and RESTCONF are configured under their own `management api` modes.
- Entering a `management api` mode changes the running configuration immediately; these are not group-change modes.
- See [Python network automation](python-network-automation.md) for read-only collection patterns.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- A session commit overwrites running-configuration changes made by anyone else since the session started. Check `show configuration sessions` and keep sessions short.
- The manual states that `no commit timer` deletes the session.
- On an MLAG pair, review both peers. `show mlag config-sanity` exists because one-sided changes are the usual cause of trouble.

<a id="not-verified"></a>
## ⚠️ Not Verified

- `show running-config diffs`, `show session-config diffs` and `show port-channel summary` were not found on the pages read.
- The `| json` output modifier appears in one example only; its availability per command was not checked.

<a id="references"></a>
## 📚 References

- [EOS User Manual — command-line interface](https://www.arista.com/en/um-eos/eos-command-line-interface-cli)
- [Configuration sessions overview](https://www.arista.com/en/um-eos/eos-configuration-sessions-overview)
- [Session management commands](https://www.arista.com/en/um-eos/eos-session-management-commands)
- [Ethernet ports](https://www.arista.com/en/um-eos/eos-ethernet-ports)
- [Port channels & LACP](https://www.arista.com/en/um-eos/eos-port-channels-and-lacp)
- [Multi-chassis link aggregation](https://www.arista.com/en/um-eos/eos-multi-chassis-link-aggregation)
- [Border Gateway Protocol](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp)
- [EOS life-cycle policy](https://www.arista.com/en/support/product-documentation/eos-life-cycle-policy)

<a id="see-also"></a>
## 📎 See Also

- [VLAN playbook](troubleshooting/vlan.md) · [STP playbook](troubleshooting/stp.md) · [Routing playbook](troubleshooting/routing.md)
- [BGP](protocols/bgp.md) · [LLDP, CDP & LACP](protocols/lldp-lacp.md)
- [Practice labs](labs/README.md), where Containerlab can run cEOS-lab

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
