# ⌨️ FRRouting CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the FRRouting user guide, read from the `latest` documentation, which tracks development; release 10.7 was current. The inspection table below is also executed: the [Network CLI workflow](../../.github/workflows/network-cli.yml) runs every command in it through `vtysh` in the `quay.io/frrouting/frr:10.5.1` container image and fails if FRRouting rejects one. On 2026-12-12 it accepted 23 of 23. That proves each command parses and runs on 10.5.1 in a small lab; it says nothing about other releases, about output on a production router, or about the commands outside that table.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for FRRouting.

Scope: FRRouting on Linux, and platforms that embed it, including [SONiC](sonic.md), [VyOS](vyos.md), [Proxmox VE](proxmox-ve.md) SDN and [OPNsense](opnsense.md) or [pfSense](pfsense.md) with the FRR package. Where a platform generates the FRR configuration, change it through that platform.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

Run inside `vtysh`, or from the shell as `vtysh -c 'COMMAND'`.

| Command | Purpose |
|---|---|
| `show version` | FRR version and build |
| `show running-config` | Current configuration of all running daemons (sensitive) |
| `show logging` | Logging destinations and levels |
| `show interface brief` | Interface state and addresses, one line each |
| `show interface eth0` | One interface in detail |
| `show ip route` | IPv4 routes held by zebra, with protocol codes |
| `show ipv6 route` | IPv6 routes |
| `show ip route summary` | Route counts per protocol |
| `show ip route vrf NAME` | Routes in one VRF |
| `show ip forward` | Whether IPv4 forwarding is enabled |
| `show ip neigh` | Neighbor entries zebra holds: interface, address, MAC and the number of policy-routing rules using each |
| `show ip ospf` | OSPF process and area state |
| `show ip ospf interface` | OSPF interface state, timers and network type |
| `show ip ospf neighbor` | OSPF neighbors and adjacency state |
| `show ip ospf route` | OSPF's own routing table |
| `show ipv6 ospf6 neighbor` | OSPFv3 neighbors |
| `show bgp summary` | BGP peers for all address families |
| `show bgp ipv4 unicast summary` | BGP peers for one address family |
| `show bgp neighbors 192.0.2.1` | One peer in detail, including negotiated capabilities and last error |
| `show bgp l2vpn evpn route` | EVPN routes |
| `show evpn vni` | VXLAN network identifiers known to zebra |
| `show bfd peers brief` | BFD sessions |
| `show debugging` | Which debugs are on, for every running daemon |

Most `show` commands accept a trailing `json` keyword:

```bash
vtysh -c 'show ip route 192.0.2.0/24 json'
```

The user guide notes that the older `show ip bgp` command structure may be removed in future; prefer `show bgp`.

Two commands that look as if they should exist do not. FRR 10.5.1 has `show ip neigh` but no `show ip neighbor` and no IPv6 form; read the kernel's neighbor cache from the shell with `ip neigh show` or `ip -6 neigh show` (see [Linux networking](linux-networking.md)). The OSPF chapter documents `show debugging ospf`, but that form belongs to the `ospfd` daemon's own terminal: `vtysh` only defines `show debugging`, which asks every daemon.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

FRR uses one integrated file, `/etc/frr/frr.conf`, and `/etc/frr/daemons` decides which protocol daemons start. Commands in `configure terminal` change the running daemons immediately. `write memory` in `vtysh` writes the running configuration of the daemons that are running back to `frr.conf`.

To preview what a file would change without applying it:

```bash
/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
```

`frr-reload.py` requires either `--test` or `--reload`. With `--test` it prints the commands it would run and applies nothing. The script's location varies by distribution.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. Clearing BGP or OSPF on a production router drops routes and can move traffic across the whole network.

| Command | Effect |
|---|---|
| `configure terminal` | Enters configuration mode; every line takes effect as entered |
| `write memory`, `write file`, `vtysh -w` | Overwrites `/etc/frr/frr.conf` |
| `systemctl reload frr`, `frr-reload.py --reload` | Applies the difference between the file and the running configuration |
| `systemctl restart frr` | Stops every FRR daemon; unsaved configuration is lost and all adjacencies drop |
| `clear bgp *` | Resets every BGP session |
| `clear ip ospf process` | Drops OSPF adjacencies and the link-state database |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- FRR does not keep automatic backups of `frr.conf` in the pages read. Copy the file before a change and keep it under version control with secrets handled separately.
- `frr-reload.py --test` is the dry run. Review its output before a reload.
- The management daemon keeps a short commit history (`show mgmt commit-history`) and has rollback commands for the configuration it manages. Coverage depends on which daemons have been converted, so do not rely on it without testing on the installed version.

<a id="automation"></a>
## 🤖 Automation

- `vtysh -c '... json'` is the simplest structured read path.
- YANG operational data is available through `show yang operational-data`.
- The gRPC northbound interface is experimental and disabled unless built in.
- See [Python network automation](python-network-automation.md); treat `vtysh` like any device CLI and never build command strings from untrusted input.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- `write memory` while a daemon is stopped removes that daemon's section from `frr.conf`. Check that every expected daemon is running first.
- Configuration typed while a daemon is not running never reaches it.
- The service cannot stop or restart one daemon on its own.
- A route in `show ip route` is in zebra's table. Whether the kernel accepted it is a separate question; compare with `ip route show`.
- `show ip ospf neighbor` stuck in ExStart or Exchange is the classic MTU mismatch. See [OSPF](protocols/ospf.md) and the [MTU playbook](troubleshooting/mtu.md).

<a id="not-verified"></a>
## ⚠️ Not Verified

- `show bgp l2vpn evpn summary` and `copy FILE running-config` semantics.
- Differences between the `latest` documentation and the 10.7 release branch. The inspection table is checked on 10.5.1 only.
- The configuration and state-changing commands on this page were not executed.

<a id="references"></a>
## 📚 References

- [Basic commands](https://docs.frrouting.org/en/latest/basic.html)
- [VTY shell](https://docs.frrouting.org/en/latest/vtysh.html)
- [Zebra](https://docs.frrouting.org/en/latest/zebra.html)
- [OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html)
- [BGP](https://docs.frrouting.org/en/latest/bgp.html)
- [Basic setup](https://docs.frrouting.org/en/latest/setup.html)
- [frr-reload](https://docs.frrouting.org/en/latest/frr-reload.html)
- [Releases](https://frrouting.org/release/)

<a id="see-also"></a>
## 📎 See Also

- [Routing playbook](troubleshooting/routing.md) · [IPv6 playbook](troubleshooting/ipv6.md)
- [OSPF](protocols/ospf.md) · [BGP](protocols/bgp.md)
- [Practice labs](labs/README.md), which include an FRRouting OSPF topology
- [Linux networking](linux-networking.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
