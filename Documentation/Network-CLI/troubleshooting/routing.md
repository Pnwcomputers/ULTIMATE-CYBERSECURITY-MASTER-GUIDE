# 🩹 Routing Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices. Resetting a routing protocol session is never a diagnostic step.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when a destination has no route, the wrong route, a route that comes and goes, or when traffic reaches the destination and the replies do not come back.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Does the device have a route to the destination?
  no  -> Should it be static, connected or learned?
           connected -> interface down or unaddressed
           static    -> missing, or next hop unresolved
           learned   -> Is the protocol neighbor up?
                          no  -> adjacency: reachability, parameters, authentication, MTU
                          yes -> Is the prefix advertised? Is it filtered or summarized?
  yes -> Is it the route you expect (longest match, next hop, interface)?
           no  -> a more specific route, a better administrative distance, policy routing
           yes -> Is the next hop resolved to a neighbor entry?
                    no  -> Connectivity playbook, step 2
                    yes -> Repeat at the next hop. Then check the route back to the source.
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Look up the exact destination**, not the whole table. Note the matching prefix, the protocol that supplied it, the next hop and the outgoing interface.
2. **Apply longest-prefix match yourself.** A more specific route always wins over a shorter one, whatever the metric. A stray /32 or /25 explains many "the route is there and it still goes the wrong way" cases.
3. **Resolve the next hop.** It must be reachable through a connected interface and have a neighbor entry.
4. **Walk the path hop by hop**, repeating the lookup on each device.
5. **Walk it back.** Look up the original source address from the destination end. Asymmetric paths are legal, and they break stateful firewalls and reverse-path filters.
6. **If a learned route is missing**, check the protocol neighbor state before anything else, then whether the prefix is in the protocol's own table, then filters.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Route Table | OSPF Neighbors | BGP Peers |
|---|---|---|---|
| [Linux](../linux-networking.md) | `ip route get 192.0.2.10`, `ip route show table all`, `ip rule show` | See FRRouting | See FRRouting |
| [FRRouting](../frrouting.md) | `show ip route`, `show ip route summary` | `show ip ospf neighbor` | `show bgp summary` |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show ip route`, `show ipv6 route` | `show ip ospf neighbor` | `show ip bgp summary` |
| [Cisco IOS XR](../cisco-ios-xr.md) | `show route` | `show ospf neighbor` | `show bgp summary` |
| [Cisco NX-OS](../cisco-nx-os.md) | `show ip route` | See the platform page | See the platform page |
| [Arista EOS](../arista-eos.md) | `show ip route`, `show ipv6 route` | See the platform page | `show ip bgp summary` |
| [Juniper Junos](../juniper-junos.md) | `show route`, `show route table inet6.0` | `show ospf neighbor` | `show bgp summary` |
| [Dell OS10](../dell-os10.md) | `show ip route`, `show ipv6 route` | `show ip ospf neighbor` | `show ip bgp summary` |
| [SONiC](../sonic.md) | `show ip route`, `show ipv6 route` | `vtysh`, then FRRouting commands | `show ip bgp summary` |
| [VyOS](../vyos.md) | `show ip route`, `show ipv6 route` | `show ip ospf neighbor` | `show ip bgp summary` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/ip/route/print detail`, `/routing/route/print detail` | See the platform page | See the platform page |
| [FortiOS](../fortios.md) | `get router info routing-table all` | `get router info ospf neighbor all` | `get router info bgp summary` |
| [PAN-OS](../palo-alto-pan-os.md) | `show routing route` or `show advanced-routing route` | See the platform page | See the platform page |
| [Check Point Gaia](../check-point-gaia.md) | `show route`, `show route static all` | `show ospf neighbors` | See the platform page |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show route-policies` | `show routing ospf neighbor` | `show routing bgp summary` |
| [OpenBSD](../openbsd.md) | `route -n show -inet`, `route -n get 192.0.2.10` | `ospfctl show neighbor` | `bgpctl show summary` |
| [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `netstat -rn -f inet` | FRRouting package, if installed | FRRouting package, if installed |
| [Windows](../windows-networking.md) | `Get-NetRoute`, `route print` | Not applicable | Not applicable |
| [Proxmox VE](../proxmox-ve.md), a [Linux](../linux-networking.md) host | `ip route show table all` | FRRouting, when SDN uses it | FRRouting, when SDN uses it |

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| No route and no default | Destination unknown to this device | Add or learn it (change), or confirm that is intended |
| Route present, next hop not in the neighbor table | Next hop down or on the wrong VLAN | [Connectivity](connectivity.md) step 2 |
| A more specific prefix points elsewhere | Leaked static, redistributed route or a host route from a VPN client | Find which protocol installed it |
| Forward path correct, replies missing | No return route, or reverse-path filtering dropping asymmetric traffic | Look up the source from the far end |
| OSPF neighbor stuck in Init | Hellos are one-way: filter, or a unicast/multicast problem | Capture hellos on both sides |
| OSPF neighbor stuck in ExStart or Exchange | Interface MTU mismatch | [MTU](mtu.md); see [OSPF](../protocols/ospf.md) |
| OSPF neighbors never appear | Area, hello or dead interval, network type, authentication or subnet mismatch | Compare `show ip ospf interface` on both ends |
| BGP peer in Active or Connect | TCP 179 not completing: no route to the peer, wrong source address, filter, or TTL for a multihop peer | Reachability from the configured source address |
| BGP peer Established with zero prefixes received | Peer advertises nothing, or an inbound policy rejects everything | Policy and the peer's advertised routes |
| BGP session resets on a regular interval | Hold timer expiry from loss, or a maximum-prefix limit | Peer's last error and notification; see [BGP](../protocols/bgp.md) |
| Route appears and disappears | Flapping link or adjacency, or two routers redistributing into each other | Interface and neighbor logs with timestamps |
| Route in the routing daemon and not in the kernel | Install failure or a conflicting kernel route | Compare `show ip route` in FRRouting with `ip route show` |

<a id="in-a-capture"></a>
## 🌐 In A Capture

See [OSPF](../protocols/ospf.md) and [BGP](../protocols/bgp.md).

| Filter | Tells You |
|---|---|
| `ospf.msg == 1` | Hellos: compare area, intervals and the neighbor list each side reports |
| `ospf.msg == 2` | Database description packets, including the interface MTU each side advertises |
| `bgp.type == 1` | OPEN messages: autonomous system, hold time and capabilities |
| `bgp.type == 3` | NOTIFICATION messages: the error code names the reason for a reset |
| `tcp.port == 179 and tcp.flags.syn == 1` | Whether the BGP connection attempt leaves and is answered |
| `icmp.type == 5` | Redirects, which reveal a router sending hosts to a better next hop |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Adding, removing or changing a static route, redistribution, summarization or route policy.
- Changing protocol timers, areas, authentication or interface costs.
- Clearing a BGP session or an OSPF process. On a production router this withdraws routes and moves traffic for every network behind it.
- Enabling protocol debugging.

<a id="see-also"></a>
## 📎 See Also

- [Connectivity playbook](connectivity.md) · [MTU playbook](mtu.md) · [IPv6 playbook](ipv6.md)
- [Netkit `routes` review](../toolkit/README.md): longest-prefix lookup and route-table comparison on saved output
- [Practice labs](../labs/README.md), which include an OSPF topology to break and repair

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
