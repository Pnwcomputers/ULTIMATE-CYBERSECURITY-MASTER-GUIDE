# 🌐 OSPF — Open Shortest Path First

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how OSPF routers form adjacencies and share routes, and what to look for in a capture.

Link-state interior routing. Routers form adjacencies, flood link-state advertisements and each computes shortest paths over an identical database.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Transport | Directly in IP, protocol 89. No TCP or UDP |
| Multicast | `224.0.0.5` all OSPF routers, `224.0.0.6` designated routers; OSPFv3 uses `ff02::5` and `ff02::6` |
| TTL | 1 on multicast packets; adjacencies are single hop except virtual links |
| Default timers | Broadcast and point-to-point: Hello 10 s, Dead 40 s |
| Versions | OSPFv2 for IPv4 (RFC 2328), OSPFv3 for IPv6 and address families (RFC 5340) |

<a id="packet-header"></a>
## 🌐 Packet Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (2)  |   Type (1-5)  |         Packet Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Router ID                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            Area ID                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Checksum           |             AuType            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Authentication (64 bits)                   +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Hello packet body
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Network Mask                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         HelloInterval         |    Options    |  Rtr Priority |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       RouterDeadInterval                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Designated Router                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Backup Designated Router                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Neighbor (one Router ID per neighbor heard) ...        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Type | Packet | Purpose |
|---|---|---|
| 1 | Hello | Discover neighbors, agree parameters, elect DR and BDR |
| 2 | Database Description | Summarise the link-state database; carries the interface MTU |
| 3 | Link State Request | Ask for specific advertisements |
| 4 | Link State Update | Flood advertisements |
| 5 | Link State Acknowledgment | Confirm receipt |

Two routers only become neighbors when these match: area ID, subnet and mask (on broadcast networks), Hello and Dead intervals, authentication, and the stub or NSSA option bits. Router IDs must differ.

| Neighbor State | Meaning | Stuck Here Suggests |
|---|---|---|
| Down or Init | Hello sent, own router ID not yet seen in the neighbor's Hello | One-way reachability, ACL, or a parameter mismatch |
| 2-Way | Bidirectional. Normal between two non-DR routers on a broadcast segment | Nothing, if neither is DR or BDR |
| ExStart or Exchange | Negotiating and exchanging database descriptions | MTU mismatch |
| Loading | Requesting advertisements | Packet loss or a corrupt advertisement |
| Full | Databases synchronised | Healthy |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `ospf` | All OSPF |
| `ospf.msg == 1` | Hello packets |
| `ospf.msg == 2` | Database Description packets |
| `ospf.msg == 4` | Link State Updates |
| `ospf.srcrouter == 192.0.2.1` | Packets from one router ID |
| `ospf.area_id == 0.0.0.0` | Backbone area packets |
| `ospf.hello.router_dead_interval != 40` | Hellos with a non-default dead interval |
| `ospf.hello.hello_interval != 10` | Hellos with a non-default hello interval |
| `ospf.db.interface_mtu != 1500` | Database Descriptions advertising a non-standard MTU |
| `ospf.hello.designated_router == 0.0.0.0` | Hellos sent before a designated router is elected |
| `ip.proto == 89 and ip.dst == 224.0.0.5` | OSPF multicast, useful when the dissector is not applied |

Capture on both ends before comparing. A Hello seen leaving one router and never arriving at the other is a Layer 2 or filtering problem, not an OSPF one.

<a id="what-to-check"></a>
## ❓ What To Check

- Put two Hellos side by side and compare area, mask, timers and authentication type. This settles most adjacency failures in the [routing playbook](../troubleshooting/routing.md).
- Stuck in ExStart: compare the MTU in each Database Description. See the [MTU playbook](../troubleshooting/mtu.md).
- Hellos present in one direction only: check VLAN membership and any ACL that drops protocol 89 or 224.0.0.5.
- Frequent Link State Updates for the same advertisement indicate a flapping link upstream.

<a id="references"></a>
## 📚 References

- [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328)
- [RFC 5340](https://www.rfc-editor.org/rfc/rfc5340)
- [FRRouting OSPFv2 documentation](https://docs.frrouting.org/en/latest/ospfd.html)
- [Wireshark OSPF display filter reference](https://www.wireshark.org/docs/dfref/o/ospf.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [Routing Troubleshooting Playbook](../troubleshooting/routing.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
