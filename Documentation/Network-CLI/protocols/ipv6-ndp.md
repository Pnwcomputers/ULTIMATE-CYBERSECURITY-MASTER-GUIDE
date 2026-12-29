# 🌐 IPv6, ICMPv6 & Neighbor Discovery

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how IPv6 and Neighbor Discovery work, and what to look for in a capture.

The fixed IPv6 header, and the ICMPv6 messages that replace ARP, router discovery and fragmentation signalling.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| EtherType | `0x86DD` |
| Header size | 40 bytes, fixed. Options live in extension headers |
| ICMPv6 | Next Header 58. Required for IPv6 to work; do not block it wholesale |
| Minimum link MTU | 1280 bytes. Routers never fragment; only the sender does |
| Key multicast groups | `ff02::1` all nodes, `ff02::2` all routers, `ff02::1:ffXX:XXXX` solicited-node |
| Standards | RFC 8200, RFC 4443 (ICMPv6), RFC 4861 (ND), RFC 4862 (SLAAC), RFC 8201 (path MTU discovery) |

<a id="ipv6-header"></a>
## 🌐 IPv6 Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version| Traffic Class |               Flow Label              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length        |  Next Header  |   Hop Limit   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                   Source Address (128 bits)                   +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                 Destination Address (128 bits)                +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| Traffic Class | DSCP and ECN, as in IPv4 |
| Payload Length | Bytes after the 40-byte header, including extension headers |
| Next Header | 6 TCP, 17 UDP, 58 ICMPv6, 44 Fragment, 50 ESP, 0 Hop-by-Hop |
| Hop Limit | Same role as IPv4 TTL. Neighbor Discovery messages must arrive with 255 |

<a id="neighbor-discovery-messages"></a>
## 🔍 Neighbor Discovery Messages

```text
Neighbor Solicitation and Neighbor Advertisement
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Type     |    Code (0)   |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Reserved in NS; R, S, O flags + Reserved in NA        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                   Target Address (128 bits)                   +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Options: Source/Target Link-Layer Address ...         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Router Advertisement
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Type (134)  |    Code (0)   |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Cur Hop Limit |M|O|H, Prf, Rsv|        Router Lifetime        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Reachable Time                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Retrans Timer                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Options: Prefix Information, MTU, RDNSS, Source LLA ...    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Type | Name | Role |
|---|---|---|
| 1 | Destination Unreachable | Code 1 means administratively prohibited, code 4 port unreachable |
| 2 | Packet Too Big | Carries the MTU of the link that could not forward the packet |
| 3 | Time Exceeded | Hop limit reached |
| 128, 129 | Echo request, reply | Ping |
| 133 | Router Solicitation | Host asks for a Router Advertisement |
| 134 | Router Advertisement | Prefixes, default router lifetime, M and O flags, optional MTU and DNS |
| 135 | Neighbor Solicitation | Address resolution and duplicate address detection |
| 136 | Neighbor Advertisement | The answer; S flag set when solicited, O flag to override a cache entry |
| 137 | Redirect | Better first hop |

In a Router Advertisement, M = 1 tells hosts to use DHCPv6 for addresses and O = 1 to use DHCPv6 for other settings. The A flag inside each Prefix Information option controls SLAAC.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `ipv6.addr == 2001:db8::10` | Packets to or from one address |
| `ipv6.src == fe80::/10` | Packets sourced from link-local addresses |
| `ipv6.hlim < 5` | Packets about to expire |
| `ipv6.nxt == 44` | Packets with a Fragment header first |
| `icmpv6.type == 134` | Router Advertisements |
| `icmpv6.type == 133` | Router Solicitations |
| `icmpv6.type == 135 or icmpv6.type == 136` | Neighbor Solicitations and Advertisements |
| `icmpv6.nd.ns.target_address == 2001:db8::10` | Who is resolving one address |
| `icmpv6.type == 135 and ipv6.src == ::` | Duplicate address detection probes |
| `icmpv6.nd.ra.flag.m == 1` | Router Advertisements that tell hosts to use DHCPv6 addressing |
| `icmpv6.type == 2` | Packet Too Big |
| `icmpv6.type == 1` | Destination Unreachable |

<a id="what-to-check"></a>
## ❓ What To Check

- More than one router sending Router Advertisements, or one you do not recognise, explains wrong default gateways and prefixes: [IPv6 playbook](../troubleshooting/ipv6.md).
- A Neighbor Advertisement answering a duplicate address detection probe means the address is already in use.
- Filters that drop ICMPv6 type 2 break path MTU discovery for every flow: [MTU playbook](../troubleshooting/mtu.md).
- IPv4 working while IPv6 fails silently often shows as slow connections, because clients try IPv6 first.

<a id="references"></a>
## 📚 References

- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200)
- [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443)
- [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861)
- [RFC 4890 (ICMPv6 filtering recommendations)](https://www.rfc-editor.org/rfc/rfc4890)
- [Wireshark ICMPv6 display filter reference](https://www.wireshark.org/docs/dfref/i/icmpv6.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [IPv6 Troubleshooting Playbook](../troubleshooting/ipv6.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)
- [ARP — Address Resolution Protocol](arp.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
