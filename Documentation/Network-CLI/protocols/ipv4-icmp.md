# 🌐 IPv4 & ICMP

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how IPv4 and ICMP work, and what to look for in a capture.

The IPv4 header that every routed packet carries, and the ICMP messages routers and hosts use to report problems.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | IPv4 | ICMP |
|---|---|---|
| Layer | 3 | 3 (carried in IPv4, protocol 1) |
| EtherType or protocol | EtherType `0x0800` | IP protocol 1 |
| Header size | 20 bytes without options, up to 60 | 8 bytes plus data |
| Standards | RFC 791, RFC 2474 (DSCP), RFC 3168 (ECN) | RFC 792, RFC 1191 (path MTU discovery) |

<a id="ipv4-header"></a>
## 🌐 IPv4 Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |    DSCP   |ECN|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|     Fragment Offset     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |        Header Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Source Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Destination Address                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Options and Padding (only when IHL > 5)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| IHL | Header length in 32-bit words; 5 means no options |
| Total Length | Header plus payload in bytes |
| Flags | Bit 1 is DF (do not fragment), bit 2 is MF (more fragments) |
| Fragment Offset | Position of this fragment in units of 8 bytes |
| Time to Live | Decremented by each router; the packet is dropped at 0 and an ICMP Time Exceeded is returned |
| Protocol | 1 ICMP, 6 TCP, 17 UDP, 47 GRE, 50 ESP, 89 OSPF |

<a id="icmp-messages"></a>
## 🌐 ICMP Messages

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Type     |      Code     |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Rest of Header (meaning depends on Type and Code)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data: for errors, the offending IP header + leading payload  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Echo request and reply
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type (8 or 0) |    Code (0)   |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Identifier          |        Sequence Number        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Destination Unreachable, Fragmentation Needed (RFC 1191)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Type (3)   |    Code (4)   |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Unused            |          Next-Hop MTU         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Type | Code | Meaning |
|---|---|---|
| 0 | 0 | Echo reply |
| 3 | 0, 1 | Network or host unreachable |
| 3 | 3 | Port unreachable (how UDP traceroute detects the last hop) |
| 3 | 4 | Fragmentation needed and DF set; carries the next-hop MTU |
| 3 | 13 | Administratively prohibited (a filter chose to say so) |
| 5 | 0, 1 | Redirect |
| 8 | 0 | Echo request |
| 11 | 0 | TTL exceeded in transit (how traceroute finds each hop) |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `ip.addr == 192.0.2.10` | Packets to or from one address |
| `ip.src == 192.0.2.0/24 and ip.dst == 198.51.100.0/24` | One direction between two subnets |
| `ip.ttl < 5` | Packets about to expire, a sign of a routing loop or a traceroute |
| `ip.flags.df == 1` | Packets that routers may not fragment |
| `ip.flags.mf == 1 or ip.frag_offset > 0` | Fragments |
| `ip.dsfield.dscp == 46` | Packets marked Expedited Forwarding |
| `icmp.type == 8 or icmp.type == 0` | Ping requests and replies |
| `icmp.type == 3` | All Destination Unreachable messages |
| `icmp.type == 3 and icmp.code == 4` | Fragmentation needed: the path MTU is smaller than the packet |
| `icmp.type == 11` | TTL exceeded |
| `icmp.type == 5` | Redirects |

An ICMP error quotes the header of the packet that caused it, and Wireshark applies `ip.` fields to the quoted header as well. A filter on addresses or TTL therefore also selects the ICMP errors about the packets it matches. `ip.ttl < 5` also selects protocols that send TTL 1 on purpose, such as OSPF and LLMNR.

<a id="what-to-check"></a>
## ❓ What To Check

- No reply to ping does not prove a host is down. ICMP echo is often filtered while the service still works.
- Type 3 code 4 messages that never reach the sender cause black-hole connections: [MTU playbook](../troubleshooting/mtu.md).
- TTL exceeded from the same two routers in turn is a routing loop: [routing playbook](../troubleshooting/routing.md).
- An ICMP error quotes the header of the packet that caused it. Expand it in Wireshark to see which flow was affected.

<a id="references"></a>
## 📚 References

- [RFC 791](https://www.rfc-editor.org/rfc/rfc791)
- [RFC 792](https://www.rfc-editor.org/rfc/rfc792)
- [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191)
- [IANA ICMP parameters](https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml)
- [Wireshark IPv4 display filter reference](https://www.wireshark.org/docs/dfref/i/ip.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)
- [Routing Troubleshooting Playbook](../troubleshooting/routing.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
