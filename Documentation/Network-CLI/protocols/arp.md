# 🌐 ARP — Address Resolution Protocol

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how ARP maps IPv4 addresses to MAC addresses, and what to look for in a capture.

Maps an IPv4 address to a MAC address on the local segment. IPv6 uses [Neighbor Discovery](ipv6-ndp.md) instead.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Layer | Between 2 and 3; carried directly in Ethernet |
| EtherType | `0x0806` |
| Scope | One broadcast domain. ARP is never routed |
| Request | Broadcast to `ff:ff:ff:ff:ff:ff` |
| Reply | Unicast to the requester |
| Standards | RFC 826; RFC 5227 (address conflict detection) |

<a id="packet-layout"></a>
## 🌐 Packet Layout

Ethernet and IPv4 form, 28 bytes after the Ethernet header.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Hardware Type (1 = Ethernet) |     Protocol Type (0x0800)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   HW Len (6)  | Proto Len (4) |    Opcode (1 req, 2 reply)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Sender Hardware Address (first 32 bits)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Sender HW Address (last 16)  |Sender Protocol Addr (first 16)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Sender Protocol Addr (last 16)|  Target HW Address (first 16) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Target Hardware Address (last 32 bits)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Target Protocol Address                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| Opcode | 1 request, 2 reply |
| Sender addresses | MAC and IPv4 of the sender. Receivers may learn from these even in a request |
| Target hardware address | Zero in a request; the answer is the sender address of the reply |
| Gratuitous ARP | Sender and target protocol address are the same; announces or refreshes a mapping |
| ARP probe | Sender protocol address 0.0.0.0; checks whether an address is already in use |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `arp` | All ARP |
| `arp.opcode == 1` | Requests |
| `arp.opcode == 2` | Replies |
| `arp.dst.proto_ipv4 == 192.0.2.1` | Who is asking for one address |
| `arp.src.proto_ipv4 == 192.0.2.1` | What one address claims as its MAC |
| `arp.src.hw_mac == 02:00:5e:00:53:01` | ARP sent by one MAC address |
| `arp.isgratuitous == 1` | Gratuitous ARP |
| `arp.duplicate-address-detected` | Frames where Wireshark saw one IP claimed by two MAC addresses |
| `arp.opcode == 1 and arp.src.proto_ipv4 == 0.0.0.0` | ARP probes |

<a id="what-to-check"></a>
## ❓ What To Check

- Requests with no reply: the target is down, in another VLAN, filtered, or the mask on one side is wrong. Start with the [connectivity playbook](../troubleshooting/connectivity.md).
- Two MAC addresses answering for one IP is a duplicate address or ARP spoofing. See [MITM detection and prevention](../../mitm-detection-prevention.md).
- A reply from a router for an address outside its own subnet is proxy ARP, which can hide a wrong mask.
- An ARP entry alone does not prove reachability. Entries can be static, stale or learned from a gratuitous frame.

<a id="references"></a>
## 📚 References

- [RFC 826](https://www.rfc-editor.org/rfc/rfc826)
- [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227)
- [Wireshark ARP display filter reference](https://www.wireshark.org/docs/dfref/a/arp.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [IPv6, ICMPv6 & Neighbor Discovery](ipv6-ndp.md)
- [Connectivity Troubleshooting Playbook](../troubleshooting/connectivity.md)
- [Man-in-the-Middle Detection, Prevention & Packet-Analysis Playbook](../../mitm-detection-prevention.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
