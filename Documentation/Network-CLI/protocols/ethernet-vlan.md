# 🌐 Ethernet II & IEEE 802.1Q VLAN Tagging

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how Ethernet frames and VLAN tags work, and what to look for in a capture.

Layer 2 framing for wired LANs, and the 4-byte tag that carries VLAN membership between switches.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Layer | 2 (data link) |
| Addressing | 48-bit MAC; broadcast `ff:ff:ff:ff:ff:ff`; multicast when the low bit of the first byte is 1 |
| Common EtherTypes | `0x0800` IPv4, `0x0806` ARP, `0x86DD` IPv6, `0x8100` 802.1Q, `0x88A8` 802.1ad, `0x88CC` LLDP, `0x8809` slow protocols |
| Frame size | 64 to 1518 bytes untagged including FCS; 1522 with one tag; payload MTU 1500 unless jumbo frames are configured |
| Standards | IEEE 802.3, IEEE 802.1Q |

<a id="frame-layout"></a>
## 🏗️ Frame Layout

```text
Untagged Ethernet II frame
+-----------------+-----------------+-----------+------------------+---------+
| Destination MAC | Source MAC      | EtherType | Payload          | FCS     |
| 6 bytes         | 6 bytes         | 2 bytes   | 46 to 1500 bytes | 4 bytes |
+-----------------+-----------------+-----------+------------------+---------+

802.1Q tagged frame (the tag sits between Source MAC and the original EtherType)
+-----------------+-----------------+-------------+---------+-----------+---------+---------+
| Destination MAC | Source MAC      | TPID 0x8100 | TCI     | EtherType | Payload | FCS     |
| 6 bytes         | 6 bytes         | 2 bytes     | 2 bytes | 2 bytes   | 42-1500 | 4 bytes |
+-----------------+-----------------+-------------+---------+-----------+---------+---------+

TCI (16 bits) inside the 802.1Q tag
 0                   1
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| PCP |D|       VLAN ID         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| PCP | 3-bit priority code point (class of service) |
| D (DEI) | Drop eligible indicator |
| VLAN ID | 12 bits. 0 means priority tag only, 4095 is reserved, 1 to 4094 are usable |
| Native VLAN | Frames in the trunk's native VLAN are normally sent untagged, so both ends must agree on it |
| QinQ (802.1ad) | An outer service tag with TPID `0x88A8` in front of the customer tag |

Preamble and start-of-frame delimiter are not shown and are not captured. Most captures also lack the FCS, and frames below 60 bytes appear when padding is added after the capture point on transmit.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `eth.addr == 02:00:5e:00:53:01` | Frames to or from one MAC address |
| `eth.dst == ff:ff:ff:ff:ff:ff` | Broadcast frames |
| `eth.dst.ig == 1` | Broadcast and multicast frames (group bit set) |
| `eth.type == 0x0806` | Frames by outer EtherType, here untagged ARP. A tagged ARP frame has the outer type `0x8100`; `arp` finds both |
| `vlan` | Frames that carry an 802.1Q tag |
| `vlan.id == 10` | Frames tagged for VLAN 10 |
| `vlan.priority >= 5` | Frames marked with high 802.1p priority |
| `vlan.etype == 0x8100` | Double-tagged frames in which both tags use `0x8100`, the VLAN-hopping pattern |
| `eth.type == 0x88a8` | 802.1ad service-tagged (QinQ) frames. Wireshark dissects that outer tag as `ieee8021ad`, so `vlan.etype` does not see it |
| `frame.len > 1518 and not vlan` | Oversize untagged frames, often capture offload artefacts or jumbo frames |

A capture taken on an access port, or on a host whose driver strips tags, shows no VLAN tags even when the trunk carries them. Capture on the trunk or a SPAN/TAP that preserves tags before concluding a tag is missing. See [network TAPs and SPAN](../../network-taps-and-packet-visibility.md).

<a id="what-to-check"></a>
## ❓ What To Check

- Tagged frames arriving on an access port, or untagged frames in the wrong VLAN, point to a mode or native VLAN mismatch: [VLAN playbook](../troubleshooting/vlan.md).
- A sudden rise in broadcast or multicast frames suggests a loop: [STP playbook](../troubleshooting/stp.md).
- The same source MAC seen on two ports in turn is MAC flapping, a loop or a duplicate MAC.

<a id="references"></a>
## 📚 References

- [IEEE 802.1Q overview](https://1.ieee802.org/tsn/802-1q-2022/)
- [IANA EtherType registry](https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml)
- [Wireshark Ethernet display filter reference](https://www.wireshark.org/docs/dfref/e/eth.html)
- [Wireshark VLAN display filter reference](https://www.wireshark.org/docs/dfref/v/vlan.html)

<a id="see-also"></a>
## 📎 See Also

- [Spanning Tree — STP, RSTP & MSTP](./stp.md)
- [Network Testers: Field Guides](../../../Networking/Network-Testers/README.md): handheld testers for link and cable checks at the wall jack

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
