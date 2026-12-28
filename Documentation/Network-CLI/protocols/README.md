<a id="protocol-library--packet-diagrams--wireshark-filters"></a>

# 🦈 Protocol Library — Packet Diagrams & Wireshark Filters

<!-- section-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Packet layouts, protocol behavior and verified Wireshark filters**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md) · [Networking & Network Engineering](../../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Protocol_Library-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11_

> [!NOTE]
> Header diagrams follow the bit layout in the cited RFCs and IEEE summaries. The display filters were checked against the Wireshark display filter reference and are compiled by TShark in continuous integration (all 212 compiled with TShark 4.2.2 on Ubuntu 24.04 on 2026-12-12); a filter that compiles is syntactically valid, which does not show that it matches the intended packets. For that, each of the 163 distinct filters is also run against a 103-frame synthetic capture built by [synthetic_capture.py](synthetic_capture.py), and must select exactly the frames recorded in [filter-matches.json](filter-matches.json); that list was reviewed by hand, and the first run corrected the description of `vlan.etype == 0x8100`. The capture is assembled from the protocol layouts, not recorded from a network, so it shows what each filter selects among well-formed textbook packets. The filters have not been run against captures from production networks, where vendor quirks, offloading and encryption change what is visible.

## 🎯 Purpose

Explain common protocols through packet structure, diagrams and display filters.

One page per protocol family: what it does, how the header is laid out, the display filters that isolate it, and what to look for when it misbehaves. The pages are written to sit beside a capture and a [troubleshooting playbook](../troubleshooting/README.md).

## ⚙️ Function

Link protocol families to troubleshooting, source references and synthetic-capture filter checks.

## 🏆 Goal

Recognize expected fields and identify evidence relevant to a network symptom.

## 📋 When To Use

Reading packet captures, learning protocol fundamentals or reviewing filter behavior.

## 📑 Table Of Contents

- [Pages](#-pages)
- [How To Read The Diagrams](#-how-to-read-the-diagrams)
- [Using The Filters](#-using-the-filters)
- [Capture Safely](#️-capture-safely)
- [See Also](#-see-also)

<a id="pages"></a>
## 📄 Pages

| Layer | Page | Covers |
|---|---|---|
| 2 | [Ethernet & 802.1Q VLAN tagging](ethernet-vlan.md) | Frame layout, tag control information, QinQ, native VLAN |
| 2 | [ARP](arp.md) | Requests, replies, gratuitous ARP, duplicate address detection |
| 2 | [Spanning tree](stp.md) | BPDU layout, port roles, topology changes |
| 2 | [LLDP, CDP & LACP](lldp-lacp.md) | Neighbor discovery TLVs and link aggregation state bits |
| 3 | [IPv4 & ICMP](ipv4-icmp.md) | Header, fragmentation, ICMP types used in diagnosis |
| 3 | [IPv6 & Neighbor Discovery](ipv6-ndp.md) | Header, NS/NA, router advertisements, SLAAC flags |
| 3 | [OSPF](ospf.md) | Common header, hello parameters, adjacency states |
| 4 | [TCP & UDP](tcp-udp.md) | Headers, handshake, flags, Wireshark analysis fields |
| 4 to 7 | [BGP](bgp.md) | Message header, OPEN, session states, notifications |
| 7 | [DNS](dns.md) | Header flags, response codes, truncation and TCP fallback |
| 7 | [DHCP](dhcp.md) | DORA exchange, relay fields, common options, DHCPv6 |
| Overlay | [IPsec — IKEv2, ESP & NAT traversal](ipsec-ike.md) | IKE exchanges, notify codes, ESP layout |
| Overlay | [Tunnels — GRE, VXLAN & WireGuard](tunnels.md) | Encapsulation overhead and message types |

<a id="how-to-read-the-diagrams"></a>
## 📖 How To Read The Diagrams

Each row is 32 bits wide, and the ruler at the top counts bits from 0 to 31, most significant first, as in the RFCs. A field that spans several rows is drawn once and labelled with its length.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   8-bit field |   8-bit field |          16-bit field         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

<a id="using-the-filters"></a>
## 🔍 Using The Filters

- The tables give **display** filters, which Wireshark and TShark apply after capture. Capture filters use a different syntax (BPF); see the [Wireshark cheat sheet](../../wireshark-cheatsheet.md).
- The pages write `and`, `or` and `not`. The symbols `&&`, `||` and `!` mean the same thing.
- Addresses, names and identifiers in the examples are placeholders from the documentation ranges (RFC 5737, RFC 3849). Replace them with values from the network being examined.
- Every filter on these pages is also listed in [wireshark-filters.tsv](wireshark-filters.tsv), generated by [filter_catalog.py](filter_catalog.py). After editing a filter table, regenerate and check it:

```bash
python filter_catalog.py --write
python filter_catalog.py
python ../../../tools/check_wireshark_filters.py --catalog wireshark-filters.tsv
python capture_check.py
```

The last two commands need TShark. The first compiles each expression against an empty capture file. The second builds the synthetic capture in a temporary directory, runs every filter against it and compares the frames selected with `filter-matches.json`; no traffic is read or sent by either. `python capture_check.py --show "arp.opcode == 1"` prints what one filter selects, and `python synthetic_capture.py --out lab.pcap` writes the capture so it can be opened in Wireshark.

After adding a filter, add a frame for it to `synthetic_capture.py` if nothing in the capture would match, run `python capture_check.py --write`, and read the change to `filter-matches.json` before committing it. The recorded results belong to the TShark release named in that file; a different release can legitimately differ.

<a id="capture-safely"></a>
## 🛡️ Capture Safely

> [!WARNING]
> Capture only on networks you own or are authorized in writing to examine. Captures contain addresses, names, credentials sent in clear text and sometimes message content. Store them as sensitive evidence and remove them when the work is finished.

- Capture as close to the symptom as possible, and note where the capture point sits relative to NAT, tunnels and VLAN tagging. See [network taps & packet visibility](../../network-taps-and-packet-visibility.md).
- A capture on a host shows what that host's network stack saw. Offloading can hide VLAN tags and show checksums as wrong on transmitted packets.
- Limit by capture filter and ring buffer on a busy link, rather than capturing everything and filtering afterwards.

<a id="see-also"></a>
## 📎 See Also

- [Troubleshooting playbooks](../troubleshooting/README.md)
- [Wireshark guide](../../wireshark.md) and [master filter catalog](../../wireshark-master-filters.md)
- [Network segmentation, DMZ, ACL & VLAN design](../../network-segmentation-dmz-acl-vlan.md)
- [Man-in-the-middle detection & prevention](../../mitm-detection-prevention.md)
- [DNS hijacking & secure DNS](../../dns-hijacking-secure-dns.md)
- [Printable references](../printables/README.md)
- **Nearby pages:** [Troubleshooting playbooks](../troubleshooting/README.md) · [Practice labs](../labs/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

---

<!-- section-footer -->
[Networking Hub](../../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
