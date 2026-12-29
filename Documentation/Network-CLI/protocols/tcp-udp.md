# 🌐 TCP & UDP

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how TCP and UDP carry application traffic, and what to look for in a capture.

The two transport protocols behind almost every application flow. TCP provides ordered, acknowledged delivery; UDP provides ports and a checksum and nothing else.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | TCP | UDP |
|---|---|---|
| IP protocol | 6 | 17 |
| Header size | 20 bytes without options, up to 60 | 8 bytes |
| Connection | Three-way handshake, then acknowledged byte stream | None |
| Standards | RFC 9293, RFC 7323 (window scale, timestamps), RFC 2018 (SACK) | RFC 768 |

<a id="tcp-header"></a>
## 🌐 TCP Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |        Destination Port       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Acknowledgment Number                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |       |C|E|U|A|P|R|S|F|                               |
| Offset| Rsrvd |W|C|R|C|S|S|Y|I|             Window            |
|       |       |R|E|G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Checksum           |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Options and Padding (only when Data Offset > 5)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| Sequence and Acknowledgment | Byte positions. Wireshark shows relative numbers by default |
| Data Offset | Header length in 32-bit words |
| SYN, ACK, FIN, RST | Open, acknowledge, close gracefully, abort |
| Window | Receive buffer space, multiplied by the window scale agreed in the handshake |
| MSS option | Largest segment the sender of the option will accept. Sent only in SYN and SYN-ACK. 1460 on a 1500-byte IPv4 path, 1440 on IPv6 |

```text
Client                                  Server
  | SYN        seq=x, MSS, WS, SACK_PERM  |
  |-------------------------------------->|
  | SYN-ACK    seq=y, ack=x+1, MSS, WS    |
  |<--------------------------------------|
  | ACK        ack=y+1                    |
  |-------------------------------------->|
```

<a id="udp-header"></a>
## 🌐 UDP Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |        Destination Port       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Length (header + data)    |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

A UDP checksum of zero means "not computed" in IPv4. In IPv6 the checksum is mandatory except for specific tunnel cases.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `tcp.port == 443` | TCP to or from a port |
| `tcp.flags.syn == 1 and tcp.flags.ack == 0` | Connection attempts |
| `tcp.flags.syn == 1 and tcp.flags.ack == 1` | Accepted connections |
| `tcp.flags.reset == 1` | Resets |
| `tcp.analysis.retransmission` | Retransmitted segments |
| `tcp.analysis.fast_retransmission` | Retransmissions triggered by duplicate ACKs |
| `tcp.analysis.duplicate_ack` | Duplicate ACKs, a receiver reporting a gap |
| `tcp.analysis.lost_segment` | Gaps where the capture, or the network, missed a segment |
| `tcp.analysis.zero_window` | A receiver that cannot accept more data |
| `tcp.analysis.window_full` | A sender that has filled the receiver's window |
| `tcp.options.mss_val < 1300` | Handshakes advertising a small MSS, usually clamped for a tunnel |
| `tcp.analysis.ack_rtt > 0.2` | Segments acknowledged more than 200 ms after they were seen |
| `tcp.stream == 0` | One conversation, by Wireshark stream index |
| `udp.port == 53` | UDP to or from a port |
| `udp.length > 1480` | UDP datagrams that will not fit a 1500-byte IPv4 packet |

Analysis fields are Wireshark's inference from what the capture point saw. Offloading on the capturing host can make outgoing segments look oversized and checksums look wrong; capture on a TAP or SPAN port when that matters.

<a id="what-to-check"></a>
## ❓ What To Check

- SYN with no SYN-ACK: filtered, no listener behind a silent firewall, or no return route. SYN answered by RST: the host is reachable and nothing is listening, or a device is rejecting on its behalf.
- Handshake succeeds and then large transfers stall: suspect path MTU. See the [MTU playbook](../troubleshooting/mtu.md).
- Retransmissions and duplicate ACKs indicate loss; zero windows indicate a slow receiver. They need different fixes: [performance playbook](../troubleshooting/performance.md).
- A SYN seen leaving on one firewall interface and the SYN-ACK returning on another is asymmetric routing: [NAT playbook](../troubleshooting/nat.md).

<a id="references"></a>
## 📚 References

- [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293)
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768)
- [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323)
- [Wireshark TCP analysis documentation](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)
- [Wireshark TCP display filter reference](https://www.wireshark.org/docs/dfref/t/tcp.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)
- [Network Performance Troubleshooting Playbook](../troubleshooting/performance.md)
- [NAT Troubleshooting Playbook](../troubleshooting/nat.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
