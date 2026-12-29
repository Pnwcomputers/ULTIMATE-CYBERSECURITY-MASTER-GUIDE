# 🚇 Tunnels — GRE, VXLAN & WireGuard

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how GRE, VXLAN and WireGuard wrap traffic, and what to look for in a capture.

Three encapsulations that put one packet inside another. Each adds a fixed overhead, and each fails in the same two ways: the outer packet does not arrive, or the inner packet no longer fits.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | GRE | VXLAN | WireGuard |
|---|---|---|---|
| Outer transport | IP protocol 47 | UDP 4789 | UDP, port chosen by the administrator (51820 is common) |
| Carries | Any Layer 3 protocol, by EtherType | Ethernet frames, 24-bit segment ID | IPv4 and IPv6 packets |
| Encryption | None | None | Always (ChaCha20-Poly1305) |
| Overhead on IPv4 | 24 bytes; 28 with a key | 50 bytes | 60 bytes |
| Typical inner MTU on a 1500 path | 1476 | 1450 | 1420 (80 bytes reserved so IPv6 underlays also fit) |
| Standards | RFC 2784, RFC 2890 | RFC 7348 | [WireGuard protocol](https://www.wireguard.com/protocol/) |

<a id="gre-header"></a>
## 🌐 GRE Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|C| |K|S|    Reserved0    | Ver |   Protocol Type (EtherType)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Checksum (if C = 1)      |      Reserved1 (if C = 1)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Key (if K = 1)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Sequence Number (if S = 1)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The base header is 4 bytes. Checksum, key and sequence fields appear only when their flag bit is set. GRE has no keepalive in the standard; vendors add their own, and a tunnel interface can stay up while the far end is unreachable.

<a id="vxlan-header"></a>
## 🌐 VXLAN Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Flags (I = 1) |                    Reserved                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         VXLAN Network Identifier (VNI)        |    Reserved   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The 8-byte header follows the outer UDP header and precedes a complete inner Ethernet frame. The outer source port is derived from a hash of the inner frame so that underlay routers can load-balance flows.

<a id="wireguard-messages"></a>
## 🌐 WireGuard Messages

| Type | Message | Size |
|---|---|---|
| 1 | Handshake Initiation | 148 bytes |
| 2 | Handshake Response | 92 bytes |
| 3 | Cookie Reply | 64 bytes |
| 4 | Transport Data | 32 bytes of overhead plus the encrypted packet |

```text
Transport data message
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Type (4)   |                Reserved (zero)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Receiver Index                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       Counter (64 bits)                       +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Encrypted inner packet + 16-byte authentication tag      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

WireGuard is silent by design. A peer that receives a packet it cannot authenticate sends nothing back, so a wrong key and a blocked port look identical from the outside. Handshakes repeat about every two minutes while traffic flows.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `gre` | All GRE |
| `ip.proto == 47` | GRE by IP protocol number |
| `gre.proto == 0x0800` | GRE carrying IPv4 |
| `gre.key == 100` | One keyed GRE tunnel |
| `vxlan` | All VXLAN on the standard port |
| `vxlan.vni == 10010` | One VXLAN segment |
| `udp.port == 4789` | VXLAN by port, useful when the VNI field is in doubt |
| `wg` | All WireGuard |
| `wg.type == 1` | Handshake initiations |
| `wg.type == 2` | Handshake responses |
| `wg.type == 4` | Transport data |
| `wg.type == 1 or wg.type == 2` | Handshakes only, to see whether both sides take part |

Inner addresses inside GRE and VXLAN are dissected too, so `ip.addr` matches both the outer and the inner header. Wireshark finds WireGuard by heuristics on any UDP port; use "Decode As" if it does not.

<a id="what-to-check"></a>
## ❓ What To Check

- WireGuard initiations with no response: UDP port filtered, wrong endpoint, or a key mismatch. Compare the latest-handshake time on both peers before changing anything. See the [VPN playbook](../troubleshooting/vpn.md).
- Tunnel up but only small packets pass: subtract the overhead above from the path MTU and compare with the tunnel interface MTU. See the [MTU playbook](../troubleshooting/mtu.md).
- VXLAN traffic arriving with the wrong VNI or from an unexpected source address is a segmentation finding, because VXLAN has no authentication of its own.
- A GRE or VXLAN underlay that hashes all traffic to one path usually has a device that ignores the outer UDP source port or cannot see into protocol 47.

<a id="references"></a>
## 📚 References

- [RFC 2784](https://www.rfc-editor.org/rfc/rfc2784)
- [RFC 2890](https://www.rfc-editor.org/rfc/rfc2890)
- [RFC 7348](https://www.rfc-editor.org/rfc/rfc7348)
- [WireGuard protocol and cryptography](https://www.wireguard.com/protocol/)
- [Wireshark WireGuard display filter reference](https://www.wireshark.org/docs/dfref/w/wg.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [VPN Troubleshooting Playbook](../troubleshooting/vpn.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
