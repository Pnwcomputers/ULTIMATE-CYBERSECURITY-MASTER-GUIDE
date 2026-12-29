# 🌳 Spanning Tree — STP, RSTP & MSTP

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how spanning tree keeps a switched network free of loops, and what to look for in a capture.

Keeps a switched network loop free by blocking redundant links, and reopens them when the active path fails.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Carried in | IEEE 802.3 frame with LLC `0x42 0x42 0x03`; no EtherType |
| Destination MAC | `01:80:c2:00:00:00`. Cisco per-VLAN variants also use `01:00:0c:cc:cc:cd` |
| Versions | 0 STP (802.1D), 2 RSTP (802.1w), 3 MSTP (802.1s) |
| Default timers | Hello 2 s, Max Age 20 s, Forward Delay 15 s |
| Root election | Lowest bridge ID wins: priority first (default 32768), then MAC address |
| Standards | IEEE 802.1D-2004, IEEE 802.1Q (RSTP and MSTP are now part of it) |

<a id="bpdu-layout"></a>
## 🏗️ BPDU Layout

Byte offsets after the 3-byte LLC header.

```text
Offset  Bytes  Field
     0      2  Protocol Identifier (0x0000)
     2      1  Protocol Version (0 STP, 2 RSTP, 3 MSTP)
     3      1  BPDU Type (0x00 Config, 0x80 TCN, 0x02 RST/MST)
     4      1  Flags (TC, Proposal, Port Role, Learning, Forwarding, Agreement, TCA)
     5      8  Root Identifier (2-byte priority + 6-byte MAC)
    13      4  Root Path Cost
    17      8  Bridge Identifier (sender)
    25      2  Port Identifier (priority + port number)
    27      2  Message Age (1/256 s)
    29      2  Max Age (1/256 s)
    31      2  Hello Time (1/256 s)
    33      2  Forward Delay (1/256 s)
    35      1  Version 1 Length (RSTP and MSTP only)
```

| Field | Meaning |
|---|---|
| Root Identifier | Who the sender believes is root. All switches in a stable network agree |
| Root Path Cost | Sender's cost to reach the root. Lower is preferred |
| Bridge Identifier | The sender itself |
| Flags bit 0 (TC) | Topology change. Switches shorten MAC address ageing when they see it |
| Flags bit 7 (TCA) | Topology change acknowledgment, classic STP only |
| Message Age | Grows with each hop from the root. A BPDU older than Max Age is discarded |

| RSTP Port Role | Behavior |
|---|---|
| Root | Best path toward the root; forwarding |
| Designated | Best path for that segment; forwarding |
| Alternate | Backup path to the root; discarding |
| Backup | Second connection to the same segment; discarding |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `stp` | All spanning tree BPDUs |
| `stp.flags.tc == 1` | BPDUs announcing a topology change |
| `stp.type == 0x80` | Classic topology change notification BPDUs |
| `stp.root.hw == 02:00:5e:00:53:01` | BPDUs naming one switch as root |
| `stp.bridge.hw == 02:00:5e:00:53:02` | BPDUs sent by one switch |
| `stp.root.cost == 0` | BPDUs sent by the root itself |
| `stp.version == 0` | Legacy 802.1D speakers that slow RSTP convergence on that link |
| `stp.flags.proposal == 1` | RSTP proposals during rapid transition |
| `eth.dst == 01:00:0c:cc:cc:cd` | Cisco per-VLAN spanning tree BPDUs |

A port normally only shows BPDUs that reach it. On an edge port you should see BPDUs from one upstream switch at most; anything else is a finding.

<a id="what-to-check"></a>
## ❓ What To Check

- The root bridge is a switch you chose, not whichever has the lowest MAC address. An unexpected root is the first thing to rule out in the [STP playbook](../troubleshooting/stp.md).
- Frequent topology change flags flush MAC tables and cause flooding. Find the port that keeps changing state; it is often an access port without edge configuration.
- BPDUs arriving on a user-facing port mean a switch or bridging host was connected there.
- No BPDUs on a link between two switches can mean a filter is hiding a loop.
- Do not disable spanning tree to "fix" a blocked port. Blocking is the protocol working.

<a id="references"></a>
## 📚 References

- [IEEE 802.1D-2004 overview](https://standards.ieee.org/ieee/802.1D/3387/)
- [Cisco: Understand Rapid Spanning Tree Protocol](https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/24062-146.html)
- [Wireshark STP display filter reference](https://www.wireshark.org/docs/dfref/s/stp.html)

<a id="see-also"></a>
## 📎 See Also

- [Ethernet II & IEEE 802.1Q VLAN Tagging](./ethernet-vlan.md)
- [LLDP, CDP & LACP](./lldp-lacp.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
