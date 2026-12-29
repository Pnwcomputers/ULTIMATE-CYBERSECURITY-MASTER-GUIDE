# 🩹 Network Performance Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Commands in the tables display state. Throughput tests are **active**, consume bandwidth, and need explicit approval on a production network. Nothing here was executed on production devices.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when things work and are slow: low throughput, high latency, jitter on voice and video, or intermittent stalls. The aim is to separate four causes that look alike to users: a bad link, packet loss on the path, congestion, and a busy device or server.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Is it slow for everyone, or one user, application or site?
  one host        -> that host's NIC, cable, Wi-Fi, CPU, or the server it talks to
  one application -> server response time or DNS; compare with another application on the same path
  one site / all  -> Are interface error counters rising anywhere on the path?
                       yes -> physical layer: cable, optic, duplex
                       no  -> Are output drops or queue drops rising?
                                yes -> congestion: utilization, shaping, QoS
                                no  -> Is latency high with no loss?
                                         yes -> path length, a slow hop, device CPU, inspection
                                         no  -> measure TCP behavior in a capture
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Quantify.** "Slow" needs a number: throughput, round-trip time, loss percentage, and a time of day. Compare with a baseline or with an unaffected path.
2. **Read interface counters twice,** a known interval apart, on every hop. A counter's absolute value is history; its rate of change is the present.
3. **Separate errors from drops.** Input errors and CRC failures are a physical fault. Output drops are congestion. They have different fixes.
4. **Check speed and duplex on both ends of every link.** A link that negotiated 100 Mb/s or half duplex is a common cause of a sudden slowdown after a cable change.
5. **Check device load:** CPU, memory, session-table size and, on firewalls, whether traffic is being inspected in the slow path.
6. **Measure latency hop by hop** with a small number of probes. Then, if still unexplained, take a capture at the client and read the TCP analysis.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Interface Errors & Drops | Device Load |
|---|---|---|
| [Linux](../linux-networking.md), [Proxmox VE](../proxmox-ve.md) | `ip -s link`, `ethtool eth0`, `ethtool -S eth0` | `uptime`, `ss -ti` |
| [Windows](../windows-networking.md) | `Get-NetAdapterStatistics`, `Get-NetAdapter` | `Get-Counter '\Processor(_Total)\% Processor Time'` |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show interfaces`, `show interfaces counters errors` | See the platform page |
| [Cisco NX-OS](../cisco-nx-os.md) | `show interface status`, `show interface brief` | See the platform page |
| [Cisco Business](../cisco-business.md) | `show interfaces counters`, `show interfaces status` | `show system` |
| [Arista EOS](../arista-eos.md) | `show interfaces counters errors`, `show interfaces status` | See the platform page |
| [Juniper Junos](../juniper-junos.md) | `show interfaces extensive` | `show system alarms`, `show system uptime` |
| [Dell OS10](../dell-os10.md) | `show interface ethernet 1/1/1` | `show system brief` |
| [SONiC](../sonic.md) | `show interfaces counters`, `show interfaces errors` | `show system-health summary` |
| [TP-Link Omada](../tp-link-omada.md) switch | `show interface counters` | `show cpu-utilization`, `show memory-utilization` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/interface/print stats` | `/system/resource/print` |
| [FortiOS](../fortios.md) | `get system interface` | `get system performance status`, `diagnose sys session stat` |
| [PAN-OS](../palo-alto-pan-os.md) | `show interface all`, `show counter global` | `show system resources`, `show running resource-monitor`, `show session info` |
| [Check Point Gaia](../check-point-gaia.md) | `show interfaces all` | `cpview`, `fw ctl pstat`, `fwaccel stat`, `fw ctl multik stat` |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show interfaces statistics` | `show status system` |
| [Cisco ASA](../cisco-asa.md) | `show interface` | `show conn count`, `show xlate count` |
| [OpenBSD](../openbsd.md), [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `netstat -i` | `uptime`, `pfctl -si` |
| [OpenWrt](../openwrt.md) | `ip -s link` | `uptime`, `free`, `top` |
| [Open vSwitch](../open-vswitch.md) | `ovs-ofctl dump-ports br0` | `ovs-appctl dpif/show` |

**Active** measurements, with approval:

| Purpose | Tool | Caution |
|---|---|---|
| Round-trip time and loss | `ping -c 20 198.51.100.20` | A few dozen probes are enough |
| Loss and latency per hop | `mtr -n -r -c 20 198.51.100.20` where installed | Loss shown at a middle hop that does not continue to the end is rate limiting, not loss |
| Throughput between two hosts you control | `iperf3 -c 198.51.100.20 -t 10` against `iperf3 -s` | Saturates the path for the test's duration; schedule it |

These tools are standard and were not part of the vendor-documentation review.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| CRC or input errors rising on one interface | Cable, connector, optic or electrical interference | Clean or replace in a window; check optical levels where the platform shows them |
| Late collisions, or errors on one side only | Duplex mismatch | Set both ends the same way, preferably both to auto (change) |
| Link at a lower speed than its neighbors | Negotiation fell back: cable category, damaged pair, or a forced setting | Cable test; compare both ends' settings |
| Output drops rising, input clean | Congestion on that egress interface | Utilization over time; what is using it |
| Throughput capped at a round number | Shaper, policer or licence limit | Policy on the edge device and the provider's rate |
| Latency rises with load, falls when idle | Queueing | QoS and buffer configuration; capacity |
| Latency high at all times from one hop onward | Long path or a slow link, such as a tunnel hairpinning through another site | Trace both directions; check the routing |
| Throughput low, no loss, low utilization | Small TCP windows, a slow receiver, or the application waiting on the server | Capture; look at window size and server response time |
| Fast by address, slow by name | DNS timeouts | [DNS & DHCP](dns-dhcp.md) |
| Slow start to every connection on dual-stack hosts | Broken IPv6 path with fallback | [IPv6](ipv6.md) |
| Large transfers stall while small requests are fine | Path MTU black hole | [MTU](mtu.md) |
| Firewall CPU high, sessions near the limit | Under-sized, a flood, or acceleration disabled | Session table by source; acceleration status |
| Bursts of loss with MAC flapping in logs | Layer 2 loop or unstable topology | [Spanning tree](stp.md) |
| Wi-Fi clients only | Radio conditions, channel utilization, roaming | Controller or access-point radio statistics |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture at the client and, if you can, at the server at the same time. Wireshark's TCP analysis flags are computed from what the capture point saw, so a capture in the middle can show "lost" segments that were lost before it. See [TCP & UDP](../protocols/tcp-udp.md).

| Filter | Tells You |
|---|---|
| `tcp.analysis.retransmission` | Segments sent again: loss somewhere after the sender |
| `tcp.analysis.fast_retransmission` | Loss detected by duplicate acknowledgments, typical of occasional drops |
| `tcp.analysis.duplicate_ack` | The receiver signalling a gap |
| `tcp.analysis.zero_window` | The receiver's buffer is full: the receiving application is the bottleneck |
| `tcp.analysis.window_full` | The sender has filled the receiver's advertised window |
| `tcp.analysis.ack_rtt > 0.2` | Acknowledgments that took more than 200 ms |
| `dns.time > 1` | Slow name resolution |
| `ip.dsfield.dscp != 0` | Whether traffic carries the QoS marking the design expects |

Use Statistics, then TCP Stream Graphs, to see a stalled or sawtooth transfer at a glance.

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Speed, duplex, QoS, shaping or buffer changes.
- Replacing cables or optics on a live link.
- Clearing interface counters. Record them first; cleared counters cannot be compared with history.
- Any throughput test on a production path.

<a id="see-also"></a>
## 📎 See Also

- [Connectivity playbook](connectivity.md) · [MTU playbook](mtu.md) · [Spanning tree playbook](stp.md)
- [Netkit `interfaces` and `health` reviews](../toolkit/README.md) for flagging error counters in saved output
- [Network taps & packet visibility](../../network-taps-and-packet-visibility.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
