# 🩹 MTU & Fragmentation Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Commands in the tables display state. The sized pings are **active** tests that send a few packets with fragmentation prohibited. Nothing here was executed on production devices.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when small packets work and large ones do not: a ping succeeds and a file transfer stalls, a web page connects and never finishes loading, SSH logs in and hangs on the first screenful, or an OSPF adjacency sticks in ExStart.

<a id="why-it-fails"></a>
## ❓ Why It Fails

Every link has a maximum transmission unit. A sender learns the smallest MTU on a path through path MTU discovery: it sends packets that may not be fragmented, and a router that cannot forward one replies with an ICMP "fragmentation needed" message (IPv4 type 3 code 4) or "packet too big" (ICMPv6 type 2) naming the size that would fit. If that ICMP message is filtered anywhere on the way back, the sender never learns, keeps sending packets that are too large, and they vanish. That is a path MTU black hole.

| Encapsulation | Bytes Added to an IPv4 Packet | Inner MTU on a 1500-Byte Path |
|---|---|---|
| 802.1Q tag | 4 (on the frame, not the IP packet) | 1500 if the switch allows 1522-byte frames |
| PPPoE | 8 | 1492 |
| GRE | 24 | 1476 |
| VXLAN | 50 | 1450 |
| WireGuard | 60 over IPv4, 80 over IPv6 | 1420 by default |
| IPsec ESP tunnel mode | About 50 to 73, depending on cipher and NAT traversal | About 1427 to 1450; many devices default to 1400 |

TCP's maximum segment size is the MTU minus 40 bytes for IPv4 and 60 for IPv6 without options.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Does a full-size, do-not-fragment ping to the destination succeed?
  yes -> not an MTU problem on this path and direction; test the reverse direction
  no  -> Reduce the size until it passes. Is the passing size consistent with a tunnel or PPPoE on the path?
           yes -> Does the sender receive "fragmentation needed" or "packet too big"?
                    yes -> discovery works; look for a host or middlebox ignoring it
                    no  -> black hole: ICMP filtered between the small-MTU hop and the sender
           no  -> an interface MTU is misconfigured somewhere; compare both ends of each link
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Test with do-not-fragment pings** from the sender, at full size and then smaller. The largest payload that passes, plus 28 bytes of IPv4 and ICMP header (48 for IPv6), is the path MTU.
2. **Test the other direction.** Paths and filters are often asymmetric.
3. **Find the small hop.** `tracepath` on Linux reports the path MTU as it changes along the route. Otherwise repeat the sized ping to each hop.
4. **Read interface MTUs** on both ends of the suspect link and on any tunnel interface. Both ends of a link must agree.
5. **Check what the firewalls do with ICMP.** Type 3 code 4 and ICMPv6 type 2 have to be allowed back to senders. Blocking all ICMP breaks this by design.
6. **Check for MSS clamping** on tunnel and PPPoE edges. It hides the problem for TCP and does nothing for UDP.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

**Active** sized pings, a few packets each:

| Platform | Full-Size Test (1500-Byte Path) | Notes |
|---|---|---|
| Linux | `ping -M do -s 1472 -c 3 198.51.100.20` | `-s` is the ICMP payload; add 28 for the packet size |
| Linux, IPv6 | `ping -6 -M do -s 1452 -c 3 2001:db8::20` | Add 48 |
| Windows | `ping -f -l 1472 198.51.100.20` | `-l` is the ICMP payload |
| Linux path probe | `tracepath -n 198.51.100.20` | Reports `pmtu` at the hop where it drops |
| OpenBSD, pfSense, OPNsense | `ping -D -s 1472 -c 3 198.51.100.20` | `-D` sets do-not-fragment |

Interface and tunnel MTU, read-only:

| Platform | Command |
|---|---|
| [Linux](../linux-networking.md), [OpenWrt](../openwrt.md), [Proxmox VE](../proxmox-ve.md) | `ip link show` |
| [Windows](../windows-networking.md) | `Get-NetIPInterface` |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show interfaces` |
| [Cisco NX-OS](../cisco-nx-os.md), [Arista EOS](../arista-eos.md) | See the platform page |
| [Cisco Business](../cisco-business.md) | `show interfaces configuration` |
| [Juniper Junos](../juniper-junos.md) | `show interfaces extensive` |
| [Dell OS10](../dell-os10.md) | `show interface ethernet 1/1/1` |
| [SONiC](../sonic.md) | `show interfaces status` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/interface/print detail` |
| [FortiOS](../fortios.md) | `show system interface` |
| [PAN-OS](../palo-alto-pan-os.md) | `show interface all` |
| [Check Point Gaia](../check-point-gaia.md) | `show interfaces all` |
| [OpenBSD](../openbsd.md), [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `ifconfig` |
| [Open vSwitch](../open-vswitch.md) | `ovs-vsctl list Interface vnet0` |
| [FRRouting](../frrouting.md) | `show interface eth0`, `show ip ospf interface` |

The sized-ping options are standard operating-system tools and were not part of the vendor-documentation review. Network devices have their own sized-ping syntax; use the vendor reference rather than guessing.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Passes at 1472, fails nowhere | Path MTU is 1500 in this direction | Test the reverse; look elsewhere |
| Fails at 1472, passes at 1464 | PPPoE on the path (1492) | Confirm MSS clamping at the PPPoE edge |
| Largest passing payload somewhere between 1372 and 1422, and an IPsec tunnel on the path | ESP overhead | Tunnel interface MTU and MSS; see [VPN](vpn.md) |
| Largest passing payload is exactly 1392 | WireGuard at its default MTU of 1420 | Expected; check that hosts learn it |
| Largest passing payload is exactly 1422 | VXLAN overlay on a 1500-byte underlay | Raise the underlay MTU to at least 1550 (change) |
| Sized ping fails with no ICMP error returned | Black hole: ICMP filtered | Find the filter between the small hop and the sender |
| HTTPS connects and then stalls | Server's large TLS records dropped on the return path, ICMP to the server filtered | Test from the server side; MSS clamp at the edge (change) |
| TCP works, large UDP fails (DNS, VoIP, IKE with certificates) | MSS clamping hides the problem for TCP only | Fix the MTU or allow fragments and ICMP |
| OSPF stuck in ExStart or Exchange | The two routers' interface MTUs differ | Make them equal; see [OSPF](../protocols/ospf.md) |
| Jumbo frames work to some hosts and not others | A switch or NIC in the path is not configured for jumbo frames | Check every hop; all must match |
| Works on the LAN, fails only through a virtual switch or overlay | Hypervisor bridge, bond or VXLAN MTU lower than the guests' | Bridge and uplink MTU on the host |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture at the sender. The useful evidence is ICMP coming **back**. See [IPv4 & ICMP](../protocols/ipv4-icmp.md) and [IPv6 & Neighbor Discovery](../protocols/ipv6-ndp.md).

| Filter | Tells You |
|---|---|
| `icmp.type == 3 and icmp.code == 4` | "Fragmentation needed" arriving; the message names the next-hop MTU |
| `icmpv6.type == 2` | "Packet too big" for IPv6 |
| `ip.flags.df == 1 and frame.len > 1400` | Large packets sent with do-not-fragment set |
| `ip.flags.mf == 1 or ip.frag_offset > 0` | Fragments, which many firewalls drop |
| `tcp.flags.syn == 1 and tcp.options.mss_val < 1460` | Connections where a device has clamped the MSS |
| `tcp.analysis.retransmission and frame.len > 1400` | Full-size segments being retransmitted while small ones get through |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Changing any interface, tunnel, bridge or bond MTU. On many platforms this bounces the interface.
- Adding or changing MSS clamping.
- Changing ICMP filtering. The fix is usually to permit the specific unreachable types, not all ICMP.

<a id="see-also"></a>
## 📎 See Also

- [VPN playbook](vpn.md) · [Routing playbook](routing.md) · [IPv6 playbook](ipv6.md)
- [Tunnels — GRE, VXLAN & WireGuard](../protocols/tunnels.md) for overhead figures
- [Printable MTU reference](../printables/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
