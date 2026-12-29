# 🩹 IPv6 Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when IPv4 works and IPv6 does not, when hosts get no global IPv6 address or the wrong one, when connections are slow to start on dual-stack hosts, or when IPv6 works where nobody intended it to.

<a id="what-is-different-from-ipv4"></a>
## 🌐 What Is Different From IPv4

- **Neighbor discovery replaces ARP** and runs over ICMPv6. A firewall that blocks all ICMPv6 breaks IPv6 completely, including on the local link.
- **Routers announce themselves.** Hosts learn their default gateway and usually their prefix from router advertisements, not from DHCP. DHCPv6 cannot supply a default gateway.
- **Every interface has a link-local address** (`fe80::/10`) and uses it for next hops. A link-local address is only meaningful together with its interface.
- **Hosts have several addresses** at once: link-local, one or more global, and often temporary privacy addresses that change.
- **Routers do not fragment.** Only the sender does, so path MTU discovery is mandatory; see [MTU](mtu.md).
- **There is usually no NAT.** Reachability is controlled by the firewall alone. An IPv6 policy that was never written may be wide open or fully closed, depending on the platform's default.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Does the host have a link-local address?
  no  -> IPv6 disabled on the host or interface
  yes -> Does it have a global address in the expected prefix?
           no  -> Is a router advertisement arriving?
                    no  -> router not advertising on this VLAN, or RA filtered (RA guard, multicast)
                    yes -> read the flags: autonomous? managed? prefix length 64?  DHCPv6 if managed
           yes -> Does it have a default route via a link-local next hop?
                    no  -> RA has router lifetime 0, or RAs are being lost
                    yes -> Is the gateway in the neighbor table as reachable?
                             no  -> neighbor discovery blocked
                             yes -> Routing, filtering and MTU, as for IPv4, with the IPv6 tables
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Read the host's addresses and their state.** Look for a global address that is not tentative or duplicate, and for the router's link-local address as default gateway.
2. **Look for router advertisements** on the segment. Check the prefix, the autonomous and managed flags, and the router lifetime.
3. **Read the neighbor table** on the host and on the router. States such as incomplete or failed mean solicitations are unanswered.
4. **Check the IPv6 routing table** on each hop and the route back. IPv6 routes are a separate table and are easy to forget when a path is changed.
5. **Check the IPv6 firewall policy** separately from IPv4. On many platforms they are distinct rule sets.
6. **Check DNS.** A name with an AAAA record sends dual-stack clients to IPv6 first. If IPv6 is half-working, every connection waits for a timeout before falling back.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Addresses | Neighbors | Routes |
|---|---|---|---|
| [Linux](../linux-networking.md) | `ip -6 addr show` | `ip -6 neigh show` | `ip -6 route show`, `ip -6 route get 2001:db8::20` |
| [Windows](../windows-networking.md) | `Get-NetIPAddress -AddressFamily IPv6` | `Get-NetNeighbor -AddressFamily IPv6` | `Get-NetRoute -AddressFamily IPv6` |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show ipv6 interface brief` | `show ipv6 neighbors` | `show ipv6 route` |
| [Cisco Business](../cisco-business.md) | `show ipv6 interface brief` | `show ipv6 neighbors` | `show ipv6 route` |
| [Arista EOS](../arista-eos.md) | `show ipv6 interface` | `show ipv6 neighbors` | `show ipv6 route` |
| [Juniper Junos](../juniper-junos.md) | `show interfaces terse` | `show ipv6 neighbors` | `show route table inet6.0` |
| [Dell OS10](../dell-os10.md) | `show ipv6 interface brief` | `show ipv6 neighbors` | `show ipv6 route` |
| [SONiC](../sonic.md) | `show ipv6 interfaces` | `show ndp` | `show ipv6 route` |
| [FRRouting](../frrouting.md) | `show interface brief` | `ip -6 neigh show` (Linux shell; FRR has no IPv6 neighbor command) | `show ipv6 route`, `show ipv6 ospf6 neighbor` |
| [VyOS](../vyos.md), [EdgeOS](../edgeos.md) | `show interfaces` | See the platform page | `show ipv6 route` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/ipv6/address/print` | `/ipv6/neighbor/print` | `/ipv6/route/print` |
| [TP-Link Omada](../tp-link-omada.md) switch | See the platform page | See the platform page | `show ipv6 route` |
| [FortiOS](../fortios.md) | `get system interface` | See the platform page | `diagnose ipv6 route list` |
| [PAN-OS](../palo-alto-pan-os.md) | `show interface all` | `show neighbor interface ethernet1/3` | `show routing route` |
| [Check Point Gaia](../check-point-gaia.md) | `show interfaces all` | `show neighbor dynamic-table` | `show ipv6 route static all` |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show interface ipv6 X1` | `show ndp entries` | `show route-policies ipv6` |
| [OpenBSD](../openbsd.md), [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `ifconfig` | `ndp -an` | `netstat -rn -f inet6` |
| [OpenWrt](../openwrt.md) | `ip addr show` | `ip -6 neigh show` | `ip -6 route show` |

IPv6 firewall rules are listed separately on several platforms, for example `/ipv6/firewall/filter/print stats` on RouterOS and `show security-policies ipv6` on SonicOS. On nftables and PF one ruleset covers both families; read it for `ip6` and `inet6` rules.

**Active** tests from an authorized host: `ping -6 -c 3 2001:db8::1` and `traceroute -6 -n 2001:db8::20` on Linux; `Test-NetConnection 2001:db8::1` on Windows. To ping a link-local address on Linux, name the interface: `ping -6 -c 3 fe80::1%eth0`.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Link-local address only | No router advertisement received, or the prefix is not flagged for autoconfiguration | Capture for RAs |
| Address marked tentative for a long time, or duplicate | Duplicate address detection failed: another host has the address, or a loop reflects the probe | Find the other MAC in the neighbor table or capture |
| Global address present, no default route | RA router lifetime is 0, or the host ignores RAs because forwarding is enabled on it | RA contents; host forwarding setting |
| Default route present, gateway neighbor incomplete | ICMPv6 neighbor solicitation or advertisement filtered | Firewall and switch security features |
| Hosts get addresses from an unexpected prefix | Rogue RA from a host sharing its connection | Source MAC of the RA; RA guard (change) |
| Works on the LAN, fails beyond the router | No IPv6 route upstream, or the prefix is not routed back to this router | Upstream route table; prefix delegation state |
| Small requests work, large ones hang | "Packet too big" filtered | [MTU](mtu.md) |
| Every new connection pauses for seconds, then works | AAAA record present and the IPv6 path is broken; client falls back to IPv4 | Fix or remove the broken IPv6 path; do not just disable IPv6 on clients |
| IPv6 reachable from outside when it should not be | No IPv6 firewall policy; there is no NAT to hide behind | Write the policy (change); see [segmentation design](../../network-segmentation-dmz-acl-vlan.md) |
| Privacy addresses change and break allow-lists | Temporary addresses are working as designed | Allow by prefix, or use stable addresses on servers |

<a id="in-a-capture"></a>
## 🌐 In A Capture

See [IPv6 & Neighbor Discovery](../protocols/ipv6-ndp.md) and [DHCP](../protocols/dhcp.md) for DHCPv6.

| Filter | Tells You |
|---|---|
| `icmpv6.type == 134` | Router advertisements: who is sending them, which prefix, which flags |
| `icmpv6.type == 133` | Router solicitations from hosts asking for an RA |
| `icmpv6.type == 135 or icmpv6.type == 136` | Neighbor solicitations and advertisements, the equivalent of ARP |
| `icmpv6.nd.ra.flag.m == 1` | RAs telling hosts to use DHCPv6 for addresses |
| `dhcpv6` | Whether DHCPv6 is in use and answered |
| `icmpv6.type == 1` | Destination unreachable, with a code naming the reason |
| `icmpv6.type == 2` | Packet too big |
| `ipv6.src == fe80::/10 and icmpv6.type == 134` | RAs, which must come from a link-local source; one from an unexpected MAC is a rogue router |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Enabling or changing router advertisements, prefixes or DHCPv6.
- Changing IPv6 firewall policy or RA guard.
- Disabling IPv6 on hosts. It hides the fault, breaks features that depend on it, and is rarely the right fix.

<a id="see-also"></a>
## 📎 See Also

- [Connectivity playbook](connectivity.md) · [MTU playbook](mtu.md) · [Routing playbook](routing.md) · [DNS & DHCP playbook](dns-dhcp.md)
- [IPv6, ICMPv6 & Neighbor Discovery](../protocols/ipv6-ndp.md)
- [Man-in-the-middle detection & prevention](../../mitm-detection-prevention.md) for rogue router advertisements

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
