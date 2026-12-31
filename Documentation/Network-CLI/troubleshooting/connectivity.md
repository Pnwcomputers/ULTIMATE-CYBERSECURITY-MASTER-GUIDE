# 🩹 Connectivity Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Steps marked **active** send a small amount of test traffic and need to be within your authorization. Nothing here was executed on production devices.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when a host, subnet or service cannot be reached and the cause is not yet known. It narrows the fault to a layer and hands off to a specific playbook.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Is the host's link up, with an address in the right subnet?
  no  -> step 1: link, VLAN, addressing          -> VLAN, DNS & DHCP playbooks
  yes -> Can it resolve and reach its default gateway?
           no  -> step 2: ARP or neighbor discovery, VLAN   -> VLAN, IPv6 playbooks
           yes -> Does the path reach the destination network?
                    no  -> step 3: routing, both directions -> Routing playbook
                    yes -> Does the destination port answer?
                             no  -> step 4: filtering, NAT, service  -> NAT playbook
                             yes -> step 5: names, MTU, application  -> DNS & DHCP, MTU playbooks
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Link and addressing.** Confirm the interface is up, the speed and duplex are what both ends expect, error counters are not rising, and the host has an address, mask and gateway in the intended subnet. An address from 169.254.0.0/16, or only a link-local IPv6 address, means address assignment failed: go to [DNS & DHCP](dns-dhcp.md).
2. **The first hop.** Check that the host has a neighbor entry for its gateway and the gateway has one for the host. No entry, or an incomplete one, on a link that is up points to the wrong VLAN, a blocked port or a filter on ARP or neighbor discovery: go to [VLAN](vlan.md), or [IPv6](ipv6.md) for neighbor discovery.
3. **The path.** Look up the destination in the routing table of each device along the path, then look up the source address from the far end. A missing return route is as common as a missing forward route: go to [Routing](routing.md).
4. **The port.** If addresses are reachable and one port is not, look for a filter, a NAT rule or a service that is not listening. Check firewall logs and counters before assuming a block: go to [NAT](nat.md).
5. **Above the network.** If the port answers and the application still fails, check name resolution and whether only large transfers fail: go to [DNS & DHCP](dns-dhcp.md) or [MTU](mtu.md).

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Link & Errors | Addresses & Neighbors | Routes |
|---|---|---|---|
| [Linux](../linux-networking.md) | `ip -br link`, `ip -s link` | `ip -br addr`, `ip neigh show` | `ip route get 192.0.2.10` |
| [Windows](../windows-networking.md) | `Get-NetAdapter`, `Get-NetAdapterStatistics` | `Get-NetIPConfiguration -Detailed`, `Get-NetNeighbor` | `Get-NetRoute` |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show interfaces status`, `show interfaces counters errors` | `show ip interface brief`, `show ip arp` | `show ip route` |
| [Cisco NX-OS](../cisco-nx-os.md) | `show interface status` | `show interface brief`, `show ip arp` | `show ip route` |
| [Cisco Business](../cisco-business.md) | `show interfaces status`, `show interfaces counters` | `show ip interface`, `show arp` | `show ip route` |
| [Arista EOS](../arista-eos.md) | `show interfaces status`, `show interfaces counters errors` | `show ip interface brief`, `show ip arp` | `show ip route` |
| [Juniper Junos](../juniper-junos.md) | `show interfaces terse` | `show arp no-resolve` | `show route` |
| [Aruba AOS-CX](../aruba-aos-cx.md) | `show interface brief` | `show ip interface brief`, `show arp` | `show ip route` |
| [Dell OS10](../dell-os10.md) | `show interface status` | `show ip interface brief`, `show ip arp` | `show ip route` |
| [SONiC](../sonic.md) | `show interfaces status`, `show interfaces counters` | `show ip interfaces`, `show arp` | `show ip route` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/interface/print stats` | `/ip/address/print`, `/ip/arp/print` | `/ip/route/print detail` |
| [VyOS](../vyos.md) and [EdgeOS](../edgeos.md) | `show interfaces` | `show arp` | `show ip route` |
| [TP-Link Omada](../tp-link-omada.md) switch | `show interface status`, `show interface counters` | `show ip interface brief`, `show arp` | `show ip route` |
| [FortiOS](../fortios.md) | `get system interface` | `get system arp` | `get router info routing-table all` |
| [PAN-OS](../palo-alto-pan-os.md) | `show interface all` | `show arp all` | `show routing route` |
| [Check Point Gaia](../check-point-gaia.md) | `show interfaces all` | `show arp dynamic all` | `show route` |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show interfaces` | `show arp entries` | `show route-policies` |
| [Cisco ASA](../cisco-asa.md) | `show interface` | `show interface ip brief`, `show arp` | `show route` |
| [OpenBSD](../openbsd.md), [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `ifconfig`, `netstat -i` | `arp -an`, `ndp -an` | `netstat -rn` |
| [OpenWrt](../openwrt.md) | `ip link show`, `ip -s link` | `ip addr show`, `ip neigh show` | `ip route show` |
| [Proxmox VE](../proxmox-ve.md), a [Linux](../linux-networking.md) host | `ip -br link` | `ip -br addr`, `bridge fdb show` | `ip route get 192.0.2.10` |
| [Open vSwitch](../open-vswitch.md) | `ovs-vsctl show`, `ovs-ofctl dump-ports br0` | `ovs-appctl fdb/show br0` | Not applicable (Layer 2) |

**Active** tests, from an authorized host, a few packets at a time:

| Purpose | Linux | Windows |
|---|---|---|
| Reach the gateway | `ping -c 3 192.0.2.1` | `Test-NetConnection 192.0.2.1` |
| Find where the path stops | `traceroute -n 198.51.100.20` or `tracepath -n 198.51.100.20` | `tracert -d 198.51.100.20` |
| Test one TCP port | `nc -vz -w 3 198.51.100.20 443` | `Test-NetConnection 198.51.100.20 -Port 443` |

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Link down, or up with rising CRC or input errors | Cable, optic, speed or duplex mismatch | Test the run with a [network tester](../../../Networking/Network-Testers/README.md); replace or reseat in a window; see [Performance](performance.md) |
| Link up, no address or a self-assigned one | DHCP failure or wrong VLAN | [DNS & DHCP](dns-dhcp.md), [VLAN](vlan.md) |
| Gateway neighbor entry incomplete or failed | Wrong VLAN, port isolation, ARP or ND filtered | [VLAN](vlan.md) |
| Gateway reachable, trace stops at the first router | No route, or the first router filters | [Routing](routing.md) |
| Trace reaches the far network and then stops | Return route missing, far-end firewall, host down | Check the route back to the source |
| Ping works and the TCP port times out | Filter drops silently | Firewall log and rule counters |
| TCP port is refused immediately | Host reachable, nothing listening, or a reject rule | Check the service and host firewall |
| Works by address and fails by name | Name resolution | [DNS & DHCP](dns-dhcp.md) |
| Small requests work and large ones hang | Path MTU | [MTU](mtu.md) |
| Works from one source network and not another | Policy, NAT or asymmetric routing | [NAT](nat.md), [Routing](routing.md) |

A trace that shows timeouts in the middle and then continues is normal: many routers rate-limit or do not send the replies a trace depends on. Only the last responding hop is evidence.

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture at the source and, if possible, just before the destination. See [ARP](../protocols/arp.md), [IPv4 & ICMP](../protocols/ipv4-icmp.md) and [TCP & UDP](../protocols/tcp-udp.md).

| Filter | Tells You |
|---|---|
| `arp.opcode == 1 and arp.dst.proto_ipv4 == 192.0.2.1` | Whether the host is asking for its gateway and getting no reply |
| `icmp.type == 3` | A device on the path is reporting unreachable; the code says why |
| `icmp.type == 11` | Time exceeded: a routing loop or a trace in progress |
| `tcp.flags.syn == 1 and tcp.flags.ack == 0` | Connection attempts; repeated ones with no answer mean a silent drop |
| `tcp.flags.reset == 1` | Something actively refused or tore down the connection |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Enabling, disabling or bouncing an interface.
- Changing a VLAN, address, route, ACL or firewall rule.
- Clearing ARP, neighbor or session tables.
- Any debug or on-device packet capture on a production forwarding device.

<a id="see-also"></a>
## 📎 See Also

- [Playbook index](README.md) for the method and evidence record
- [Network audit playbook](../../../PlayBooks/NetworkAuditPlayBook.md)
- [Printable troubleshooting flow](../printables/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
