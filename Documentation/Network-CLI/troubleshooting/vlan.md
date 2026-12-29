# 🩹 VLAN Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices. VLAN changes on a trunk can cut off every network that crosses it; treat them as high-risk changes.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when hosts that should share a VLAN cannot reach each other or their gateway, when a host lands in the wrong network, or when a VLAN works on one switch and not the next.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Is the host's switch port in the intended VLAN, untagged?
  no  -> access port assignment or port mode
  yes -> Is the host's MAC learned on that port, in that VLAN?
           no  -> link, port security, 802.1X, host tagging its own frames
           yes -> Does the VLAN exist, active, on every switch in the path?
                    no  -> create or allow it (change)
                    yes -> Is it allowed and tagged the same way on both ends of every trunk?
                             no  -> trunk allowed list or native VLAN mismatch
                             yes -> Is spanning tree forwarding for that VLAN on the path?
                                      no  -> STP playbook
                                      yes -> gateway interface for the VLAN: up, addressed, reachable
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Find the port.** Use LLDP or the MAC table to confirm which port the host is really on. Documentation and labels are often wrong.
2. **Read the access port.** Mode, access VLAN, and whether a voice or native VLAN is also configured.
3. **Follow the MAC address.** On each switch along the path, the host's MAC should appear in the right VLAN, pointing toward the host. Where it stops appearing is where the fault is.
4. **Read each trunk from both ends.** Compare the allowed VLAN list, the native (untagged) VLAN and the tagging mode. A VLAN must be allowed on both sides, and the native VLAN must match.
5. **Check the VLAN itself.** It has to exist and be active on every switch that carries it, including ones that only pass it through.
6. **Check the gateway.** The routed interface for the VLAN must be up, which on many platforms requires at least one active port in the VLAN.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | VLANs & Port Membership | Trunks | Learned MACs |
|---|---|---|---|
| [Cisco IOS XE](../cisco-ios-xe.md) | `show vlan brief`, `show interfaces switchport` | `show interfaces trunk` | `show mac address-table` |
| [Cisco NX-OS](../cisco-nx-os.md) | `show vlan brief` | `show interface trunk` | `show mac address-table` |
| [Cisco Business](../cisco-business.md) | `show vlan`, `show interfaces switchport gi1/0/1` | `show interfaces switchport gi1/0/1` | `show mac address-table` |
| [Arista EOS](../arista-eos.md) | `show vlan`, `show interfaces switchport` | `show interfaces trunk` | `show mac address-table` |
| [Juniper Junos](../juniper-junos.md) | `show vlans` | `show vlans` | `show ethernet-switching table` |
| [Aruba AOS-CX](../aruba-aos-cx.md) | `show vlan` | `show vlan` | `show mac-address-table` |
| [Dell OS10](../dell-os10.md) | `show vlan`, `show interface switchport` | `show interface switchport` | `show mac address-table` |
| [SONiC](../sonic.md) | `show vlan brief` | `show vlan brief` | `show mac` |
| [TP-Link Omada](../tp-link-omada.md) switch | `show vlan brief`, `show interface switchport` | `show interface switchport` | `show mac address-table` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/interface/bridge/vlan/print`, `/interface/bridge/port/print` | `/interface/bridge/vlan/print` | `/interface/bridge/host/print` |
| [Linux](../linux-networking.md) bridge, [Proxmox VE](../proxmox-ve.md), [OpenWrt](../openwrt.md) | `bridge vlan show` | `bridge vlan show` | `bridge fdb show` |
| [Open vSwitch](../open-vswitch.md) | `ovs-vsctl show`, `ovs-vsctl list Port vnet0` | `ovs-vsctl list Port vnet0` | `ovs-appctl fdb/show br0` |
| [UniFi](../unifi.md) | Controller port profile, then `bridge vlan show` on the device | Controller port profile | `bridge fdb show` |
| [OpenBSD](../openbsd.md) | `ifconfig` (vlan interfaces show their parent and tag) | `ifconfig` | `ifconfig bridge0 addr` |

Neighbor discovery, to confirm what is actually connected: `show lldp neighbors` on IOS XE (with `detail`), EOS, Junos, Dell OS10 and Cisco Business; `show lldp neighbor-info` on AOS-CX; `show lldp table` on SONiC; `/ip/neighbor/print` on RouterOS.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Host MAC learned in the wrong VLAN | Access port in the wrong VLAN | Correct the access VLAN (change) |
| Host MAC not learned at all, link up | Port security, 802.1X, or the host is sending tagged frames to an access port | Check port security and authentication state; check the host NIC's VLAN setting |
| MAC learned on the access switch and not on the next one | VLAN missing or not allowed on the trunk between them | Compare allowed lists on both ends |
| Works for hosts in one VLAN across a trunk and not another | That VLAN was left out of the allowed list, or replaced when the list was edited | Add the VLAN with the platform's "add" form, never by re-entering the list |
| Traffic from one VLAN turns up in another | Native VLAN mismatch on a trunk | Make the native VLAN identical on both ends; many platforms log the mismatch through CDP or STP |
| VLAN interface down while the VLAN exists | No active port in the VLAN on that switch, or the VLAN is suspended | Bring up a member port or check the VLAN's state |
| Same MAC moving between two ports repeatedly | Loop, or a host with two NICs bridged | [Spanning tree](stp.md) |
| Virtual machine unreachable, host fine | Bridge port lacks the VLAN, or the hypervisor bridge is not VLAN-aware | `bridge vlan show` on the host; see [Proxmox VE](../proxmox-ve.md) |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture on a trunk or a mirror of one. A capture on an end host usually does not show tags, because the NIC or driver removes them. See [Ethernet & 802.1Q](../protocols/ethernet-vlan.md).

| Filter | Tells You |
|---|---|
| `vlan.id == 10` | Whether frames for the VLAN are present on this trunk at all |
| `vlan` | Everything tagged; untagged frames on the same link belong to the native VLAN |
| `eth.addr == 00:00:5e:00:53:10 and vlan` | Which tag one host's frames carry |
| `vlan.etype == 0x8100` | Frames with two `0x8100` tags, which are unexpected on an ordinary enterprise trunk. Provider QinQ with an outer `0x88a8` tag is not selected by this filter |
| `arp and vlan.id == 10` | Whether ARP crosses the trunk in that VLAN in both directions |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Changing an access VLAN, port mode, native VLAN or allowed list.
- Creating or deleting a VLAN.
- Clearing the MAC table, which causes flooding until addresses are relearned.

> [!WARNING]
> On Cisco IOS-style platforms, including [Cisco Business](../cisco-business.md) switches, entering `switchport trunk allowed vlan` with a bare list replaces the existing list. Read the current list, and use the `add` keyword.

A VLAN separates broadcast domains. It does not filter traffic that is routed between them; see [network segmentation, DMZ, ACL & VLAN design](../../network-segmentation-dmz-acl-vlan.md).

<a id="see-also"></a>
## 📎 See Also

- [Spanning tree playbook](stp.md) · [Connectivity playbook](connectivity.md)
- [Ethernet & 802.1Q VLAN tagging](../protocols/ethernet-vlan.md) · [LLDP, CDP & LACP](../protocols/lldp-lacp.md)
- [Netkit `vlans` review](../toolkit/README.md) for comparing saved switch output offline

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
