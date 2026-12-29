# 🩹 Spanning Tree Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices. During an active storm the first priority is to stop it; see "During a Loop" below.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this for a suspected Layer 2 loop (broadcast storm, MAC addresses flapping between ports, switches at high CPU), for a port that blocks unexpectedly, or for brief outages every time a device is plugged in.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Is there a storm right now? (interfaces saturated, MACs flapping, management slow)
  yes -> "During a Loop": find and break the redundant link, then diagnose
  no  -> Is the root bridge the switch you intend, for every VLAN or instance?
           no  -> priorities not set; a new or low-end switch has taken root
           yes -> On each redundant link, is exactly one end blocking?
                    neither -> spanning tree is not running or BPDUs are filtered on that link
                    both / unexpected -> cost, priority or mode mismatch
                    yes -> Are topology changes frequent?
                             yes -> an edge port without edge configuration, or a flapping link
                             no  -> spanning tree is healthy; look elsewhere
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Identify the root bridge** from any switch, and check it against the design. Every switch should name the same root for a given VLAN or instance.
2. **Read port roles and states** on the switches at each end of every redundant link: root, designated, alternate or backup; forwarding or discarding.
3. **Check the mode** on both sides: RSTP, MSTP or a per-VLAN variant. Mixed modes interoperate by falling back, and the fallback is slower and easier to misconfigure. MSTP regions must agree on name, revision and VLAN-to-instance mapping.
4. **Count topology changes** and find where the most recent one came from. A port that generates them constantly is usually a host port not configured as an edge port.
5. **Look for filtered BPDUs.** A link where neither end blocks and neither sees a neighbor's BPDUs is a loop waiting for a cable.

<a id="during-a-loop"></a>
## 💻 During A Loop

> [!CAUTION]
> These are emergency actions and they are changes. Take them under your incident process, with console access, and record each one.

1. Find the ports with the highest broadcast and multicast rates, or the two ports a MAC address is flapping between.
2. Disable **one** redundant link at the edge of the affected area. Prefer shutting an access or edge uplink over a core link.
3. Wait for the storm to subside and management access to return before collecting state.
4. Do not reboot switches as a fix: the loop returns when they come back, and logs are lost.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Spanning-Tree State | Supporting Evidence |
|---|---|---|
| [Cisco IOS XE](../cisco-ios-xe.md) | `show spanning-tree summary` | `show mac address-table`, `show interfaces counters errors`, `show logging` |
| [Cisco Business](../cisco-business.md) | `show spanning-tree`, `show spanning-tree detail`, `show spanning-tree blockedports` | `show mac address-table`, `show logging` |
| [Arista EOS](../arista-eos.md) | `show spanning-tree`, `show spanning-tree blockedports` | `show mac address-table`, `show logging` |
| [Aruba AOS-CX](../aruba-aos-cx.md) | `show spanning-tree` | `show mac-address-table`, `show logging` |
| [Dell OS10](../dell-os10.md) | `show spanning-tree active`, `show spanning-tree vlan 10` | `show mac address-table`, `show logging log-file` |
| [TP-Link Omada](../tp-link-omada.md) switch | `show spanning-tree active`, `show spanning-tree bridge` | `show mac address-table`, `show logging buffer` |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/interface/bridge/print`, `/interface/bridge/port/print` | `/interface/bridge/host/print`, `/log/print` |
| [Linux](../linux-networking.md) bridge, [Proxmox VE](../proxmox-ve.md) | `bridge -d link show` | `bridge fdb show`, `ip -s link` |
| [Open vSwitch](../open-vswitch.md) | `ovs-appctl stp/show`, `ovs-appctl rstp/show` | `ovs-appctl fdb/show br0` |
| [Juniper Junos](../juniper-junos.md), [Cisco NX-OS](../cisco-nx-os.md), [SONiC](../sonic.md) | Not yet covered on the platform pages | `show ethernet-switching table`, `show mac address-table`, `show mac` |

A Linux bridge has spanning tree **off** by default, and Proxmox VE bridges are normally created that way. Two bridge ports that reach the same upstream switch without a bond form a loop the host will not prevent.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Root bridge is an access switch or an unmanaged-looking MAC | Default priorities everywhere; lowest MAC address wins | Set priorities on the intended root and backup (change) |
| Root changes when a switch is added | New switch has a lower bridge ID | Root guard on ports that should never lead to the root (change) |
| Topology change count climbing steadily | Host ports are not edge ports, so every PC boot flushes MAC tables network-wide | Configure edge (PortFast) on host ports (change) |
| Port in a BPDU-guard error-disabled state | A switch or bridging host was connected to an edge port | Find the device before re-enabling the port |
| Neither end of a redundant link is blocking | BPDU filter, spanning tree disabled on one side, or a device between them that drops BPDUs | Capture for BPDUs on the link |
| MAC flapping between a port channel and a single port | Aggregation configured on one side only | [LLDP, CDP & LACP](../protocols/lldp-lacp.md); check both ends |
| Unidirectional fibre: one side sees the neighbor and the other does not | One strand failed; the blocking side stops receiving BPDUs and starts forwarding | UDLD or loop guard state; replace the optic or fibre |
| Short outage across a VLAN after any link change | Classic STP timers (30 to 50 seconds) in use | Confirm RSTP or MSTP is running on every switch in the path |
| MSTP switches each claim to be root | Region name, revision or VLAN mapping differs | Compare the MST configuration digest |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture on the redundant link itself. See [Spanning tree](../protocols/stp.md).

| Filter | Tells You |
|---|---|
| `stp` | Whether BPDUs are present on this link at all, and from which bridge |
| `stp.flags.tc == 1` | Topology-change BPDUs and where they enter |
| `stp.type == 0x80` | Legacy topology change notifications, a sign of classic STP in the path |
| `stp.version == 0` | Classic STP speakers that force neighbors to fall back |
| `eth.dst.ig == 1` | Broadcast and multicast frames; an extreme rate confirms a storm |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Bridge priority, port cost, mode, edge-port, BPDU guard, root guard or loop guard configuration.
- Shutting or re-enabling a link outside an incident.
- Clearing MAC tables or spanning-tree counters.

<a id="see-also"></a>
## 📎 See Also

- [VLAN playbook](vlan.md) · [Performance playbook](performance.md)
- [Spanning tree protocol page](../protocols/stp.md) · [Ethernet & 802.1Q](../protocols/ethernet-vlan.md)
- [Network segmentation, DMZ, ACL & VLAN design](../../network-segmentation-dmz-acl-vlan.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
