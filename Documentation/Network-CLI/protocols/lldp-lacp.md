# 🌐 LLDP, CDP & LACP

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how LLDP, CDP and LACP work between neighbors, and what to look for in a capture.

Link-local control protocols. LLDP and CDP tell you what is on the other end of a cable; LACP negotiates which links form an aggregate. None of them cross a switch.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | LLDP | CDP | LACP |
|---|---|---|---|
| Identified by | EtherType `0x88CC` | SNAP, protocol ID `0x2000` | EtherType `0x8809`, subtype 1 |
| Destination MAC | `01:80:c2:00:00:0e` | `01:00:0c:cc:cc:cc` | `01:80:c2:00:00:02` |
| Default interval | 30 s, hold 120 s | 60 s, hold 180 s | 30 s slow, 1 s fast |
| Standard | IEEE 802.1AB | Cisco proprietary | IEEE 802.1AX |

<a id="lldp-data-unit"></a>
## 🗄️ LLDP Data Unit

An LLDP frame is a sequence of type-length-value elements.

```text
 0                   1
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-------------------------+
|  TLV Type   |   TLV Length    | Value (0-511 bytes) ... |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-------------------------+
```

| TLV Type | Name | Notes |
|---|---|---|
| 1 | Chassis ID | Mandatory; often the device MAC address |
| 2 | Port ID | Mandatory; interface name or MAC |
| 3 | Time To Live | Mandatory; 0 means "forget me" |
| 4 | Port Description | Optional |
| 5 | System Name | Optional; usually the hostname |
| 6 | System Description | Optional; often includes model and software version |
| 7 | System Capabilities | Bridge, router, access point, phone |
| 8 | Management Address | Optional |
| 127 | Organizationally specific | Port VLAN ID, link aggregation, maximum frame size, LLDP-MED, PoE |
| 0 | End of LLDPDU | Mandatory |

Discovery protocols advertise software versions, addresses and VLANs to anyone connected. Disable them on untrusted and user-facing ports unless a phone or access point needs them.

<a id="lacp-actor-state"></a>
## 🌐 LACP Actor State

Each LACPDU carries the sender's (actor) view and its view of the partner: system ID, key, port number and one state byte.

| Bit | Flag | Set Means |
|---|---|---|
| 0 | Activity | Active mode: sends LACPDUs regardless. Clear means passive |
| 1 | Timeout | Short timeout: expects a LACPDU every second |
| 2 | Aggregation | Link may be aggregated |
| 3 | Synchronization | Link is in the right aggregate |
| 4 | Collecting | Accepting frames from this link |
| 5 | Distributing | Sending frames on this link |
| 6 | Defaulted | Using default partner information because no LACPDU was received |
| 7 | Expired | Partner information has timed out |

A healthy member shows Synchronization, Collecting and Distributing set on both actor and partner. Two passive ends never form an aggregate.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `lldp` | All LLDP |
| `lldp.tlv.system.name == "lab-sw1"` | Advertisements from one named system |
| `lldp.time_to_live == 0` | Shutdown advertisements |
| `cdp` | All CDP |
| `cdp.deviceid contains "lab"` | CDP from devices whose ID contains a string |
| `lacp` | All LACP |
| `lacp.actor.state.synchronization == 0` | Members that are not in sync |
| `lacp.actor.state.defaulted == 1` | Members that hear no partner |
| `lacp.actor.state.expired == 1` | Members whose partner information timed out |
| `lacp.actor.state.activity == 0` | Passive-mode senders |
| `eth.type == 0x8809` | Slow protocols frames, in case the dissector is not applied |

<a id="what-to-check"></a>
## ❓ What To Check

- The neighbor shown by LLDP or CDP is the ground truth for cabling. Compare it with documentation before any VLAN or trunk change: [VLAN playbook](../troubleshooting/vlan.md).
- Different partner system IDs on members of one aggregate mean the links go to two different devices that are not a multi-chassis pair.
- Defaulted or Expired on one member only is usually a cabling or far-end configuration error on that link.
- A static (mode on) aggregate facing an LACP port can forward into a loop. Check with the [STP playbook](../troubleshooting/stp.md).

<a id="references"></a>
## 📚 References

- [IEEE 802.1AB overview](https://ieee802.org/1/pages/802.1ab.html)
- [IEEE 802.1AX overview](https://1.ieee802.org/tsn/802-1ax-rev/)
- [Wireshark LLDP display filter reference](https://www.wireshark.org/docs/dfref/l/lldp.html)
- [Wireshark LACP display filter reference](https://www.wireshark.org/docs/dfref/l/lacp.html)

<a id="see-also"></a>
## 📎 See Also

- [Spanning Tree — STP, RSTP & MSTP](./stp.md)
- [Network Testers: Field Guides](../../../Networking/Network-Testers/README.md): handheld testers for finding the switch port behind a jack

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
