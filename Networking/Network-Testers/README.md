# 🧪 Network Testers: Field Guides

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Pick the right handheld tester, use it correctly, and know what its result does not prove**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md) · [Networking & Network Engineering](../README.md)*

![Section](https://img.shields.io/badge/Section-Network_Testers-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Field_Guide-green?style=for-the-badge)

</div>

---

> [!NOTE]
> **Evidence status:** written from vendor manuals and product pages read on December 29, 2026. No tester was operated while writing these guides. Where a vendor does not document something, the guide says so.

> [!CAUTION]
> Test only cabling, ports and networks you own or have permission to work on. Port blinking interrupts the link, and address scans can trigger alerts.

## 🎯 Purpose

Help a technician choose between common handheld testers and run each one correctly on site.

## ⚙️ Function

Compares the netool.io, Pockethernet, FNIRSI LPM-10C, PoE Texas and Klein Scout testers in one table, covers the RTN PoE-T100, then links to a step-by-step guide for each and one for the accessories.

## 🏆 Goal

Reach the right test in the fewest steps, and avoid the wrong readings that come from a live port, a missing remote or the wrong jack.

## 📋 When To Use

- A wall jack is dead, slow or unlabeled.
- A camera, phone or access point will not power up or keeps rebooting.
- You need the switch name, port or VLAN behind a jack.
- For cable categories, pinouts and PoE classes, use [Copper Network Cabling](../../Cabling/copper-network-cabling.md) instead.

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Which Tester Answers Which Question](#-which-tester-answers-which-question)
- [Rules That Apply To Every Tester](#-rules-that-apply-to-every-tester)
- [Common Jobs](#-common-jobs)
- [See Also](#-see-also)

## 🚀 Start Here

| Guide | Use It For |
|---|---|
| [netool.io Lite & Pro2](./netool-io.md) | Switch name, port, VLAN, DHCP and reachability from a phone |
| [Pockethernet 1 & 2](./pockethernet.md) | Cable tests and network tests in one app-driven tool |
| [FNIRSI LPM-10C](./fnirsi-lpm-10c.md) | Tracing cables, wiremap, length, PoE check and ping without a phone |
| [PoE Texas & RTN PoE-T100](./poe-texas.md) | Volts, amps and watts a real PoE device is drawing |
| [Klein Scout Family](./klein-scout.md) | Wiremap, tone, length, coax and mapping many drops at once |
| [Accessories & Spares](./accessories.md) | Which remote, probe, lead or adapter fits which tester |

<a id="which-tester-answers-which-question"></a>
## 🔎 Which Tester Answers Which Question

![Five questions in order for a dead or slow jack. One, is there power on the jack: PoE Detector, Pockethernet, LPM-10C, Klein Scout Pro 3 PoE or Pro Max. Two, is the cable good: Klein Scout, Pockethernet or LPM-10C with that tester's own remote. Three, which switch port and VLAN: netool.io or Pockethernet. Four, does the network answer: netool.io, Pockethernet or LPM-10C. Five, does the device run under load: PoE Texas inline meter.](../../assets/diagrams/network-tester-choice.svg)

*Work left to right. Checking for power first protects tools and equipment that are not meant for a PoE cable.*

| Question | netool.io Lite | Pockethernet 2 | LPM-10C | PoE Texas Gen2.5 | Klein Scout |
|---|---|---|---|---|---|
| Wiremap | No | Yes, own adapter | Yes, own receiver | No | Yes, own remote |
| Split pairs | No | Seen as crosstalk in TDR | Not documented | No | Pro 3 and Jr. 2 yes. Pro Max not documented |
| Cable length | No | TDR | Yes | No | Pro 3 and Pro Max |
| Tone tracing | No | Yes, separate analog probe | Yes, probe included | No | Yes, separate probe |
| Port blink | Yes | Yes | Yes | No | Pro 3 and Pro Max |
| PoE present | What the switch advertises | Type, class, loaded voltage | Pairs, mode, level | Voltage and mode | Pro 3 -852/-853 and Pro Max |
| Watts a device really draws | No | No | No | **Yes** | No |
| Switch name, port, VLAN | **Yes** | **Yes** | No | No | No |
| DHCP and ping | Yes | Yes | Yes, see [DHCP warning](./fnirsi-lpm-10c.md#dhcp-address-warning) | No | No |
| Coax | No | No | No | No | Pro 3 and Pro Max |
| Works without a phone | No | Quick test only | Yes | Yes | Yes |
| Certifies a cable | No | No | No | No | No |

The [RTN PoE-T100](./poe-texas.md#rtn-poe-t100) answers the same questions as the PoE Texas Gen2.5, and also shows the polarity of the powered pairs. The Klein **VDV501-851** starter kit has [no PoE test](./klein-scout.md#-what-the--851-starter-kit-can-do).

Each cell is sourced in that tester's guide.

<a id="rules-that-apply-to-every-tester"></a>
## 📐 Rules That Apply To Every Tester

1. **Check for PoE first** when you do not know what the cable is plugged into. Several of these tools have one jack that is meant for PoE and others that are not.
2. **Unplug the far end before measuring length.** A cable still in a switch gives a wrong length or none.
3. **Use the maker's own remote.** A switch or PC on the far end reads as shorts in a wiremap, because the port joins each pair through a transformer.
4. **A link light or a wiremap Pass is not certification.** None of these tools measures the limits a cable category is defined by. See [Testing & Certification](../../Cabling/copper-network-cabling.md#testing--certification).
5. **Blink ports briefly.** Port blink raises and drops the link. It disconnects whatever uses that cable, and a switch can disable a port that flaps.
6. **Prove the leads first.** Test your patch lead and remote against each other before blaming the wall.
7. **Write down what you saw,** not only Pass or Fail: jack label, switch and port, VLAN, length, PoE volts and watts.

<a id="common-jobs"></a>
## 🧭 Common Jobs

| Job | Steps |
|---|---|
| Dead wall jack | Check PoE, wiremap the run with a remote, then plug into the patched jack and look for link |
| Which switch port is this? | Plug in a netool.io or Pockethernet and read LLDP/CDP. On an unmanaged switch, use port blink |
| Label a whole office | Put numbered [Klein remotes](./klein-scout.md#map-several-drops-in-one-trip) or [Pockethernet ID adapters](./pockethernet.md#wiremap) in the rooms, then read the IDs at the panel |
| Camera reboots at night | Put the [PoE Texas meter](./poe-texas.md#measure-a-live-device) in line and watch the watts when the IR lights turn on |
| Link stuck at 100 Mb/s | Wiremap for an open or split pair, then re-terminate |
| No address on one jack | Read the VLAN and DHCP server with a [netool.io](./netool-io.md#dhcp-readings) or Pockethernet |

<a id="see-also"></a>
## 📎 See Also

- [Copper Network Cabling](../../Cabling/copper-network-cabling.md): categories, pinouts and PoE classes
- [Network Troubleshooting Playbooks](../../Documentation/Network-CLI/troubleshooting/README.md): what to do once the cable is proven
- [LLDP & LACP](../../Documentation/Network-CLI/protocols/lldp-lacp.md) and [DHCP](../../Documentation/Network-CLI/protocols/dhcp.md): what the readings mean
- [LAN TAPs, SPAN & Packet Visibility](../../Documentation/network-taps-and-packet-visibility.md): when you need the packets themselves

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
