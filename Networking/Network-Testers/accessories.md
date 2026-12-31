# 🧷 Network Tester Accessories & Spares

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**Evidence status:** part numbers and fit were checked on vendor pages on December 29, 2026; no accessory was tested. Prices and stock change, so check the linked page before ordering.

## 🎯 Purpose

Match each remote, probe, lead and adapter to the tester it works with, and avoid the ones that look right but do not.

## 📋 When To Use

- Restocking a tool bag, or replacing a lost remote.
- Choosing a tone probe.
- For how to use each part, open that tester's guide from the [section page](./README.md).

## 📑 Table Of Contents

- [What Does Not Mix](#-what-does-not-mix)
- [Useful With Any Tester](#-useful-with-any-tester)
- [netool.io](#-netoolio)
- [Pockethernet](#-pockethernet)
- [FNIRSI LPM-10C](#-fnirsi-lpm-10c)
- [PoE Texas](#-poe-texas)
- [Klein Scout](#️-klein-scout)
- [See Also](#-see-also)

## ⚡ What Does Not Mix

| Do Not Mix | Why |
|---|---|
| One maker's remote with another's tester | Pockethernet [accepts only its own adapters](https://pockethernet.com/manual/), and Klein and FNIRSI document only theirs |
| Analog probe with a digital tone | The Scout Pro Max digital tone [needs the VDV500-223](https://www.kleintools.com/catalog/tone-probe/digital-tracing-probe) |
| LPM-10A receiver with an LPM-10C | Digital tracing fails between them ([owner report](https://mysku.club/blog/aliexpress/109113.html)) |
| Rconsole cable with a netool.io Lite | The cable is [for the Pro2](https://netool.io) |
| Phone plug in an RJ45 test jack | It can bend the outer contacts. Use a proper adapter |

## 🎒 Useful With Any Tester

| Item | Why Carry It |
|---|---|
| Two short, tested patch leads | A wall jack needs a lead, and a known-good one rules itself out |
| One spare lead left in the tester's jack | Wears out a cheap lead instead of the tester. This is general practice, not vendor advice |
| RJ45 coupler | Joins a lead to a bare plug. Remove it before trusting a length reading |
| Known-good PoE injector | Proves whether the switch port or the device is at fault |
| Labels and a marker | An ID is only useful once it is on the cable |

<a id="netoolio"></a>
## 📶 netool.io

| Item | Fits | Use |
|---|---|---|
| [Hip Holster 2.5](https://netool.io) | Lite and Pro2 | Belt or MOLLE carry with an accessory pouch |
| [Rconsole cable](https://netool.io) (ne1-console-c) | **Pro2 only** | USB-C to RJ45 serial console on switches and routers |
| USB drive | **Pro2 only** | Stores packet captures. Not included |

The vendor lists no fiber adapter. To test a fiber port you would need a separate media converter.

<a id="pockethernet"></a>
## 📱 Pockethernet

| Item | Fits | Use |
|---|---|---|
| [Dual terminator](https://pockethernet.com/product/pockethernet-v2-dual-terminator/) (PEC1) | v2, and v1 with current firmware | One end for wiremap, one for the Error Rate loopback up to 50 m. Included with v2 |
| [Wiremap ID Set](https://pockethernet.com/product/pockethernet-wiremap-id-set/) (PEI1) | v2 | Seven adapters, IDs 2 to 8, to identify several drops in one trip |
| [Silicone sleeve](https://pockethernet.com/product/pockethernet-sleeve/) | v2 | Drop protection |
| Analog tone probe | Both | Not sold by Pockethernet. Needed to follow its toner |
| 14500 Li-ion cell, 3.7 V, protected | v2 | Replacement battery. **Never fit an AA.** The [manual](https://pockethernet.com/manual/#battery) has the steps |

<a id="fnirsi-lpm-10c"></a>
## 🧰 FNIRSI LPM-10C

| Item | Use |
|---|---|
| Receiver | Far end for **Cable Test**, tone probe, NCV and flashlight |
| RJ45 lead | Connects to a wall jack, panel or switch |
| RJ45-to-alligator lead | Puts tone on bare pairs. **Dead wires only** |
| RJ45-to-RJ11 lead | Phone wiring. Disconnect the phone service first |
| Earphones, 3.5 mm | Hear the tone in a noisy room |

All of these come in the [kit](https://www.fnirsi.com/products/lpm-10c). No FNIRSI listing for a spare receiver, battery or numbered remote was found, so look after the receiver.

<a id="poe-texas"></a>
## ⚡ PoE Texas

| Item | Use |
|---|---|
| [POE-DETECTOR](https://shop.poetexas.com/products/poe-detector) | Checks for passive or reversed PoE before you connect the meter or a device |
| [Male-to-female Cat 6 leads](https://shop.poetexas.com/products/cat6-3ft-m-f-2x) | Extends a plug and saves wear on the tester's jack |
| WS-CS-RJ45 reversing cables (pair) | Lets the Gen2.5 read reversed Mode B gear. No current listing was found |
| [BT-1-55v60w injector](https://shop.poetexas.com/products/bt-1-55v60w) | Known-good 55 V, 60 W source for 802.3af/at/bt devices |
| [GAF-12V12W splitter](https://shop.poetexas.com/products/gaf-12v12w) | Turns 802.3af PoE into 12 V at 1 A plus data |
| [GAT-USBC adapter](https://shop.poetexas.com/products/gat-usbc) | Turns 802.3at PoE into USB-C power up to 25 W. Data leaves on a separate RJ45 |
| [GPOE-Extender](https://shop.poetexas.com/products/pt-gpoe-extender) | Adds about 300 ft to a run, outdoors, up to 60 W |

The last three are equipment you install and then measure, not parts of the tester. The [RTN PoE-T100](./poe-texas.md#rtn-poe-t100) is a separate meter and comes with its own DC lead.

<a id="klein-scout"></a>
## 🗺️ Klein Scout

### Remotes

| Item | Part No. | Use |
|---|---|---|
| Self-storing remote, Pro 3 | VDV501-210 | Wiremap, ID 1 |
| Self-storing remote, Pro Max | VDV770-770 | Wiremap, ID 1 |
| Test + Map 2 to 6 | [VDV770-850](https://www.kleintools.com/catalog/cable-testers/testmap-remotes-2-6-expansion-kit-scout-pro-series-tester) | Wiremap plus ID |
| Test + Map 7 to 12 | VDV770-851 | Wiremap plus ID |
| LanMap 1 to 19 | [VDV526-055](https://kleintools.com/catalog/voicedatavideo-replacement-parts/lanmap-kit) | RJ45, ID only |
| CoaxMap 1 to 19 | [VDV512-056](https://kleintools.com/catalog/voicedatavideo-replacement-parts/coaxmap-kit) | Coax ID and continuity |
| LAN Scout Jr. 2 remote | [VDV999-200](https://kleintools.com/product/VDV999200) | Wiremap only |

### Probes, Leads & Cases

| Item | Part No. | Use |
|---|---|---|
| Probe-PRO | [VDV500-123](https://www.kleintools.com/catalog/tone-probe/probe-pro-tracing-probe) | Analog tone from any Scout. Tip: VDV999-068 |
| Digital Probe-Pro | [VDV500-223](https://www.kleintools.com/catalog/tone-probe/digital-tracing-probe) | Analog and digital. Needed for Pro Max digital tone. Tip: VDV999-070 |
| Universal RJ11/12 jumper | [VDV726-125](https://www.kleintools.com/catalog/voicedatavideo-replacement-parts/universal-rj11rj12-jumper-cable-scout-pro-testers) | Phone jack to an RJ45 remote without bending contacts |
| F barrel connector | VDV814-609 | Joins the tester's F port to coax |
| Pro Max lead set | [VDV999-770](https://www.kleintools.com/catalog/cable-tester-accessories/scout-pro-max-replacement-leads) | Replacement leads |
| Cases | VDV770-129 (Pro Max), VDV770-126 (-852), VDV770-125 (-853) | Holds the tester and its remotes |

### Terminating Tools

| Item | Part No. | Use |
|---|---|---|
| Pass-Thru crimper | [VDV226-110](https://www.kleintools.com/catalog/cable-tools/ratcheting-ethernet-cable-crimperstrippercutter-pass-thru) | Pass-Thru RJ45 plugs and standard phone plugs. **Not for standard RJ45 plugs** |
| Pass-Thru Cat 6 plugs, 50 | VDV826-703 | Matches that crimper |
| Pass-Thru Cat 5e plugs, 50 | VDV826-702 | Matches that crimper |

Part numbers without their own link are listed on the [Scout Pro 3](https://www.kleintools.com/catalog/cable-length-measurement/scout-pro-3-tester-test-map-remote-kit) or [Scout Pro Max](https://www.kleintools.com/catalog/cable-testers/scout-pro-max-network-cable-tester-remote-set) pages, or in the [Pro 3](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501852_VDV501853_Manual.pdf) and [Pro Max](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501770_Instructions.pdf) manuals.

## 📎 See Also

- [Network Testers](./README.md): comparison and guides
- [Copper Network Cabling](../../Cabling/copper-network-cabling.md): plug and conductor types
- [Cable Selection & Signal Integrity](../../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
