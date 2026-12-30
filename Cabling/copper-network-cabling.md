# 🔌 Copper Network Cabling: Categories, Pinouts, Shielding & PoE

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-06_

**⚡ Jump to:** [Categories At A Glance](#-categories-at-a-glance)

[Cabling Hub](./README.md) · [Fiber & Transceivers](./fiber-optics-and-transceivers.md) · [Power & Loss](./power-signal-loss-and-amplification.md) · [Installation Environments](./installation-environments.md)

## 🎯 Purpose

Choose, terminate and test twisted-pair copper cable for Ethernet and Power over Ethernet.

Twisted-pair copper ("Ethernet cable") carries almost every desk, camera, phone and access point connection. Four pairs of wires are twisted at different rates to cancel interference, terminated in 8P8C ("RJ45") connectors, and tested as a **channel** of up to 100 metres.

<a id="categories-at-a-glance"></a>
## ⚡ Categories At A Glance

![Bar chart of twisted-pair categories by rated bandwidth: Cat 5e 100 MHz, Cat 6 250 MHz, Cat 6A 500 MHz, Cat 7 600 MHz, Cat 7A 1000 MHz and Cat 8 2000 MHz, annotated with the Ethernet speed and distance each is normally planned for.](../assets/diagrams/cabling-copper-categories.svg)

*Bandwidth (MHz) is the frequency range the cable is tested to. Data rate (Gb/s) depends on the Ethernet standard using that bandwidth.*

| Category | Tested To | Typical Ethernet Use | Channel Length | Notes |
|---|---|---|---|---|
| Cat 5 | 100 MHz | Legacy 100BASE-TX; 1000BASE-T only on qualified runs | 100 m | Do not install new; test before reusing |
| **Cat 5e** | 100 MHz | 1000BASE-T; often 2.5GBASE-T on good runs | 100 m | Still common in homes; fine for gigabit |
| **Cat 6** | 250 MHz | 1G and multigig; 10GBASE-T only on short runs | 100 m (1G); about 37–55 m for 10G depending on alien crosstalk | A good default for new residential and small office |
| **Cat 6A** | 500 MHz | 10GBASE-T, Wi-Fi 6/7 AP uplinks, high-power PoE | 100 m | Commercial default; thicker, larger bend radius |
| Cat 7 / 7A | 600 MHz / 1000 MHz | 10G (ISO Class F/FA channels) | 100 m | ISO/IEC categories, not TIA. Usually shielded with non-RJ45 connectors in the standard; "Cat 7" patch cords with RJ45 plugs are not Class F systems |
| **Cat 8** | 2000 MHz | 25GBASE-T / 40GBASE-T in data centers | 30 m, two connectors | Short switch-to-server links; not for office runs |

Sources: [Fluke Networks: Ethernet cable history](https://www.flukenetworks.com/blog/cabling-chronicles/ethernet-cable-history) · [Fluke: 10GBASE-T field testing on Cat 6](https://www.flukenetworks.com/knowledge-base/applicationstandards-articles-copper/10gbase-t-field-testing-requirements) · [ISO/IEC 11801-1](https://www.iso.org/standard/66182.html).

**Picking for a new job:** Cat 6 for homes and small offices where 1–2.5 Gb/s is the target; Cat 6A for commercial work, Wi-Fi 6E/7 access points, 10 Gb/s, and high-power PoE bundles (thicker conductors run cooler); Cat 8 only for short data-center links that need 25/40GBASE-T.

<a id="cable-construction"></a>
## 🛠️ Cable Construction

### Solid vs Stranded

| Type | Use | Why |
|---|---|---|
| **Solid** conductors | In-wall horizontal runs, punched down at patch panels and keystone jacks | Lower resistance and better electrical performance; breaks if flexed repeatedly |
| **Stranded** conductors | Patch cords | Flexible; higher loss, which is why cord length is limited |

Use connectors made for the conductor type. A plug made for stranded wire on solid cable (or the reverse) is a common source of intermittent faults.

### Conductor Size And Material

- Most Cat 5e/6 cable is **24 or 23 AWG**; Cat 6A is often 23 AWG. Thin 26–28 AWG patch cords save space in racks but have higher resistance and shorter allowed lengths, and run hotter under PoE.
- **Avoid copper-clad aluminum (CCA).** It is not compliant with category standards, has higher resistance, breaks more easily and heats more under PoE. Bargain "Cat 6" bulk boxes are often CCA; check the jacket and data sheet for "100% bare copper".

### Shielding Codes

![Cross sections of four twisted-pair constructions: U/UTP with no shield, F/UTP with an overall foil, U/FTP with foil around each pair, and S/FTP with an overall braid plus foil around each pair.](../assets/diagrams/cabling-twisted-pair-shielding.svg)

The code reads **overall shield / pair shield + TP**. U = unshielded, F = foil, S = braid (screen).

| Code | Construction | Where It Fits |
|---|---|---|
| U/UTP | No shield | Most offices and homes; easiest to install |
| F/UTP | Overall foil | Noisy environments, dense 10G bundles (alien crosstalk), some industrial sites |
| U/FTP | Foil on each pair | Cat 6A/Cat 8 performance, data centers |
| S/FTP | Braid overall + foil on each pair | Cat 7/7A and high-interference industrial sites |

A shield only helps when the whole system is shielded and **bonded** correctly: shielded jacks, shielded patch cords and a bonded patch panel. A shielded cable terminated on unshielded jacks gains little and can make things worse. See [Installation Environments: bonding](./installation-environments.md#grounding--bonding).

### Jacket Fire Ratings (North America)

| Marking | Meaning | Install In |
|---|---|---|
| **CMP** | Plenum | Air-handling spaces (drop ceilings used as return air, raised floors used for air) |
| **CMR** | Riser | Vertical runs between floors; also acceptable where CM is allowed |
| **CM** | General purpose | Horizontal runs not in plenum or riser spaces |
| **CMX** | Limited use | Residential, short exposed runs |
| **CMX-Outdoor / direct burial** | UV- and water-resistant jacket, often gel-filled | Outdoors, conduit underground, between buildings |
| **LSZH / LS0H** | Low smoke, zero halogen (common outside North America) | Where local code requires it |

A higher rating can replace a lower one (CMP can go anywhere CMR or CM can), never the reverse. Local electrical and fire codes decide what is required; confirm with the authority having jurisdiction.

<a id="pinouts-t568a-and-t568b"></a>
## 🔌 Pinouts: T568A And T568B

![Front view of two 8P8C plugs with clip facing away, showing pins 1 to 8. T568B: white-orange, orange, white-green, blue, white-blue, green, white-brown, brown. T568A swaps the orange and green pairs: white-green, green, white-orange, blue, white-blue, orange, white-brown, brown. Below, a straight-through cable uses the same standard on both ends, a crossover uses A on one end and B on the other, and a console rollover reverses pin order.](../assets/diagrams/cabling-t568-pinouts.svg)

| Pin | T568B | T568A | 10/100 Use | Gigabit+ Use |
|---|---|---|---|---|
| 1 | White/orange | White/green | TX+ | Pair A + |
| 2 | Orange | Green | TX− | Pair A − |
| 3 | White/green | White/orange | RX+ | Pair B + |
| 4 | Blue | Blue | — | Pair C + |
| 5 | White/blue | White/blue | — | Pair C − |
| 6 | Green | Orange | RX− | Pair B − |
| 7 | White/brown | White/brown | — | Pair D + |
| 8 | Brown | Brown | — | Pair D − |

- **Pick one standard per site and use it everywhere.** Both work identically; mixing them on one cable makes a crossover. T568B is common in North American commercial work; T568A is specified for U.S. federal and many residential installs.
- **Crossover cables are rarely needed** with modern gear: automatic crossover detection (Auto-MDI-X) is nearly universal, and gigabit ports also sort out pair assignment themselves. Keep one in the kit for very old equipment.
- **Split pairs** (wires in the right pin positions but not twisted together as pairs) pass a simple continuity test and fail under load. A wiremap tester that checks pairing catches them.
- **Console "rollover" cables** reverse the pin order (1↔8, 2↔7 …). They are for serial consoles, not Ethernet. See [Serial & Console Cabling](./video-audio-and-peripheral-cabling.md#serial-console--control-cabling).

<a id="channel-permanent-link--length"></a>
## 📡 Channel, Permanent Link & Length

![Typical Ethernet channel: switch patch cord, up to 90-meter permanent link between patch panel and outlet, then endpoint patch cord, with the entire channel up to 100 meters under the assumed design.](../assets/diagrams/cable-ethernet-channel.svg)

- **Permanent link:** the in-wall cable from patch panel to wall outlet, up to **90 m**.
- **Channel:** permanent link plus patch cords at both ends, up to **100 m** total, assuming the cords are within the allowance (about 10 m) and normal temperatures.
- Beyond 100 m: add a switch (each switch port starts a new 100 m channel), use fiber, or use a purpose-built extender. Every extra connector, coupler or splice eats margin.

<a id="power-over-ethernet-poe"></a>
## 🌐 Power Over Ethernet (PoE)

![Power flow from a PoE switch to a powered device: the switch port sources its class power, some is lost as heat in the cable, and the device receives the guaranteed minimum; values shown for 802.3af Type 1 (15.4 W to 12.95 W), 802.3at Type 2 (30 W to 25.5 W), 802.3bt Type 3 (60 W to 51 W) and Type 4 (90 W to 71.3 W).](../assets/diagrams/cabling-poe-power-budget.svg)

| IEEE Standard | Type | Classes | Power At Switch (PSE) | Guaranteed At Device (PD) | Pairs Used |
|---|---|---|---|---|---|
| 802.3af (PoE) | Type 1 | 0–3 | 15.4 W | 12.95 W | 2 |
| 802.3at (PoE+) | Type 2 | 0–4 | 30 W | 25.5 W | 2 |
| 802.3bt (PoE++) | Type 3 | 1–6 | 60 W | 51 W | 2 or 4 |
| 802.3bt (PoE++) | Type 4 | 7–8 | 90 W | 71.3 W | 4 |

Per-class device power under 802.3bt: Class 1 3.84 W, Class 2 6.49 W, Class 3 13 W, Class 4 25.5 W, Class 5 40 W, Class 6 51 W, Class 7 62 W, Class 8 71.3 W. Sources: [Ethernet Alliance 802.3bt overview](https://ethernetalliance.org/wp-content/uploads/2019/12/WP_EA_Overview8023bt_V2p1_FINAL.pdf) · [Cisco UPOE+ white paper](https://www.cisco.com/c/en/us/solutions/collateral/enterprise-networks/nb-06-upoe-plus-it-ot-wp-cte-en.html).

**Planning PoE:**

1. **Per-port class:** the switch must support the device's type and class.
2. **Switch budget:** a "48-port PoE+ switch" may have a total budget far below 48 × 30 W. Add up worst-case device draw (cameras with IR at night, PTZ motors, AP radios at full load).
3. **Cable heating:** large bundles of cables all carrying high PoE warm up, which raises resistance and loss. Cat 6A and 23 AWG help; follow the cable maker's bundle guidance.
4. **Passive PoE is different.** Fixed-voltage injectors (common with some outdoor radios) apply power without the IEEE detection handshake and can damage equipment that does not expect it. Match exactly.

<a id="testing--certification"></a>
## 🧪 Testing & Certification

| Test Level | What It Proves | Tool |
|---|---|---|
| Continuity / wiremap | Each pin connects to the right pin; detects opens, shorts, reversed and split pairs (on better testers) | Basic tester |
| Qualification | The link can carry a given Ethernet speed | Qualification tester |
| **Certification** | The link meets category performance limits (insertion loss, NEXT, return loss, etc.) across the full frequency range | Certification tester; required for warranties on commercial installs |
| PoE load test | Voltage holds under the device's real load | PoE tester or the switch's per-port power readout |

A link light only proves the link negotiated at some speed at this moment.

For step-by-step use of common handheld testers, see [Network Testers: Field Guides](../Networking/Network-Testers/README.md).

<a id="residential-commercial--server-room-choices"></a>
## ☁️ Residential, Commercial & Server-Room Choices

| Setting | Typical Spec |
|---|---|
| **Residential** | Cat 6 U/UTP (CMR in walls, CMX for short exposed runs), home-run every drop to one structured-media panel or small rack, two drops per main room, label both ends, leave pull strings or conduit for the future |
| **Commercial office** | Cat 6A U/UTP or F/UTP (CMP in plenum ceilings), certified permanent links with saved test results, TIA-606-style labels, separate pathways from electrical, PoE budget documented per switch |
| **Server room / data center** | Short Cat 6A or Cat 8 patch cords, or DAC/AOC; color-coded by function; fiber for anything leaving the row; cable managers sized for future density; no cables blocking airflow |

Full practices: [Installation Environments](./installation-environments.md).

<a id="field-faults--fixes"></a>
## 🩹 Field Faults & Fixes

| Symptom | Likely Cause | Check |
|---|---|---|
| Link at 100 Mb/s instead of 1 Gb/s | A broken pair (gigabit needs all four), split pair, damaged keystone | Wiremap tester; re-terminate both ends |
| Works until the camera's IR turns on | PoE budget or cable resistance under load | Switch PoE readings at night; class; cable length and gauge |
| CRC / FCS errors climbing | Bad termination, crushed cable, EMI from motors or fluorescent ballasts | Swap patch cords; check route; certify the link |
| Intermittent drops when a door closes or a chair rolls | Damaged cable at a pinch point | Visual inspection; replace the section |
| 10G negotiates at 1G or 5G | Cat 5e/Cat 6 run too long or bundled tightly | Certify for 10GBASE-T; shorten or upgrade to Cat 6A |

<a id="see-also"></a>
## 📎 See Also

- [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md)
- [Circuit design: copper network wiring](../HardwareHacking/CircuitDesign/README.md#copper-network-wiring)
- [Network taps and packet visibility](../Documentation/network-taps-and-packet-visibility.md)
- [Power, Signal Loss & Amplification](./power-signal-loss-and-amplification.md#poe-budget-math)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
