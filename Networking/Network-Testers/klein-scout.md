# 🗺️ Klein Scout Testers: Wiremap, Tone, Length & Drop Mapping

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Evidence status:** checked against Klein manuals and product pages on December 29, 2026; no tester was operated.

## 🎯 Purpose

Identify which Klein Scout you have, then map, tone, measure and label cable runs with it.

## 📋 When To Use

- You need wiremap with split-pair detection, coax testing, or many drops identified in one trip.
- You want a tester that works with no phone or app.
- For the switch name, VLAN or DHCP, use a [netool.io](./netool-io.md) or [Pockethernet](./pockethernet.md).

## 📦 Which Model You Have

No Klein product named exactly "Network Scout" was found. Match the unit to this table before following any steps, because the buttons differ.

| What You See | Model | Catalog No. |
|---|---|---|
| Color screen, arrow keys, four soft keys | [Scout Pro Max](https://www.kleintools.com/catalog/cable-testers/scout-pro-max-network-cable-tester-remote-set) | VDV501-770 |
| Voice, Video and Data buttons **and** an RJ45 jack on the right side | [Scout Pro 3 with PoE](https://www.kleintools.com/catalog/cable-length-measurement/scout-pro-3-tester-test-map-remote-kit) | VDV501-852, VDV501-853 |
| The same buttons, no side jack | [Scout Pro 3 starter kit](https://www.kleintools.com/catalog/cable-testers-accessories/scout-pro-3-tester-starter-kit) | VDV501-851 |
| Pocket size, three buttons, RJ45 only | [LAN Scout Jr. 2](https://www.kleintools.com/catalog/cable-testers/ethernet-cable-tester-kit-lan-scout-jr-cable-tester-rj45-remote) | VDV526-200 |

The Scout Pro 2 (VDV501-823, -824) and Pro 2 LT (VDV501-826) are [no longer made](https://www.kleintools.com/catalog/cable-testers/scout-pro-2-tester-kit-remotes-adapter-and-batteries).

## ⚡ What Each Model Tests

| Test | Pro Max | Pro 3 | LAN Scout Jr. 2 |
|---|---|---|---|
| Cable | RJ45, phone, coax | RJ45, phone, coax | RJ45 |
| Wiremap | Yes | Yes | Yes |
| Split pair | Not documented | Yes | Yes |
| Length | TDR, ±(2% + 3 ft) | Capacitance, about ±5% | No |
| Tone | Analog and digital | Analog | Analog |
| Hub blink | Yes | Yes | Not documented |
| PoE | 802.3af/at/bt, passive to 60 V | -852 and -853: PoE or PoE+ | No |
| Link speed | 10M to 10G, as advertised | No | No |
| Phone line voltage | Yes | No | No |
| Input limit | 60 V peak | 66 V DC or 55 V AC | 66 V DC or 55 V AC |

Sources: [Pro Max manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501770_Instructions.pdf), [Pro 3 PoE manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501852_VDV501853_Manual.pdf), [Pro 3 starter manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501851_Instructions.pdf), [Jr. 2 manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV526-200_Manual.pdf).

## ⚠️ Before You Connect

- **Never connect mains-energized cable** to any port.
- **PoE goes in one jack only.** On the -852 and -853 it is the **right-side** jack. On the Pro Max it is the RJ45 port. The -851 and Jr. 2 are for dead cable.
- **If the screen shows a lightning bolt or voltage warning, unplug at once.**
- **Do not use hub blink on a PoE port** with the Pro 3. The Pro Max manual has no such warning, so take the same care.
- **Phone plugs can damage an RJ45 jack.** An ordinary RJ11 or RJ12 plug can bend the outer contacts. Use the right adapter.
- Look at each plug first. A badly crimped plug can damage the tester's jack.

## 🧰 What The -851 Starter Kit Can Do

The VDV501-851 is the most basic Pro 3 kit, and its limits are easy to miss.

| In The Kit | What It Does |
|---|---|
| One self-storing remote (ID 1) | The **only** part in the kit that can wiremap |
| Five LanMap remotes | Tell you which room a cable goes to. No wiremap |
| Five CoaxMap remotes | Coax ID and continuity |
| F adapter and 9V battery | Joins the F port to coax; powers the tester |

- **No PoE test, and it is for dead cable only.** Check an unknown cable with a [PoE detector](./poe-texas.md#check-an-unknown-cable-first) first.
- **No tone probe is included.** Tracing needs an analog probe such as the [VDV500-123](./accessories.md#klein-scout).
- **Take a LanMap remote off before measuring length.** It makes the 3-6 pair reading unreliable.

Sources: [starter kit page](https://www.kleintools.com/catalog/cable-testers-accessories/scout-pro-3-tester-starter-kit), [starter kit manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501851_Instructions.pdf).

## 🛠️ Scout Pro 3 Steps

| Button | Short Press | Long Press |
|---|---|---|
| Voice / Up | Test phone cable | Loop mode on or off |
| Video | Test coax | Loop mode on or off |
| Data / Down | Test RJ45 cable | Loop mode on or off |
| Tone / Hub Blink | Next tone | Start hub blink |
| Settings | Edit length constant | Back to home |
| Length / PoE | Measure length | PoE test (-852, -853) |
| Power / Backlight | On, then backlight | Off |

**Wiremap**

1. Plug one end into the top RJ45 port. At a wall jack, use a patch lead you have already tested.
2. Fit a **Test + Map** remote on the far end. LanMap locator remotes give an ID only and cannot wiremap.
3. Press **Data** and read **Pass** or **Fail** and the two rows of pins.

**Length**

1. Leave the far end open.
2. Press **Length**, then **Data**, **Voice** or **Video**. Press **Data** again to step through the pairs.
3. If the self-storing remote is attached, subtract 1 to 2 ft.

**Set the length constant** for better readings: measure at least 50 ft of the same cable at a known length, press **Settings**, then use Up and Down until the reading matches. Editing works in feet only. Defaults are 15.0 pF/ft for data and coax, and 17.0 for voice.

**Tone:** short-press **Tone** to choose a sound, press **Data** or **Voice** to choose the wire or pair, then sweep with an analog probe. The loudest cable is the connected one.

**Hub blink:** long-press **Tone** with the cable in the switch. "HUB" blinks in step with the port light.

**PoE (-852, -853):** plug the powered cable into the right-side jack and long-press **Length**. Read the voltage, PoE or PoE+, and A, B or AB. It does not identify 802.3bt.

**Coax:** fit the F barrel connector, put a CoaxMap or Test + Map remote on the far end, and press **Video**. With no remote, a good cable reads **Open**.

## 🛠️ Scout Pro Max Steps

Choose an icon with the arrows and press **Enter**. The four soft keys match the icons above them.

| Job | Icon | Do This |
|---|---|---|
| Wiremap and length | **Data**, **Voice** or **Coax** | Cable in the matching port, remote on the far end. Set the cable type with soft key 2 first |
| PoE | **PoE** | Powered cable in the RJ45 port. Read type, mode, voltage and maximum watts |
| Link speed | **Active Network** | Connect to the live jack. It shows what the far end **advertises** |
| Phone line | **POTS** | Normal is about -48 V DC; -42 to -54 V is acceptable |
| Tone | **Analog** or **Digital Toning** | Digital needs the [VDV500-223 probe](https://www.kleintools.com/catalog/tone-probe/digital-tracing-probe) |
| Port light | **Hub Blink** | Soft key 1 turns it on and off |

Save a result with soft key 4. To export, connect USB-C to a computer, open the **VDV501-770** folder and copy **SPM_EXPORT** (CSV). A factory reset erases saved results.

## 🛠️ LAN Scout Jr. 2 Steps

1. On a new unit, pull the battery tab.
2. Plug the cable into the top jack and the far end into the remote.
3. Press **Power**, then **Test**. It repeats every 2 seconds; long-press **Test** to stop.
4. For tone, press the note button to step through wires, pairs and all eight. Long-press to change the sound.

It needs at least 1.5 ft of cable to detect a split pair.

## 📖 Read The Screen

| Screen | Meaning | Fix |
|---|---|---|
| **Pass** | Correct wiring | None. This is not a speed rating |
| **Open** | A wire does not reach both ends | Re-terminate; check for a cut |
| **Short** | Two or more wires touch | Re-terminate; look for a staple or crushed spot |
| **Split** | Pins are right but the twisted pairs are wrong | Re-terminate both ends to T568A or T568B |
| Pin numbers differ, or **MSWR** (Pro Max) | Miswire | Compare both ends to the same standard |
| **X-over** | Correct crossover cable | Fine for a crossover; wrong for a wall run |
| **Shielded** | Shield is continuous | Expected on shielded cable only |
| **MULTI** (Pro Max) | More than one fault | Fix the nearest fault, then retest |
| **ID** and a number | Which remote is on the far end | Label the cable |

Fix opens and shorts first. The Pro 3 and Jr. 2 show those ahead of a miswire.

<a id="map-several-drops-in-one-trip"></a>
## 🗺️ Map Several Drops In One Trip

1. Put a numbered remote in each room's jack and write down the number and room.
2. At the panel, plug each unknown cable into the tester.
3. Press **Data**, or **Video** for coax, and read **ID**.
4. Label the cable from your list.

![Five numbered LanMap remotes sit in five rooms. At the patch panel, the Scout Pro 3 is plugged into one unknown cable and shows ID 3, so that cable goes to room 3.](../../assets/diagrams/klein-lanmap-room-labeling.svg)

*Each remote reports its own number, so one walk covers five rooms.*

| Remote | Wiremap | ID | Numbers |
|---|---|---|---|
| **Test + Map** | Yes | Yes | 1 to 12 |
| **LanMap** (RJ45) | No | Yes | 1 to 19 |
| **CoaxMap** (F) | Coax continuity | Yes | 1 to 19 |

The self-storing remote is ID 1. Do not put it and LanMap 1 out together. On the Pro Max, no ID shows if wire 3 or 6 is open. Part numbers are in [Accessories & Spares](./accessories.md#klein-scout).

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| ID shows but no wiremap | A LanMap remote is fitted. Use Test + Map |
| Coax reads **Open** | Fit a remote on the far end |
| Length is wrong | Set the constant (Pro 3) or cable type (Pro Max) |
| Constant will not edit | Switch the Pro 3 to feet |
| Digital tone is silent | Use the VDV500-223 probe in digital mode |
| Odd results with the battery icon lit | Replace the battery |
| Known-good lead fails | Suspect the jack, remote or battery before the wall |

## ⚠️ Limitations

- A Pass means correct wiring. No Scout manual lists crosstalk, return loss, bandwidth or throughput.
- Klein's Pro Max manual and product page never mention split pairs. To find out, test it with a lead you have split on purpose.
- Klein's pages disagree on the Pro Max data length limit: 3000 ft in the manual, 2000 ft on the product page.

## 📚 References

- [Scout Pro Max manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501770_Instructions.pdf)
- [Scout Pro 3 PoE manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501852_VDV501853_Manual.pdf)
- [Scout Pro 3 starter kit manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV501851_Instructions.pdf)
- [LAN Scout Jr. 2 manual](https://data.kleintools.com/sites/all/product_assets/documents/instructions/klein/VDV526-200_Manual.pdf)

## 📎 See Also

- [Accessories & Spares](./accessories.md)
- [Copper Network Cabling](../../Cabling/copper-network-cabling.md#pinouts-t568a-and-t568b): T568A and T568B pinouts
- [RF, Antenna & Coax](../../Cabling/rf-antenna-and-coax.md): coax types and connectors

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
