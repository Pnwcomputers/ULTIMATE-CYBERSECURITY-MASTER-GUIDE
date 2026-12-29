# 💡 Fiber Optics & Transceivers: OM/OS Types, Connectors, SFP Families & Loss Budgets

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-06_

> [!WARNING]
> **Eye safety.** Never look into a fiber end, connector or transceiver port, even if it seems dark. Many network lasers are invisible infrared. Use an inspection scope with the link disconnected, and cap every unused port and connector.

[Cabling Hub](./README.md) · [Copper Network Cabling](./copper-network-cabling.md) · [Power & Loss](./power-signal-loss-and-amplification.md) · [Installation Environments](./installation-environments.md)

## 🎯 Purpose

Match fiber types, connectors and transceivers, and check that a link has enough light budget to work.

Fiber carries light instead of electricity. It reaches much farther than copper, is immune to electrical interference, carries no current between buildings, and is hard to tap without being noticed on a monitored link. The trade-offs are care in handling, cleaning, and matching the fiber, connectors and transceivers exactly.

<a id="single-mode-vs-multimode"></a>
## 🔀 Single-Mode vs Multimode

![Cross sections drawn to scale inside a common 125-micron cladding: single-mode OS2 with a 9-micron core, multimode OM2 to OM5 with a 50-micron core, and legacy OM1 with a 62.5-micron core, with standard jacket colors yellow, orange, aqua, optional violet for OM4, and lime green for OM5.](../assets/diagrams/cabling-fiber-types.svg)

| Type | Core / Cladding | Jacket Color (TIA-598 convention) | Light Source | Typical Use |
|---|---|---|---|---|
| **OS1 / OS2** single-mode | 9 / 125 µm | Yellow | Lasers at 1310 / 1550 nm | Building backbones, campus and long distance; OS2 is the usual choice today |
| OM1 multimode | 62.5 / 125 µm | Orange | LED / 850 nm | Legacy; 10GBASE-SR only to tens of metres |
| OM2 multimode | 50 / 125 µm | Orange | LED / 850 nm | Legacy gigabit |
| **OM3** multimode | 50 / 125 µm, laser-optimized | Aqua | VCSEL 850 nm | 10G to 300 m |
| **OM4** multimode | 50 / 125 µm, laser-optimized | Aqua (some makers use Erika violet) | VCSEL 850 nm | 10G to 400 m; 40/100G short reach in data centers |
| OM5 wideband multimode | 50 / 125 µm | Lime green | VCSEL 850–953 nm (SWDM) | Short-wave WDM; no extra reach over OM4 for ordinary SR optics |

Sources: [Leviton: recognizing multimode fiber by color](https://leviton.com/support/literature/blogs/recognizing-multimode-fiber-types-color) · [Black Box: fiber cable and connector colors](https://www.blackbox.com/insights/blogs/tps/2022/01/25/understanding-fiber-optic-cable-and-connector-colors).

> [!TIP]
> **Read the jacket print, not just the color.** OM3 and OM4 are both commonly aqua, and orange can be OM1 (62.5 µm) or OM2 (50 µm). Mixing core sizes in one link causes large losses.

**Choosing:** inside one building and under a few hundred metres, OM4 is cheap and works with inexpensive SR optics. Between buildings, between floors on large sites, or wherever future speeds are uncertain, **OS2** is the safer long-term investment: single-mode optics have become inexpensive and the fiber supports far greater distance.

<a id="connectors--polish"></a>
## 🔌 Connectors & Polish

![Outline drawings of common fiber connectors: LC duplex with a 1.25-millimeter ferrule and latch, SC with a 2.5-millimeter ferrule and push-pull body, ST with a bayonet twist lock, and MPO/MTP with a rectangular multi-fiber ferrule and alignment pins; beside them, UPC end faces with flat-domed polish in blue housings and APC end faces angled 8 degrees in green housings.](../assets/diagrams/cabling-fiber-connectors.svg)

| Connector | Ferrule | Where You See It |
|---|---|---|
| **LC** | 1.25 mm, latch | Almost every SFP/SFP+/SFP28 port; modern patch panels. Usually duplex (two fibers) |
| **SC** | 2.5 mm, push-pull | Older enterprise gear, and very common in FTTH (fiber-to-the-home) as SC/APC |
| **ST** | 2.5 mm, bayonet twist | Legacy multimode networks, security and industrial equipment |
| **FC** | 2.5 mm, threaded | Test equipment, telecom, some single-mode instrumentation |
| **MPO / MTP** | Rectangular, 8–24+ fibers | Data-center trunks and parallel optics (40G/100G SR4 use 8 of 12 fibers). MTP is a branded, higher-performance MPO |

**Polish types:** UPC (Ultra Physical Contact) connectors are conventionally **blue** for single-mode, with a flat-domed end face. APC (Angled Physical Contact) connectors are **green**, polished at 8°, and reflect less light back (important for FTTH/PON and RF-over-fiber). **Never mate APC to UPC**: the angled and flat faces leave an air gap, cause high loss, and can damage both end faces.

### Polarity

Duplex links need **transmit on one end to reach receive on the other**. Standard duplex patch cords are "A-to-B" (crossed), so a link built from panel and cords stays correct only if the whole path follows one polarity method. If a new link shows no light at either end, try swapping the duplex pair at one end before assuming a dead optic. MPO systems use defined polarity methods (A, B, C) and must match the trunk, cassettes and cords.

<a id="transceiver-families"></a>
## 🔌 Transceiver Families

![Transceiver form factors arranged by lanes and speed: SFP 1 Gb/s single lane, SFP+ 10 Gb/s, SFP28 25 Gb/s, SFP56 50 Gb/s, QSFP+ 4 lanes for 40 Gb/s, QSFP28 4 lanes for 100 Gb/s, QSFP56 4 lanes for 200 Gb/s, and QSFP-DD and OSFP with 8 lanes for 400 Gb/s and beyond; arrows show which smaller modules fit into larger cages.](../assets/diagrams/cabling-transceiver-families.svg)

| Form Factor | Lanes × Rate | Common Speeds | Typical Connector |
|---|---|---|---|
| SFP | 1 × 1G | 100M / 1G | LC duplex, or RJ45 (copper SFP) |
| **SFP+** | 1 × 10G | 10G | LC duplex, DAC |
| SFP28 | 1 × 25G | 25G (often accepts SFP+) | LC duplex, DAC |
| SFP56 | 1 × 50G | 50G | LC duplex |
| QSFP+ | 4 × 10G | 40G, or 4 × 10G breakout | MPO-12 (SR4), LC (LR4), DAC |
| **QSFP28** | 4 × 25G | 100G, or 4 × 25G breakout | MPO-12 (SR4), LC (LR4, CWDM4), DAC |
| QSFP56 | 4 × 50G | 200G | MPO, LC |
| QSFP-DD / OSFP | 8 lanes | 400G, 800G | MPO-12/16, LC, DAC/AOC |

Sources: [NVIDIA LinkX: connectors and cages](https://docs.nvidia.com/networking/display/cableovpub/connectors%2Band%2Bcages) · [Wikipedia: Small Form-factor Pluggable](https://en.wikipedia.org/wiki/Small_Form-factor_Pluggable).

**Compatibility is three questions, not one:**

1. **Physical:** does it fit the cage? (SFP-family modules fit SFP cages; QSFP-family fit QSFP cages; adapters exist.)
2. **Electrical / speed:** does the port support that rate? An SFP+ port may not run an SFP (1G) optic, and a 1G SFP port will not run 10G.
3. **Vendor policy:** many switches check the module's coded vendor ID and may refuse or warn about third-party optics. Buy optics coded for the platform, or confirm the switch allows them.

### Common Ethernet Optics And Their Reach

| Optic | Fiber | Wavelength | Standard Reach |
|---|---|---|---|
| 1000BASE-SX | OM2 / OM3 multimode | 850 nm | 550 m on 50 µm fiber |
| 1000BASE-LX | OS2 single-mode | 1310 nm | 5 km (10 km "LX10/LH" variants common) |
| **10GBASE-SR** | OM3 / OM4 | 850 nm | 300 m (OM3), 400 m (OM4) |
| **10GBASE-LR** | OS2 | 1310 nm | 10 km |
| 10GBASE-ER | OS2 | 1550 nm | 40 km |
| 25GBASE-SR | OM3 / OM4 | 850 nm | 70 m (OM3), 100 m (OM4) |
| 40GBASE-SR4 | OM3 / OM4, MPO, 8 fibers | 850 nm | 100 m (OM3), 150 m (OM4) |
| 100GBASE-SR4 | OM3 / OM4, MPO, 8 fibers | 850 nm | 70 m (OM3), 100 m (OM4) |
| 100GBASE-LR4 | OS2, duplex LC | 4 wavelengths near 1310 nm | 10 km |
| BiDi (various) | One fiber | Two wavelengths, one each direction | Varies; must buy as a matched pair |

Sources: [Corning: 40/100G multimode connectivity](https://www.corning.com/data-center/emea/en/home/knowledge-center/40-100g-multimode-fiber-connectivity-data-center.html) · [Arista transceiver reach tables](https://www.arista.com/en/products/transceivers-cables/in-detail) · [Cisco 10GBASE SFP+ data sheet](https://www.cisco.com/c/en/us/products/collateral/interfaces-modules/transceiver-modules/data_sheet_c78-455693.html).

The two ends of a link must use the **same optic type** (an SR cannot talk to an LR). BiDi optics come in complementary "upstream/downstream" pairs.

<a id="dac-aoc--media-converters"></a>
## 🔌 DAC, AOC & Media Converters

| Option | What It Is | Use It For |
|---|---|---|
| **DAC** (Direct Attach Copper, twinax) | Copper cable with modules molded on each end | Shortest, cheapest, lowest-power links inside a rack; typically a few metres |
| **AOC** (Active Optical Cable) | Fiber cable with optics permanently attached | Rack-to-rack runs of tens of metres where you don't need separate patching |
| **Copper SFP (RJ45)** | SFP module with an RJ45 port | Connecting a fiber-only switch port to copper; check heat and supported speeds |
| **Media converter** | Small box: RJ45 ↔ fiber | Extending a copper device over fiber, isolating a building, or bridging distance; needs local power |

<a id="loss-budgets"></a>
## 💰 Loss Budgets

![Duplex fiber transmitter at each end connects across to receiver at the other end. Loss sources are fiber, mated connector pairs, splices and design margin; compare both receive limits.](../assets/diagrams/cable-optical-budget.svg)

A link works when **transmit power − total losses ≥ receiver sensitivity**, with margin, and the received power is **not above** the receiver's overload limit.

| Loss Source | TIA-568 Maximum Allowance | Typical Good Installation |
|---|---|---|
| Mated connector pair | 0.75 dB | About 0.3 dB (factory-terminated) |
| Splice (fusion or mechanical) | 0.3 dB | Fusion splices often under 0.1 dB |
| Multimode fiber @ 850 nm | 3.0–3.5 dB/km (document versions differ) | About 3 dB/km |
| Multimode fiber @ 1300 nm | 1.5 dB/km | About 1 dB/km |
| Single-mode fiber, premises | 1.0 dB/km | About 0.4–0.5 dB/km |
| Single-mode fiber, outside plant | 0.5 dB/km | About 0.3–0.4 dB/km |

Sources: [Fiber Optic Association: loss estimation](https://www.thefoa.org/tech/loss-est.htm) · [FOA: TIA-568 summary](https://thefoa.org/tech/tia568b3.htm).

**Worked example (multimode, worst-case allowances):** 150 m of OM4 at 850 nm (0.15 km × 3.5 dB/km = 0.53 dB) + 2 mated pairs at the patch panels (2 × 0.75 = 1.5 dB) = **2.03 dB**. A 10GBASE-SR link on OM4 has a channel insertion-loss allowance of roughly 2.9 dB at its maximum reach (check the optic data sheet), so this link passes with margin. Add a third patch panel and the margin shrinks quickly. That is why data-center designs count connector pairs carefully.

**Single-mode overload:** long-reach optics (ER/ZR) on a short patch can deliver more light than the receiver tolerates. Use an attenuator of the right value, or the correct short-reach optic.

<a id="handling-cleaning--testing"></a>
## 🧪 Handling, Cleaning & Testing

1. **Inspect, clean, inspect.** Dust on a 9 µm core is the most common cause of a "bad" fiber. Use a fiber inspection scope, a one-click cleaner or lint-free wipes with fiber-grade solvent, then inspect again.
2. **Cap everything.** Dust caps on connectors and transceivers whenever they are unplugged.
3. **Respect bend radius.** Tight bends leak light (macrobend loss); bend-insensitive fiber helps but does not make it unbreakable.
4. **Measure, don't guess.** A light source and power meter measure end-to-end loss (the acceptance test). An OTDR shows *where* events are (connectors, splices, breaks). Switch DOM/DDM readings (Tx/Rx dBm) are useful for trends, not acceptance.
5. **Label both fibers and both ends** with panel, port and polarity.

<a id="worked-fiber-acceptance-record"></a>
## ✅ Worked Fiber Acceptance Record

Use this record to separate **cable acceptance** (does the installed path meet its loss limit?) from **service commissioning** (does the equipment operate at the intended rate?). This is a fictional example, not a universal limit or a real installation.

| Record field | Synthetic example |
|---|---|
| Cable ID and as-built route | F-017, Building A PP1 ports 01/02 ↔ Building B PP2 ports 01/02; save the route drawing and fiber IDs F01 and F02 |
| Passive test boundary | 2.00 km OS2 duplex; LC/UPC at both panels; two mated pairs and two fusion splices per strand in the tested path. Equipment patch cords are outside this example's test boundary |
| Design estimate | 2.00 km × 0.35 dB/km + 2 × 0.50 dB per mated pair + 2 × 0.10 dB per splice = **1.90 dB** at 1310 nm |
| Installation acceptance rule | Fictional project specification: **≤ 1.90 dB** per strand at 1310 nm in the listed directions. Real limits, wavelengths, directions and handling of measurement uncertainty come from the applicable project test plan |
| Optic check, separate from acceptance | Illustrative minimum Tx −4 dBm and receiver sensitivity −12 dBm give **8 dB** maximum before reserve. The 1.90 dB design estimate plus 2.00 dB reserve leaves 4.10 dB for any loss outside the tested boundary and further headroom. For a real channel, count its equipment cords and check maximum Tx against receiver overload as well as rate and reach |
| Instrument and reference | Single-mode optical loss test set (OLTS), source/meter IDs DEMO-S01 / DEMO-M01; calibration current on test day; 1310 nm, documented one-cord reference for this example, compatible reference cords, zero reference checked before tests and verified again after cleaning |
| Commissioning record | Verify polarity, record optic models and observed port speed at both ends (10 Gb/s in this example), and retain the acceptance readings even when the link is up |

| Strand and direction | Initial loss | Same-direction retest | Disposition |
|---|---:|---:|---|
| F01, A → B | 2.30 dB | 1.70 dB | Over limit by 0.40 dB initially; within limit by 0.20 dB after retest |
| F02, B → A | 1.60 dB | Not needed in this example | Within limit by 0.30 dB |

**What changed:** A 10 Gb/s link-up observation did not clear the failed F01 reading. With the production optics disconnected and the path verified dark for inspection, the technician inspected, cleaned and re-inspected the F01 connector, then repeated the loss test with the same wavelength, reference method and direction. The record preserves both readings. Both strands now meet the fictional loss limit in the required directions; sign off only after all project-required tests are complete. If a result is near the threshold, apply the project's uncertainty and retest rule rather than rounding it into a pass. If loss remains high, use an OTDR to locate suspect events where appropriate, then repeat the end-to-end loss test after remediation.

**Copy into a job record:** cable ID and route; panel/port and strand IDs; fiber and connector/polish types; test boundary; project loss limit and rule; tester, date and calibration; reference method and wavelength; direction and per-strand results; corrective action and retest; optic models, polarity, reported speed and final sign-off. Attach the raw OLTS results and as-built drawing.

References: [FOA: cable-plant loss versus optical power budget](https://www.thefoa.org/tech/lossbudg.htm) · [FOA: fiber-optic testing](https://www.thefoa.org/tech/ref/basic/test.html) · [Installation labeling and documentation](./installation-environments.md#labeling--documentation-template).

<a id="residential-commercial--server-room-fiber"></a>
## 🔌 Residential, Commercial & Server-Room Fiber

| Setting | What You Meet |
|---|---|
| **Residential (FTTH)** | Provider's single-mode drop ending in an ONT, usually with SC/APC (green) connectors. Do not swap connectors or "clean up" provider fiber; it is part of a passive optical network (PON) |
| **Commercial** | OS2 or OM4 backbones between telecom rooms; LC duplex patch panels; fiber between buildings for distance and electrical isolation (use dielectric/non-metallic cable where isolation is the goal) |
| **Server room / data center** | DAC within racks, AOC or MPO trunks between rows, SR4 breakouts (one 40G/100G port to four 10G/25G), color-coded cords, careful polarity documentation |

<a id="see-also"></a>
## 📎 See Also

- [Cable Selection & Signal Integrity: fiber section](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md#3-fiber-sfp-sfp-dac-and-aoc)
- [Network taps and packet visibility](../Documentation/network-taps-and-packet-visibility.md): optical taps split light to monitoring tools
- [Power, Signal Loss & Amplification](./power-signal-loss-and-amplification.md#decibels-without-tears)
- [Fiber Optic Association technical reference](https://www.thefoa.org/tech/ref/contents.html)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
