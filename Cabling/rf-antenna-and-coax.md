# 📡 RF, Antenna & Coaxial Cabling: Coax Types, Connectors, Loss & Matching

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-06_

**⚡ Jump to:** [Troubleshooting Checklist](#️-troubleshooting-checklist)

> [!CAUTION]
> **Transmit legally and safely.** Receiving is generally unrestricted, but transmitting, adding amplifiers or changing antennas on licensed or certified equipment is regulated. Follow your license and local rules, and never transmit into an open or badly mismatched feedline. See [LEGAL.md](../LEGAL.md).

[Cabling Hub](./README.md) · [Power, Signal Loss & Amplification](./power-signal-loss-and-amplification.md) · [NanoVNA Bench Guide](../SDR/nanovna/README.md) · [SDR](../SDR/sdr.md)

## 🎯 Purpose

Choose coax and connectors that match in impedance and keep loss low between the radio and the antenna.

Radio cabling is about getting the most signal between the antenna and the radio. The two numbers that matter are **loss in dB at your frequency** and **impedance match**. Length in feet only matters because of the loss it adds.

<a id="coax-anatomy"></a>
## 🏗️ Coax Anatomy

![Cross section of coaxial cable from center outward: center conductor, dielectric insulator, foil and braid shield, and outer jacket. Beside it, a bar chart of approximate loss per 100 feet near 2.4 gigahertz for common cables: LMR-400 about 6.8 dB, LMR-240 about 12.9 dB, LMR-195 about 19 dB, RG-58 about 24 dB, RG-174 about 38 dB, LMR-100A about 40 dB and RG-316 about 45 dB.](../assets/diagrams/cabling-coax-anatomy.svg)

*Thicker cable with a foam dielectric loses less. Thin cable is for short jumpers and inside enclosures.*

- **Center conductor** carries the signal; **shield** (foil plus braid) carries the return and keeps interference out; the **dielectric** sets the impedance and much of the loss (foam has less loss than solid polyethylene or PTFE).
- **Velocity factor** (typically 0.66–0.85) is how fast the signal travels relative to light. It matters for phased arrays and stub filters, not for ordinary feedlines.
- **Bend radius, crush and water** change impedance and loss. Water in the braid ruins outdoor cable over time.

<a id="50-ohm-vs-75-ohm-impedance"></a>
## 🔀 50-Ohm vs 75-Ohm Impedance

| Impedance | Used For | Common Cables | Common Connectors |
|---|---|---|---|
| **50 Ω** | Radio transmit and receive: Wi-Fi, LoRa/Meshtastic, cellular, GPS, SDR, ham radio, test equipment | RG-58, RG-174, RG-316, RG-213, LMR-100A/195/240/400/600 | SMA, RP-SMA, N, BNC, TNC, U.FL/MHF |
| **75 Ω** | Television, satellite, cable internet (DOCSIS), MoCA, analog and SDI video | RG-6, RG-59, RG-11 | F, 75 Ω BNC |

A 75 Ω TV cable on a 50 Ω radio causes a mismatch (about 1.5:1 VSWR, around 0.2 dB extra loss). That is tolerable for receive-only experiments but poor practice for transmit. Many 50 Ω and 75 Ω BNC and N connectors look nearly identical but have different center-pin sizes; forcing a 50 Ω N male into a 75 Ω N female can damage it.

<a id="cable-types--loss"></a>
## 🔌 Cable Types & Loss

Loss in dB per 100 ft (divide by 10 for 10 ft). Values are typical figures from the manufacturers' data sheets at 25 °C. Different makers' "RG-58" or "RG-174" vary, so always use your actual cable's data sheet.

| Cable | Outer Diameter | 900 MHz | 2.4–2.5 GHz | 5.8 GHz | Typical Use |
|---|---|---|---|---|---|
| **LMR-400** | 0.405 in (10.3 mm) | 3.9 | 6.8 | 10.8 | Outdoor antenna runs, towers, gateways |
| LMR-240 | 0.240 in (6.1 mm) | 7.6 | 12.9 | 20.4 | Medium runs, mobile and indoor jumpers |
| LMR-200 | 0.195 in (5.0 mm) | 9.9 | 16.9 | 26.4 | Jumpers |
| LMR-195 | 0.195 in (5.0 mm) | 11.1 | 19.0 | 29.9 | Flexible jumpers |
| LMR-100A | 0.110 in (2.8 mm) | 22.8 | 39.8 | 64.1 | Short pigtails, inside enclosures |
| RG-58 (one vendor) | ≈ 0.195 in | ≈ 14 | ≈ 24 | — | Bench, CB/VHF, short HF/VHF runs |
| RG-174 (Belden 7805) | ≈ 0.110 in | 22.0 | 37.8 | 60.9 | Thin jumpers, GPS leads |
| RG-316 | ≈ 0.098 in | ≈ 26 (1 GHz) | ≈ 45 (2.4 GHz) | — | PTFE high-temperature pigtails |
| RG-213 | 0.405 in | ≈ 7 (1 GHz) | ≈ 12 (2.4 GHz) | — | HF/VHF base stations (heavy, stiff) |

Sources: Times Microwave data sheets for [LMR-400](https://www.fairviewmicrowave.com/images/productPDF/LMR-400.pdf), [LMR-240](https://cdn.shopify.com/s/files/1/1182/1008/files/LMR-240.pdf), LMR-195/200/100A (Times catalog pages via [Pasternack](https://www.pasternack.com/images/productpdf/PE3W08161_KitBOM.pdf)); [Belden 7805 RG-174](https://assets.rs-online.com/v1698680196/Datasheets/ca3fa624495dfa2940b630a7f21bd3eb.pdf); [Raveon coax attenuation table](https://www.raveon.com/data_radio_info/?p=1036) (RG-316, RG-213).

**What this means on a real job:** a 2.4 GHz access point with a 20 ft run of LMR-400 loses about 1.4 dB. The same 20 ft of RG-174 loses about 7.6 dB, which is more than 80% of the power gone before the antenna. At 5.8 GHz, even good cable eats signal quickly: mount the radio near the antenna and run Ethernet (with PoE) to it instead of running coax.

<a id="rf-connectors"></a>
## 📡 RF Connectors

![Side-profile drawings of common RF connectors with their typical uses: N-type threaded for outdoor and infrastructure, SMA with an inner pin on the male plug, RP-SMA with the pin moved to the female jack, TNC threaded BNC, BNC bayonet, F-type for 75-ohm TV, UHF PL-259 for HF radio, MCX and MMCX snap-on, and the tiny U.FL/MHF1 and smaller MHF4 board connectors.](../assets/diagrams/cabling-rf-connector-gallery.svg)

| Connector | Coupling | Impedance | Typical Upper Frequency* | Where You See It |
|---|---|---|---|---|
| **N** | Threaded, large | 50 Ω (75 Ω version exists) | ≈ 11 GHz | Outdoor antennas, point-to-point radios, cellular, test gear |
| **SMA** | Threaded, small | 50 Ω | ≈ 12–18 GHz | SDRs, Wi-Fi/LoRa/GPS modules, test equipment, NanoVNA |
| **RP-SMA** | Threaded, small | 50 Ω | Same as SMA | Consumer Wi-Fi routers, USB Wi-Fi adapters (common on pentest adapters) |
| TNC / RP-TNC | Threaded BNC | 50 Ω | ≈ 11 GHz | Older APs, GPS, avionics |
| **BNC** | Bayonet | 50 Ω or 75 Ω | ≈ 4 GHz | Test equipment, scanners, analog CCTV, SDI video (75 Ω) |
| **F** | Threaded | 75 Ω | ≈ 1–3 GHz | TV antennas, satellite, cable modems, MoCA |
| UHF (PL-259 / SO-239) | Threaded | Not constant impedance | Practical to ≈ 300 MHz | HF and VHF amateur and CB radio |
| MCX / MMCX | Snap-on | 50 Ω | ≈ 6 GHz | GPS modules, some SDR dongles, embedded radios |
| **U.FL / I-PEX MHF I** | Snap-on, micro | 50 Ω | DC–6 GHz (standard U.FL) | Laptop Wi-Fi cards, ESP32 modules, LTE modems, IoT boards |
| I-PEX MHF 4 / Hirose W.FL | Snap-on, smaller | 50 Ω | ≈ 6 GHz | M.2 Wi-Fi cards, phones, compact modules. **Not** U.FL compatible |
| QMA / SMB | Quick-lock / snap | 50 Ω | ≈ 6–18 GHz | Base stations, telecom, GPS |
| 4.3-10, 7/16 DIN | Threaded, large | 50 Ω | ≈ 6–7.5 GHz | Cellular infrastructure (low passive intermodulation) |

\*Typical series ratings; individual parts vary. Check the specific connector's data sheet. Hirose rates standard U.FL at 50 Ω, DC to 6 GHz, with a mating durability of **30 cycles** ([Hirose U.FL](https://www.hirose.com/en/product/series/U.FL)). Treat U.FL as a "connect once" connector and use the removal tool.

### SMA vs RP-SMA Without Guessing

- **Male/female** describes the **center contact**: male has a pin, female has a socket.
- **Plug/jack** describes the **threads**: the plug has internal threads (nut), the jack has external threads.
- Standard SMA plug = threads inside **and** a pin. **RP**-SMA plug = threads inside but a **socket**; the pin moves to the jack.
- Mating SMA to RP-SMA threads together but leaves **no center connection** (pin meets pin, or socket meets socket). Signal drops dramatically. Look inside before you tighten.
- RP connectors became common on consumer Wi-Fi gear because certification rules discouraged users from attaching arbitrary antennas; the "reverse polarity" refers to the contact arrangement, not the electrical signal.

### U.FL, MHF, Flex And ZIF Are Different Things

| Term | What It Is |
|---|---|
| U.FL (Hirose) / MHF I (I-PEX) | Tiny 50 Ω coaxial snap connectors for RF |
| MHF 4 / W.FL | Even smaller RF snap connectors, different size: not interchangeable with U.FL |
| "Flex" cable | Usually an FFC/FPC flat ribbon for data (camera, display, keyboard). Not RF coax |
| ZIF socket | Zero-insertion-force latch that holds an FFC/FPC ribbon. Match pitch, pin count and contact side |
| IPEX pigtail | A short micro-coax (often 1.13 or 1.37 mm) with U.FL/MHF on one end and SMA/RP-SMA on the other |

### Pigtails, Jumpers & Adapters

- Every connection costs roughly 0.1–0.5 dB and adds a possible failure point. Avoid adapter chains (SMA → N → RP-SMA …).
- Tiny pigtails (1.13 mm micro-coax) are lossy per metre; keep them short and transition to thicker cable at a bulkhead.
- **Torque SMA connectors** to the manufacturer's spec (finger-tight plus a small turn with a torque wrench). Over-tightening deforms the center pin.

<a id="matching-vswr-return-loss--mismatch-loss"></a>
## 📡 Matching: VSWR, Return Loss & Mismatch Loss

| VSWR | Reflection Coefficient | Return Loss | Power Reflected | Mismatch Loss |
|---|---|---|---|---|
| 1.1 : 1 | 0.05 | 26.4 dB | 0.2% | 0.01 dB |
| 1.2 : 1 | 0.09 | 20.8 dB | 0.8% | 0.04 dB |
| 1.5 : 1 | 0.20 | 14.0 dB | 4.0% | 0.18 dB |
| 2.0 : 1 | 0.33 | 9.5 dB | 11.1% | 0.51 dB |
| 3.0 : 1 | 0.50 | 6.0 dB | 25.0% | 1.25 dB |
| 5.0 : 1 | 0.67 | 3.5 dB | 44.4% | 2.55 dB |

Computed from Γ = (VSWR − 1)/(VSWR + 1), return loss = −20·log₁₀(Γ), mismatch loss = −10·log₁₀(1 − Γ²). Below about 2:1, feedline loss usually matters more than mismatch. A long lossy cable can make a bad antenna *look* well matched at the radio, because the reflection is attenuated twice on its way back. Measure at the antenna end when you can; the [NanoVNA antenna testing guide](../SDR/nanovna/04-antenna-testing.md) shows how.

<a id="common-radio-systems--their-cabling"></a>
## 📡 Common Radio Systems & Their Cabling

| System | Typical Cabling | Watch Out For |
|---|---|---|
| Wi-Fi AP with external antennas | Short LMR-195/240 or factory jumpers, RP-SMA or N | 5/6 GHz loss; better to mount the AP at the antenna and run PoE |
| LoRa / Meshtastic node, gateway | SMA or N, LMR-240/400 to a mast antenna | Frequency-correct antenna (868 vs 915 MHz); weatherproofing |
| SDR receiver | SMA (most), sometimes MCX/F | Front-end overload from strong nearby signals; use filters, not more gain |
| GPS / GNSS | SMA, TNC or MCX to an active antenna | The receiver usually supplies 3–5 V DC on the center conductor to power the antenna's LNA; do not connect that port to equipment that cannot tolerate DC |
| Cellular booster | N or F connectors per the kit | Regulated equipment; use carrier-approved kits only (see [Power & Amplification](./power-signal-loss-and-amplification.md#when-a-booster-helps--when-it-hurts)) |
| Satellite / TV / MoCA | RG-6 with F connectors, grounding block | Splitters lose about 3.5 dB per two-way split; DC passes through to LNBs |
| Amateur HF/VHF | PL-259/SO-239 or N, RG-213/LMR-400 | Power ratings, SWR, lightning protection |
| Wireless assessment kit | RP-SMA/SMA jumpers, panel and Yagi antennas | Adapter sprawl; label every pigtail with its connector gender |

<a id="outdoor-runs-weatherproofing-grounding--lightning"></a>
## 🔋 Outdoor Runs: Weatherproofing, Grounding & Lightning

1. **Drip loop** below each outdoor connector so water runs off before reaching it.
2. **Seal connectors** with self-amalgamating (rubber) tape covered by UV-rated electrical tape, or with manufacturer boots.
3. **Ground and bond** the coax shield and mast at the building entry using a listed grounding block or surge protector bonded to the building grounding electrode system. In the U.S., antenna systems follow NEC Article 810 and coaxial TV/CATV follows Article 820; follow your local code.
4. **Use outdoor-rated cable** (UV-resistant jacket, often "-DB" direct-burial/water-blocked versions of LMR).
5. **Avoid power lines.** Install masts where a falling antenna cannot reach overhead lines.

<a id="troubleshooting-checklist"></a>
## ☑️ Troubleshooting Checklist

| Symptom | Check |
|---|---|
| Much weaker than expected | Connector type mismatch (SMA vs RP-SMA), wrong-band antenna, crushed or wet cable, too many adapters |
| Good on the bench, bad on the mast | Water ingress, loose connector, cable longer than planned, nearby metal detuning the antenna |
| Receiver noisy everywhere | Front-end overload from a nearby transmitter; add a band-pass filter, reduce gain |
| VSWR alarm on a transmitter | Damaged connector, water, wrong antenna; stop transmitting until fixed |
| GPS fix drops | Active antenna not powered (DC blocked), cable too lossy, sky view |

<a id="see-also"></a>
## 📎 See Also

- [NanoVNA: cables, filters and other uses](../SDR/nanovna/06-cables-filters-other-uses.md) and [antenna types](../SDR/nanovna/10-antenna-types-and-special-cases.md)
- [RF fundamentals](../SDR/nanovna/02-rf-fundamentals.md)
- [Cable Selection & Signal Integrity: radio section](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md#5-radio-antennas-coax-and-flat-flex-assemblies)
- [Wardriving](../Wardriving/README.md) and [SDR](../SDR/sdr.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
