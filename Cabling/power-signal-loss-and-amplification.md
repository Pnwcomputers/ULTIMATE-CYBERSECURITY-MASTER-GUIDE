# 🔋 Power, Signal Loss & Amplification: Run Lengths, Budgets, Boosters & Extenders

_Last reviewed: 2026-12-06_

[Cabling Hub](./README.md) · [Copper](./copper-network-cabling.md) · [Fiber](./fiber-optics-and-transceivers.md) · [RF & Coax](./rf-antenna-and-coax.md) · [Video & Audio](./video-audio-and-peripheral-cabling.md)

## 🎯 Purpose

Every cable wastes something: voltage in a power run, watts in a PoE link, decibels in a coax feedline or a fiber. This page shows how to calculate that loss *before* installing, and when an amplifier, repeater or extender actually helps.

<a id="voltage-drop-in-dc-power-runs"></a>
## 🔋 Voltage Drop In DC Power Runs

![Line chart of voltage drop on a 12-volt, 1-ampere DC run against one-way length from 0 to 50 meters for 22, 18, 16, 14 and 12 AWG copper, with a shaded band marking the common 3 to 5 percent design limit; 22 AWG crosses 5 percent before 6 meters while 12 AWG stays under 5 percent past 50 meters.](../assets/diagrams/cabling-voltage-drop.svg)

Current flows out on one conductor and back on the other, so the resistance that matters is the **round trip**:

```text
Voltage drop (V) = Current (A) × 2 × One-way length (m) × Resistance (Ω/m)
Power lost (W)   = Current (A)² × 2 × One-way length (m) × Resistance (Ω/m)
```

Copper resistance at 20 °C ([HyperPhysics wire gauge table](https://hyperphysics.gsu.edu/hbase/Tables/wirega.html)): 24 AWG 84.2 Ω/km · 22 AWG 52.9 · 18 AWG 20.9 · 16 AWG 13.2 · 14 AWG 8.28 · 12 AWG 5.21 · 10 AWG 3.28. Resistance rises with temperature, and stranded wire is slightly higher than solid.

**Drop on a 12 V supply** (percent of 12 V in brackets):

| One-Way Length | Current | 22 AWG | 18 AWG | 16 AWG | 14 AWG | 12 AWG |
|---|---|---|---|---|---|---|
| 10 m (33 ft) | 1 A | 1.06 V (9%) | 0.42 V (3%) | 0.26 V (2%) | 0.17 V (1%) | 0.10 V (1%) |
| 25 m (82 ft) | 1 A | 2.65 V (22%) | 1.04 V (9%) | 0.66 V (6%) | 0.41 V (3%) | 0.26 V (2%) |
| 50 m (164 ft) | 1 A | 5.29 V (44%) | 2.09 V (17%) | 1.32 V (11%) | 0.83 V (7%) | 0.52 V (4%) |
| 25 m (82 ft) | 2 A | 5.29 V (44%) | 2.09 V (17%) | 1.32 V (11%) | 0.83 V (7%) | 0.52 V (4%) |
| 50 m (164 ft) | 2 A | 10.58 V (88%) | 4.18 V (35%) | 2.64 V (22%) | 1.66 V (14%) | 1.04 V (9%) |

**Reading the table:** a 12 V, 1 A camera 25 m away on thin 22 AWG alarm wire arrives at about 9.4 V, likely below its minimum, and worse at night when IR LEDs draw more. Fixes, in order of preference: thicker wire, a higher supply voltage with a regulator at the device, power closer to the device, or PoE (which uses ~50 V precisely to keep current and losses low).

Common design targets keep drop under about 3–5%, but the device's minimum input voltage is the real limit. Measure voltage **at the device, under its peak load**.

<a id="poe-budget-math"></a>
## 📊 PoE Budget Math

PoE is the same physics at higher voltage. The IEEE numbers come straight from it:

| Type | PSE Output | Minimum PSE Voltage | Current | Worst-Case Loop Resistance | Cable Loss (I²R) | Left For The Device |
|---|---|---|---|---|---|---|
| Type 1 (802.3af) | 15.4 W | 44 V | 0.35 A | 20 Ω | 2.45 W | **12.95 W** |
| Type 2 (802.3at) | 30 W | 50 V | 0.6 A | 12.5 Ω | 4.5 W | **25.5 W** |

Sources: [TI TPS23731 data sheet PoE table](https://www.ti.com/document-viewer/lit/html/SLVSER7/GUID-BCD10938-C807-42CB-A573-E01336120831) · [Ethernet Alliance 802.3bt overview](https://ethernetalliance.org/wp-content/uploads/2019/12/WP_EA_Overview8023bt_V2p1_FINAL.pdf).

That is why the standard guarantees less at the device than the switch sources: it assumes the worst legal 100 m channel. Shorter runs and thicker conductors leave more, and Type 3/4 (802.3bt) spread current over all four pairs to keep losses down. Practical checks:

1. **Switch total budget** ≥ sum of worst-case device draw, plus headroom.
2. **Per-port class** supported by both ends.
3. **Bundle heating** for many high-power ports in one bundle (prefer Cat 6A, follow the cable maker's bundle guidance).
4. **PoE extenders** take power from the incoming PoE, keep some for themselves and pass the rest; budget the device at the far end from what the extender can actually output.

<a id="decibels-without-tears"></a>
## 📡 Decibels Without Tears

![Decibel ladder: 0 dB keeps 100 percent of power, 1 dB keeps 79 percent, 3 dB keeps half, 6 dB a quarter, 10 dB a tenth, 20 dB one percent and 30 dB one tenth of one percent; beside it, a dBm scale from +30 dBm (1 watt) through 0 dBm (1 milliwatt) down to −90 dBm, with typical Wi-Fi transmit power, good and usable receive signal, and the noise floor marked.](../assets/diagrams/cabling-db-scale.svg)

| Loss | Power Remaining | Loss | Power Remaining |
|---|---|---|---|
| 1 dB | 79% | 10 dB | 10% |
| 3 dB | 50% | 20 dB | 1% |
| 6 dB | 25% | 30 dB | 0.1% |

- **dB** is a ratio (gain or loss). Losses in series simply **add**: 2 dB of cable + 0.5 dB connector + 3.5 dB splitter = 6 dB.
- **dBm** is absolute power relative to 1 milliwatt: 0 dBm = 1 mW, +20 dBm = 100 mW, +30 dBm = 1 W, −70 dBm = 0.1 nW.
- **dBi** is antenna gain relative to a theoretical isotropic antenna. Antennas do not create power; they focus it.

### Worked RF Link Budget (2.4 GHz Point-To-Point, 500 m)

| Item | Value |
|---|---|
| Transmitter output | +20 dBm |
| Transmit cable (20 ft LMR-400 at 2.4 GHz) | −1.4 dB |
| Transmit antenna gain | +8 dBi |
| Free-space path loss, 500 m at 2,440 MHz (`20·log₁₀(km) + 20·log₁₀(MHz) + 32.44`) | −94.2 dB |
| Receive antenna gain | +8 dBi |
| Receive cable (20 ft LMR-400) | −1.4 dB |
| **Received signal** | **≈ −61 dBm** |

If the receiver needs −82 dBm for the desired data rate, the link has about 21 dB of margin before obstacles, rain, foliage and Fresnel-zone clearance take their share. Swap the LMR-400 for 20 ft of RG-174 on each end (≈ 7.6 dB each) and the margin falls to about 8 dB. Cable choice alone moved the link from "solid" to "marginal".

<a id="where-signals-go-causes-of-loss"></a>
## 📡 Where Signals Go: Causes Of Loss

| Cause | Affects | What You See | Prevention |
|---|---|---|---|
| **Attenuation** (resistance, dielectric loss, skin effect) | All cables; rises with frequency | Weak signal at distance | Right cable class, shorter run |
| **Impedance mismatch / reflections** | RF, video, high-speed data | High VSWR, ghosting, errors | Matched cable, connectors and termination |
| **Crosstalk** | Twisted pair | Errors at higher speeds, especially in bundles | Proper category, untwist < 13 mm at terminations, shielding where needed |
| **EMI / RFI** | Unbalanced audio, unshielded runs near motors or power | Hum, noise, CRC errors | Separation, balanced signaling, shielding with correct bonding |
| **Connector and splice loss** | Fiber, RF | Extra dB at each joint | Fewer joints, clean end faces, correct torque |
| **Dispersion / modal bandwidth** | Multimode fiber at high rates | Errors even with enough light | Right OM grade for the distance |
| **Contamination & damage** | Fiber, RF connectors | Sudden loss after maintenance | Inspect and clean, dust caps, strain relief |
| **Voltage drop** | DC and PoE | Device resets under load | Gauge, voltage, distance |

<a id="repeaters-extenders--converters"></a>
## 🔌 Repeaters, Extenders & Converters

| Problem | Device | What It Does | Limits |
|---|---|---|---|
| Ethernet beyond 100 m | **Switch** (any managed or unmanaged switch) | Regenerates frames; each port starts a new 100 m channel | Needs power at the midpoint |
| Ethernet + PoE beyond 100 m | **PoE extender** | Powered by the incoming PoE, outputs a new segment | Each hop reduces available power |
| Ethernet over existing coax or phone wire | **MoCA** (coax) or **G.hn / VDSL** adapters | Reuses old wiring in homes and older buildings | Shared bandwidth; MoCA needs filters at the entry point |
| Long or noisy Ethernet runs | **Fiber media converters** | Copper → fiber → copper; electrical isolation between buildings | Power at both ends |
| HDMI too long | **Repeater/equalizer**, **active optical HDMI**, **HDBaseT**, **HDMI-over-IP** | Rebuilds or converts the signal | Must support the exact mode, HDCP, EDID |
| USB too long | **Active USB extension**, powered hub, USB-over-Cat/fiber | Re-drives the signal | Device and protocol support vary; check high-speed modes |
| RS-485 network too long | **RS-485 repeater** | Rebuilds the differential signal | Termination and biasing must be right |
| TV signal weak at many outlets | **Distribution (drop) amplifier** | Makes up splitter loss for multiple TVs | Amplifies noise too; place before the splitters |
| Weak antenna signal | **LNA** (low-noise amplifier) at the antenna | Adds gain before cable loss | Can overload on strong signals; receive-only |
| Weak cellular indoors | **Certified consumer signal booster** | Two-way amplifier between outside and inside antennas | Regulated; poor installs interfere with the network |

<a id="when-a-booster-helps--when-it-hurts"></a>
## 🔀 When A Booster Helps & When It Hurts

![Two receive chains compared: in the first, the antenna feeds 6.8 decibels of cable loss before a receiver with a 6-decibel noise figure, giving a system noise figure of about 12.8 decibels; in the second, a 20-decibel low-noise amplifier with a 1-decibel noise figure sits at the antenna before the same cable and receiver, giving a system noise figure of about 1.6 decibels.](../assets/diagrams/cabling-amplifier-placement.svg)

An amplifier makes signal **and noise** bigger. It can only help when the noise added *after* it would otherwise dominate. That leads to one rule: **amplify as close to the antenna as possible, before the loss.**

The Friis noise formula shows why. With 6.8 dB of feedline loss in front of a receiver whose noise figure is 6 dB, the system noise figure is about **12.8 dB**: the cable's loss adds directly to the noise figure. Put a 20 dB gain, 1 dB noise-figure LNA at the antenna, ahead of the same cable, and the system noise figure drops to about **1.6 dB**. That is an 11 dB sensitivity improvement without changing the radio.

| Situation | Amplifier Helps? |
|---|---|
| Long, lossy cable between antenna and receiver | **Yes**, mounted at the antenna |
| Amplifier at the receiver end of the long cable | Barely: the noise was already added |
| Strong local transmitters nearby (FM, cellular, paging) | **No**: more gain causes overload and intermodulation. Filter first, then consider gain |
| Signal is weak because the antenna is wrong, blocked or mis-aimed | **No**: fix the antenna |
| Digital link (Ethernet, HDMI) with errors | Amplifiers don't apply; use regeneration (switch, repeater, extender) |
| Transmit power "boost" on licensed or certified equipment | Usually not legal without authorization; can interfere with others |

**Cellular boosters (U.S.):** consumer signal boosters must be FCC-certified and registered with your wireless provider, and installers must follow the kit's antenna separation and gain rules (47 CFR § 20.21; [FCC signal booster FAQ](https://www.fcc.gov/wireless/bureau-divisions/mobility-division/signal-boosters/signal-boosters-faq)). Other countries have their own rules.

<a id="measuring-instead-of-guessing"></a>
## 📊 Measuring Instead Of Guessing

| Medium | Tool | What It Tells You |
|---|---|---|
| Twisted pair | Wiremap tester → qualification tester → certifier | Wiring faults → speed capability → standards compliance |
| Twisted pair (live) | Switch interface counters, PoE per-port readout, built-in cable diagnostics (TDR) | Errors, power draw, distance to a fault |
| Fiber | Light source + power meter, inspection scope, OTDR | End-to-end loss, dirty connectors, location of faults |
| Coax / antennas | VNA (e.g. NanoVNA), cable/antenna analyzer, spectrum analyzer | VSWR, return loss, cable loss, distance to fault, interference |
| DC / PoE power | Multimeter under load, PoE tester | Voltage at the device at peak draw |
| Audio | Signal generator + meter, phone app with a calibrated mic | Hum, level, polarity |

See the [NanoVNA calibration guide](../SDR/nanovna/03-calibration.md) and [cables, filters and other uses](../SDR/nanovna/06-cables-filters-other-uses.md) for hands-on RF measurement.

<a id="see-also"></a>
## 📎 See Also

- [Cable Selection & Signal Integrity: power drop and amplification](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md#6-power-drop-signal-loss-and-when-to-amplify)
- [RF, Antenna & Coaxial Cabling](./rf-antenna-and-coax.md)
- [Circuit Design](../HardwareHacking/CircuitDesign/README.md) for regulators and power electronics
- [Network Testers: Field Guides](../Networking/Network-Testers/README.md): measuring PoE voltage and cable length on site

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
