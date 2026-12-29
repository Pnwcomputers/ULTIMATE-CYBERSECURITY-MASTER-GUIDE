# 🖥️ Video, Audio & Peripheral Cabling: HDMI, DisplayPort, Audio, USB & Serial

_Last reviewed: 2026-12-06_

[Cabling Hub](./README.md) · [Copper Network Cabling](./copper-network-cabling.md) · [Power, Signal Loss & Amplification](./power-signal-loss-and-amplification.md) · [Installation Environments](./installation-environments.md)

## 🎯 Purpose

Display, audio and peripheral links fail differently from network links: there is usually no retransmission, so a marginal cable shows up as sparkles, blank screens, hum, crackle or a device that disconnects. The rule is the same as everywhere else in this section: **match the cable to the exact signal mode, and respect the length that mode allows.**

![Drawings of common audio-video connectors with their signal type: HDMI and DisplayPort for digital video, USB-C carrying DisplayPort Alt Mode, BNC for SDI video, RJ45 for HDBaseT and AV-over-IP, XLR and quarter-inch TRS for balanced audio, RCA and TS for unbalanced audio, Speakon for loudspeakers, and TOSLINK for optical digital audio.](../assets/diagrams/cabling-av-connectors.svg)

*An identical plug can carry different signals: an RJ45 can be Ethernet or HDBaseT, and a ¼-inch TRS jack can be balanced mono or unbalanced stereo.*

<a id="digital-video"></a>
## 🔌 Digital Video

### HDMI Cable Certification Tiers

| Cable Name (Certified) | Bandwidth | Typical Capability | Notes |
|---|---|---|---|
| Standard HDMI | ≈ 5 Gb/s | 720p / 1080i | Legacy |
| High Speed HDMI | 10.2 Gb/s | 1080p, 4K at 30 Hz | Optional "with Ethernet" variant |
| **Premium High Speed HDMI** | 18 Gb/s | 4K at 60 Hz, HDR | Certified with an authentication label |
| **Ultra High Speed HDMI** | 48 Gb/s | 4K at 120 Hz, 8K at 60 Hz, all HDMI 2.1 features | Mandatory certification and label |
| Ultra96 HDMI | 96 Gb/s | HDMI 2.2 modes | Newest certified tier |

Sources: [HDMI Licensing: cable types](https://www.hdmi.org/resource/cables) · [HDMI: Ultra HDMI cables](https://www.hdmi.org/spec2sub/ultrahdmicables).

- **Buy the certified tier for the mode** you need and check the label for that specific length; certification is per model and per length.
- **No single "maximum HDMI length."** Passive cables that pass the high tiers are usually a few metres. Longer runs use active copper, **active optical HDMI** (often directional: marked "Source" and "Display"), or an extender.
- **HDCP** copy protection, EDID (display capability) and CEC (control) also cross the cable; extenders and switches must pass them or the picture fails while the "signal" is fine.

### DisplayPort

| Link Rate (Mode) | Raw Bandwidth | Certified Cable Marking |
|---|---|---|
| HBR2 (DP 1.2) | 21.6 Gb/s | DP8K / standard certified |
| HBR3 (DP 1.3/1.4) | 32.4 Gb/s | DP8K |
| UHBR10 (DP 2.x) | 40 Gb/s | **DP40** |
| UHBR13.5 (DP 2.x) | 54 Gb/s | DP54 / DP80 |
| UHBR20 (DP 2.x) | 80 Gb/s | **DP80**; DP80LL "low loss" active cables up to about 3 m |

Sources: [VESA DisplayPort](https://displayport.org/) · [VESA DP80LL announcement](https://vesa.org/?p=44015) · [Tom's Hardware on UHBR cable lengths](https://www.tomshardware.com/monitors/displayport-21-has-a-serious-issue-with-uhbr-certified-cables-perhaps-thats-why-nvidia-opted-to-stick-with-dp14-on-the-rtx-40-series).

Full-speed UHBR20 passive cables are short (often 1–2 m). For a desk that is fine; for anything farther, use an active cable or reduce the mode.

### USB-C Video

USB-C is a connector, not a protocol. Video over USB-C is usually **DisplayPort Alt Mode** (or Thunderbolt/USB4 tunneling). It needs a host port that supports it, a **full-featured** USB-C cable (a USB 2.0-only charging cable has no high-speed lanes), and a display or dock that supports it. Check all three.

### HDBaseT, SDI & AV-Over-IP

| Technology | Media | Reach | Use |
|---|---|---|---|
| **HDBaseT** | Matched transmitter + receiver over Cat 6/6A (RJ45) | Up to 100 m for full-feature extenders; some lower-cost classes 35–70 m | Projectors, conference rooms, digital signage. Carries video, audio, control, 100 Mb Ethernet and power ("5Play") depending on the product ([HDBaseT Alliance](https://hdbaset.org/about-technology/)) |
| **SDI** (3G/6G/12G) | 75 Ω coax with 75 Ω BNC | Depends on rate and cable; check the maker's chart | Broadcast and professional video ([Belden SDI distance chart](https://www.belden.com/knowledge-hub/resources/video-distance-chart)) |
| **AV-over-IP** (Dante, AES67, NDI, SDVoE) | Standard switched Ethernet | Normal Ethernet limits per hop | Audio and video as network traffic: needs IGMP snooping, QoS and often a dedicated VLAN |
| VGA / DVI (legacy) | Analog VGA, digital DVI-D | Short; quality-limited | Old projectors; use active converters between analog and digital |

> [!WARNING]
> An HDBaseT RJ45 port is **not** an Ethernet switch port. Plugging HDBaseT into a switch (or a switch into HDBaseT) will not work and some HDBaseT ports carry power. Label HDBaseT jacks clearly in wall plates.

<a id="analog-audio"></a>
## 🔌 Analog Audio

| Connector / Cable | Balanced? | Typical Signal | Notes |
|---|---|---|---|
| **XLR 3-pin** | Yes | Microphone, pro line level (+4 dBu), AES3 digital (110 Ω cable) | Pin 1 shield, pin 2 hot (+), pin 3 cold (−). Mic inputs may carry +48 V phantom power |
| **¼-inch (6.35 mm) TRS** | Yes, when wired balanced | Balanced line, or unbalanced stereo headphones, or insert send/return | Same plug, three different uses: check the gear |
| ¼-inch TS | No | Instrument, unbalanced line | Short runs only |
| 3.5 mm TRS/TRRS | Usually no | Consumer headphones, headsets (TRRS adds a mic) | Phones and laptops |
| **RCA** | No | Consumer line level (−10 dBV), S/PDIF coax (75 Ω) | Short runs; hum-prone over distance |
| **Speakon** | — | Amplifier to loudspeaker | Locks; designed for speaker currents |
| Binding posts / bare wire | — | Amplifier to loudspeaker | Observe polarity |

**Why balanced wins on long runs:** the signal travels as two equal, opposite copies on a twisted pair. Interference picked up along the way is the same on both and cancels at a balanced input. Unbalanced cables have no such protection, so keep them short.

**Hum and buzz:** usually a ground loop between two powered devices. Fix with balanced connections, an isolation transformer, or a properly designed ground. **Never lift a safety ground** on a mains-powered device.

### Speaker Wire Gauge

A common guideline is to keep the round-trip wire resistance under about 5% of the speaker's impedance. Using copper resistance per AWG ([HyperPhysics wire gauge table](https://hyperphysics.gsu.edu/hbase/Tables/wirega.html)):

| AWG | Ω per km (one conductor) | Max One-Way Length, 8 Ω Speaker | Max One-Way Length, 4 Ω Speaker |
|---|---|---|---|
| 18 | 20.9 | ≈ 10 m (31 ft) | ≈ 5 m (16 ft) |
| 16 | 13.2 | ≈ 15 m (50 ft) | ≈ 8 m (25 ft) |
| 14 | 8.28 | ≈ 24 m (79 ft) | ≈ 12 m (40 ft) |
| 12 | 5.21 | ≈ 38 m (126 ft) | ≈ 19 m (63 ft) |
| 10 | 3.28 | ≈ 61 m (200 ft) | ≈ 30 m (100 ft) |

Formula: length = (0.05 × impedance) ÷ (2 × Ω per metre). Commercial background-music systems use **70 V or 100 V distributed lines** with transformers at each speaker, which lets thin cable run long distances; they require matching amplifiers and transformer taps.

### Digital Audio

| Format | Cable | Connector |
|---|---|---|
| AES3 (AES/EBU) | 110 Ω balanced twisted pair | XLR |
| S/PDIF coaxial | 75 Ω coax | RCA (or BNC) |
| TOSLINK | Plastic optical fiber | TOSLINK / mini-TOSLINK |
| HDMI ARC / eARC | HDMI | HDMI (TV to soundbar/receiver) |

An adapter that changes the plug does not convert the signal: AES3 (110 Ω balanced) and S/PDIF (75 Ω unbalanced) need a proper interface between them.

<a id="usb--thunderbolt-lengths"></a>
## 🔌 USB & Thunderbolt Lengths

| Generation | Data Rate | Passive Cable Guidance |
|---|---|---|
| USB 2.0 | 480 Mb/s | 5 m (specification maximum) |
| USB 3.2 Gen 1 (USB 3.0) | 5 Gb/s | About 2–3 m practical; USB-C to C cables at this rate are specified up to 2 m |
| USB 3.2 Gen 2 / Gen 2×2 | 10 / 20 Gb/s | About 1 m |
| USB4 / Thunderbolt | 40–80 Gb/s | About 0.8 m passive at full speed; longer cables are active |

Sources: [Infineon: USB Type-C cable length guidance](https://community.infineon.com/t5/Knowledge-Base-Articles/Maximum-Length-of-Cables-for-USB-Type-C-Applications-KBA204034/ta-p/250571) · [Cambrionix: maximum USB cable length](https://knowledge.cambrionix.com/Content/Articles/USB/Maximum-Length-of-a-USB-Cable.htm).

Beyond these: active repeater cables, a powered hub at the far end, or USB-over-Cat/fiber extenders. For forensics and untrusted ports, see [USB data blockers and write blockers](../HardwareHacking/CircuitDesign/README.md#omg-cables-usb-data-blockers--forensic-write-blockers).

<a id="serial-console--control-cabling"></a>
## 🛡️ Serial, Console & Control Cabling

| Interface | Signal | Typical Reach | Where You Meet It |
|---|---|---|---|
| **RS-232** | Single-ended, roughly ±3 to ±15 V | About 15 m (50 ft) rule of thumb; really limited by cable capacitance and baud rate | Switch/firewall/UPS consoles, older lab gear |
| **RS-485** | Differential pair, multi-drop | Up to about 1,200 m (4,000 ft) at low data rates (≈100 kb/s); much shorter at Mb/s rates | Building automation, access control, industrial (Modbus RTU), DMX lighting |
| RS-422 | Differential, point-to-multipoint | Similar to RS-485 | Industrial, older video control |
| TTL UART | 3.3 V or 5 V logic | Centimetres to a few metres | Debug headers on routers and IoT boards ([Hardware Hacking](../HardwareHacking/README.md)) |
| CAN bus | Differential, 120 Ω terminated at each end | Tens to hundreds of metres depending on bit rate | Vehicles, industrial controls |

Sources: [Campbell Scientific: RS-232 and RS-485 distances](https://s.campbellsci.com/documents/us/technical-papers/rs232-rs485-max-dist.pdf) · [TI: RS-485 design guide](https://www.ti.com/lit/pdf/slla272).

**Console cables:** many switches and firewalls use an **RJ45 console port** wired as RS-232. You need an RJ45-to-DB9 **rollover** cable plus a USB-serial adapter, or a USB-to-RJ45 console cable. Newer gear often has a USB-C or micro-USB console port. Typical settings: 9600 baud, 8 data bits, no parity, 1 stop bit, no flow control (check the device manual).

> [!CAUTION]
> **Never connect RS-232 to a TTL UART pin.** RS-232 voltages (up to ±15 V) can destroy 3.3 V logic. Identify the interface and use the right adapter (a 3.3 V USB-UART for debug headers).

<a id="residential-commercial--server-room-notes"></a>
## ☁️ Residential, Commercial & Server-Room Notes

| Setting | Practice |
|---|---|
| **Residential** | Run conduit (or leave pull strings) behind wall-mounted TVs; active optical HDMI for long in-wall runs; label which wall plate is HDMI vs network; keep speaker wire away from mains |
| **Commercial** | HDBaseT or AV-over-IP for rooms over a few metres; balanced audio throughout; document HDCP topology; separate AV VLANs; 70/100 V speaker systems for paging and background music |
| **Server room** | IP-based KVM or out-of-band management (iDRAC/iLO/IPMI) instead of long video runs; serial console servers for network gear; label every console cable |

<a id="see-also"></a>
## 📎 See Also

- [Cable Selection & Signal Integrity: video, audio and peripheral data](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md#4-video-audio-and-peripheral-data)
- [Circuit design: USB, USB-C, Thunderbolt and Lightning](../HardwareHacking/CircuitDesign/README.md#usb-usb-c-thunderbolt--lightning)
- [Power, Signal Loss & Amplification: video and audio boosters](./power-signal-loss-and-amplification.md#repeaters-extenders--converters)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
