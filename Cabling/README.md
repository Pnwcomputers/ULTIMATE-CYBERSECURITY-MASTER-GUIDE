# 🔌 Cabling: Network, Fiber, RF, Video, Audio & Power

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Physical connectivity, cabling selection, testing and installation**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Section](https://img.shields.io/badge/Section-Cabling-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-06_

<a id="purpose"></a>
## 🎯 Purpose

Identify, choose, run and troubleshoot the cables behind every network, radio and AV system, from a home office to a server room.

Cabling is the physical layer of security. A mislabeled patch cord, an unshielded run beside a power feed, a wrong antenna connector or a passive extender past its limit produces "network problems" that no software fix will solve. This section explains cable types, connectors, lengths, losses and boosters with diagrams, and connects each to the practical decisions a technician makes on a job.

> [!NOTE]
> The [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) page is the one-page decision guide. The pages here are the deep reference behind it.

![Overview of cable families by job: twisted-pair copper for Ethernet and PoE up to 100 meters, fiber for longer or isolated links, coaxial cable for radio and television, video cables for displays, audio cables for sound, and power conductors whose voltage drop depends on gauge and length, each shown across residential, commercial and server-room settings.](../assets/diagrams/cabling-overview-map.svg)

*Every cable decision starts with four questions: what signal, how far, how much power, and what environment.*

## ⚙️ Function

Covers copper, fiber, RF, video, audio and power cabling in separate guides, with a quick table that matches each job to a cable, its practical length limit and the page to read.

## 🏆 Goal

Choose the right cable, connector and length for a job, install and label it properly, and recognize when a fault is in the physical layer.

## 📋 When To Use

- Picking a cable or connector for a network, antenna, display, audio or power run
- Troubleshooting link, signal or voltage-drop problems
- Planning a residential, commercial or server-room installation
- Needing only a one-page decision: use [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) instead

## 📑 Table Of Contents

- [Guides In This Section](#-guides-in-this-section)
- [Quick Reference: Which Cable For Which Job](#-quick-reference-which-cable-for-which-job)
- [The Physics Every Page Uses](#-the-physics-every-page-uses)
- [Why Cabling Matters For Security](#-why-cabling-matters-for-security)
- [See Also](#-see-also)

<a id="guides-in-this-section"></a>
## 📂 Guides In This Section

| Guide | Covers |
|---|---|
| [Copper Network Cabling](./copper-network-cabling.md) | Cat 5e through Cat 8, solid vs stranded, shielding codes, jacket ratings, T568A/T568B pinouts, PoE types and classes, testing |
| [Fiber Optics & Transceivers](./fiber-optics-and-transceivers.md) | OM1–OM5 and OS2, jacket colors, LC/SC/ST/MPO, UPC vs APC, SFP through OSFP, optic reach, DAC/AOC, loss budgets, cleaning |
| [RF, Antenna & Coaxial Cabling](./rf-antenna-and-coax.md) | 50 Ω vs 75 Ω coax, RG and LMR types with loss figures, SMA/RP-SMA, N, BNC, TNC, F, U.FL/MHF, pigtails, VSWR, grounding |
| [Video, Audio & Peripheral Cabling](./video-audio-and-peripheral-cabling.md) | HDMI and DisplayPort certification tiers, USB-C, HDBaseT, SDI, XLR/TRS/RCA/Speakon, digital audio, USB and serial lengths |
| [Power, Signal Loss & Amplification](./power-signal-loss-and-amplification.md) | Voltage drop by gauge, PoE budgets, decibels, link budgets, amplifiers, repeaters, extenders and when not to use them |
| [Installation Environments](./installation-environments.md) | Residential, commercial and server-room practices: pathways, ratings, separation, labeling, bonding, documentation |
| [Physical Network Infrastructure](../Documentation/Network-Architecture/physical-infrastructure.md) | Rack elevations, patch panels, fiber backbone, cable management, UPS and A/B power with acceptance evidence |

<a id="quick-reference-which-cable-for-which-job"></a>
## ⚡ Quick Reference: Which Cable For Which Job

| Job | First Choice | Practical Length Limit | Read |
|---|---|---|---|
| Desk, AP, camera or printer drop | Cat 6 or Cat 6A U/UTP, solid copper | 100 m channel (90 m permanent link + 10 m cords) | [Copper](./copper-network-cabling.md) |
| 10 Gb/s over copper | Cat 6A | 100 m channel | [Copper](./copper-network-cabling.md#categories-at-a-glance) |
| Switch-to-switch in a rack | DAC (twinax) or AOC | DAC: a few metres; AOC: tens of metres | [Fiber](./fiber-optics-and-transceivers.md#dac-aoc--media-converters) |
| Between floors or buildings | OS2 single-mode fiber (or OM4 within a building) | OS2 with 10GBASE-LR: 10 km | [Fiber](./fiber-optics-and-transceivers.md) |
| Wi-Fi, LoRa, SDR or GPS antenna | Shortest practical 50 Ω coax with the exact connector | Set by dB loss at your frequency, not by metres | [RF](./rf-antenna-and-coax.md) |
| TV antenna, satellite, cable modem, MoCA | RG-6 75 Ω with F connectors | Set by loss and splitter count | [RF](./rf-antenna-and-coax.md#50-ohm-vs-75-ohm-impedance) |
| Monitor or TV | Certified HDMI / DisplayPort cable for the mode | Often a few metres passive; extenders beyond | [Video](./video-audio-and-peripheral-cabling.md) |
| Projector across a room | HDBaseT extender over Cat 6A, or active optical HDMI | Up to 100 m for the extender's class | [Video](./video-audio-and-peripheral-cabling.md#hdbaset-sdi--av-over-ip) |
| Microphone or line audio through a building | Balanced XLR/TRS | Long runs are normal for balanced audio | [Audio](./video-audio-and-peripheral-cabling.md#analog-audio) |
| Low-voltage DC to a remote device | Gauge chosen from voltage-drop math | Set by acceptable voltage drop | [Power](./power-signal-loss-and-amplification.md#voltage-drop-in-dc-power-runs) |
| Serial console to switch or firewall | RJ45 rollover / USB console cable | RS-232: ~15 m rule of thumb | [Peripheral](./video-audio-and-peripheral-cabling.md#serial-console--control-cabling) |

<a id="the-physics-every-page-uses"></a>
## 📐 The Physics Every Page Uses

| Effect | What It Means In Practice |
|---|---|
| **Attenuation** | Signal gets weaker with distance; it rises with frequency. That is why the same cable reaches farther at 1 Gb/s than 10 Gb/s, and farther at 900 MHz than 5.8 GHz |
| **Impedance match** | Cable, connectors and equipment must share the same characteristic impedance (100 Ω twisted pair, 50 Ω RF, 75 Ω video/TV). Mismatches reflect energy back |
| **Crosstalk & interference** | Twisting, shielding and separation from power keep neighbouring signals out |
| **Resistance** | Every conductor wastes some power as heat; thin and long means more loss (PoE, DC runs, speakers) |
| **Decibels** | Losses add in dB. 3 dB is half the power, 10 dB is a tenth |

<a id="why-cabling-matters-for-security"></a>
## 💡 Why Cabling Matters For Security

- **Physical access is network access.** An open wall jack, an unlabeled port in a lobby or a fiber patch panel in an unlocked closet is an entry point. See [Network taps and packet visibility](../Documentation/network-taps-and-packet-visibility.md) and the [LAN tap project](../HardwareHacking/README.md).
- **Unknown cables can be hostile.** Cables with implants look identical to normal ones; use approved cables and data blockers on untrusted ports ([USB blockers and write blockers](../HardwareHacking/CircuitDesign/README.md#omg-cables-usb-data-blockers--forensic-write-blockers)).
- **Documentation is evidence.** A labeled, tested cable plant shortens incident response, because you can trace a MAC address to a wall plate in minutes.
- **RF cabling defines what you can hear.** Feedline loss and connector mistakes are the most common reason a wireless survey, SDR capture or [wardriving](../Wardriving/README.md) run misses signals.

<a id="see-also"></a>
## 📎 See Also

- [Circuit design wiring and connectors](../HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables)
- [NanoVNA: cables, filters and other uses](../SDR/nanovna/06-cables-filters-other-uses.md)
- [Network Testers: Field Guides](../Networking/Network-Testers/README.md) for wiremap, length, tone and PoE testing
- [Homelab](../Homelab/README.md) for rack and network builds
- [Glossary](../GLOSSARY.md)
- **Nearby pages:** [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) · [NanoVNA Bench Guide](../SDR/nanovna/README.md)

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
