# 🛠️ CAD & 3D Printing For Security Hardware

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Designing printable cases, adapters, mounts, replacement parts and new gear for field and lab hardware**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![CAD](https://img.shields.io/badge/CAD-OpenSCAD-yellow?style=for-the-badge)
![Printing](https://img.shields.io/badge/Fabrication-FDM_3D_Printing-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Examples-Software_Verified-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-14_

## 🎯 Purpose

Security work runs on small, awkward hardware: handheld RF tools, SDRs, dev boards, GPS modules, antennas and battery packs that never come with the mount, cradle or adapter you need. This section collects the CAD workflows used to design those parts in-house, with an emphasis on **mocking up the real hardware first** so designs fit on the first print.

## ⚙️ Function

Explains what a parametric CAD workflow makes possible, links the OpenSCAD guides and worked examples, and maps common jobs (sleeves, brackets, PCB carriers, replacement parts, moving fixtures) to the page that covers them.

## 🏆 Goal

Design a printable part from measured hardware, check it for clashes in software, and prove the fit with a small test print before committing to the full part.

## 📋 When To Use

- Making a case, mount, adapter or replacement part for field or lab hardware
- Checking whether a module, connector or cable will fit before printing
- Building a jig, clamp or other moving fixture
- Working on the circuit rather than the enclosure: use [Circuit Design](../HardwareHacking/CircuitDesign/README.md) instead

## 📑 Table Of Contents

- [Why CAD Skills And A Capable 3D Printer Belong Together](#-why-cad-skills-and-a-capable-3d-printer-belong-together)
- [Start Here](#-start-here)
- [Typical Projects](#-typical-projects)
- [See Also](#-see-also)

## 💡 Why CAD Skills And A Capable 3D Printer Belong Together

A 3D printer on its own mostly prints other people's files. Pair it with the ability to **design**, and it becomes a small in-house workshop. You stop asking "does anyone sell a part for this?" and start asking "what are the dimensions?"

| Capability | What It Looks Like In Practice |
|---|---|
| 🔧 **Fix what breaks** | Snapped belt clips, lost battery doors, cracked cases, worn knobs, missing port covers and dust plugs, broken cable strain reliefs. Measure the original (or the pieces), model it, print it. |
| ♻️ **Replace what you can't buy** | Discontinued or proprietary plastic parts, odd one-off brackets, spares for gear you depend on in the field. Keep the design file and you can print another one any time. |
| 🛡️ **Protect your gear** | Fitted cases, bumpers, sleeves, screen guards, connector covers and antenna caps sized to *your* device, not a generic one. |
| 🧷 **Mount & organize** | Brackets, rail and tripod adapters, desk and vehicle mounts, cable guides, pegboard and drawer inserts, labeled bit and SD-card holders. |
| 🧰 **Make the tools you need** | Jigs and alignment fixtures, soldering and probe holders, test-clip guides, drill templates, gauges and spacers for repeatable work, and moving fixtures such as [toggle clamps and button-press rigs](./OpenSCAD/07-mechanical-movements.md). |
| 🚀 **Expand what a device can do** | Add-on pods for GPS, extra radios or batteries, SMA antenna mounts, cooling ducts, button extenders, and the kind of T-Embed + GPS cradle built in the [tutorial](./OpenSCAD/04-tutorial-gps-cradle.md). |
| 💭 **Build your own ideas** | Go from a sketch on a napkin, born of inspiration or necessity, to a physical prototype the same day. Revise it in minutes and reprint. |

**Why parametric (code-based) CAD helps with this:** a model driven by named measurements (`dev_width`, `fit_gap`, `wall`) is easy to adjust when the first print is 0.3 mm tight, to reuse for the next device, and to share so others can adapt it to their hardware. Mockups and clash checks ([how](./OpenSCAD/03-mockups-and-fit-checks.md)) cut down the "print, test, reprint" loop that wastes time and filament.

<a id="cad-design-to-fit-loop"></a>

![CAD fit workflow: measure hardware, parameterize the model, render and inspect, test a small print, then verify and document the fit.](../assets/diagrams/cad-design-to-fit-verification-loop.svg)

*Conceptual workflow. A successful render or software clash check does not establish fit on a physical printer.*

**Choose printer capability for the part and environment.** Dimensional fit is not a universal printer guarantee: it varies with the machine, material, geometry, orientation, slicer settings and calibration. For each printer/material combination, use the [test coupons](./OpenSCAD/03-mockups-and-fit-checks.md#test-coupons-gauges) to establish a starting clearance, then verify it with a prototype. A heated bed, enclosure and material choice matter for specific applications; for example, outdoor or hot-car use needs a material and design suited to that environment. Optional multi-material capability can help with labels and two-color inlays. See [Prusa's modeling guidance](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135) for factors that affect tolerances.

> [!CAUTION]
> **Know where printed plastic does not belong.** Do not print parts whose failure could injure someone (load-bearing, climbing, vehicle-safety or pressure parts), parts that must insulate or enclose mains voltage, or anything near high heat or open flame unless the material and design are rated for it. Treat printed food-contact items with caution. Replacing a part on your own equipment is everyday repair; selling copies of someone else's design or branded part can raise license, trademark or patent issues.

<a id="start-here"></a>
## 🚀 Start Here

| Resource | What It Provides |
|---|---|
| **[OpenSCAD Design & Prototyping Guide](./OpenSCAD/README.md)** | Hub for the OpenSCAD track: fundamentals, project structure, mockups and fit checks, design for printing |
| [OpenSCAD Fundamentals](./OpenSCAD/01-fundamentals.md) | The language: primitives, extrusion, transforms, booleans, modules, modifiers |
| [Project Structure & Parameters](./OpenSCAD/02-project-structure.md) | Layout, Customizer, libraries, parameter sets, command-line export |
| [Mockups & Fit Checks](./OpenSCAD/03-mockups-and-fit-checks.md) | Modeling devices, PCBs, connectors and cables; clash tests; test coupons |
| [Tutorial: T-Embed + GPS Cradle](./OpenSCAD/04-tutorial-gps-cradle.md) | Step-by-step build with SMA bulkhead, cable routing, PCB latches and snap lid |
| [Design for 3D Printing](./OpenSCAD/05-design-for-printing.md) | Tolerances, orientation, snap-fit strain, inlays, materials, troubleshooting |
| [Keyboard & Mouse Cheat Sheet](./OpenSCAD/06-keyboard-shortcuts.md) | Printable one-page reference of the most-used OpenSCAD shortcuts |
| [Mechanical Movements](./OpenSCAD/07-mechanical-movements.md) | Gears, ratchets, Geneva indexing, cams, worms, linkages and toggles after Brown's 1868 catalog, with checked math |
| **[Enclosure & Case Design Reference](./Enclosure-Design/README.md)** | How to make printed cases strong, simple to print, comfortable and good-looking, with a checklist and a reading list |
| [Example: Starter Enclosure Source](./Enclosure-Design/examples/starter-enclosure/README.md) | Parametric two-part case with presets and a no-supports check |
| [Example: GPS Cradle Source](./OpenSCAD/examples/gps-cradle/README.md) | Ready-to-render `.scad` files, parameter presets and `check.sh` |
| [Example: Mechanical Movements Source](./OpenSCAD/examples/mechanical-movements/README.md) | Eight mechanism demos with a shared `lib/`, presets, `check.sh` and an independent math checker |

<a id="typical-projects"></a>
## 🧰 Typical Projects

| Need | Starting Point |
|---|---|
| Sleeve or holster for a handheld (T-Embed, Flipper-class tools, M5Stick) | [GPS cradle tutorial](./OpenSCAD/04-tutorial-gps-cradle.md), Steps 3–6 |
| Antenna bracket or SMA/RP-SMA connector panel | [SMA hole with D-flat](./OpenSCAD/04-tutorial-gps-cradle.md#step-8-sma-bulkhead-hole-with-a-d-flat) + [`sma_gauge` coupon](./OpenSCAD/03-mockups-and-fit-checks.md#test-coupons-gauges) |
| Screwless PCB or module carrier | [PCB ledges & snap latches](./OpenSCAD/04-tutorial-gps-cradle.md#step-10-pcb-ledges--snap-latches) |
| Case or box for a circuit board | [Starter enclosure](./Enclosure-Design/examples/starter-enclosure/README.md) + [Design Checklist](./Enclosure-Design/06-design-checklist.md) |
| Battery door, clip or other replacement part | [Fundamentals](./OpenSCAD/01-fundamentals.md) + [Tolerances & Fits](./OpenSCAD/05-design-for-printing.md#tolerances--fits) |
| Cable exit, strain relief or routing channel | [Cable notch](./OpenSCAD/04-tutorial-gps-cradle.md#step-9-cable-entry-notch) + [cable mockups](./OpenSCAD/03-mockups-and-fit-checks.md#cables--ribbons) |
| Webcam privacy shutter or sliding cover | [Rack & pinion](./OpenSCAD/07-mechanical-movements.md#rack--pinion-webcam-privacy-shutter) |
| Indexing carousel, one-way spool or cam latch | [Geneva-style carousel](./OpenSCAD/07-mechanical-movements.md#intermittent-indexing-geneva-style-carousel), [ratchet](./OpenSCAD/07-mechanical-movements.md#ratchet--pawl-one-way-seal-spool), [cam latch](./OpenSCAD/07-mechanical-movements.md#cam--follower-enclosure-latch) |
| Test fixture: button-press rig or pogo-pin clamp | [Crank-slider rig](./OpenSCAD/07-mechanical-movements.md#crank-slider--scotch-yoke-button-press-rig), [toggle clamp](./OpenSCAD/07-mechanical-movements.md#toggle-joint-pogo-pin-fixture-clamp) |
| Antenna positioner axis that holds its angle | [Worm & worm-wheel](./OpenSCAD/07-mechanical-movements.md#worm--worm-wheel-antenna-positioner-axis) |

> [!NOTE]
> Designs in this section are verified **in software** (they render, export and pass their clash tests and assertions). A design is only "print-verified" when a maintainer records the printer, material and result. Vendor dimensions are starting points; measure your own hardware.

<a id="see-also"></a>
## 📎 See Also

- [Hardware Hacking](../HardwareHacking/README.md) · [SDR & RF](../SDR/README.md) · [Wardriving](../Wardriving/README.md)
- [PNWC Cyberdeck](../Cyberdeck/README.md) · [uConsole](../uConsole/README.md) · [Mobile](../Mobile/README.md)
- [Bruce firmware (T-Embed CC1101)](../Documentation/bruce_firmware.md) · [Wi-Fi Marauder](../Documentation/WiFiMarauder_Guide.md) · [Bjorn on Raspberry Pi](../Documentation/bjorn_pi.md) · [NanoVNA antenna tuning](../SDR/nanovna/05-antenna-tuning.md)
- **Nearby pages:** [Specialized Topics](../SPECIALIZED_TOPICS_GUIDE.md)

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
