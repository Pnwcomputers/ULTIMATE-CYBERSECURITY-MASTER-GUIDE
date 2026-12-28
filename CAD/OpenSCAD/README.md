# 🧩 OpenSCAD Functional Design & Prototyping Guide

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

<img src="./images/gps-cradle-assembly.png" alt="OpenSCAD GPS cradle example: sleeve, GPS pod, SMA bulkhead and snap-on lid around a ghosted T-Embed handset" width="600"/>

**Code-first CAD for printable cases, adapters, mounts, replacement parts and new gear**

*Part of [CAD & 3D Printing](../README.md) in the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![OpenSCAD](https://img.shields.io/badge/CAD-OpenSCAD-yellow?style=for-the-badge)
![Tested](https://img.shields.io/badge/Examples-Tested_on_2021.01-green?style=for-the-badge)
![Workflow](https://img.shields.io/badge/Workflow-Mock_%7C_Check_%7C_Print-blue?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-14_

## 🎯 Purpose

A practical path from "I need a bracket for this radio" to a part that fits the first time. You will learn the OpenSCAD language, how to structure a parametric project, how to **mock up the real hardware** (devices, boards, connectors, cables) and prove clearance before printing, and how to design features that print well, all anchored by a complete worked example: a T-Embed CC1101 sleeve with a GT-U7 GPS pod, SMA bulkhead, routed cable, PCB snap latches and a snap-on lid.

> [!TIP]
> **Why bother?** Design skills turn a 3D printer into a repair shop and prototyping lab: replacement clips and covers, protective cases, mounts, jigs and function-expanding accessories, plus your own inventions. See [Why CAD Skills and a Capable 3D Printer Belong Together](../README.md#-why-cad-skills-and-a-capable-3d-printer-belong-together).

## ⚙️ Function

Seven numbered guides cover the language, project structure, mockups and fit checks, a full tutorial, design for printing, shortcuts and mechanical movements. Two example projects include their source files and check scripts.

## 🏆 Goal

Produce a parametric design that passes its own checks in software, then prove the fit with a small test print.

## 📋 When To Use

- Designing a **case, cradle or holster** for field hardware (handhelds, SDRs, dev boards, battery packs)
- Making an **adapter** (antenna bracket, mount plate, connector panel) or a **replacement part** (battery door, clip, knob)
- Checking whether a new module, connector or cable **will physically fit** before you buy, cut or print
- Building a reusable, **parametric** design others can adjust from the Customizer

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Example Projects](#-example-projects)
- [Learning Routes](#️-learning-routes)
- [Quick Start](#-quick-start)
- [The Core Workflow](#-the-core-workflow)
- [Section Conventions](#-section-conventions)
- [Verification Record (2026-11-14)](#-verification-record-2026-11-14)
- [See Also](#-see-also)

<a id="start-here"></a>
## 🚀 Start Here

| Resource | What It Provides |
|---|---|
| **[01 · Fundamentals](./01-fundamentals.md)** | Editor workflow, primitives, 2D extrusion, transforms, booleans, `hull()`/`offset()`, modules, functions, loops, modifiers, `assert()` |
| **[02 · Project Structure & Parameters](./02-project-structure.md)** | Folder layout, Customizer annotations, `include` vs `use`, reusable libraries, part selector, parameter sets, command-line export |
| **[03 · Mockups & Fit Checks](./03-mockups-and-fit-checks.md)** | Measuring, proxy models of devices/PCBs/connectors/cables, keep-outs, section views, automatic clash tests, test coupons |
| **[04 · Tutorial: GPS Cradle](./04-tutorial-gps-cradle.md)** | 17-step (0–16) build of the example: sleeve, port window, pod, SMA hole, cable notch, PCB latches, snap lid, inlay, cable routing, checks, export |
| **[05 · Design for Printing](./05-design-for-printing.md)** | Tolerances, line/layer math, holes, orientation & strength, overhangs, snap-fit strain, multi-color inlays, materials, troubleshooting |
| **[06 · Keyboard & Mouse Cheat Sheet](./06-keyboard-shortcuts.md)** | Printable one-page sheet (SVG/PNG) plus tables of the most-used shortcuts, verified against the OpenSCAD source |
| **[07 · Mechanical Movements](./07-mechanical-movements.md)** | Gears, racks, ratchets, Geneva indexing, cams, worms, crank-sliders, toggles and a mangle rack, after Brown's *507 Mechanical Movements* (1868), with design math, assertions and clash sweeps |

<a id="example-projects"></a>
## 🧰 Example Projects

| Project | Files | Highlights |
|---|---|---|
| [T-Embed CC1101 + GT-U7 GPS Cradle](./examples/gps-cradle/README.md) | `gps_cradle.scad`, `tutorial_steps.scad`, `lib/`, `check.sh` | Offset-ladder enclosure, hardware mockups, D-flat SMA hole, PCB side latches, snap lid, two-color inlay, clash test, gauges |
| [Mechanical Movements](./examples/mechanical-movements/README.md) | Eight demo `.scad` files, presets, `lib/`, `check.sh`, [`check_mechanisms_math.py`](../../tools/check_mechanisms_math.py) | Webcam shutter, one-way seal spool, token carousel, cam latch, antenna worm axis, button-press rig, pogo-pin clamp, card shuttle; animated previews and phase-swept clash tests |

<a id="learning-routes"></a>
## 🗺️ Learning Routes

| Goal | Recommended Route |
|---|---|
| **Brand new to OpenSCAD** | [Fundamentals](./01-fundamentals.md) → open `tutorial_steps.scad` and step through the [Tutorial](./04-tutorial-gps-cradle.md) |
| **Design a case for a device you own** | [Mockups & Fit Checks](./03-mockups-and-fit-checks.md) → Tutorial Steps [1–5](./04-tutorial-gps-cradle.md#step-1-measure--record-the-hardware) → [Design for Printing](./05-design-for-printing.md#tolerances--fits) |
| **Add a connector, antenna or cable exit** | Tutorial Steps [6](./04-tutorial-gps-cradle.md#step-6-cut-the-port-window--cable-groove), [8](./04-tutorial-gps-cradle.md#step-8-sma-bulkhead-hole-with-a-d-flat), [9](./04-tutorial-gps-cradle.md#step-9-cable-entry-notch) and [13](./04-tutorial-gps-cradle.md#step-13-route-the-cables) |
| **Hold a PCB or lid without screws** | [Snap Fits](./05-design-for-printing.md#snap-fits) → Tutorial Steps [10–11](./04-tutorial-gps-cradle.md#step-10-pcb-ledges--snap-latches) |
| **Automate exports / checks** | [Command-Line Export](./02-project-structure.md#command-line-export--automation) → [`check.sh`](./examples/gps-cradle/check.sh) |
| **Make something that moves** | [Mechanical Movements](./07-mechanical-movements.md) → [How the Examples Are Built](./07-mechanical-movements.md#how-the-examples-are-built) → [Printing Moving Parts](./07-mechanical-movements.md#printing-moving-parts) |

<a id="quick-start"></a>
## ⚡ Quick Start

1. **Install OpenSCAD** from [openscad.org/downloads](https://openscad.org/downloads.html). As of this review, the official downloads page lists 2021.01 as the stable release, alongside newer 2026.11 release-candidate and development builds. Check [OpenSCAD Downloads](https://openscad.org/downloads.html) and [official releases](https://github.com/openscad/openscad/releases) at installation time rather than relying on a fixed release-date claim. The optional Manifold rendering backend, UI controls and export behavior depend on the installed build; the examples were tested with 2021.01 and should be rechecked against any newer build.
2. **Open** [`examples/gps-cradle/tutorial_steps.scad`](./examples/gps-cradle/tutorial_steps.scad), then **Window → Customizer**, and move the `step` slider.
3. **Open** [`examples/gps-cradle/gps_cradle.scad`](./examples/gps-cradle/gps_cradle.scad) for the real design. Change `part` to `body`, `lid` or `gauge`, press **F6** (render) then **F7** (export STL).
4. **Check from a terminal** (Linux/macOS/WSL):

```bash
cd CAD/OpenSCAD/examples/gps-cradle
./check.sh            # design checks + STL export + clash test
```

<a id="the-core-workflow"></a>
## 🔁 The Core Workflow

```text
 measure ─► 2D plan ─► offset ladder ─► slabs ─► cutters ─► mockups ─► checks ─► coupons ─► print
   │            │            │             │         │          │          │          │
 calipers   hull()/      offset(r=)    linear_    difference  % ghosts   assert()  gauge,
 + source   stadium()    walls, gaps   extrude    # debug     keep-outs  clash     hole
 comments                lips                                            section   ladder
```

1. **Measure** the hardware and record the source of every number.
2. **Draw a 2D plan** of the device and **grow/shrink** it with `offset()` into bores, walls and cavities.
3. **Extrude** plans into slabs; **cut** windows, holes and recesses with overshooting tools.
4. **Mock up** devices, boards, connectors and cables in the same coordinate frame.
5. **Check** with assertions, an automatic clash test and section views.
6. **Print coupons** (a gauge slice, a hole ladder) before the full part, then update parameters.

<a id="section-conventions"></a>
## 📐 Section Conventions

| Convention | Detail |
|---|---|
| Units | Millimeters everywhere |
| Clearances | Per side, named `*_gap` |
| Libraries | Loaded with `use <lib/...>`; every module documents its local frame |
| Parts | One `part` selector per project; printable branches apply their own print orientation |
| Hardware | Mockups only in preview/clash branches; never in printable output |
| Verification | Each example ships a `check.sh`; a doc's "Last reviewed" date means its examples were re-rendered and its links re-checked, **not** that a physical print was tested |

> [!NOTE]
> **Physical testing status:** the GPS cradle and mechanical-movements examples are verified in software (they render, export and pass their clash tests and assertions), not physically printed. Dimensions marked "measure yours" are vendor or estimated values. Print the gauge coupons and record your results before relying on a fit.

## ✅ Verification Record (2026-11-14)

| Item | How It Was Checked | Result |
|---|---|---|
| Example `.scad` files, all `part` outputs | Rendered and exported with OpenSCAD 2021.01 (`check.sh`), default + 3 presets + `fit_gap` / `wall` sweeps | Pass; clash test empty except deliberate `fit_gap ≤ 0` cases |
| Assertions and strain echoes | Fed bad inputs (`pcb_y0=0`, `tab_len=4`) | Fail with the documented messages |
| Language snippets in Fundamentals | Self-contained snippets executed in 2021.01 | Pass |
| Keyboard and mouse shortcuts | Read from OpenSCAD source: tag `openscad-2021.01` and `master` (2026-11-14) | Version differences marked |
| CLI options, Manifold default, empty-export behavior | `openscad --help` (2021.01) and `master` source (`openscad.cc`, `RenderSettings.cc`) | Documented as found |
| Customizer rules | [OpenSCAD User Manual: Customizer](https://en.wikibooks.org/wiki/OpenSCAD_User_Manual/Customizer) | Main-file literals only; description from the line above |
| Hardware facts (T-Embed, GT-U7, SMA, Qwiic) | Vendor wiki, retail and data sheets, connector vendors, SparkFun Qwiic pages (linked in each page) | Starting points; measure your parts |
| Snap-fit strain limits | Bayer/BASF cantilever equation; filament data sheets (elongation at yield) | Conservative starting points |
| Mechanical-movements examples | [`cad-mechanisms` workflow](../../.github/workflows/cad-mechanisms.yml): `check.sh` on Ubuntu 24.04 with `openscad` 2021.01-6build4, plus [`check_mechanisms_math.py`](../../tools/check_mechanisms_math.py) (see [07 · Verification Record](./07-mechanical-movements.md#verification-record), 2026-11-29) | Pass in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157): 17 configurations, 25 exports, 39 of 39 clash checks empty (the mangle shuttle has no clash test), 3 negative controls detected |
| Physical prints | **Not yet performed** | Record printer, material and result here after test printing |

<a id="see-also"></a>
## 📎 See Also

- [CAD & 3D Printing index](../README.md)
- [Hardware Hacking](../../HardwareHacking/README.md) · [SDR & RF](../../SDR/README.md) · [Wardriving](../../Wardriving/README.md) · [PNWC Cyberdeck](../../Cyberdeck/README.md) · [uConsole](../../uConsole/README.md): the gear these designs carry
- [OpenSCAD Cheat Sheet](https://openscad.org/cheatsheet/) · [OpenSCAD User Manual](https://en.wikibooks.org/wiki/OpenSCAD_User_Manual)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
