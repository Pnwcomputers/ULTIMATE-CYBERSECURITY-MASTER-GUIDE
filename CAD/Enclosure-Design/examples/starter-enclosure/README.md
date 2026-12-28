# 📦 Example: Starter Enclosure

<!-- section-navigation -->
[Parent Section](../../README.md) · [Master Index](../../../../README.md) · [Start Here](../../../../START_HERE.md) · [Documentation Index](../../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

<img src="../../images/starter-assembly.png" alt="Assembly view: a gray-blue tray holding a green circuit board with a USB-C plug, and the lid with its orange accent bar raised above it" width="560"/>

**A small two-part case with no supports, no sharp edges and its own checks**

*Part of the [Enclosure & Case Design Reference](../../README.md) in the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../../README.md)*

![Section](https://img.shields.io/badge/Section-CAD-blue?style=for-the-badge)
![Printing](https://img.shields.io/badge/Printing-No_Supports-green?style=for-the-badge)
![Evidence](https://img.shields.io/badge/Evidence-Software_Checked-yellow?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-27_

## 🎯 Purpose

A small parametric case that applies the [enclosure design guides](../../README.md): two printed parts, four screws, no supports, no sharp edges. The board inside is a **generic 65 × 42 mm example**, not a real product. Change the numbers to match hardware you have measured.

## ⚙️ Function

Holds the OpenSCAD source, saved presets, a script that exports and checks every part, and a small tool that finds surfaces needing support.

## 🏆 Goal

A starting point for your own case, and one file that shows how strength, fit, printing, feel and looks come together.

## 📋 When To Use

- You want a simple screw-together case for a board with four mounting holes.
- You want to see a bed-safe rounded edge, a shadow line or a ribbed lid in working code.
- You want an automatic check that a part needs no supports.
- For a sleeve or a snap-on lid, start from the [GPS cradle](../../../OpenSCAD/examples/gps-cradle/README.md) instead.

## 📑 Table Of Contents

- [Prerequisites](#-prerequisites)
- [Files](#️-files)
- [Parts](#-parts)
- [Presets](#️-presets)
- [Quick Start](#-quick-start)
- [What Each Guide Contributed](#-what-each-guide-contributed)
- [Checks](#-checks)
- [Verification Record](#-verification-record)
- [Limitations](#️-limitations)
- [See Also](#-see-also)

## 🧰 Prerequisites

- OpenSCAD 2021.01 or newer
- Python 3 and Bash for `check.sh` (standard library only, nothing to install)
- For the real thing: four M2.5 screws and four M2.5 heat-set inserts, 4 mm long

## 🗂️ Files

| File | Purpose |
|---|---|
| [`starter_enclosure.scad`](./starter_enclosure.scad) | The case, its mock hardware and its design checks |
| [`starter_enclosure.json`](./starter_enclosure.json) | Customizer presets |
| [`check.sh`](./check.sh) | Exports the parts and runs every check |
| [`check_overhangs.py`](./check_overhangs.py) | Reads an ASCII STL and reports surfaces that would need support |

## 🧩 Parts

| `part` | What You Get |
|---|---|
| `preview` | Assembly with the board, a plug and a raised lid |
| `base` | Tray, floor on the bed |
| `lid` | Lid, outside face on the bed |
| `accent` | Optional second-color bar, in the same position as the lid's recess |
| `gauge` | Small coupon with the USB-C opening and one insert post. **Print this first** |
| `closed`, `section` | Views for looking at |
| `clash` | Overlap between the case and the hardware. It should be empty |

## 🎛️ Presets

| Preset | Effect |
|---|---|
| *(defaults)* | Rounded case with vents and an accent |
| `single-color` | No accent recess, for printers with one filament |
| `no-vents` | Closed sides |
| `plain-box` | The "before" picture: square corners, flat plate lid, no shadow line |

## ⚡ Quick Start

```bash
cd CAD/Enclosure-Design/examples/starter-enclosure
./check.sh                                               # defaults
./check.sh -p starter_enclosure.json -P single-color     # a preset
./check.sh -D pcb_l=80 -D pcb_w=50                       # your own board
```

Parts are written to `out/`. For two colors, import `lid.stl` and `accent.stl` together as one object with two parts, as described in [Multi-Color Inlays](../../../OpenSCAD/05-design-for-printing.md#multi-color-inlays).

## 🧠 What Each Guide Contributed

![Cut-away view: rounded floor, posts with cone feet, the board clamped between base and lid posts, ribs under the lid and the shadow line at the seam](../../images/starter-section.png)

| Decision | Value | Guide |
|---|---|---|
| Wall is four solid lines | 1.8 mm | [Strength](../../01-strength-and-reinforcement.md#walls-before-infill) |
| Lid ribs run between the posts | 1.35 × 2 mm; 2.49× the stiffness for 9.6% more plastic (calculated) | [Strength](../../01-strength-and-reinforcement.md#ribs-for-flat-panels) |
| Posts have a 45° foot | 1.5 mm | [Strength](../../01-strength-and-reinforcement.md#gussets-fillets--feet) |
| One screw set clamps lid, board and base | 4 × M2.5 | [Simple Design](../../03-simple-design-easy-printing.md#take-things-out-first) |
| Opening fits the largest standard USB-C plug body | 14.35 × 8.5 mm, 45° top corners | [Fit](../../02-fit-and-function.md#ports-buttons--screens) |
| Extra gap at the walls lets the board clear round corners | 1.2 mm, leaving 0.37 mm at the corner | [Fit](../../02-fit-and-function.md#room-around-the-board) |
| Vents: low on one side, high on the other | 2 mm slots with pointed tops | [Fit](../../02-fit-and-function.md#heat--vents) |
| Round edges that still print on the bed | 3 mm | [Edges](../../04-edges-feel-and-handling.md#the-edge-that-touches-the-bed) |
| Off-center seam with a shadow line | 0.45 × 0.8 mm | [Looks](../../05-looks-proportion-and-finish.md#split-lines) |
| Accent shares a line with the screws | 0.4 mm deep, first two layers | [Looks](../../05-looks-proportion-and-finish.md#decide-what-leads) |

**Two mistakes the checks caught while this was being drawn:**

1. The first port had 4 mm 45° corners, for a very short bridge. It looked fine and clipped the corners of the plug. The clash test found it, and 2.4 mm corners fixed it.
2. The port's rounded top corners were nearly flat overhangs. The overhang check flagged them, so the top is now 45° and only the bottom corners are round.

## 🔍 Checks

`check.sh` stops with an error if any of these fail:

1. **Design assertions:** whole numbers of lines and layers, plastic around the inserts, floor thickness under them, board corner clearance, bridge length.
2. **No supports:** no surface steeper than 45°, no bridge over 10 mm and no ledge over 0.3 mm, for the base, lid and gauge.
3. **No clash** between the case and the board, parts and plug.
4. **Deliberate mistakes are caught:** a port that is too tight and an insert post that is too thin must both be reported. This proves that the checks work.

You can point the support check at any ASCII STL that is already in its print position:

```bash
python3 check_overhangs.py part.stl
```

It judges geometry only. It knows nothing about your filament, cooling or bed adhesion.

## ✅ Verification Record

| Item | Result |
|---|---|
| Date | 2026-12-27 |
| Tool | OpenSCAD 2021.01 on Ubuntu |
| Presets run through `check.sh` | Defaults, `single-color`, `no-vents` and `plain-box`: all passed |
| Printed | **Not yet.** No printer, material or fit result is recorded |

If you print it, please add the printer, filament, layer height and what you had to change.

## ⚠️ Limitations

- For low-voltage boards only. Don't use it for mains power.
- There is no battery bay. Read [Batteries](../../02-fit-and-function.md#batteries) before adding one.
- It has no dust or water rating.

## 📎 See Also

- [Design Checklist & Quick Numbers](../../06-design-checklist.md)
- [Mockups & Fit Checks](../../../OpenSCAD/03-mockups-and-fit-checks.md)
- [GPS cradle example](../../../OpenSCAD/examples/gps-cradle/README.md), with snap fits instead of screws

---

<!-- section-footer -->
[Parent Section](../../README.md) | [Master Index](../../../../README.md) | [Start Here](../../../../START_HERE.md) | [Documentation Index](../../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../../LEGAL.md)
<!-- /section-footer -->
