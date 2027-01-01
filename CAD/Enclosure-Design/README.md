# 📦 Enclosure & Case Design Reference

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

<img src="./images/starter-before-after.png" alt="Two OpenSCAD renders of the same small electronics case: a plain square box, and the same case with rounded edges, a shadow line at the seam and an orange accent" width="760"/>

**How to design 3D-printed cases that are strong, simple to print, good to hold and good to look at**

*Part of [CAD & 3D Printing](../README.md) in the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Focus](https://img.shields.io/badge/Focus-Electronics_Enclosures-blue?style=for-the-badge)
![Printing](https://img.shields.io/badge/Printing-FDM,_No_Supports-green?style=for-the-badge)
![Evidence](https://img.shields.io/badge/Evidence-Source_Reviewed-yellow?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-27_

## 🎯 Purpose

A point of reference to keep open while designing a case for an electronics project. The [OpenSCAD track](../OpenSCAD/README.md) explains how to model a part and prove that it fits. This section covers the decisions around that: where to add strength, what to leave out, how edges should feel and why one box looks finished while another looks homemade.

*Pictured above: the same board, same screws, same printer. The version on the right only applies the guides below. Both are OpenSCAD renders of the [starter enclosure](./examples/starter-enclosure/README.md).*

## ⚙️ Function

- Gives starting numbers for walls, ribs, posts, gaps, openings and edges, each with its source.
- Explains the trade-offs, so you can depart from a number on purpose.
- Lists books, free PDFs, standards and GitHub projects worth knowing, and what each is good for.
- Supplies a parametric starter case with its own checks.

## 🏆 Goal

A case that prints without supports, survives being dropped in a bag, opens when you want it to, and that you are happy to leave on the desk.

## 📋 When To Use

- Starting a case, cradle, housing or mount for a board you own.
- A printed case cracks, flexes, rattles, feels sharp or just looks wrong.
- Choosing a book, library or generator for enclosure work.

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Learning Routes](#️-learning-routes)
- [How The Numbers Were Chosen](#-how-the-numbers-were-chosen)
- [See Also](#-see-also)

## 🚀 Start Here

| Guide | What It Answers |
|---|---|
| **[01 · Strength & Reinforcement](./01-strength-and-reinforcement.md)** | Walls or infill? Where do ribs, gussets and fillets go, and how thick? Which way do layers break? How do I test a printed case? |
| **[02 · Fit & Function](./02-fit-and-function.md)** | How much room do boards, plugs, lids, screws, cables and antennas need? How should it open? |
| **[03 · Simple Design, Easy Printing](./03-simple-design-easy-printing.md)** | How do I cut parts and avoid supports? What changes between a Bambu X1 Carbon and a Creality CR-6 SE? |
| **[04 · Edges, Feel & Handling](./04-edges-feel-and-handling.md)** | How round is round enough? What size is comfortable to hold? |
| **[05 · Looks: Proportion, Seams & Finish](./05-looks-proportion-and-finish.md)** | Why does it look like a box, and what fixes that? |
| **[06 · Design Checklist & Quick Numbers](./06-design-checklist.md)** | One page to run through before you print |
| **[07 · Reference Library](./07-reference-library.md)** | Books, free PDFs, standards, tutorials, OpenSCAD libraries, case generators and open hardware to study |
| **[Example: Starter Enclosure](./examples/starter-enclosure/README.md)** | Ready-to-render `.scad` case, presets and `check.sh` |

## 🗺️ Learning Routes

| Goal | Recommended Route |
|---|---|
| **First case for a new board** | [Fit & Function](./02-fit-and-function.md) → [Starter Enclosure](./examples/starter-enclosure/README.md) → [Checklist](./06-design-checklist.md) |
| **It keeps breaking** | [Strength](./01-strength-and-reinforcement.md) → [Snap Fits](../OpenSCAD/05-design-for-printing.md#snap-fits) |
| **It needs too much support** | [Simple Design, Easy Printing](./03-simple-design-easy-printing.md#avoid-supports-by-design) → [Bed-Edge Profiles](./04-edges-feel-and-handling.md#the-edge-that-touches-the-bed) |
| **It works but looks homemade** | [Looks](./05-looks-proportion-and-finish.md) → [Edges & Feel](./04-edges-feel-and-handling.md) |
| **I want to read more** | [Reference Library](./07-reference-library.md#start-with-these) |

## 📏 How The Numbers Were Chosen

| Label In The Guides | Meaning |
|---|---|
| A linked source | The number was read at that source in December 2026 |
| *Our arithmetic* | Worked out here from a linked source or from geometry; the working is shown |
| *Judgment* | A design opinion or common practice with no measured source behind it |

Sources disagree, because some describe injection molding, some industrial printers and some desktop printers. Where that matters, the guide shows the range and says which end suits a desktop FDM printer.

> [!NOTE]
> **Evidence status:** source-reviewed and checked in software, not print-tested. The starter enclosure renders, exports and passes its support and clash checks in OpenSCAD 2021.01. Nobody has yet recorded a physical print, so print the gauge first.

> [!CAUTION]
> Printed cases are for low-voltage electronics. The limits in [Know where printed plastic does not belong](../README.md#-why-cad-skills-and-a-capable-3d-printer-belong-together) apply here too: no mains enclosures, no load-bearing or pressure parts, and nothing near high heat unless the material and design are rated for it.

## 📎 See Also

- [Automatic AI Enclosure Design Preflight](../../AI/domain-vocabulary-and-terminology-driven-prompting.md#preflight-enclosure-design): research applicable design and fabrication terms before drafting a measurable prototype checklist.
- [Design for 3D Printing](../OpenSCAD/05-design-for-printing.md): tolerances, snap-fit math, inlays, materials
- [Mockups & Fit Checks](../OpenSCAD/03-mockups-and-fit-checks.md): modeling the hardware and testing for clashes
- [Circuit Design](../../HardwareHacking/CircuitDesign/README.md) · [PNWC Cyberdeck](../../Cyberdeck/README.md) · [uConsole](../../uConsole/README.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
