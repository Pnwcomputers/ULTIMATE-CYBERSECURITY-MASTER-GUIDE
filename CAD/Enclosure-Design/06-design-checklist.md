# ✅ Enclosure Design Checklist & Quick Numbers

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-31_

**⚡ Jump to:** [Quick Numbers](#-quick-numbers)

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · [Fit & Function](./02-fit-and-function.md) · [Easy Printing](./03-simple-design-easy-printing.md) · [Edges & Feel](./04-edges-feel-and-handling.md) · [Looks](./05-looks-proportion-and-finish.md) · **Checklist** · [Library](./07-reference-library.md)

## 🎯 Purpose

One page to keep open while designing and to run through before a long print. Sources and reasons are in the linked guides.

<a id="quick-numbers"></a>
## ⚡ Quick Numbers

Starting points for a 0.4 mm nozzle, 0.45 mm lines and 0.2 mm layers. Your own gauge print beats every number here.

| Feature | Start With | Details |
|---|---|---|
| Case wall | 1.8 mm (4 lines); 2.25 mm if it will be knocked about | [Strength](./01-strength-and-reinforcement.md#walls-before-infill) |
| Floor and lid | 1.6 mm (8 layers) plus ribs | [Strength](./01-strength-and-reinforcement.md#ribs-for-flat-panels) |
| Rib thickness | 75% of the wall: 1.35 mm (3 lines) | [Strength](./01-strength-and-reinforcement.md#ribs-for-flat-panels) |
| Inside fillet on a loaded corner | 1 mm or more | [Strength](./01-strength-and-reinforcement.md#gussets-fillets--feet) |
| Plastic around an M2.5 or M3 insert | 1.8 mm (1.6 mm minimum) | [Strength](./01-strength-and-reinforcement.md#screw-posts--bosses) |
| Hole for an M2.5 or M3 insert | 4.0 mm nominal, 4.2 mm in CAD, depth = insert + 1 mm | [Fit](./02-fit-and-function.md#screws--heat-set-inserts) |
| Board edge to wall | 0.5 mm; more under big round corners | [Fit](./02-fit-and-function.md#room-around-the-board) |
| Lid tongue to base | 0.20 mm per side | [Fit](./02-fit-and-function.md#choosing-a-closure) |
| Port opening | Plug body + 1 mm per side; USB-C 14.35 × 8.5 mm | [Fit](./02-fit-and-function.md#ports-buttons--screens) |
| Cable bend radius | 6 × the cable diameter, unless its maker says otherwise | [Fit](./02-fit-and-function.md#-cables-that-leave-the-case) |
| Clear space around a PCB antenna | The module maker's figure; 15 mm all round for an ESP32 module | [Fit](./02-fit-and-function.md#-antennas) |
| Snap-arm strain | About 1.5 to 2% PLA, 3% PETG | [Snap Fits](../OpenSCAD/05-design-for-printing.md#snap-fits) |
| Overhang | 45° | [Easy Printing](./03-simple-design-easy-printing.md#avoid-supports-by-design) |
| Bridge | 10 mm or less where it shows | [Easy Printing](./03-simple-design-easy-printing.md#avoid-supports-by-design) |
| Any touchable edge | 0.5 mm chamfer minimum | [Edges](./04-edges-feel-and-handling.md#how-round-is-round-enough) |
| Long edges / plan corners | 3 mm / 6 to 10 mm | [Edges](./04-edges-feel-and-handling.md#how-round-is-round-enough) |
| Shadow line at the seam | 0.45 mm deep × 0.8 mm tall | [Looks](./05-looks-proportion-and-finish.md#split-lines) |
| Text | Bold sans serif, strokes 0.8 mm or more, 0.4 mm deep | [Looks](./05-looks-proportion-and-finish.md#labels--icons) |

> [!IMPORTANT]
> Insert sizes vary by maker. Use the table that came with yours.

<a id="before-you-model"></a>
## 🤖 Before You Model

- [ ] I know what it is for, where it will live and the worst drop, squeeze and temperature it will see
- [ ] Every part is measured, or scaled from a photo with a ruler in it, and one known dimension checks out
- [ ] I looked for an existing case, a maker's CAD file and published dimensions first
- [ ] I know which features a person touches and how often the case will be opened
- [ ] I know which printer and filament the final part will use

<a id="strength"></a>
## 🖨️ Strength

- [ ] Every load has a path into a wall, rib or post
- [ ] Nothing that bends does so across layers
- [ ] Inside corners on a load path are filleted or chamfered
- [ ] Posts have a foot and are tied to a wall if tall
- [ ] Flat faces have ribs, a curve or a step
- [ ] Wall and rib sizes are whole numbers of lines

<a id="fit--function"></a>
## 💻 Fit & Function

- [ ] The board can actually be put in and taken out, with cables attached
- [ ] Openings are sized for the plug body, and plugs seat fully
- [ ] The clash test is empty with plugs and cables modeled
- [ ] Board corners clear the rounded case corners
- [ ] Screws cannot reach a battery, a trace or a component
- [ ] A battery has a smooth pocket, room to grow and nothing pressing on it
- [ ] Warm parts have low inlets and high outlets that a desk or hand won't block
- [ ] A cable that leaves the case is held by its jacket, with slack inside
- [ ] Antennas have the clear space their maker asks for, with metal and battery kept away
- [ ] The case can be opened without prying

<a id="printing"></a>
## 🖨️ Printing

- [ ] Each part has one obvious flat face for the bed
- [ ] No supports, or I can say exactly why one is worth it
- [ ] Bed edges have a chamfer or a bed-safe round
- [ ] Color changes are limited to a few layers
- [ ] A gauge of the riskiest features printed well on the final printer

<a id="edges--feel"></a>
## 🖨️ Edges & Feel

- [ ] No sharp edge anywhere, including inside the rim, ports, vents and countersinks
- [ ] It feels right as a cardboard or foam mockup
- [ ] Buttons can be found without looking and won't get pressed in a bag
- [ ] It does not slide, tip or rattle

<a id="looks"></a>
## 🖨️ Looks

- [ ] One feature leads, and I can name it
- [ ] Features share a few common lines
- [ ] Two or three radii in total, and nested corners share a center
- [ ] The seam is off-center and looks deliberate
- [ ] One accent, with a reason
- [ ] The Z seam is on the back or in a corner
- [ ] I looked at it at real size

<a id="before-you-share-it"></a>
## 🖨️ Before You Share It

- [ ] Files render cleanly and the units are millimeters
- [ ] Notes list the printer, filament, layer height, wall count, screws and inserts
- [ ] Third-party models and libraries are credited and their licenses allow my use
- [ ] The [bench tests](./01-strength-and-reinforcement.md#-bench-tests-for-a-printed-case) that matter for this case are done and written down
- [ ] "Print-tested" appears only if someone printed it and wrote down the result

## 📎 See Also

- [Strength & Reinforcement For Printed Enclosures](01-strength-and-reinforcement.md)
- [Fit & Function: Boards, Ports, Lids & Fasteners](02-fit-and-function.md)
- [Simple Design, Easy Printing](03-simple-design-easy-printing.md)
- [Edges, Feel & Handling](04-edges-feel-and-handling.md)
- [Looks: Proportion, Seams & Finish](05-looks-proportion-and-finish.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
