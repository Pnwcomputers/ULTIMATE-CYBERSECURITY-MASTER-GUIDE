# 🧩 Simple Design, Easy Printing

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-27_

**Evidence status:** source-reviewed. Printer figures come from the makers; the design advice is checked on the starter enclosure in software only.

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · [Fit & Function](./02-fit-and-function.md) · **Easy Printing** · [Edges & Feel](./04-edges-feel-and-handling.md) · [Looks](./05-looks-proportion-and-finish.md) · [Checklist](./06-design-checklist.md) · [Library](./07-reference-library.md)

**Prerequisites:** [Overhangs, Bridges & Supports](../OpenSCAD/05-design-for-printing.md#overhangs-bridges--supports).

## 🎯 Purpose

Fewer parts, no supports, no surprises. A simple case prints more reliably, is easier to fix and usually looks better as well.

## 📑 Table Of Contents

- [Take Things Out First](#-take-things-out-first)
- [Avoid Supports By Design](#-avoid-supports-by-design)
- [Where To Split The Case](#️-where-to-split-the-case)
- [Keep It Flat On The Bed](#️-keep-it-flat-on-the-bed)
- [Two Worked Printer Profiles](#-two-worked-printer-profiles)
- [Choosing The Material](#-choosing-the-material)
- [Print The Risky Bit First](#-print-the-risky-bit-first)
- [Troubleshooting](#-troubleshooting)
- [See Also](#-see-also)

<a id="take-things-out-first"></a>
## 🚀 Take Things Out First

Go through the design and ask these questions before you add anything. They are *judgment*, in the spirit of Dieter Rams' tenth principle, [as little design as possible](https://www.vitsoe.com/us/about/good-design).

| Ask | Example |
|---|---|
| Can one feature do two jobs? | One set of screws clamps the lid, the board and the base |
| Can the board locate itself? | Two posts in its own mounting holes instead of a bracket |
| Can I use the same screw everywhere? | One driver, one insert size, one hole to tune |
| Can I use fewer different sizes? | One wall, one rib, one family of radii |
| Does this feature need its own part? | A 45° slope can remove the support *and* the extra part |
| Would someone notice if it were gone? | If not, delete it |

> [!TIP]
> **Two printed parts is a good default** for a small case: a tray and a lid. Add a third only when it saves supports, adds color or is meant to be replaced.

<a id="avoid-supports-by-design"></a>
## 🚫 Avoid Supports By Design

![The starter enclosure's base, lid and gauge in print position: tray with its floor down, lid with its outside face down](./images/starter-print-pose.png)

*Each part of the [starter enclosure](./examples/starter-enclosure/README.md) in the position it prints. No surface is steeper than 45°, and the longest bridge is under 10 mm.*

| Shape That Needs Support | Support-Free Version |
|---|---|
| Flat ledge or shelf | 45° chamfer underneath |
| Rounded edge against the bed | [Round to 45°, then straight to the bed](./04-edges-feel-and-handling.md#the-edge-that-touches-the-bed) |
| Wide rectangular port in a wall | 45° top corners, so only a short bridge is left |
| Round hole in a wall | [Teardrop or flat top](../OpenSCAD/05-design-for-printing.md#holes--bosses) |
| Rectangular vent slots in a wall | Slots with a pointed 45° top |
| Counterbore facing the bed | 45° countersink |
| Inside pocket in the ceiling | Print that half upside down |
| Hook on a wall | Cut a window under the hook, or turn the part on its side |
| Case that cannot be posed well | [Split it](#where-to-split-the-case) |

**Know which angle a source is using.** Most guides measure overhang from vertical. Bambu Lab's wiki [measures from the bed](https://wiki.bambulab.com/en/filament-acc/filament/print-quality/overhang), so its bigger numbers are the easier ones. At 45° both agree, which makes 45° the safest number to design to. Newer printers can go steeper: [Prusa quotes up to 75°](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135) on recent machines.

**Bridges:** Protolabs Network says spans [under 5 mm avoid visible sag and marks](https://www.hubs.com/knowledge-base/how-design-parts-fdm-3d-printing/), while the [OpenSCAD guide](../OpenSCAD/05-design-for-printing.md#overhangs-bridges--supports) allows up to about 20 mm. The first is about looks and the second about surviving. The starter enclosure sets its own limit at 10 mm.

<a id="where-to-split-the-case"></a>
## 🖨️ Where To Split The Case

A split is not only an assembly choice. It decides print pose, strength and looks at the same time.

| Split | Good For | Cost |
|---|---|---|
| **Tray + shallow lid** | Most cases. Ports stay whole in the tray wall | Lid must be stiff enough on its own |
| **Tray + flat plate** | Fastest print, plain look | Seam sits right on the top edge, so it is very visible |
| **Middle clamshell** | Symmetrical handhelds | Ports are cut in half and the two halves must line up |
| **Sleeve + end cap** | Long thin gadgets, no seam along the sides | Board needs rails; tall print |
| **Frame + two plates** | Large cases and access from both sides | More parts and screws |

Commercial enclosure makers use the same trick: an [off-center split leaves one large flat area for connectors](https://www.okwenclosures.com/en/technical_data/how_to_specify_enclosures.html). For how the seam should *look*, see [Split Lines](./05-looks-proportion-and-finish.md#split-lines).

<a id="keep-it-flat-on-the-bed"></a>
## 🖨️ Keep It Flat On The Bed

- **Round the plan corners.** Sharp corners on big flat parts are where lifting starts. Protolabs Network advises [avoiding large flat surfaces and adding rounded corners or ribs](https://www.hubs.com/knowledge-base/key-design-considerations-3d-printing/).
- **Chamfer the bed edge.** The first layer spreads and leaves a sharp lip called elephant's foot. Bambu Studio has an [elephant foot compensation setting](https://wiki.bambulab.com/en/software/bambu-studio/parameter/elephant-foot); a 0.4 to 0.6 mm chamfer in the model works on every printer.
- **Put the best face on the bed.** It copies the plate's texture. A supported face comes out [rough](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135).
- **Avoid tall thin walls.** If a wall is tall enough to wobble, add a rib or a curve.

<a id="two-worked-printer-profiles"></a>
## 👥 Two Worked Printer Profiles

One enclosed, multi-material printer and one open-frame printer cover most hobby setups. The same model should print on both.

| | Bambu Lab X1 Carbon + AMS | Creality CR-6 SE |
|---|---|---|
| Build volume | [256 × 256 × 256 mm](https://dyer.lafayette.edu/makerspace/bambu-lab-x1-carbon/) | [235 × 235 × 250 mm](https://store.creality.com/blogs/all/cr-series-3d-printers-parameter-comparison) |
| Hottest nozzle / bed | [300 °C / 120 °C](https://bambulab.com/en-us/x1) (the bed limit is lower on 220 V power) | [260 °C / 110 °C](https://store.creality.com/blogs/all/cr-series-3d-printers-parameter-comparison) |
| Frame | Enclosed | Open |
| Filament feed | Four spools per AMS | Bowden tube, one color |
| Easy materials | PLA, PETG, ASA, ABS | PLA, PETG |
| Use it for | Two-color faces, ASA for heat, fine text | Trays, brackets, gauges, single-color cases |

The build volume comes from a university makerspace page, the other X1 Carbon figures from Bambu Lab, and the CR-6 SE figures from Creality. These are stock figures. A modified machine may differ, so go by your own.

**On the X1 Carbon with AMS**

- **Keep the second color to the first layers or the last.** Each filament change [flushes plastic](https://wiki.bambulab.com/en/software/bambu-studio/reduce-wasting-during-filament-change), and changes happen on every layer that has both colors. A 0.4 mm inlay at 0.2 mm layers needs color changes on only two layers. The same logo as a stripe up the wall needs them on every layer it crosses.
- **Print the lid face down with the inlay on the bed.** See [Multi-Color Inlays](../OpenSCAD/05-design-for-printing.md#multi-color-inlays).
- **Use the enclosure when it helps.** Bambu's table asks for an enclosed printer for [ABS, ASA, PC and nylon](https://wiki.bambulab.com/en/general/filament-guide-material-table).

**On the CR-6 SE**

- **Stay with PLA and PETG.** ASA and ABS shrink as they cool and need warm, still air.
- **Get contrast without a second filament:** a shadow line at the seam, a texture, a lid in a different color, or a separate press-in accent part. The starter enclosure's `single-color` preset removes the inlay.
- **Loosen fits if the gauge says so.** Creality states [±0.1 mm precision](https://store.creality.com/blogs/all/cr-series-3d-printers-parameter-comparison). Two parts can each be off, so print the gauge on the machine that will print the case.
- **Design for less stringing.** A Bowden tube puts more distance between the drive and the nozzle, so avoid rows of thin separate pins (*judgment*).

<a id="choosing-the-material"></a>
## 🔀 Choosing The Material

The main table is in [Materials for Field Gear](../OpenSCAD/05-design-for-printing.md#materials-for-field-gear). For a case, three questions usually settle it:

| Question | If Yes |
|---|---|
| Will it sit in a car or in the sun? | ASA on an enclosed printer; PETG is the fallback |
| Does it have snaps, or will it be dropped? | PETG |
| Is it a desk gadget or a prototype? | PLA |
| Is there an antenna inside? | No carbon-fiber or metal-filled filament near it |

**Heat, in numbers.** At light load (0.45 MPa), Bambu's test bars deflect at [57 °C for PLA Basic](https://wiki.bambulab.com/filament-acc/abs-asa-pc/bambu_pla_basic_technical_data_sheet.pdf), [71 °C for PETG Basic](https://store.bblcdn.com/s1/default/cb94589bf7994fdcbfa833badefae9cd/Bambu_PETG_Basic_Technical_Data_Sheet.pdf) and [100 °C for ASA](https://wiki.bambulab.com/filament-acc/abs-asa-pc/6eaf4c432d1d4014a1975e55a55ed00b.pdf). Stay well below these.

> [!CAUTION]
> ABS and ASA give off strong fumes. Print them in an enclosed machine with ventilation.

<a id="print-the-risky-bit-first"></a>
## 🎯 Print The Risky Bit First

A full case can take hours. The parts that go wrong are usually a port, one insert and a corner of the lid.

1. Cut out a [gauge](../OpenSCAD/03-mockups-and-fit-checks.md#test-coupons-gauges) with those features.
2. Print it in the **final** material on the **final** printer.
3. Change the parameter, not the model, and note why next to it.
4. Print the whole case.

## 🩹 Troubleshooting

| Problem | Fix |
|---|---|
| Slicer adds supports to a "support-free" part | Check the pose, then look for a flat ledge; run [`check_overhangs.py`](./examples/starter-enclosure/README.md#-checks) on an ASCII STL |
| Corners lift off the bed | Bigger plan radius, brim, clean plate, warmer still air |
| Port edge droops | Shorten the bridge with 45° corners |
| Two-color print wastes a lot of filament | Move the color to the first two layers |
| Good on one printer, tight on the other | Keep a parameter preset per printer |

## 📎 See Also

- [Design for 3D Printing](../OpenSCAD/05-design-for-printing.md) for walls, holes and export
- [Mechanical Movements](../OpenSCAD/07-mechanical-movements.md) if the case has to latch, slide or lock
- [Edges, Feel & Handling](./04-edges-feel-and-handling.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
