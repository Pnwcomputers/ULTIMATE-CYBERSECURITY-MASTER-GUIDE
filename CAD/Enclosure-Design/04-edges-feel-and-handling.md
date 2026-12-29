# ✋ Edges, Feel & Handling

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-27_

**Evidence status:** source-reviewed. Edge sizes come from human-factors standards written for metal and flight hardware, used here as a guide.

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · [Fit & Function](./02-fit-and-function.md) · [Easy Printing](./03-simple-design-easy-printing.md) · **Edges & Feel** · [Looks](./05-looks-proportion-and-finish.md) · [Checklist](./06-design-checklist.md) · [Library](./07-reference-library.md)

## 🎯 Purpose

Make a case with no sharp edges anywhere, that prints cleanly and is comfortable to pick up, hold and press.

## 📑 Table Of Contents

- [How Round Is Round Enough?](#️-how-round-is-round-enough)
- [The Edge That Touches The Bed](#️-the-edge-that-touches-the-bed)
- [Fillet Or Chamfer?](#️-fillet-or-chamfer)
- [Edges People Forget](#-edges-people-forget)
- [Size & Grip](#️-size--grip)
- [Buttons, Texture & Weight](#️-buttons-texture--weight)
- [Troubleshooting](#-troubleshooting)
- [See Also](#-see-also)

<a id="how-round-is-round-enough"></a>
## 🖨️ How Round Is Round Enough?

There are two answers: what keeps the edge from being **unsafe**, and what makes it **pleasant**.

| Source | What It Asks For |
|---|---|
| [NASA-STD-3001 Vol. 2 Rev E](https://ntrs.nasa.gov/citations/20250004555), loose equipment under 0.25 kg | Edges 0.3 mm, corners 0.5 mm |
| Same, 0.25 to 0.5 kg | Edges 0.8 mm, corners 1.5 mm |
| Same, 0.5 to 3 kg | Edges 1.5 mm, corners 3.5 mm |
| Same, fixed or handheld equipment thicker than 6.5 mm | Edges 3.0 mm, corners 13 mm |
| [MIL-STD-1472F](https://www.denix.osd.mil/soh/denix-files/sites/21/2016/03/02_MIL-STD-1472F-Human-Engineering.pdf) (older revision) | Exposed edges at least 0.75 mm |
| [Pollen AM](https://pollen.am/design_for_3d_printing_edges_fillets_ribs/), for printed parts | Outer corners 2 mm or more |

All values are least radii. The table was read from NASA's **Rev E**. [Rev F, dated July 2026, is the current version](https://standards.nasa.gov/standard/NASA/NASA-STD-3001_VOL_2) and its table was not compared here, so check it before quoting these numbers in formal work.

**Practical targets for a printed case** (*judgment*, set at or above the figures above):

| Edge | Target |
|---|---|
| Any edge a finger can reach | 0.5 mm chamfer at the very least |
| Long outside edges of a handheld | 3 mm |
| Vertical corners, seen from above | 6 to 10 mm on a palm-sized case |
| Rim of a port or window | 0.5 to 1 mm |
| Inside edges near wires | 0.5 mm, more where a cable bends over it |

The starter enclosure uses 3 mm on the outside edges and 8 mm on the vertical corners.

<a id="the-edge-that-touches-the-bed"></a>
## 🖨️ The Edge That Touches The Bed

A true quarter-round against the bed starts almost flat in mid-air, so the first few layers droop and feel rough. Prusa's advice is the same: [use a chamfer there instead of a fillet](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135). You can have most of the round and still print it:

![Four edge profiles against the print bed: a square edge that bulges, a quarter circle that droops, a plain 45-degree chamfer, and a round edge that becomes a 45-degree line near the bed](./images/bed-edge-profiles.svg)

| Profile | Feel | Prints Without Support |
|---|---|---|
| Square | Sharp, with a lip from the first layer | ✅ |
| Full round | Best | ❌ Lowest layers overhang too far |
| 45° chamfer | Good; you can feel two soft corners | ✅ |
| **Round, then 45° to the bed** | Nearly the same as full round | ✅ |

```openscad
// Outline of a bed-safe edge of radius R as [inset, height] pairs.
// A circular arc down to its 45-degree point, then the tangent line to the bed.
function bed_safe_edge(R, n = 8) = concat(
    [[R * (2 - sqrt(2)), 0]],
    [for (i = [0 : n]) let (a = 45 * (1 - i / n)) [R * (1 - cos(a)), R * (1 - sin(a))]]);
echo(bed_safe_edge(3)[0]);   // the bed footprint steps in 1.757 mm for R = 3
```

The bed footprint shrinks by `R × (2 − √2)`, or about 0.59 × R per side. That also hides elephant's foot, because the widest line is no longer on the bed. The [starter enclosure](./examples/starter-enclosure/README.md) stacks these outlines in a `hull()`; copy its `soft_block()` module.

<a id="fillet-or-chamfer"></a>
## 🖨️ Fillet Or Chamfer?

| Where | Use | Why |
|---|---|---|
| Vertical corners | Fillet | Costs nothing to print and lets the nozzle keep moving; UltiMaker notes that [rounded corners reduce ringing](https://support.ultimaker.com/s/article/1667337954399) |
| Bottom edge on the bed | Bed-safe round or 45° chamfer | See above |
| Top edge, facing up | Either | A shallow curve shows layer steps; a chamfer looks crisper |
| Under a ledge | 45° chamfer | No support |
| Inside corner with load | Fillet | [Spreads stress](./01-strength-and-reinforcement.md#gussets-fillets--feet) |
| Holes and slots people push things into | Chamfer | Works as a lead-in |

Print the top half upside down and both outside edges of the case are bed edges. That is why the starter lid prints face down.

<a id="edges-people-forget"></a>
## 👥 Edges People Forget

- The **rim of the tray** once the lid is off. You touch it every time you open the case.
- **Port cutouts and vent slots**, inside and outside.
- **Screw countersinks** that end in a knife edge when they reach the face.
- The **thin lip at a seam** when one half is slightly bigger. A [shadow line](./05-looks-proportion-and-finish.md#split-lines) prevents it.
- **First-layer lip and stringing.** Run a fingertip and then a piece of nylon stocking or cotton wool over the part. If it snags, fix it.
- **Belt clips and lanyard loops**, where a small hard edge presses on one spot all day.

NASA's rule for this is short: exposed surfaces must be [free of burrs](https://ntrs.nasa.gov/citations/20250004555). It is a good rule for a bench too.

<a id="size--grip"></a>
## 🖨️ Size & Grip

NIOSH publishes free [hand-tool guidance](https://www.cdc.gov/niosh/docs/2004-164/pdfs/2004-164.pdf) that transfers well to handheld gadgets:

| Use | Guidance |
|---|---|
| Whole hand around it | Handle 1¼ to 2 in across (32 to 51 mm) |
| Fingertip grip | ¼ to ½ in across (6 to 13 mm) |
| High force | Handle longer than the widest part of the hand, usually 4 to 6 in (100 to 150 mm) |
| Surface | Soft or non-slip, no sharp edges, no molded finger grooves |

**Boxes are not round, so compare the distance around them.** Divide the outline's perimeter by π to get the round handle it feels like:

| Device | Outline in the Hand | Equivalent Diameter |
|---|---|---|
| Flipper Zero, from its [published size](https://docs.flipper.net/zero/development/hardware/tech-specs) of 100.3 × 40.1 × 25.6 mm | 40.1 × 25.6 mm | 41.8 mm |
| Starter enclosure | 48 × 21.3 mm | 44.1 mm |

*Our arithmetic*, ignoring rounded corners, which make both a little smaller. Both land inside the NIOSH range. This is a quick check, not an ergonomic study.

- **Try it in cardboard or foam first.** Cut the outline, tape it to the right thickness and hold it for ten minutes. Hallgrimsson's modelmaking book in the [library](./07-reference-library.md) is about exactly this.
- **Avoid finger grooves.** They fit one hand size and force everyone else into the wrong place.
- **Think left- and right-handed.** Put the thumb controls where both can reach, or choose one on purpose.

<a id="buttons-texture--weight"></a>
## 🖨️ Buttons, Texture & Weight

- **Find it without looking.** Recess the power button, raise the one you press most and give one of them a different shape. The same goes for the top and bottom of the case.
- **Guard buttons that matter.** Set them flush or in a shallow dish so a pocket does not press them.
- **Texture where fingers go, smooth where eyes go.** Bambu Studio's [fuzzy skin](https://wiki.bambulab.com/en/software/bambu-studio/parameter/fuzzy-skin) adds grip and hides layer lines, on walls only. Vertical ribs 1 to 2 mm wide also print cleanly and give grip (*judgment*).
- **Put the weight low and central.** A battery at one end makes a handheld tip out of the hand.
- **Add feet.** Four small rubber feet stop sliding, protect the desk and lift the vents clear.
- **Listen to it.** Rattles and creaks make a strong part feel cheap. Foam behind a cable and a tongue at the seam remove most of them.

## 🩹 Troubleshooting

| It Feels Wrong Because | Fix |
|---|---|
| The bottom edge is scratchy | Bed-safe round, or a 0.5 mm chamfer; turn on elephant-foot compensation |
| It digs into the palm | Bigger edge radius on the long sides |
| It slips | Texture or a TPU bumper on the sides, not on the screen face |
| The seam catches a fingernail | Shadow line; check that both halves came out the same size |
| It feels hollow | Ribs on the biggest flat face, then a thicker wall |

## 📎 See Also

- [Looks: Proportion, Seams & Finish](./05-looks-proportion-and-finish.md) for choosing radii that belong together
- [Reference Library](./07-reference-library.md#standards--human-factors) for the standards used here

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
