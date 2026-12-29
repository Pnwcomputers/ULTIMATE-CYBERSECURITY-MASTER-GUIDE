# 🎨 Looks: Proportion, Seams & Finish

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-27_

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · [Fit & Function](./02-fit-and-function.md) · [Easy Printing](./03-simple-design-easy-printing.md) · [Edges & Feel](./04-edges-feel-and-handling.md) · **Looks** · [Checklist](./06-design-checklist.md) · [Library](./07-reference-library.md)

**Evidence status:** mostly design judgment, tied to published teaching where it exists. Slicer behavior is sourced.

## 🎯 Purpose

Explain why one box looks designed and another looks like a box, in terms you can act on. Nothing here needs artistic talent. Most of it is deciding what matters, lining things up and repeating yourself on purpose.

## 📑 Table Of Contents

- [Seven Changes That Do Most Of The Work](#-seven-changes-that-do-most-of-the-work)
- [Decide What Leads](#️-decide-what-leads)
- [Proportion](#️-proportion)
- [Visual Weight](#️-visual-weight)
- [One Family Of Radii](#️-one-family-of-radii)
- [Split Lines](#️-split-lines)
- [Layer Lines & The Z Seam](#️-layer-lines--the-z-seam)
- [Texture & Color](#️-texture--color)
- [Labels & Icons](#️-labels--icons)
- [How To Study A Product You Like](#-how-to-study-a-product-you-like)
- [Troubleshooting](#-troubleshooting)
- [See Also](#-see-also)

<a id="seven-changes-that-do-most-of-the-work"></a>
## 🆕 Seven Changes That Do Most Of The Work

![The same case twice: a plain square box on the left, and on the right rounded edges, a shadow line below the lid and one orange accent bar](./images/starter-before-after.png)

In rough order of effect for effort (*judgment*):

1. **Round the vertical corners** by 6 to 10 mm, and the long edges by about 3 mm.
2. **Move the seam off-center** and turn it into a thin shadow line.
3. **Line things up.** Screws, ports, labels and vents share a few common lines.
4. **Pick one accent** in one color, and leave the rest alone.
5. **Hide the screws**, or make them neat: same type, same distance from each edge.
6. **Group the vents** into one tidy block instead of scattering holes.
7. **Put the good face on the bed.** One smooth, even surface lifts the whole object.

The right-hand case above uses every one of these except hidden screws, and adds no printed parts beyond the thin accent.

<a id="decide-what-leads"></a>
## 🖨️ Decide What Leads

![Three sketches of device faces: scattered features with no order, the same features arranged with one leader on shared guide lines, and two equal boxes where an off-center seam makes one look slimmer](./images/visual-hierarchy.svg)

Industrial-design teaching based on Rowena Reed Kostellow's work gives every form a role: [dominant, subdominant and subordinate](https://www.rowenagroup.org/methodology/rectilinear). For a gadget that means:

| Role | How Many | Typical Example |
|---|---|---|
| **Dominant** | One | The screen, or the antenna, or one big clean face |
| **Subdominant** | One or two | A knob, a keypad, a handle |
| **Subordinate** | As few as possible | LED, logo, screws, vents |

If you can't say which feature leads, neither can the person looking at it. Make one bigger and the rest smaller or quieter.

**Then line them up.** Draw three or four construction lines across the face, such as the screw line, the screen edge and the centerline. Every feature should sit on at least one. The starter case's accent bar shares its line with the screws and ends on the centerline.

<a id="proportion"></a>
## 🖨️ Proportion

The same teaching material asks you to look at three things: [each part's own proportions, how the parts compare, and the whole seen from every side](https://www.rowenagroup.org/methodology/rectilinear).

- **Avoid almost-equal.** A 70 × 65 face looks like a mistake, but 70 × 48 looks chosen. Do the same with seam height: a third or a quarter reads better than nearly half.
- **Hardware sets the size, so change the rest.** If the board makes the case thick, you can still make it *look* thinner. See [Visual Weight](#visual-weight).
- **Don't chase the golden ratio.** It is one pleasant rectangle among many. Clear differences and good alignment matter more.
- **View it at real size.** Set the CAD view to life size or print the outline on paper. A 3 mm radius looks huge on a zoomed screen and modest in the hand.

<a id="visual-weight"></a>
## 🖼️ Visual Weight

Ways to make a thick case look lighter without moving the board:

| Trick | How | Print Cost |
|---|---|---|
| Off-center seam | Shallow lid, deeper base, so the eye reads two thin layers | None |
| Shadow line | 0.4 to 0.5 mm deep groove at the seam | None |
| Darker lower half | Base in a darker filament than the lid | None |
| Tucked-in foot | Big chamfer or bed-safe round at the bottom | None |
| Slope one side | Thick where the parts are, thin at the edge | Changes the board layout |
| Break up one large flat face | A shallow step, a texture field or a vent block | Little |

Going the other way, a darker, wider base and square lower edges make a desk device look planted.

<a id="one-family-of-radii"></a>
## 🖨️ One Family Of Radii

Mixed radii are the quickest way to look unplanned. Choose one plan radius and derive the others:

- **Nested corners share a center.** Inner radius = outer radius − distance between the two outlines. An 8 mm corner with a 1.8 mm wall gives a 6.2 mm cavity corner. If the inner corner keeps the outer radius, the wall gets thicker in the corner and the border looks uneven.
- **Two or three sizes only:** for example 8 mm plan corners, 3 mm edges and 1 mm small openings.
- **Echo the hardware.** If the screen or the plug has round corners, use that shape elsewhere.

**Softer corners.** A plain fillet jumps from flat to curved, and glossy surfaces show the change as a break in the reflection. Designers call the smoother versions [G2 and G3 continuity](https://doc.plasticity.xyz/cad-essentials/continuity-curve-and-surface). A superellipse is an easy way to get a similar soft outline in OpenSCAD:

```openscad
// Superellipse: |x/a|^n + |y/b|^n = 1. n = 2 is an ellipse; 4-6 reads as a soft rectangle.
module superellipse(size, n = 5, steps = 180) {
    function p(v, half) = half * sign(v) * pow(abs(v), 2 / n);
    polygon([for (i = [0 : steps - 1]) let (a = 360 * i / steps)
        [p(cos(a), size[0] / 2), p(sin(a), size[1] / 2)]]);
}
linear_extrude(height = 12) superellipse([71, 48], n = 5);
```

It takes more room at the corners than a small fillet, so repeat the [corner check](./02-fit-and-function.md#room-around-the-board). On a matte printed part with 0.2 mm layers the difference from a plain large radius is subtle. Spend the effort on proportion first.

<a id="split-lines"></a>
## 🖨️ Split Lines

![Four seam sections: a flush seam that shows any step, two chamfers, a shadow gap, and a tongue inside](./images/seam-options.svg)

Two printed halves never match perfectly, so a seam that pretends not to be there shows every tenth of a millimeter. **Make it a feature.**

- **Shadow gap:** step one part in by 0.4 to 0.5 mm, about 0.8 mm tall. The groove hides a small mismatch and gives the case a deliberate line. The starter case uses 0.45 × 0.8 mm (*judgment*, checked in renders only).
- **Two chamfers:** a 0.4 mm chamfer on both edges. Simplest to print.
- **Tongue inside:** use it with either, for alignment and stiffness.
- **Run the seam to somewhere.** Let it meet the top of a port or follow an edge, and don't let it cut through the middle of an opening or a logo.
- **Keep it level all the way round.** A step in the seam should happen for a reason you can point to.

<a id="layer-lines--the-z-seam"></a>
## 🖨️ Layer Lines & The Z Seam

- **Choose which face shows layers.** The bed face copies the plate, walls show even lines, and shallow curves facing up show steps like a contour map.
- **A shallow dome on top looks worse than a flat top with chamfered edges.** Keep gentle curves in the plan view, where the printer draws them smoothly.
- **Give the Z seam a home.** Every closed loop has to start and stop somewhere. Bambu's wiki explains that a seam [cannot be avoided but can be hidden](https://wiki.bambulab.com/en/software/bambu-studio/seam) on a corner, and it offers aligned, back, nearest and random placement plus a scarf seam. A case that is round everywhere has no corner to hide it, so paint the seam onto the back.
- **Big flat walls show ringing and small faults.** A shadow line, a slight curve or [fuzzy skin](https://wiki.bambulab.com/en/software/bambu-studio/parameter/fuzzy-skin) breaks them up.

<a id="texture--color"></a>
## 🖨️ Texture & Color

- **Contrast texture before color.** Smooth top, fuzzy or ribbed sides: one filament, no waste, better grip.
- **Two colors, plus at most one accent.** The accent belongs on whatever you touch or look for first.
- **Matte hides layers; silk and glossy show them.** Dark matte filament is the most forgiving (*judgment*).
- **Keep the accent on the first two layers** when printing with an AMS. See the [printer profiles](./03-simple-design-easy-printing.md#two-worked-printer-profiles).
- **Color for meaning beats color for decoration.** Red for transmit, or a colored ring around the one port that takes 12 V, is useful and looks intentional.

<a id="labels--icons"></a>
## 🖨️ Labels & Icons

| Rule | Starting Point | Source |
|---|---|---|
| Line thickness | At least 2 nozzle widths, so 0.8 mm or more | [Pollen AM](https://pollen.am/design_for_3d_printing_engraving_details/) |
| Depth | One nozzle width, about 0.4 mm | Same |
| Typeface | Bold, sans serif | Same |
| Position | Top face or a vertical wall, never a downward slope | Same |

- **Engrave rather than emboss** on faces that get handled or sit on the bed (*judgment*).
- **One typeface, two sizes.** Align labels to the port they describe, on the same side each time.
- **Label what isn't obvious:** voltage, polarity, antenna band, TX/RX. Nobody needs "USB".
- **Text on the bed face must be mirrored** in the print pose. Check it in the slicer preview.
- **Print a test tile** with the real text before the full lid.

<a id="how-to-study-a-product-you-like"></a>
## 🎓 How To Study A Product You Like

Learning by looking is quicker than reading. Take one object you enjoy using and write down:

1. Overall size and the ratio of its sides.
2. Which feature leads, and what lines up with it.
3. Where the seam is, and how it is treated.
4. How many different radii you can find.
5. How many colors and textures.
6. Where the screws, vents and labels went.

Then borrow the *decisions*, not the design. Copying another product's shape, logo or trade dress can be an infringement, and it won't fit your board anyway. Good subjects with public files are listed under [Open Hardware to Study](./07-reference-library.md#open-hardware-to-study).

> [!TIP]
> Dieter Rams' [ten principles for good design](https://www.vitsoe.com/us/about/good-design) take two minutes to read. Read them again just before you add one more feature.

## 🩹 Troubleshooting

| It Looks | Usually Because | Try |
|---|---|---|
| Like a brick | Sharp corners, seam in the middle, one color | The [seven changes](#seven-changes-that-do-most-of-the-work) |
| Busy | No clear leader | Group, align, delete |
| Thick | One tall unbroken side | Shadow line, off-center seam, darker base |
| Homemade | Mixed radii, random screws, visible Z seam | One radius family, a screw line, seam on the back |
| Unfinished on top | Supported or stepped surface | Print that face on the bed |

## 📎 See Also

- [Edges, Feel & Handling](./04-edges-feel-and-handling.md)
- [Reference Library: Looks & Product Design](./07-reference-library.md#looks--product-design)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
