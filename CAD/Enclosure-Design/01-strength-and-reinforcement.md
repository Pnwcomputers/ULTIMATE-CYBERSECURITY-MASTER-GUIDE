# 💪 Strength & Reinforcement For Printed Enclosures

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-31_

**Evidence status:** source-reviewed; stiffness figures marked *our arithmetic* are beam theory, not measurements.

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Navigate:** [Section Index](./README.md) · **Strength** · [Fit & Function](./02-fit-and-function.md) · [Easy Printing](./03-simple-design-easy-printing.md) · [Edges & Feel](./04-edges-feel-and-handling.md) · [Looks](./05-looks-proportion-and-finish.md) · [Checklist](./06-design-checklist.md) · [Library](./07-reference-library.md)

**Prerequisites:** [Walls, Lines & Layers](../OpenSCAD/05-design-for-printing.md#walls-lines--layers) and [Orientation & Strength](../OpenSCAD/05-design-for-printing.md#orientation--strength).

## 🎯 Purpose

Make a case stronger by changing its shape before you make it heavier. This page covers the order to work in, wall and infill choices, and the four features that do most of the work: ribs, gussets, fillets and feet on posts.

## 📑 Table Of Contents

- [Work In This Order](#-work-in-this-order)
- [Layers Decide How It Breaks](#-layers-decide-how-it-breaks)
- [Walls Before Infill](#️-walls-before-infill)
- [Ribs For Flat Panels](#️-ribs-for-flat-panels)
- [Gussets, Fillets & Feet](#️-gussets-fillets--feet)
- [Screw Posts & Bosses](#️-screw-posts--bosses)
- [Stiffen The Open Edge](#️-stiffen-the-open-edge)
- [Bench Tests For A Printed Case](#-bench-tests-for-a-printed-case)
- [Troubleshooting](#-troubleshooting)
- [See Also](#-see-also)

<a id="work-in-this-order"></a>
## 🔄 Work In This Order

| Step | Change | Why It Comes Here |
|---|---|---|
| 1 | Find the load: drop, squeeze, plug force, screw, hanging weight | You can only reinforce a load you have named |
| 2 | Turn the part so that load runs along the layers | Costs nothing |
| 3 | Round every inside corner on the load path | A few cubic millimeters of plastic |
| 4 | Add ribs, gussets and a stiff rim | Large stiffness gain for little material |
| 5 | Thicken walls by a whole line | Adds time and weight everywhere |
| 6 | Change material | Changes fit, print settings and which printer can make it |
| 7 | Raise infill | Often does nothing in a thin case; see [below](#walls-before-infill) |

The order is *judgment*, from cheapest change to most expensive.

<a id="layers-decide-how-it-breaks"></a>
## 🔄 Layers Decide How It Breaks

Printed parts are weaker between layers than along them. How much weaker depends on the material and on the type of load. Bambu Lab publishes both directions for the same filament:

| Property (Bambu Lab Data Sheets) | PLA Basic | PETG Basic | ASA |
|---|---|---|---|
| Tensile strength along layers / across layers | 35 / 31 MPa | 51 / 35 MPa | 37 / 31 MPa |
| Impact strength along layers / across layers | 26.6 / 13.8 kJ/m² | 34.2 / 10.5 kJ/m² | 41.0 / 4.9 kJ/m² |
| Share of impact strength left across layers (*our arithmetic*) | 52% | 31% | 12% |
| Heat deflection temperature at 0.45 MPa | 57 °C | 71 °C | 100 °C |

Sources: [PLA Basic](https://wiki.bambulab.com/filament-acc/abs-asa-pc/bambu_pla_basic_technical_data_sheet.pdf), [PETG Basic](https://store.bblcdn.com/s1/default/cb94589bf7994fdcbfa833badefae9cd/Bambu_PETG_Basic_Technical_Data_Sheet.pdf), [ASA](https://wiki.bambulab.com/filament-acc/abs-asa-pc/6eaf4c432d1d4014a1975e55a55ed00b.pdf). These are the maker's typical values for solid test bars. Your part will differ.

**What this means for a case:** a slow pull across the layers is often survivable, but a *drop* is an impact, and that is where the layer direction hurts most. An independent test shows the pull result can be worse than the data sheets suggest: CNC Kitchen measured [63 MPa flat and 31 MPa standing](https://cnckitchen.com/blog/stop-printing-flat-the-45-secret-for-stronger-parts) for one PLA, and calls about 50% typical.

- A tray printed floor-down has strong walls against squeezing, because the layers run around the box like hoops.
- The same tray is weakest where a wall meets the floor and where a tall post meets the floor. Reinforce those two places first.
- A clip that must bend across layers belongs on a different part or in a different pose. See [Snap Fits](../OpenSCAD/05-design-for-printing.md#snap-fits).

<a id="walls-before-infill"></a>
## 🖨️ Walls Before Infill

A slicer draws walls from both faces inward. At a 0.45 mm line width, a 1.8 mm wall with two or more wall loops is four lines side by side, which is solid plastic. **There is no room for infill, so changing the infill percentage does nothing to that wall** (*our arithmetic*). Most small cases are made almost entirely of walls like this.

| Wall | Lines at 0.45 mm | Stiffness Against 1.8 mm | Use For |
|---|---|---|---|
| 1.35 mm | 3 | 0.42× | Inner tongues, ribs, small covers |
| **1.8 mm** | **4** | **1×** | **General small cases** |
| 2.25 mm | 5 | 1.95× | Larger or knocked-about cases |
| 2.7 mm | 6 | 3.4× | Corners and faces that take impacts |

Stiffness of a flat panel rises with the cube of its thickness (*our arithmetic*). Bayer's design guide says the same thing in shop terms: [each 10% of extra wall gives about 33% more stiffness](https://kompozit.org.tr/wp-content/uploads/2021/11/A_Design_Guide_Part_and_Mold_Design_Engi.pdf). For comparison, Protolabs Network recommends [at least 2 mm for enclosure walls](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) and Voron prints its structural parts with [4 walls, 5 solid top and bottom layers and 40% infill](https://docs.vorondesign.com/sourcing.html).

**Infill starts to matter when a section is thick enough to hold some:** solid blocks, thick lids, chunky brackets. The evidence there is mixed, so don't trust a slogan in either direction.

- CNC Kitchen's hooks, printed standing with 20% infill, held [about 20 kg with two walls and 33 kg with four](https://www.cnckitchen.com/blog/the-effect-of-extrusion-width-on-strength-and-quality-of-3d-prints).
- A 2026 study of small PLA tensile bars found that [infill density (30 to 70%) dominated strength, while one to three contours mainly changed stiffness](https://www.sciencedirect.com/science/article/pii/S2590048X26001032).
- In bending, material near the surface carries most of the load, which favors walls. CNC Kitchen's bars with denser infill near the walls were [roughly 20 to 30% stiffer at the same weight](https://www.cnckitchen.com/blog/gradient-infill-for-3d-prints), though the hooks in the same test gained little.

> [!TIP]
> Need one strong spot, not a strong box? Put a modifier block over it in the slicer and raise the wall count or infill only there. Around heat-set inserts, extra wall loops give the knurls [more plastic to bite into](https://medesignlab.me.wisc.edu/3d-printing/heat-set-inserts/).

---

![Four reinforcement features in side view: a rib on a panel, a gusset between a wall and a floor, an inside fillet, and a cone-shaped foot on a screw post](./images/reinforcement-features.svg)

<a id="ribs-for-flat-panels"></a>
## 🖨️ Ribs For Flat Panels

A rib works because it moves plastic away from the middle of the panel. The lid of the [starter enclosure](./examples/starter-enclosure/README.md) is 1.6 mm thick with ribs 1.35 mm wide and 2 mm tall, 17.5 mm apart:

| Lid | Extra Plastic | Stiffness Along the Ribs |
|---|---|---|
| Plain 1.6 mm plate | none | 1× |
| Same extra plastic spread evenly | 9.6% | 1.32× |
| **Same extra plastic as ribs** | **9.6%** | **2.49×** |

*Our arithmetic*: parallel-axis theorem, same material, bending along the ribs. The `.scad` file prints these values each time it renders, so you can try other sizes.

**How thick should a rib be?** The sources disagree for a reason:

| Source | Rib Thickness Against the Wall | Why |
|---|---|---|
| [Bayer, *Part and Mold Design*](https://kompozit.org.tr/wp-content/uploads/2021/11/A_Design_Guide_Part_and_Mold_Design_Engi.pdf) | About 50 to 66% for polycarbonate | Injection molding: thicker ribs leave sink marks |
| [Pollen AM](https://pollen.am/design_for_3d_printing_edges_fillets_ribs/) | 50 to 70% | Pellet printers with wide nozzles; also suits later molding |
| [Protolabs Network](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) | 75 to 80% | 3D-printed enclosures |
| [Stratasys FDM design guide](https://www.stratasys.com/siteassets/sdm/content---website-storage/design-guides/dg_sdm_fdm_0725a.pdf) | No thinning needed | Printed parts have no sink marks |

**Start here on a desktop printer:** 75% of the wall, rounded to whole lines, so 1.35 mm (3 lines) on a 1.8 mm wall. Two lines is the thinnest worth drawing.

- Run ribs **across** the direction the panel bends, and tie them into posts or walls. A rib that stops in the middle of a panel ends in a stress point.
- Large flat floors also lift off the bed as they cool. Protolabs Network recommends [ribs and rounded corners on big flat areas](https://www.hubs.com/knowledge-base/key-design-considerations-3d-printing/) to spread that stress.
- On an inside face printed upward, ribs need no support. On a face printed downward they would, so choose the pose first.

<a id="gussets-fillets--feet"></a>
## 🖨️ Gussets, Fillets & Feet

| Feature | Use It Where | Starting Size | Source |
|---|---|---|---|
| **Inside fillet** | Every inside corner that carries load | Radius at least 0.15 to 0.2 × wall; for printed parts go bigger, 1 mm or more | [Bayer](https://kompozit.org.tr/wp-content/uploads/2021/11/A_Design_Guide_Part_and_Mold_Design_Engi.pdf): stress climbs sharply below about 0.2. The 1 mm is *judgment* |
| **Snap-arm root fillet** | Base of any bending arm | At least 0.5 × arm thickness | [Protolabs Network](https://www.hubs.com/knowledge-base/how-design-snap-fit-joints-3d-printing/) |
| **Gusset** | Wall to floor, post to wall, bracket corners | 45°, one rib thick, a third to half the height of what it props | Angle for printing; proportions are *judgment* |
| **Foot on a post** | Base of screw posts and pins | 45° cone, 1.5 mm out and up | [Protolabs Network](https://www.hubs.com/knowledge-base/how-design-parts-fdm-3d-printing/) advises a fillet on pins under 5 mm |

**Fillet or 45° chamfer?** Both remove the sharp corner. UltiMaker lists [chamfers and fillets as two ways to reduce stress at a joint](https://support.ultimaker.com/s/article/1667337954399). Inside a tray, where the wall rises from the floor, either prints cleanly. Underneath an overhang, use the chamfer, because a fillet starts nearly flat.

```openscad
// Post with a 45-degree reinforcing foot, standing on z = 0
module post(d, h, foot = 1.5) {
    cylinder(d = d, h = h);
    cylinder(d1 = d + 2 * foot, d2 = d, h = foot);
}
post(d = 7.8, h = 5);
```

<a id="screw-posts--bosses"></a>
## 🖨️ Screw Posts & Bosses

A post fails in one of two ways: it splits along its length because the wall around the hole is thin, or it snaps off at the floor. Thickness fixes the first and a foot fixes the second.

| Source | Plastic Around the Hole or Insert |
|---|---|
| [DigiKey, heat-set inserts](https://www.digikey.com/en/maker/tutorials/2025/intro-to-freecad-part-4-how-to-use-heat-set-inserts) | At least 1.6 mm |
| [CNC Kitchen's table, as collected by Loftsmith](https://loftsmith.com/guides/heat-set-insert-hole-size) | 1.6 mm for M2.5 and M3, 2.1 mm for M4, 2.6 mm for M5 |
| [Stratasys](https://www.stratasys.com/siteassets/sdm/content---website-storage/design-guides/dg_sdm_fdm_0725a.pdf) | 0.080 in (2 mm) beyond the insert |
| [Protolabs Network](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) | One hole diameter, for screws in general |

**Start here:** 1.8 mm, which is four solid lines and clears the 1.6 mm minimum for M2.5 and M3. Hole sizes and depths are in [Fit & Function](./02-fit-and-function.md#screws--heat-set-inserts).

- Tie a tall post to the nearest wall with a gusset, or let two posts share a rib.
- Let the screw pull parts **together** on a flat shoulder. A post that ends 0.3 mm short of the lid bends the lid every time you tighten it.

<a id="stiffen-the-open-edge"></a>
## 🖨️ Stiffen The Open Edge

An open tray is a floppy shape. Its long walls bow in and out until something ties the top edge.

- **A tongue on the lid** that sits inside the rim ties both walls together when closed. The starter lid does this with a 1.35 mm tongue, 2 mm deep.
- **A thicker rim** or a small 45° flange stiffens the tray before the lid goes on.
- **Curved plans beat straight ones.** A long flat side is the weakest face of a box, so add a rib, a shallow bow or a row of vents with solid strips between them (*judgment*).

## 🧪 Bench Tests For A Printed Case

A model can show that parts fit. Only a test on the printed part shows that they hold. **Decide what counts as a pass before you start**, then write down what happened.

| Claim | How To Test It | A Pass Looks Like |
|---|---|---|
| **The lid is stiff enough** | Support the closed, empty case at its edges. Set a known weight in the middle of the lid, such as a 1 L bottle of water (about 1 kg), and measure how far the lid sinks | It sinks less than the free space above your tallest part and springs back |
| **Screw posts survive assembly** | Print several test posts. Fit the real inserts and screws with your usual tools, then tighten and undo each one 10 times | No cracks, and no insert that turns or lifts |
| **A clip can be reused** | Open and close it as often as you expect in its life. Stop at set counts to look at the root and feel the grip | No whitening or cracks at the root, and it still holds |
| **A connector is supported** | Fit an unpowered board. Plug and unplug the real cable 25 times while watching the socket | The board does not shift or bend, and the plug still seats fully |
| **A cable can take a pull** | Mark the jacket where it leaves the case. Hang the weight of the finished device from the cable for a minute | The mark has not moved and the wires inside are still slack |
| **The case survives handling** | Put a dummy weight in an empty case and drop it from the height you expect, on each face and a few corners | The seam stays shut, nothing cracks and nothing rattles |

The claims are a starting list. The weights and counts are *judgment*, so swap in numbers that match how you will use the case. Two of them have something to compare against:

- **Plug force:** a standard USB-C plug takes [5 to 20 N to push in and 8 to 20 N to pull out when new](https://mkfetlabs.com/wp-content/uploads/2021/05/USB-Type-C_Compliance-Document_rev_2_0.pdf) (revision 2.0, 2020). 20 N is about 2 kg of push, and the post behind the socket has to take it every time.
- **Clip life:** there is [no universal cycle count for a printed clip](https://www.goodprints3d.com/blogs/3d/snap-fit-fatigue-pla-petg-nylon-cycle-life). It depends on the strain, root shape, layer direction and temperature, so only your own clip can tell you.

**Write down** the date, printer, filament, layer height, walls, print direction, room temperature and result. Test more than one print, because a single good part can be luck.

> [!WARNING]
> Test empty or dummy-loaded cases only. Never bend, drop or load a case that is powered, damaged or has a battery in it. Wear eye protection when you load a part until it breaks.

These are proposed bench tests, not a certification, and **nobody has recorded results for them here yet**. A pass covers the part you tested, printed the way you printed it.

## 🩹 Troubleshooting

| What Broke | Likely Cause | Fix |
|---|---|---|
| Clean break along a layer at the floor | Drop loaded the wall-to-floor corner across layers | Inside chamfer or fillet, thicker first 3 mm of wall, tougher material |
| Post snapped off | No foot; side load on a tall post | 45° foot, gusset to the wall, shorter post |
| Post split lengthwise | Hole too tight or wall too thin | More plastic around the hole, slightly larger hole, heat-set insert |
| Lid flexes or buzzes | Flat plate with no ribs | Ribs tied into posts; tongue at the rim |
| Raising infill changed nothing | The wall was already solid | Add a line of wall or change the shape |
| Case sagged in a car | Material softened | Compare the [heat figures above](#layers-decide-how-it-breaks) with the worst temperature you expect |

## 📎 See Also

- [Design for 3D Printing](../OpenSCAD/05-design-for-printing.md): orientation, snap-fit strain and materials
- [Fit & Function](./02-fit-and-function.md) for hole sizes, and [Simple Design, Easy Printing](./03-simple-design-easy-printing.md) for choosing the print pose
- [Reference Library](./07-reference-library.md) for the Bayer guides and Slocum's free design text

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
