# 🔩 Fit & Function: Boards, Ports, Lids & Fasteners

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-31_

**Evidence status:** source-reviewed. The clearances are starting points until you print a gauge on your own machine.

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · **Fit & Function** · [Easy Printing](./03-simple-design-easy-printing.md) · [Edges & Feel](./04-edges-feel-and-handling.md) · [Looks](./05-looks-proportion-and-finish.md) · [Checklist](./06-design-checklist.md) · [Library](./07-reference-library.md)

**Prerequisites:** [Tolerances & Fits](../OpenSCAD/05-design-for-printing.md#tolerances--fits) and [Measure First](../OpenSCAD/03-mockups-and-fit-checks.md#measure-first).

## 🎯 Purpose

Get the board in, the plugs in and the lid on, first time. Clearance values for sliding fits already live in [Tolerances & Fits](../OpenSCAD/05-design-for-printing.md#tolerances--fits). This page covers the choices around them: how a board is held, how big an opening must be, and which closure to use.

## 📑 Table Of Contents

- [Design From The Inside Out](#️-design-from-the-inside-out)
- [Room Around The Board](#-room-around-the-board)
- [Holding The Board](#-holding-the-board)
- [Ports, Buttons & Screens](#-ports-buttons--screens)
- [Cables That Leave The Case](#-cables-that-leave-the-case)
- [Choosing A Closure](#-choosing-a-closure)
- [Screws & Heat-Set Inserts](#️-screws--heat-set-inserts)
- [Batteries](#-batteries)
- [Heat & Vents](#️-heat--vents)
- [Antennas](#-antennas)
- [Dust & Water](#️-dust--water)
- [Troubleshooting](#-troubleshooting)
- [See Also](#-see-also)

<a id="design-from-the-inside-out"></a>
## 🏗️ Design From The Inside Out

1. **Measure the hardware**, or measure it from a photo that includes a ruler or scale at the same distance as the part. Check one known dimension to confirm the scale.
2. **List what a person touches:** plugs, buttons, screen, card slot, antenna, screws.
3. **Mock up the hardware** with its plugs inserted and its cables bent. See [Mockup Recipes](../OpenSCAD/03-mockups-and-fit-checks.md#mockup-recipes).
4. **Decide how it opens and how the board goes in.** Many first cases fit on screen and cannot be assembled.
5. **Wrap the case around that**, then work on [edges](./04-edges-feel-and-handling.md) and [looks](./05-looks-proportion-and-finish.md).

> [!TIP]
> Still designing the board? Pick the enclosure shape first. Enclosure maker OKW advises [choosing the enclosure before finalizing the PCB](https://www.okwenclosures.com/en/technical_data/how_to_specify_enclosures.html), while connectors and mounting holes can still move.

<a id="room-around-the-board"></a>
## 🔌 Room Around The Board

| Gap | Starting Point | Source |
|---|---|---|
| Board edge to wall, square corners | 0.5 mm | [Protolabs Network](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/): 0.5 mm around internal parts. [Formlabs](https://formlabs.com/blog/designing-3d-printed-snap-fit-enclosures/) is more cautious for FDM at 1.5 to 2 mm |
| Board in a snap latch | 0.30 mm | [GPS cradle tutorial](../OpenSCAD/05-design-for-printing.md#tolerances--fits) |
| Above the tallest part | 0.5 mm, more under a flat lid that can be pressed | *Judgment* |
| Below the board | Longest solder joint or pin plus 1 mm | *Judgment* |
| Parts that must slide | 0.3 mm or more | [Prusa](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135) |

**The rounded-corner trap.** Big round case corners look and feel good, but they cut across the square corners of the board inside. The gap at the corner shrinks faster than you expect:

```openscad
// Distance left between a board corner and a rounded cavity corner.
// cav_r = cavity corner radius, gap = board edge to wall, pcb_r = board corner radius
function corner_gap(cav_r, gap, pcb_r) =
    cav_r - (sqrt(2) * (cav_r - gap - pcb_r) + pcb_r);
echo(corner_gap(6.2, 1.2, 3));   // 0.37 mm left
echo(corner_gap(6.2, 0.5, 3));   // -0.62: the board hits the corner
```

*Our arithmetic*, valid when `cav_r` is larger than `gap + pcb_r`. The [starter enclosure](./examples/starter-enclosure/README.md) stops the build if this gap gets too small. Three ways out: more gap, a smaller case radius, or a board with rounder corners.

<a id="holding-the-board"></a>
## 🔌 Holding The Board

| Method | Good For | Watch Out For |
|---|---|---|
| **Posts + screws** | Boards with mounting holes | Post height sets the plug height, so check the ports |
| **Lid clamps the board** | Small cases: one set of screws holds everything | Clamp on the hole pads only, never on components |
| **Ledges + snap latches** | Boards with no holes | See [PCB Ledges & Snap Latches](../OpenSCAD/04-tutorial-gps-cradle.md#step-10-pcb-ledges--snap-latches) |
| **Slots in the side walls** | Long, narrow boards | Tolerance builds up over the length |
| **Locating pins + one screw** | Quick access | Pins under 5 mm are weak; [give them a base fillet](https://www.hubs.com/knowledge-base/how-design-parts-fdm-3d-printing/) |

- **Plug forces go into the board, then the case.** Put a post or ledge right behind each connector so pushing in a cable does not bend the board.
- **Trust the board in your hand over a drawing.** Raspberry Pi's own drawings say their dimensions are [approximate and for reference only](https://pip.raspberrypi.com/categories/892-raspberry-pi-5).
- Two tight holes locate a board. Make the other holes slightly oversize so small errors do not fight each other (*judgment*).

<a id="ports-buttons--screens"></a>
## 🌐 Ports, Buttons & Screens

**Size the hole for the plug body, not for the socket.** This is the most common enclosure mistake, because the socket is what you see on the board.

| Opening | Size | How It Was Worked Out |
|---|---|---|
| USB-C plug | 14.35 × 8.5 mm | Largest standard plug body, [12.35 × 6.5 mm in the USB-IF compliance document](https://mkfetlabs.com/wp-content/uploads/2021/05/USB-Type-C_Compliance-Document_rev_2_0.pdf), plus 1 mm per side |
| Other plugs | Measured plug body plus 1 mm per side | [Protolabs Network](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/): 2 mm total |
| Screw passing through | Screw diameter + 0.25 mm at least | Same source; printed holes usually need more, see [Holes & Bosses](../OpenSCAD/05-design-for-printing.md#holes--bosses) |

The USB figure comes from revision 2.0 (2020), read from a copy on a test lab's site. Check the [USB-IF document library](https://usb.org/documents) for a newer revision. Plugs with locking screws and thick magnetic or right-angle adapters are bigger.

- **Give rectangular openings 45° top corners.** They shorten the bridge, so the edge comes out clean. Model the plug body too: in the starter enclosure, 4 mm corner cuts looked fine but clipped the plug, and only the [clash test](../OpenSCAD/03-mockups-and-fit-checks.md#clash-testing) showed it.
- **Recess the wall if the plug cannot reach.** A plug must seat fully. If the wall is thicker than the exposed metal of the plug, thin it locally around the opening.
- **Buttons:** a separate cap needs a sliding fit all round and a flange so it cannot fall out. A flexing tab cut into the wall needs no extra part, but it must bend *along* the layers.
- **Screens:** let the window bezel cover the inactive border and slope the edge toward the glass, so a finger can reach the corners. Never let the case press on the glass.

## 🧷 Cables That Leave The Case

Sooner or later someone trips over a permanently attached cable. **The pull has to stop at the case, not at a solder joint.** NASA's wiring standard states the goal plainly: [wires leaving a connector must be stress relieved](https://standards.nasa.gov/sites/default/files/standards/NASA/A/4/nasa-std-87394a_w_change_4_0.pdf) (NASA-STD-8739.4A, Change 4).

| Method | Good For | Watch Out For |
|---|---|---|
| **Cable-tie anchor** inside the case | Round cables of any size; the default choice | Needs room beside it to feed the tie |
| **Clamp bar** with two screws | Heavy cables, or cables you will replace | Screws need inserts and solid posts |
| **Cable gland** in the wall | Outdoor or rough use | Needs a thick flat wall and room for the nut |
| **U-notch closed by the lid** | Light, pre-made cables with plugs on them | Holds lightly; see [Cable Entry Notch](../OpenSCAD/04-tutorial-gps-cradle.md#-step-9-cable-entry-notch) |
| **Plain rubber grommet** | Protecting the jacket from the edge of the hole | It does not hold the cable unless it grips. Add an anchor behind it |

The choices and warnings in this table are *judgment*. The [OpenAT Design Guide](https://makersmakingchange.github.io/OpenAT_Design_Guide/Design_Elements_For_3D_Printed_Parts/Strain-Relief-And-Cable-Retention.html) also shows a printed zigzag channel that holds a thin cable without hardware. It advises against hot glue, because the heat can warp the print and the joint is hard to repair.

**Four rules for any of them:**

1. **Grip the outer jacket, not the wires inside.** Hold it firmly [without crushing it](https://qidi3d.com/blogs/guides/3d-printed-electronics-enclosure). NASA's test for a cable tie is a good one: tight enough that it [does not slide, but not so tight that it dents the wires](https://standards.nasa.gov/sites/default/files/standards/NASA/A/4/nasa-std-87394a_w_change_4_0.pdf).
2. **Leave slack inside.** The wires between the anchor and the board should stay loose when you pull hard on the outside (*judgment*).
3. **Don't bend it tightly.** Use the cable maker's figure. Without one, start at a bend radius of 6 × the cable's diameter, which cable maker Tensility gives as [typical for its own cables](https://forum.digikey.com/t/tensility-cable-bending-radius/29660). That is 24 mm for a 4 mm cable, so plan the space for it.
4. **Round the exit hole on both sides**, at least 0.5 mm. See [Edges People Forget](./04-edges-feel-and-handling.md#edges-people-forget).

**A small anchor to copy.** The tie passes through the tunnel under the cable, so tightening it pulls the cable down into the groove. OpenAT suggests ties [at least 3 mm wide and 1 mm thick](https://makersmakingchange.github.io/OpenAT_Design_Guide/Commercial_Components/Cable-Ties.html); measure yours.

```openscad
// Cable-tie anchor: the cable runs along X in the groove, the tie goes under it along Y.
// Stands on the case floor (z = 0). Leave about 5 mm free on both sides for the tie.
module tie_anchor(cable_d, tie_w = 3, tie_t = 1, gap = 0.5) {
    slot   = [tie_w + 2 * gap, tie_t + 2 * gap];   // tunnel for the tie
    roof   = 2;                                    // plastic between tie and cable
    groove = cable_d / 3;                          // less than half, so the tie can squeeze
    size   = [slot[0] + 6, cable_d + 4, slot[1] + roof + groove];
    difference() {
        translate([-size[0] / 2, -size[1] / 2, 0]) cube(size);
        translate([-slot[0] / 2, -size[1], -0.01]) cube([slot[0], 2 * size[1], slot[1] + 0.01]);
        translate([0, 0, slot[1] + roof + cable_d / 2]) rotate([0, 90, 0])
            cylinder(d = cable_d, h = size[0] + 1, center = true, $fn = 48);
    }
}
tie_anchor(cable_d = 4);
```

The other sizes are *judgment*. The anchor renders cleanly in OpenSCAD 2021.01, and the starter enclosure's support checker passes it with a 4 mm bridge. **It has been checked in CAD only, not printed or pull-tested.** Because it stands on the floor, a hard pull loads it across the layers. Round the edges the jacket rests on, keep the block low, put it against a wall where you can, and try it with the [cable pull test](./01-strength-and-reinforcement.md#-bench-tests-for-a-printed-case).

<a id="choosing-a-closure"></a>
## 🔀 Choosing A Closure

Start from how often it will be opened.

| Opened | Use | Why |
|---|---|---|
| Never, or once | Friction-fit lid, or glue on plain mating faces | No hardware, clean outside |
| A few times | Screws straight into plastic | Cheap; hole wears each time. Hole about [0.25 mm under the screw size](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) |
| Regularly | Machine screws in heat-set inserts | Threads last and clamping is firm |
| Often, no tools | Snap lid with a visible thumb notch | Design it by strain: [Snap Fits](../OpenSCAD/05-design-for-printing.md#snap-fits) |
| Constantly | Sliding lid, magnets or a [cam latch](../OpenSCAD/07-mechanical-movements.md#cam--follower-enclosure-latch) | Nothing bends |

**Whichever you pick, add a tongue.** A lip on the lid that sits inside the base lines the halves up, hides small gaps and stiffens the rim. Start with 0.20 mm per side for a snug slide.

**Snap lids that survive:** Protolabs Network suggests [clips at least 5 mm wide, a root fillet of at least half the arm thickness, a taper toward the tip and lugs that stop the parts sliding sideways](https://www.hubs.com/knowledge-base/how-design-snap-fit-joints-3d-printing/). It also warns against arms built upright, because they bend across layers.

**Let it be opened.** Leave a coin slot, a thumb scallop or a visible screw. A case that must be pried gets damaged the first time.

<a id="screws--heat-set-inserts"></a>
## 🖨️ Screws & Heat-Set Inserts

Always use the insert maker's own table. These values are from [CNC Kitchen's inserts, as collected by Loftsmith](https://loftsmith.com/guides/heat-set-insert-hole-size):

| Thread | Hole Diameter | Least Plastic Around It |
|---|---|---|
| M2 | 3.2 mm | 1.3 mm |
| M2.5 | 4.0 mm | 1.6 mm |
| M3 | 4.0 mm | 1.6 mm |
| M4 | 5.6 mm | 2.1 mm |
| M5 | 6.4 mm | 2.6 mm |

- **Allow for holes that print small.** CNC Kitchen's own 2026 retest found [4.2 mm in CAD best for its M3 insert with a 4.0 mm nominal hole](https://www.cnckitchen.com/blog/are-our-heat-set-insert-datasheets-wrong), and suggests adding 0.2 to 0.3 mm for small inserts.
- **Make the hole about 1 mm deeper than the insert**, so melted plastic has somewhere to go, and [keep it straight with no chamfer](https://www.cnckitchen.com/blog/tips-and-tricks-for-heat-set-inserts).
- **Iron temperature:** 10 to 20 °C above the print temperature, or about 225 °C for PLA and 245 °C for PETG, from the same page.
- **Bring the screw in from the far side where you can.** An insert pressed in from the top of a post and loaded by a screw from below is pulled deeper instead of out (*judgment*). Small cases that clamp from the top, like the starter enclosure, give this up for simplicity.
- **Print one boss first.** The starter enclosure's `gauge` part has one standoff and the USB opening in a small coupon.

<a id="batteries"></a>
## 🔋 Batteries

> [!WARNING]
> A lithium pouch cell that is pierced, crushed or bent can catch fire. Give it a smooth, hard-walled pocket with no screws, posts, ribs or sharp print edges pointing at it. A pouch that swells is a fault: stop using it and dispose of it as hazardous waste.

- **Leave room to grow.** Pouch cells get thicker with age. A cell maker's guidance is to [take the allowance from the cell supplier, because no single percentage fits every cell](https://www.batterypkcell.com/news/lipo-battery-thickness-tolerance-and-swelling-allowance-for-enclosure-design/), and never to clamp the pouch to a fixed thickness.
- **Hold it at the edges or with thin foam tape**, not with a hard lid.
- **Keep screws out of reach.** Check that a screw one size too long still cannot touch the cell.
- **Route the wires** through a rounded notch with slack, and keep the pouch away from the charger chip and regulator.

<a id="heat--vents"></a>
## 🖨️ Heat & Vents

Most plastics [insulate, so heat stays inside](https://ecadcam.com/thermal-management-in-product-design-venting-heat-sinks-and-airflow-in-cad/) unless air carries it out.

- **Low inlets, high outlets**, near the warm part, and not blocked by the desk or a hand. The same source gives these rules.
- **Slots with 45° pointed tops** print cleanly in a standing wall. Leave wall between slots at least as wide as the slot (*judgment*).
- **Measure before you add a fan.** Run the board in the closed case for an hour at full load and read its own temperature sensor.
- **Check the plastic.** PLA Basic deflects at [57 °C](https://wiki.bambulab.com/filament-acc/abs-asa-pc/bambu_pla_basic_technical_data_sheet.pdf) under a light load, which a hot component or a parked car can reach.
- **Check the hand.** NASA's human-factors standard (Rev E) treats a skin temperature of [15 to 43 °C as normal and 43 to 49 °C as painful](https://ntrs.nasa.gov/citations/20250004555). That is the skin, not the case, but a surface well under 43 °C is a sensible target for something you hold.

## 📶 Antennas

A case can shorten the range of a radio that worked well on the bench. For its modules with an on-board PCB antenna, such as many ESP32 boards, Espressif asks you to [consider the housing, keep a clear area around the antenna inside it and test the finished product](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32/pcb-layout-design.html#general-principles-of-pcb-layout-for-modules-positioning-a-module-on-a-base-board).

| Source | Room To Leave Around A PCB Antenna |
|---|---|
| [Espressif, ESP32](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32/pcb-layout-design.html) (the [ESP32-S3 page](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32s3/pcb-layout-design.html) says the same) | At least 15 mm in all directions |
| [Microchip, RNBD350 Bluetooth module](https://onlinedocs.microchip.com/oxy/GUID-0694B390-A057-4C70-9143-0742043DE4D8-en-US-4/GUID-6B01B06C-9FD8-44B7-A637-AB6E30C81E99.html) | 10 mm in all directions, 31.75 mm to metal, and no contact with a plastic case |
| [Digi, XBee S2C Zigbee module](https://docs.digi.com/resources/documentation/Digidocs/90002002/Reference/r_design_notes_pcb.htm) | 25.4 mm (1 in) to a metal chassis or mounting structure |

Each figure belongs to that maker's module, so look yours up. A pocket-sized case often can't give 15 mm on every side. When it can't, spend the space in this order (*judgment*):

1. **Put the antenna end of the board at an outside wall**, away from the hand that holds the case.
2. **Move metal away first:** battery, screws, heat-set inserts, USB shells, foil labels and coiled wires.
3. **Leave an air gap to the plastic** and keep thick ribs and posts out of that corner.
4. **Use plain filament there.** Carbon-fiber and metal-filled filaments [can be conductive or lossy](../OpenSCAD/05-design-for-printing.md#materials-for-field-gear).
5. **Still short of range? Use a module with an antenna connector** and bring the antenna outside. Digi says the same for any [metal enclosure](https://docs.digi.com/resources/documentation/Digidocs/90002002/Reference/r_design_notes_pcb.htm).

**Check it with the case closed.** Note the signal strength and transfer speed on the bare board, then repeat with everything assembled, in the same spot, on the same channel and held as you would use it. [Shielding & enclosure effectiveness](../../SDR/nanovna/06-cables-filters-other-uses.md#67-shielding-and-enclosure-effectiveness) covers measuring it properly.

<a id="dust--water"></a>
## 🖨️ Dust & Water

An [IP rating](https://www.iec.ch/ip-ratings) is a test result for a finished product, not a design feature. The first digit covers solids and the second covers water. [NEMA types](https://www.nema.org/docs/default-source/products-document-library/nema-enclosure-types.pdf) are the North American counterpart. **Do not label a printed case with a rating nobody tested.**

For outdoor use without a claim: put openings underneath, add a drip edge above the seam, seat a TPU or O-ring gasket on a smooth flat face, and use a rated cable gland. If the project really needs to stay dry, buy a rated box and print only the insides (*judgment*).

## 🩹 Troubleshooting

| Problem | Likely Cause | Fix |
|---|---|---|
| Cable will not seat | Hole sized for the socket, or wall too thick | Plug body + 1 mm per side; thin the wall locally |
| Board fits but the lid will not close | Tall part or cable bend not modeled | Add it to the mockup and re-run the clash test |
| Board jams in one corner | Rounded cavity corner | Use the [corner-gap formula](#room-around-the-board) |
| Holes do not line up | Every hole is tight | Two locating holes, the rest oversize |
| Cable pulls loose, or a wire breaks at the board | Nothing grips the jacket | [Anchor the cable](#-cables-that-leave-the-case) and leave slack inside |
| Wi-Fi or Bluetooth is weaker in the case | Metal, battery or plastic too close to the antenna | See [Antennas](#-antennas) |
| Lid rattles | No tongue, or gap too large | Tongue at 0.20 mm per side |
| Insert went in crooked | Hole too tight or iron too cool | Larger hole; press the last tenth with a cold flat plate |

## 📎 See Also

- [Mockups & Fit Checks](../OpenSCAD/03-mockups-and-fit-checks.md) for the clash test and gauges
- [Shielding & enclosure effectiveness](../../SDR/nanovna/06-cables-filters-other-uses.md#67-shielding-and-enclosure-effectiveness) if there is an antenna inside
- [Design Checklist & Quick Numbers](./06-design-checklist.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
