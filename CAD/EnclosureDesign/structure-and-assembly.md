# Structural Design & Assembly

_Last reviewed: 2026-12-26_

[Enclosure Design Handbook](./README.md) · [Reference Library](./reference-library.md) · [Design Workbook](./design-workbook.md)

## Start With The Forces

Identify loads and where they are transmitted: gripping, button pressure, connector insertion/removal, cable pull, tabletop bumps, mounting screws and handling drops. A good design carries these loads through the shell or a supporting chassis rather than through a fragile PCB, solder joint or connector.

For mechanics foundations, see [Engineering Statics](https://engineeringstatics.org/pdf/statics.pdf) and [MIT Mechanics & Materials I](https://ocw.mit.edu/courses/2-001-mechanics-materials-i-fall-2006/pages/lecture-notes/). Printed polymers are process-dependent and directionally variable; bulk datasheet values alone do not establish printed-part strength.

## Choose A Shell Architecture

| Architecture | Useful For | What To Check |
| --- | --- | --- |
| Tray + shallow lid | Simple board and sensor boxes | Board lifted from tray; fastener access; lid alignment |
| Clamshell | Handheld or irregular volumetric package | Seam feel; locating features; connector split lines |
| U-channel and end panels | Connector-dense bench equipment | Panel stiffness; removable panel retention |
| Bezel + back cover | Display-forward device | Display clearance; screen edge protection; button travel |
| Internal chassis + cosmetic shell | Heavy or frequently serviced modules | Chassis-to-shell mounting; avoid loading cosmetic cover |

Choose a simple two-piece design unless a separate panel or chassis removes a real conflict.

## Reinforce Without Making Everything Thick

| Problem | Targeted Feature | Check |
| --- | --- | --- |
| Large panel flex | Long shallow ribs, folded perimeter return or curved panel | Support-free rib shape and interference |
| Tall wall bows | Internal corner ribs, cross-wall or thicker local section | Wiring route and assembly access |
| Boss cracks near base | Filleted root and supporting gussets | Insert installation clearance and root orientation |
| Thin area around port | Rounded cutout corners, local perimeter frame | Plug-body clearance; sufficient ligament between adjacent openings |
| Lid slides under transverse load | Locating lip or overlapping rabbet | Non-interfering mating tolerance |
| Shell cracks at a notch | Increase root radius, remove sharp re-entrant corner | Remaining cross-section and print quality |
| Connector loads board | Panel-mounted socket or supported PCB near connector | Connector vendor requirements, service clearance |

```text
Conceptual sections (not to scale)

Flat wall               Stiffened wall             Boss with gusset
 __________              __________                   | |
                         |   |   |                  __| |__
                         |   |   |                 /  | |  \
                                                   ---------
 Flexible span          Ribs deepen section        Load into base
```

Ribs increase section depth without requiring a solid slab. For a simple homogeneous rectangular beam bent across its thickness, changing the depth changes the section's area moment of inertia as I = b*h^3/12. This explains why shape and rib placement matter, but does not predict a printed shell's actual strength; geometry, welds between layers, material, load direction and stress concentrations must also be considered.

Keep reinforcement modest: use enough for the intended load, not merely more infill or mass. Avoid sharp rib roots and non-printable isolated thin walls. Place ribs where they carry load and leave clear space for electronics and connectors.

## Bosses, Standoffs And Retention

A standoff locates the board and establishes its separation from the floor. A screw boss receives a closure screw or insert. They may look similar but have different load and dimensional requirements.

- Locate board mounting holes from an agreed datum. Use measured hole positions and component heights on both faces.
- Set the standoff height from the actual underside protrusions, required spacing and hardware; check that a screw cannot contact traces or components.
- Use a flat support seat; ensure washers and screw heads miss parts and nearby conductors. Do not clamp an unsupported board edge.
- Avoid slender tall bosses: widen the root where space permits, add an internal fillet and consider ribs connecting toward a stiff section.
- Design closure screw length so the screw engages adequately but does not bottom out or enter a wire/battery volume.
- For threaded inserts, use the actual insert manufacturer's hole diameter, length and boss guidance. Print a coupon using the real filament, insert and installation method. The [SPIROL design paper](https://www.spirol.com/resources/white-papers/how-to-design-the-proper-hole-for-heat-ultrasonic-inserts/) explains how hole geometry influences retention, but its recommendations are not proof of successful FFF installation.

## Select A Closure

| Method | Best Use | Limitations |
| --- | --- | --- |
| Thread-forming screw designed for plastics | Infrequently opened low-load enclosure | Repeated removal can damage threads; use correct pilot geometry |
| Machine screw + captive nut | Field service when insert heating is undesirable | Adds pocket, assembly step and nut-retention requirements |
| Machine screw + compatible heat-set insert | Repeated maintenance | Needs adequate plastic around insert and controlled installation |
| Through-bolt + nut | Accessible assembly with well-supported faces | May protrude inside and outside; use washers where appropriate |
| Snap-fit hook | Quick assembly and low hardware count | Deflection, root strain, creep, tolerances and release access need testing |
| Sliding lid | Access along one clear axis | Needs rail clearance and retention against accidental sliding |
| Magnet or friction cover | Light access panel only | Check accidental separation and effects on adjacent sensors/media |

For everyday repairable electronics, screws plus a simple locating lip are usually a good baseline to compare with more complex closures. Use a mechanically secured cover where accidental opening would create a hazard.

## Snap-Fits And Repeated Use

A useful cantilever clip needs adequate length to flex, a gradual root transition, a lead-in face and an intentional release path. Orient it so the flexure does not primarily pull poorly bonded layers apart. A clip that works once may creep or fatigue under long-term preload.

Evaluate the force and strain in the actual material and geometry. The [Formlabs snap-fit reference](https://formlabs.com/blog/designing-3d-printed-snap-fit-enclosures/) explains joint types and tolerancing across processes; the [OpenSCAD snap-fit notes](../OpenSCAD/05-design-for-printing.md) provide a complementary example. Do not apply one resin or injection-molding strain limit to another printed polymer.

## Other Mechanical Interfaces

- A lip or tongue-and-groove can locate halves and help carry shear. It is not a tested seal.
- A cable clamp or grommet that fits the real jacket should route tension away from delicate solder joints. Avoid pinching or bending cables tighter than their specifications.
- Keep hardware captive where practical; design tool access for assembly and removal.
- Recess a display or port enough to protect it without making operation difficult.
- Place vent slots near relevant airflow routes, preserving adequate material between slots.
- Keep serial labels, fasteners and maintenance access sensible; a printed case alone is neither a tamper-proof boundary nor electromagnetic shielding.

## Verification Questions

| Claim | Test To Establish It |
| --- | --- |
| Lid is stiff enough | Apply a predetermined representative service load to the empty housing and measure deflection |
| Boss survives assembly | Test several printed coupons with actual hardware and planned installation procedure; inspect cracking, rotation and pull-out |
| Clip is reusable | Record opening/closing cycles, visible damage, retention and change in feel |
| Connector is supported | Operate the actual plugs repeatedly, watching board and connector movement |
| Housing resists everyday handling | Use an empty representative mockup and a defined handling test; inspect seams, cracks and retention |

These are proposed bench tests, not certification or physical test results. Never subject an energized, damaged or battery-containing prototype to destructive mechanical tests.

## Read Next

[Printability, Materials & Fits](./printability-and-fits.md) · [Design Workbook](./design-workbook.md) · [Product Form & Aesthetics](./product-form.md).

---

[Enclosure Design Handbook](./README.md) | [CAD Hub](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
