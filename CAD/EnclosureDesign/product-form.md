# Product Form, Ergonomics & Aesthetics

_Last reviewed: 2026-12-26_

[Enclosure Design Handbook](./README.md) · [Reference Library](./reference-library.md) · [Design Workbook](./design-workbook.md)

The goal is a physical interface that reads clearly and feels deliberate. A beautifully smooth shell that obstructs the USB plug or makes the reset button impossible to reach is a poor enclosure. Start with what the object must do, then give it an appropriate form. The product-design readings in the [reference library](./reference-library.md) develop these principles in more depth.

## Design Vocabulary

| Term | Meaning | Enclosure Application |
| --- | --- | --- |
| Silhouette | Overall outline | A compact rounded rectangle for a hand-held object |
| Proportion | Relationships of size and shape | A display bezel that looks balanced while leaving room for fasteners |
| Visual hierarchy | What draws attention first | Display or primary control dominates; status LEDs and service controls are subordinate |
| Datum | A shared reference plane or line | Align ports, markings and the lid seam to common axes |
| Form language | Repeated geometric and visual choices | Related radii, chamfers, repeatable panel transitions and colors |
| Fillet / roundover | Curved transition between faces | Comfortable grip edge or gradual internal structural transition |
| Chamfer | Beveled transition between faces | Crisp edge break, insertion lead-in or support-friendly underside |
| Recess | Feature set back from a surface | Protect a display, switch, label or fastener head |
| Reveal / shadow gap | Intentional visible separation | Controlled lid seam, allowing measured assembly clearance |
| CMF | Color, material and finish | Matte shell, contrasting control face and legible labels |

## From Hardware Volume To Product Form

1. Establish the smallest viable internal package using the measured component envelope, wiring and finger access.
2. Draw front, side and top views, using simple geometric blocks rather than starting with decoration.
3. Select the primary user-facing surface; place the main task, control or display there.
4. Reserve a quieter service surface for screws, recovery access, labels and connectors as appropriate.
5. Choose an edge treatment, seam, surface finish and restrained visual palette.
6. Inspect the form from normal viewing distances and hold a quick full-scale mockup.

Do not let corner rounding cut into a PCB, screw boss or connector. A large outside corner radius may consume internal diagonal volume. Offset the inner wall while preserving the intended thickness and inspect the resulting corner clearance.

## Shape Families

| Style | Geometry | Advantages | Potential Tradeoff |
| --- | --- | --- | --- |
| Minimal slab | Rounded vertical corners, flat top and bottom, modest edge break | Simple to model and print, clean appearance | Large unsupported faces can flex |
| Instrument | Slightly recessed control face and chamfered perimeter | Protects functional surfaces, strong visual hierarchy | Recesses must allow fingers and connector insertion |
| Rugged utility | Rounded outer shell, protected corners, targeted ribs or replaceable bumpers | Protects exposed edges; useful field grip | Extra bulk, dirt traps and material if exaggerated |
| Modular equipment | Consistent rectangular chassis, replaceable front/end panels | Serviceable and adaptable across projects | More joints, hardware and panel-fit constraints |
| Handheld wedge | Taper or sloping front/control surface | May improve view angle or grip | Orientation and support requirements can become harder |

These are generic original concepts rather than copies of commercial products. Compare their function and fabrication costs with the [workbook](./design-workbook.md).

## Rounded Edges Without Unnecessary Complexity

- Round the plan-view outline (vertical corners) first; it is straightforward to fabricate as a constant-cross-section extrusion.
- Break the upper user-contact edge with a small fillet or chamfer. Retain a flat build-plate face where possible.
- A bottom roundover can create a shallow tangent that overhangs early in printing. Consider a measured bottom chamfer or a different orientation instead.
- Keep a small, consistent family of radii: a dominant silhouette radius, a smaller edge treatment and a separately justified internal root radius. Internal strength and clearances determine internal radii, not cosmetic consistency alone.
- Prefer flat functional patches where a label, gasket, port, rubber foot or screw washer must sit.

For a small palm-sized prototype, compare 2, 4 and 6 mm plan-view radii on otherwise identical sketches. Compare a 0.5 or 1 mm cosmetic edge break in a printed corner coupon. These are proposed comparison values, not design standards.

```text
Top face cross-sections (conceptual, not to scale)

Sharp             Chamfer            Rounded
 ________          ________            ______
|                 /                   /
|                |                   (
|                |                   |

Fast to model     Straight edge       Softer touch;
but harsh         break / lead-in      check overhangs
```

## Make The Interface Read Clearly

| Feature | Practical Approach |
| --- | --- |
| Display | Check real view angle, opening/bezel overlap, reflections and finger clearance for touch |
| Buttons | Provide tactile distinction where useful, a clear label, sufficient travel and room for gloves if required |
| LED | Verify visibility in daylight and darkness; prevent unintended light leaking into adjacent indicators |
| Ports | Align groups where practical, label function and allow the actual large plug body to seat fully |
| Primary orientation | Use an asymmetric feature, label or grip cue when orientation is otherwise ambiguous |
| Seams | Place on a deliberate plane; avoid a sharp seam where the hand presses |
| Screws | Use a coherent visible pattern or locate underneath; preserve easy service access |
| Feet | Establish a stable base and enough clearance for any openings on the bottom |

For more on controls, feedback and understandable interfaces, consult [Don Norman's book](https://www.hachettebookgroup.com/titles/don-norman/the-design-of-everyday-things/9780465072996/?lens=basic-books).

## Finish, Color & Visual Simplicity

- Choose one primary body color and one accent for controls or panels. Use color as a secondary cue in addition to text or shape.
- Establish a small label system with consistent type size, alignment and placement; test contrast with real filament. Print an embossed or recessed label coupon at the actual slicer settings before committing.
- Orient the surface the user sees first to avoid unnecessary supports and place the outer seam away from the most visible or tactile area. A textured build plate can create an intentional surface finish.
- Matte shells show a different texture from glossy ones. Inspect both under actual task lighting and look for seams, fingerprints and inconsistent extrusion.
- Avoid dense decorative vent patterns, gratuitous bevels and ornamental reinforcement. Add details first because they solve grip, airflow, protection, access or assembly needs.
- Apply an external product label, version and ownership identifier where it aids inventory and service; avoid labels that imply a certification the enclosure has not earned.

## Practical Industrial Design Exercises

- **Shape study:** make six front-view thumbnails using the same PCB envelope. Vary only the silhouette and edge family. Choose two to prototype.
- **Touch study:** print three identical corner blocks with different edge transitions. Blind-handle them, note comfort and compare print quality.
- **Interface study:** cut out full-scale port, display and button templates, then operate the actual cables and controls around them.
- **CMF study:** print two small wall samples in each candidate finish. Examine in task lighting and rub handling surfaces.
- **Family study:** design two module sizes with a shared seam height, edge language and labeling pattern without forcing the same internal layout.

Do not confuse personal aesthetic preference with evidence: score comfort, readability, fit, printing and maintenance separately. Record the user task and results.

## Read Next

- [Structural Design & Assembly](./structure-and-assembly.md)
- [Printability, Materials & Fits](./printability-and-fits.md)
- [Design Workbook & Worked Concepts](./design-workbook.md)
- [MIT Industrial Design Lecture Notes](https://www.ocw.mit.edu/courses/15-783j-product-design-and-development-spring-2006/pages/lecture-notes/)
- [Elements of Design: Rowena Reed Kostellow](https://www.louisnelson.com/elements-of-design/)

---

[Enclosure Design Handbook](./README.md) | [CAD Hub](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
