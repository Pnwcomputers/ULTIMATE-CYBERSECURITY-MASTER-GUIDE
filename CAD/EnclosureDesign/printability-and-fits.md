# Printability, Materials & Fits

_Last reviewed: 2026-12-26_

[Enclosure Design Handbook](./README.md) · [Structural Design](./structure-and-assembly.md) · [Reference Library](./reference-library.md)

These rules of thumb concern desktop fused-filament fabrication (FFF/FDM). They are planning and coupon-test starting points, not universal tolerances or strength ratings. Refer to [Prusa modeling guidance](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135), [Prusa's material guide](https://help.prusa3d.com/filament-material-guide), and the [FDM design guide from Protolabs Network](https://www.hubs.com/knowledge-base/how-design-parts-fdm-3d-printing/) for additional process context.

## Design For The Build Direction

| Feature | Easier To Fabricate | Common Issue |
| --- | --- | --- |
| Base and separate lid | Each has a broad flat bed-facing surface | An enclosed roof or deep interior needs inaccessible supports |
| Vertical-axis hole | Perimeter traced in XY | Horizontal round hole may sag at its crown |
| Horizontal opening | Teardrop arch, angled top, short tested bridge or separate panel | Rounded horizontal top may require supports |
| Locating lip | Chamfer the lead-in and avoid long unsupported shelves | Elephant foot or overhang may prevent mating |
| Top edge | Cosmetic radius or chamfer supported by lower geometry | Bottom-facing radius can create steep overhangs |
| Cantilever tab | Keep layers along the intended load path if geometry permits | Layer separation at tab root |

Orient for the expected load first, then for finish and support removal. If one orientation cannot satisfy all three, split the model or redesign a feature. Inspect the sliced toolpaths, not just the solid preview. A nominal 45-degree overhang from vertical is a common planning heuristic, not a universal support threshold; verify the printer, filament, cooling and angle convention.

## Set Walls From The Slicer

A CAD wall is not necessarily filled with the exact number of simple parallel lines; the slicer may vary line width, change perimeter ordering or fill gaps. For planning, 0.45 mm nominal line width on an example 0.4 mm nozzle yields approximately:

| Intended Line Count | Nominal Width |
| --- | ---: |
| 2 | 0.90 mm |
| 3 | 1.35 mm |
| 4 | 1.80 mm |
| 5 | 2.25 mm |
| 6 | 2.70 mm |

For a small unloaded desktop enclosure, use 1.8 or 2.25 mm as a candidate wall and compare against a locally reinforced design. Do not use these numbers for certified protection or safety-critical strength. For bases and lids, layer height, top/bottom thickness, panel span, ribs and load matter too. At an example 0.20 mm layer height, a nominal 2.0 mm solid floor represents ten layer heights, but verify the effective first-layer height, sliced paths and fill.

Increase root cross-section, coherent perimeter count and layer bonding where useful rather than assuming very high infill solves every problem. Use the [existing wall and layer guidance](../OpenSCAD/05-design-for-printing.md) for slicer-related detail.

## Clearances And Fit

Measure actual parts with calipers and vendor drawings; record the reference plane and hardware revision. Use a consistent convention: a gap per side is half the total dimensional clearance when both mating sides are symmetric.

| Example | Nominal Relationship |
| --- | --- |
| PCB width 30.0 mm, gap 0.30 mm on each side | Cavity width 30.6 mm |
| Lid tongue outside width 50.0 mm, socket gap 0.25 mm each side | Socket inside width 50.5 mm |
| Cylindrical pin diameter 8.0 mm, diametral gap 0.40 mm | Hole diameter 8.40 mm; radial gap 0.20 mm |

The actual printed clearance also includes both parts' errors, surface texture, local warping and first-layer flare. Do not treat a slicer's compensation number as an interchangeable CAD tolerance.

### Coupon Ladder

| Coupon | Candidate Variations To Compare |
| --- | --- |
| Lid lip and rail | 0.15, 0.25, 0.35, 0.50 mm per side |
| PCB slot | 0.15, 0.25, 0.35, 0.50 mm per side |
| Round plug or dowel (non-safety-critical) | 0.10, 0.20, 0.30, 0.50 mm diametral enlargement |
| Boss and insert | Manufacturer nominal bore plus small labeled offsets; test actual insert installation |
| Label and vent | Multiple feature widths around the actual extrusion-width range |

These are suggested test points, not guaranteed fit ranges. Match coupons to production material, orientation, layer height, line width, perimeter settings, cooling, and first-layer compensation. Check the part after it cools. A different printer, spool, orientation or joint length may need new tests. The repository has [existing mockup and coupon examples](../OpenSCAD/03-mockups-and-fit-checks.md).

## Materials For Everyday Electronics Enclosures

| Material | Possible Role | Things To Verify |
| --- | --- | --- |
| PLA | Rapid form and fit studies; cool, indoor, low-load uses | Heat deformation, creep, impact and long-term load |
| PETG | General-purpose functional prototype and serviceable housings | Stringing, dimensional behavior, creep and layer bonding |
| ASA | Outdoor prototype where UV exposure is relevant | Warping, ventilation during printing, formulation-specific UV and temperature data |
| ABS | Tougher/warmer-environment candidate, depending on grade | Warping, emissions controls, thermal requirements |
| PC or PC blend | Higher-temperature or mechanically demanding candidate | Printer capability, moisture, process and specific material properties |
| PA / nylon | Flexible or tough mechanical features when appropriate | Moisture conditioning, creep, dimensional changes and exact grade |
| TPU | Replaceable grips, bumpers and flexible interfaces | Hardness, bonding/retention, compression and deformation |
| Fiber-filled filaments | Stiffer selected parts | Abrasive nozzle wear, possible reduced interlayer strength, electrical/RF properties |

Consult the actual filament technical datasheet: glass transition, heat deflection temperature, temperature test method, impact data and printing conditions may vary markedly by formulation. Evaluate temperature with the actual powered device under expected maximum duty and ambient, safely instrumented. No material choice automatically establishes fire resistance of the assembled product.

Follow printer and filament ventilation instructions. Do not use a hobby print to replace a mains or fire-rated enclosure, battery safety enclosure, pressure vessel, or safety-critical part.

## Electronics Integration

- PCB models should include top and underside component envelopes, actual board thickness and mounting holes. Vendor CAD and KiCad STEP export are useful references; do not assume imported models include every connector, cable or populated part. See [KiCad PCB Editor documentation](https://docs.kicad.org/master/en/pcbnew/pcbnew.html).
- Model plugged-in cables, cable exits, panel-mounted connector hardware, antenna sweep and tool clearance, not only sockets.
- Keep antennas away from interfering structures according to the exact board/module vendor's antenna keepout and verify RF performance with the assembled case. [ESP32 hardware guidance](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32/pcb-layout-design.html?highlight=antenna) explicitly considers the impact of the product housing. Metal, conductively filled plastics, wiring, batteries and user hands can change radio behavior.
- Design heat flow from the heat source to the environment. More vent holes are not automatically better; placement, natural or forced airflow, heat sources and ambient temperature all matter. Do not claim a sealed enclosure cools adequately without measurement.
- Avoid constraining or compressing a battery. Use manufacturer-defined clearances and safe retention; use a suitably rated holder or housing where required.
- Treat gaskets, seams and screw holes as possible ingress paths. Hobby print porosity, gaps and joint details make ingress protection uncertain. Never claim an IP rating without appropriate testing under the applicable standard; see the [IEC explanation](https://www.iec.ch/ip-ratings).
- A typical unfilled plastic enclosure is not an electromagnetic shield. Use a designed and evaluated solution for electromagnetic compatibility or electrostatic discharge, not a cosmetic conductive coating assumed to be sufficient.

## Print Review Checklist

- [ ] Units are millimeters and the exported geometry has the expected size.
- [ ] Each part has a stated orientation, accessible supports if any, and no hidden support trapped in an internal cavity.
- [ ] Inspect perimeters, tiny features, bridges, bottom layers, internal solid fill and top-surface finish in slicer preview.
- [ ] Verify critical gaps and holes with coupons, then revise CAD parameters.
- [ ] Check screws, inserts, knobs, label legibility and interface alignment on actual printed parts.
- [ ] Record fit, load testing, print cost/time and operating-temperature observations.

Read the [worked concepts and validation worksheet](./design-workbook.md) to capture results, then the existing [OpenSCAD print design guide](../OpenSCAD/05-design-for-printing.md) to apply them.

---

[Enclosure Design Handbook](./README.md) | [CAD Hub](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
