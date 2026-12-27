# Electronics Enclosure & Industrial Design Handbook

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

_Last reviewed: 2026-12-26_

**A practical design library for attractive, durable, repairable and easily printed electronics housings.** Use it before deciding what a case should look like, how it should be assembled, and how to manufacture it. This is a CAD-tool-neutral companion to the existing [OpenSCAD Design & Prototyping Guide](../OpenSCAD/README.md).

## Purpose

Design the product as a whole, not just a box around a PCB: how it sits in the hand, where cables and fingers go, what loads the shell must withstand, how the parts print, and how a technician opens and repairs it. The focus is fused-filament fabrication (FFF, also called FDM) for low-voltage prototypes and everyday non-safety-critical equipment.

## Function

Use the reference library to learn industrial design, mechanics, plastics joining and additive manufacturing. Then select a housing architecture, choose a coherent visual language, design the structural details, and validate a prototype using recorded requirements.

## Goal

Make the simplest enclosure that reliably meets its intended function, feels intentional, prints without avoidable waste, and remains serviceable. A rendered CAD model is not proof of strength, fit, ingress protection or electrical safety.

## Handbook

| Guide | Use It For |
| --- | --- |
| [Product Form, Ergonomics & Aesthetics](./product-form.md) | Shape, proportions, rounded corners, chamfers, seam placement, finish, tactile controls, design language and concept sketches |
| [Structural Design & Assembly](./structure-and-assembly.md) | Load paths, stiff shells, ribbing, gussets, bosses, standoffs, inserts, clips, fasteners, panels and cable strain relief |
| [Printability, Materials & Fits](./printability-and-fits.md) | FFF orientation, support avoidance, wall/line dimensions, clearances, temperature, RF constraints and printer-specific coupons |
| [Design Workbook & Worked Concepts](./design-workbook.md) | A reusable brief, example dimensions, concept selection, review checklist, validation log and revision record |
| [Reference Library: Books, PDFs, Standards & GitHub](./reference-library.md) | Annotated, prioritized reading lists, open learning resources, manufacturer manuals, CAD libraries and case examples |

## Choose A Starting Architecture

| Project | A Reasonable First Concept | Main Design Question |
| --- | --- | --- |
| ESP32 or Raspberry Pi Pico sensor | Two-piece tray and screwed lid | How to support the board and provide antenna/connector clearance? |
| Handheld display or radio controller | Rounded clamshell or front bezel plus rear shell | Can the user hold, view and operate it comfortably? |
| USB adapter or diagnostic dongle | Compact base and cap with supported plug | Where does connector force go? |
| Raspberry Pi bench node | Vented, serviceable base with removable end panels | Can cables, storage and cooling be serviced? |
| Cyberdeck module or accessory | Modular tray and interchangeable panel | Can modules be removed without dismantling adjacent ones? |

## Design Order

```mermaid
flowchart TD
    A[Define the task and environment] --> B[Measure hardware and user interaction]
    B --> C[Choose two or three simple concepts]
    C --> D[Plan joints, load paths and service access]
    D --> E[Orient parts and design for the printer]
    E --> F[Print fit coupons and a shell prototype]
    F --> G[Verify fit, function and durability]
    G --> H[Record measurements and revise]
    H -->|Re-test changed features| D
```

## Related Repository Guides

- [Circuit Design & Device Engineering](../../HardwareHacking/CircuitDesign/README.md): electrical design and board requirements.
- [Hardware Hacking](../../HardwareHacking/README.md): hardware security context.
- [Cyberdeck Public Reference](../../Cyberdeck/README.md) and [CardputerZero](../../Cyberdeck/docs/CARDPUTERZERO.md): portable device projects.
- [OpenSCAD Mockups & Fit Checks](../OpenSCAD/03-mockups-and-fit-checks.md) and [Design for 3D Printing](../OpenSCAD/05-design-for-printing.md): implementation details.
- [GPS Cradle Tutorial](../OpenSCAD/04-tutorial-gps-cradle.md): existing worked CAD example.

## Evidence & Limits

The handbook is a source-reviewed educational reference; its example dimensions and layouts are proposed starting points, not physically print-tested. Do not rely on hobby-printed housings for mains, fire containment, pressure, safety-critical structural loads, or certified protection. Use suitable rated commercial housings or professional engineering and testing where those requirements apply.

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
