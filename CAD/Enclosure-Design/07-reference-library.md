# 📚 Enclosure Design Reference Library

*Part of the [Enclosure & Case Design Reference](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-12-31_

**Navigate:** [Section Index](./README.md) · [Strength](./01-strength-and-reinforcement.md) · [Fit & Function](./02-fit-and-function.md) · [Easy Printing](./03-simple-design-easy-printing.md) · [Edges & Feel](./04-edges-feel-and-handling.md) · [Looks](./05-looks-proportion-and-finish.md) · [Checklist](./06-design-checklist.md) · **Library**

## 🎯 Purpose

Books, free PDFs, standards, tutorials and code that are worth your time for enclosure work, with one line on what each is good for.

**How this list was made:** each entry was found at its publisher, author, bookseller or repository in December 2026. The free guides and standards marked 📖 were read, at least in the parts used by these guides. **The paid books were not read for this list.** Their notes come from the publisher's description and the subject they cover, so check a preview before buying. Nothing here is copied into this repository; everything is a link to the owner or a public copy.

## 📑 Table Of Contents

- [Start With These](#-start-with-these)
- [Free Guides & PDFs](#️-free-guides--pdfs)
- [Books: Strength, Fit & Making](#️-books-strength-fit--making)
- [Looks & Product Design](#️-looks--product-design)
- [Standards & Human Factors](#-standards--human-factors)
- [OpenSCAD Libraries](#️-openscad-libraries)
- [Case Generators & Other CAD Tools](#️-case-generators--other-cad-tools)
- [Open Hardware To Study](#-open-hardware-to-study)
- [Using Other People's Work](#-using-other-peoples-work)
- [See Also](#-see-also)

<a id="start-with-these"></a>
## 🚀 Start With These

| If You Want | Go To |
|---|---|
| One short free guide to printed enclosures | 📖 [Protolabs Network: Enclosure Design for 3D Printing](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) |
| Real numbers for inserts, walls and infill | 📖 [CNC Kitchen](https://www.cnckitchen.com/blog/tips-and-tricks-for-heat-set-inserts), which tests parts until they break |
| Ribs, bosses, corners and stiffness explained properly | 📖 [Bayer, *Part and Mold Design*](https://kompozit.org.tr/wp-content/uploads/2021/11/A_Design_Guide_Part_and_Mold_Design_Engi.pdf) (free PDF) |
| One book on designing useful printed parts | Smyth, *Functional Design for 3D Printing* |
| One book on why things look and feel right | Lidwell, Holden & Butler, *Universal Principles of Design* |
| A ready-made case from your board's dimensions | [YAPP_Box](https://github.com/mrWheel/YAPP_Box) |
| Rounded shapes and clips in OpenSCAD | [BOSL2](https://github.com/BelfrySCAD/BOSL2) |

<a id="free-guides--pdfs"></a>
## 🖨️ Free Guides & PDFs

| Resource | Good For |
|---|---|
| 📖 [Protolabs Network: Enclosure design](https://www.hubs.com/knowledge-base/enclosure-design-3d-printing-step-step-guide/) | Walls, clearances, bosses, ports, lugs |
| 📖 [Protolabs Network: Parts for FDM](https://www.hubs.com/knowledge-base/how-design-parts-fdm-3d-printing/) and [key considerations](https://www.hubs.com/knowledge-base/key-design-considerations-3d-printing/) | Bridges, overhangs, holes, warping |
| 📖 [Protolabs Network: Snap-fit joints](https://www.hubs.com/knowledge-base/how-design-snap-fit-joints-3d-printing/) | Clip shapes and sizes |
| 📖 [Prusa: Modeling with 3D printing in mind](https://help.prusa3d.com/article/modeling-with-3d-printing-in-mind_164135) | Fillet or chamfer on the bed, gaps, wall sizes |
| 📖 [UltiMaker: model guidelines](https://support.ultimaker.com/s/article/1667337954399) and [designing for FFF](https://ultimaker.com/learn/how-to-design-for-fff-3d-printing/) | Ribs, gussets, fillets, print orientation |
| 📖 [Stratasys FDM design guide](https://www.stratasys.com/siteassets/sdm/content---website-storage/design-guides/dg_sdm_fdm_0725a.pdf) (PDF) | How industrial FDM shops size walls and bosses |
| 📖 [Pollen AM: edges, fillets and ribs](https://pollen.am/design_for_3d_printing_edges_fillets_ribs/) and [engraving](https://pollen.am/design_for_3d_printing_engraving_details/) | Text and corner sizes; written for wide-nozzle pellet printers |
| 📖 [CNC Kitchen: heat-set inserts](https://www.cnckitchen.com/blog/tips-and-tricks-for-heat-set-inserts), [2026 retest](https://www.cnckitchen.com/blog/are-our-heat-set-insert-datasheets-wrong), [45° printing](https://cnckitchen.com/blog/stop-printing-flat-the-45-secret-for-stronger-parts) | Measured strength, not opinion |
| 📖 [Bayer, *Part and Mold Design*](https://kompozit.org.tr/wp-content/uploads/2021/11/A_Design_Guide_Part_and_Mold_Design_Engi.pdf) (PDF copy) | The classic on ribs, bosses, gussets and corners; written for injection molding |
| [Bayer, *Snap-Fit Joints for Plastics*](https://fab.cba.mit.edu/classes/S62.12/people/vernelle.noel/Plastic_Snap_fit_design.pdf) (PDF copy) | The snap-fit math used in the [OpenSCAD track](../OpenSCAD/05-design-for-printing.md#snap-fits) |
| [Slocum, *FUNdaMENTALs of Design*](https://pergatory.mit.edu/resources/fundamentals.html) (MIT, free download) | A full machine-design course: structures, joints and how to think about a problem |
| 📖 [Formlabs: snap-fit enclosures](https://formlabs.com/blog/designing-3d-printed-snap-fit-enclosures/) | Snap-joint types and a worked single-board-computer case, with separate gaps for FDM |
| 📖 [OpenAT Design Guide: strain relief](https://makersmakingchange.github.io/OpenAT_Design_Guide/Design_Elements_For_3D_Printed_Parts/Strain-Relief-And-Cable-Retention.html) and [cable ties](https://makersmakingchange.github.io/OpenAT_Design_Guide/Commercial_Components/Cable-Ties.html) | Holding cables in printed assistive-technology devices |
| 📖 [Espressif: PCB layout design](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32/pcb-layout-design.html) | Antenna clearance for ESP32 modules, housing included |
| [SparkFun: 3D printing with Tinkercad](https://learn.sparkfun.com/tutorials/getting-started-with-3d-printing-using-tinkercad/all) | First enclosure, beginner level |
| [Adafruit: PyGamer snap-fit case](https://cdn-learn.adafruit.com/downloads/pdf/pygamer-snapfit-case.pdf) (PDF) | How a published gadget case is split and assembled |
| [BASF snap-fit calculator](https://ultrasimweb.basf.com/snapfit/) | Checks a clip design; asks you to sign in |

The Bayer PDFs are copies on third-party sites, because the original publisher's pages are gone or were not found. The copy of *Part and Mold Design* gives no clear publication date.

<a id="books-strength-fit--making"></a>
## 🖨️ Books: Strength, Fit & Making

| Book | Good For |
|---|---|
| Clifford T. Smyth, [*Functional Design for 3D Printing*](https://www.goodreads.com/book/show/35575702-functional-design-for-3d-printing), 3rd ed., 2017, ISBN 9780692883211 | Designing around layers, walls and joints on desktop printers. The closest match to this section |
| Redwood, Schöffer & Garret, [*The 3D Printing Handbook*](https://openlibrary.org/books/OL35261996M), 3D Hubs, 2017, ISBN 9789082748505 | Comparing print processes and their design rules |
| Diegel, Nordin & Motte, [*A Practical Guide to Design for Additive Manufacturing*](https://link.springer.com/book/10.1007/978-981-13-8281-9), Springer, 2019 | Deciding when and how to redesign a part for printing |
| Robert A. Malloy, [*Plastic Part Design for Injection Molding*](https://shop.elsevier.com/books/plastic-part-design/malloy/978-3-446-40468-7), 2nd ed., Hanser, 2010 | Why commercial plastic cases look the way they do inside |
| Bonenberger, [*The First Snap-Fit Handbook*](https://shop.elsevier.com/books/the-first-snap-fit-handbook/bonenberger/978-1-56990-595-1), 3rd ed., Hanser, 2016 | Planning snap fits as a whole system: locating, locking and releasing |
| Dustyn Roberts, *Making Things Move*, McGraw-Hill, ISBN 9780071741675 | Hinges, bearings and mechanisms for people who are not mechanical engineers |
| Hunter Scott, [*Designing Electronics That Work*](https://nostarch.com/designingelectronics), No Starch, 2025 | The electronics side of making something that survives real use |
| Alan Cohen, [*Prototype to Product*](https://www.oreilly.com/library/view/prototype-to-product/9781449362959/), O'Reilly, 2015 | What happens between a working board and a finished product |
| Gohde & Kintel, [*Programming with OpenSCAD*](https://nostarch.com/programmingopenscad), No Starch, 2021 | Learning OpenSCAD from a book; Kintel is one of its maintainers |

<a id="looks--product-design"></a>
## 🏗️ Looks & Product Design

| Book Or Page | Good For |
|---|---|
| Lidwell, Holden & Butler, [*Universal Principles of Design*](https://www.quarto.com/books/9780760375167/universal-principles-of-design-updated-and-expanded-third-edition), 3rd ed., Rockport, 2023 | Short, illustrated entries to dip into |
| Don Norman, [*The Design of Everyday Things*](https://www.hachettebookgroup.com/titles/don-norman/the-design-of-everyday-things/9780465050659/), revised ed., Basic Books, 2013 | Making it obvious what to press, pull and open |
| Gail Greet Hannah, [*Elements of Design*](https://archive.org/details/elementsofdesign0000hann), Princeton Architectural Press, 2002 | Kostellow's exercises on form, proportion and what leads |
| Hallgrimsson, [*Prototyping and Modelmaking for Product Design*](https://us.laurenceking.com/products/prototyping-and-modelmaking-for-product-design), 2nd ed., Laurence King, 2019 | Quick foam and card models before you print |
| Lefteri, [*Making It*](https://www.laurenceking.com/products/making-it-third-edition), 3rd ed., Laurence King, 2019 | How everyday products are made |
| Rob Thompson, [*Manufacturing Processes for Design Professionals*](https://www.thamesandhudson.com/products/manufacturing-processes-for-design-professionals), Thames & Hudson, 2007 | A larger, heavily illustrated version of the same idea |
| Ashby & Johnson, [*Materials and Design*](https://shop.elsevier.com/books/materials-and-design/ashby/978-0-08-098205-2), 3rd ed., Butterworth-Heinemann | Choosing materials for feel and character as well as strength |
| Eissen & Steur, [*Sketching*](https://archive.org/details/sketchingdrawing0000eiss), BIS, 2007 | Drawing a product quickly enough to compare ideas |
| 📖 [Dieter Rams: ten principles for good design](https://www.vitsoe.com/us/about/good-design) | A two-minute filter for every feature |
| 📖 [Rowena Reed Kostellow Fund: rectilinear exercise](https://www.rowenagroup.org/methodology/rectilinear) | A free look at the dominant, subdominant and subordinate idea |
| 📖 [Plasticity: continuity explained](https://doc.plasticity.xyz/cad-essentials/continuity-curve-and-surface) | What G1, G2 and G3 corners are |

<a id="standards--human-factors"></a>
## 👥 Standards & Human Factors

| Document | Good For |
|---|---|
| 📖 [NASA-STD-3001 Vol. 2 Rev E](https://ntrs.nasa.gov/citations/20250004555); [Rev F (July 2026) is current](https://standards.nasa.gov/standard/NASA/NASA-STD-3001_VOL_2) | Edge and corner radii, touch temperatures |
| [NASA Human Integration Design Handbook](https://www.nasa.gov/human-integration-design-handbook/) | The reasoning behind that standard |
| 📖 [NIOSH 2004-164: selecting hand tools](https://www.cdc.gov/niosh/docs/2004-164/pdfs/2004-164.pdf) | Grip size and handle shape; a short booklet in the public domain |
| [MIL-STD-1472H](https://quicksearch.dla.mil/qsdocdetails.aspx?ident_number=36903) | Buttons, labels and handles sized for gloves |
| [FAA HF-STD-001B](https://hf.tc.faa.gov/hfds/download-hfds/) | Controls, displays and labeling |
| Tilley & Dreyfuss, [*The Measure of Man and Woman*](https://wiley-vch.de/en/areas-interest/engineering/the-measure-of-man-and-woman-978-0-471-09955-0), 2nd ed., Wiley, 2002 | Hand and body dimensions, drawn to scale |
| 📖 [NASA-STD-8739.4A, Change 4](https://standards.nasa.gov/standard/nasa/nasa-std-87394) | Cable stress relief, bend radii and how tight a cable tie should be |
| 📖 [IEC: IP ratings](https://www.iec.ch/ip-ratings) and [NEMA enclosure types](https://www.nema.org/docs/default-source/products-document-library/nema-enclosure-types.pdf) | What dust and water ratings mean |
| 📖 [USB-IF document library](https://usb.org/documents) | Plug and socket dimensions |

MIL-STD-1472H, HF-STD-001B and the NASA handbook are listed as places to look. Only a 1472F edge-radius figure is used in these guides, and none of the three was read in full.

<a id="openscad-libraries"></a>
## 🖨️ OpenSCAD Libraries

Read [Project Structure](../OpenSCAD/02-project-structure.md) for how to install and pin a library.

| Library | License | Good For |
|---|---|---|
| [BOSL2](https://github.com/BelfrySCAD/BOSL2) | BSD 2-Clause | Rounded boxes, joiners, clips, threads and text on surfaces. Still marked beta, so pin a version |
| [NopSCADlib](https://github.com/nophead/NopSCADlib) | GPL-3.0 | Accurate models of screws, fans, displays and boards for mockups. The README says it is now frozen |
| [Round-Anything](https://github.com/Irev-Dev/Round-Anything) | MIT terms | Give every corner of an outline its own radius |
| [threads-scad](https://github.com/rcolyer/threads-scad) | CC0 | Printed threads |
| [dotSCAD](https://github.com/JustinSDK/dotSCAD) | LGPL-3.0 | Patterns and curves for vents and decoration |
| [Gridfinity Rebuilt](https://github.com/kennetek/gridfinity-rebuilt-openscad) | MIT | Cases and holders that sit on a Gridfinity base |
| 📖 [OpenSCAD's own library list](https://openscad.org/libraries.html) | Various | Finding others |

<a id="case-generators--other-cad-tools"></a>
## 🛠️ Case Generators & Other CAD Tools

| Tool | License | Good For |
|---|---|---|
| [YAPP_Box](https://github.com/mrWheel/YAPP_Box) ([manual](https://mrwheel-docs.gitbook.io/yappgenerator_en/)) | MIT | Board size and cutouts in, OpenSCAD case out. The best first stop |
| [TurboCase](https://turbocase.org/) | Not confirmed | Makes an OpenSCAD case from a KiCad board. Last commit seen was March 2025 |
| [Ultimate Box Maker](https://github.com/jbebel/Ultimate-Box-Maker) | CC BY-NC 3.0 | Simple project box with slide-in panels; no commercial use |
| [KiCad StepUp](https://github.com/easyw/kicadStepUpMod) | AGPL | Moves a KiCad board into FreeCAD so the case and board match |
| [CadQuery](https://github.com/CadQuery/cadquery) ([enclosure example](https://cadquery.readthedocs.io/en/latest/examples.html)) | Apache-2.0 | Python CAD with real fillets and STEP export |
| [build123d](https://github.com/gumyr/build123d) | Apache-2.0 | A newer Python CAD library built on the same kind of kernel |
| [OrcaSlicer infill guide](https://github.com/OrcaSlicer/OrcaSlicer/wiki/strength_settings_infill) | Documentation | Infill settings, with links to a pattern-by-pattern reference |

**Why look past OpenSCAD?** Rounding an edge after the fact is one click or one line in tools with a solid-modeling kernel, and laborious in OpenSCAD. If looks are the main goal, that alone can justify trying one.

<a id="open-hardware-to-study"></a>
## 🎓 Open Hardware To Study

| Project | What to Look At |
|---|---|
| [Adafruit CAD Parts](https://github.com/adafruit/Adafruit_CAD_Parts) (MIT) | Accurate board models for mockups |
| [Flipper Zero 3D models](https://github.com/flipperdevices/flipperzero-3d-models) (GPL-3.0) | A well-proportioned handheld: one leader, soft corners, one accent color |
| [Voron documentation](https://docs.vorondesign.com/sourcing.html) | Structural printed parts with published settings |
| [Raspberry Pi 5 documents](https://pip.raspberrypi.com/categories/892-raspberry-pi-5) | Board outline and hole positions |
| [GPS cradle](../OpenSCAD/examples/gps-cradle/README.md) and [starter enclosure](./examples/starter-enclosure/README.md) | Both are in this repository, with checks you can run |

<a id="using-other-peoples-work"></a>
## 👥 Using Other People's Work

- **Link, don't copy.** Being free to download does not make a PDF free to republish. The Rams principles, for example, are published under a no-derivatives license.
- **Read the license before you remix a model.** "NC" means no selling, and "SA" and GPL mean your version carries the same terms.
- **Old scans on public servers may not be there with permission.** Prefer the publisher or a library.
- **Credit what you used** in the header of your `.scad` file.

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
