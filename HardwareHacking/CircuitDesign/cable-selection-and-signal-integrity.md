# 🔌 Cable Selection, Signal Loss & Run Lengths

**⚡ Jump to:** [7. Field Acceptance Checklist](#-7-field-acceptance-checklist)

[Back to Circuit Design](./README.md#wiring-network-connectors--data-cables) · [Cabling deep reference](../../Cabling/README.md) · [LAN TAPs and packet visibility](../../Documentation/network-taps-and-packet-visibility.md) · [NanoVNA bench guide](../../SDR/nanovna/README.md)

## 🎯 Purpose

Use this guide when planning a new cable run or troubleshooting a link that works on the bench but fails in the wall, rack or field. Identify the **signal**, **connector at each end**, **performance required**, **installed length**, **power needs** and **environment** first. A cable that clicks into place may carry the wrong signal, lack required power conductors or fail at the target speed.

<a id="1-choose-the-link-before-the-cable"></a>
## 🔀 1. Choose The Link Before The Cable

![Four cable families: twisted-pair copper solves local data and optional power, fiber solves optical reach and isolation, AV cable is chosen for the exact signal, and RF coax is chosen for impedance and loss at frequency.](../../assets/diagrams/cable-media-selection.svg)

| Job | Start with | Confirm before installing |
|---|---|---|
| Ethernet desk, AP or camera drop | Certified twisted-pair channel | Rate, PoE type, copper and terminations, pathway, switch power budget |
| Switch uplink or server rack | Supported DAC/AOC for short links; fiber and matched optics for longer paths | Host modules, vendor compatibility, port speed and any FEC requirements |
| Building-to-building data | Professionally designed outdoor-rated fiber path, preferably dielectric when isolation is required | Pathway, cable rating, optical power budget, end equipment power and any metallic armor bonding |
| Desktop monitor or conference room | Native HDMI or DisplayPort for short reach; certified active optical cable or purpose-built extender for longer reach | Exact video mode, audio, USB/control requirements, link direction, cable power and replaceability |
| Mic, line or speaker | Balanced mic/line where both endpoints support it; separate speaker cabling for passive speakers | Signal level, pinout, load impedance, conductor size and phantom-power compatibility |
| Antenna or radio feedline | Impedance-matched coax with the exact connector family | Frequency, attenuation, connector mating, power handling, shielding, route and weather exposure |

### Installation Context

- **Residential:** Label both ends before closing walls. Home-run network drops to one accessible patch location. Leave a service loop within the cable's bend limits, and consider pull string or conduit for display cables that may need replacement. Wall-rated cable and firestopping requirements depend on the actual pathway.
- **Commercial:** Record closet, panel, port, faceplate and asset identifiers; certify installed drops and retain results. Confirm separation from electrical systems, pathway rating, firestopping, shield bonding and PoE bundle assumptions with the project designer and local authority. Plenum and riser markings refer to approved installation use, not signal quality; outdoor/wet locations require separately suitable jacket construction.
- **Server room:** Match approved optics to exact switches and NICs, keep fiber end faces protected, record both ends, leave manageable service slack, and set an alert baseline for optical receive levels and Ethernet errors. Some copper transceiver modules have tighter distance or thermal limits than native copper ports; use the host and module data sheets.
- **Service and troubleshooting:** Change one item at a time. Start with a labeled known-good short cable, then reintroduce patch leads and the installed pathway. A working link LED is not a certification result.

<a id="2-copper-ethernet-cat-5-through-cat-8-poe-and-length"></a>
## 🌐 2. Copper Ethernet: Cat 5 Through Cat 8, PoE & Length

| Installed cabling | Practical selection |
|---|---|
| Cat 5 (legacy) | Don't spec it for new work. 1000BASE-T was designed for compliant four-pair Cat 5 cabling subject to additional requirements; do not assume an old printed jacket or two-pair socket qualifies. Test or replace doubtful runs. |
| Cat 5e | Common for 1000BASE-T up to 100 m on a compliant channel. 2.5GBASE-T can run over qualifying existing channels; test mixed, long or bundled installations instead of promising an upgrade from the jacket legend alone. |
| Cat 6 | Common for 1 Gb/s and multigigabit access. For legacy Cat 6 with 10GBASE-T, 37–55 m is conditional on alien crosstalk and installation; evaluate even shorter links if the actual cabling is uncertain. Do not design a new 100 m 10GBASE-T channel around Cat 6. |
| Cat 6A | Standard choice for new copper 10GBASE-T up to 100 m. Larger diameter, bend radius, terminations, bundle heat and patching may matter more than the cable price. |
| Cat 7 / 7A | ISO/IEC categories associated with Class F / FA channels, not formal ANSI/TIA categories. A retail lead marked “Cat 7” with 8P8C plugs does not prove a Class F channel. Prefer a qualified Cat 6A design for a normal 10GBASE-T office run unless a project explicitly calls for another system. |
| Cat 8 | For specialized short 25GBASE-T/40GBASE-T channels, up to 30 m under the relevant design; not a way to extend a 10GBASE-T office channel. Verify the endpoints actually implement the desired copper Ethernet rate. |

![Typical Ethernet channel: switch patch cord, up to 90-meter permanent link between patch panel and outlet, then endpoint patch cord, with the entire channel up to 100 meters under the assumed design.](../../assets/diagrams/cable-ethernet-channel.svg)

For normal 100 m structured-cabling examples, plan around **90 m permanent link + 10 m combined equipment/patch cords**. That is an example allocation, not a guarantee with arbitrary cord gauges, extra connectors or high temperatures. Follow the selected standard and system design for actual length allowances. Use solid copper for permanent cabling, supported patch cords and matched terminations. Avoid copper-clad aluminum for standards-based structured cabling and PoE. Shielded cable is a system decision: bonding, termination and patching must work together. Review the existing [pinout and split-pair guidance](./README.md#copper-network-wiring).

**PoE is both a data and power design.** Match IEEE PSE (switch/injector) and PD (device) mode, supported class, per-port output and aggregate switch budget. PSE nameplate power is not the same as minimum power available at the load. Fixed-voltage passive injectors may apply voltage without detection and should not be assumed safe for unverified equipment. High-resistance conductors, bad termination, heat and unequal pair resistance can cause intermittent resets even when data remains up. Check power under real load (for example IR LEDs at night), confirm pair DC resistance and balance when relevant, and compare switch PoE and link error counters.

**Beyond a copper channel limit:** choose fiber or place a properly powered managed switch so each copper span is an independent compliant link. A supported powered Ethernet/PoE extender is a design-specific option, not extra passive distance: subtract its consumption and the downstream cable losses, verify supported rate, isolation and environmental limits, then test the complete path. A passive coupler adds a connection and potential loss; it does not regenerate frames.

Sources: [ISO/IEC 11801-1 generic premises cabling](https://www.iso.org/standard/66182.html) · [IEEE 2.5/5GBASE-T task force](https://grouper.ieee.org/groups/802/3/bz/) · [Fluke Cat 6 and 10GBASE-T field testing](https://www.flukenetworks.com/knowledge-base/applicationstandards-articles-copper/10gbase-t-field-testing-requirements) · [Fluke Cat 8 cabling fact sheet](https://www.flukenetworks.com/knowledge-base/applicationstandards-articles-copper/category-8-cabling-fact-sheet).

<a id="3-fiber-sfp-sfp-dac-and-aoc"></a>
## 🔌 3. Fiber, SFP, SFP+, DAC & AOC

**Fiber class and module form factor are different things.** OM3 and OM4 are laser-optimized multimode fiber; OS2 is single-mode cabling. SFP and SFP+ describe pluggable module families, not a universal rate or wavelength. A cage accepting a module physically does not guarantee electrical, software or optical support.

| Media / example optics | Typical decision | Example product reach, not a blanket cable rating |
|---|---|---|
| OM3 or OM4 with 10GBASE-SR | In-building multimode; usually paired 850 nm optics for this Ethernet application | Cisco example: 300 m OM3, 400 m OM4 |
| OS2 with 10GBASE-LR | Single-mode backbone; typically duplex 1310 nm for this application | Cisco 10GBASE-LR example: up to 10 km on specified single-mode fiber |
| Duplex LC | Two paths, Tx → opposite Rx, return on the other fiber | Check polish, polarity, optics and cleaning, not jacket color alone |
| Simplex BiDi | One strand with complementary Tx/Rx wavelength assignments | Match the approved opposite “up/down” pair; two identical units are not usually the pair |
| DAC | Factory copper assembly with attached module ends for short switch or server connections | Use the supported length, passive/active type and speeds for both endpoints |
| AOC | Factory optical assembly with attached electronics | Confirm endpoint support, direction if applicable, pulling clearance and replaceability |

![Duplex fiber transmitter at each end connects across to receiver at the other end. Loss sources are fiber, mated connector pairs, splices and design margin; compare both receive limits.](../../assets/diagrams/cable-optical-budget.svg)

**Budget both directions.** Calculate worst-case allowable loss from minimum transmit power (dBm) minus receiver sensitivity (dBm), then subtract estimated connector-pair, splice and fiber loss (dB) plus margin. Separately verify strongest predicted received power against the receiver overload limit; a very short path on long-reach optics can be too bright. Check the module's other reach, fiber bandwidth or dispersion conditions as well; adequate optical power alone does not prove the link is in specification. Use the connector-polish combination called for by the equipment, and never mate APC and UPC.

Example only: −4 dBm minimum Tx and −12 dBm receiver sensitivity give an **8 dB** maximum loss. A 2 km path at an assumed 0.35 dB/km, two mated pairs at 0.5 dB each, two splices at 0.1 dB each and 2 dB reserve totals **3.9 dB**, leaving **4.1 dB** capacity beyond the included reserve. Substitute the actual specified worst-case values; do not use those assumptions as acceptance limits. Disconnect or otherwise make the path safe before handling or inspecting; never look into a fiber or optical port. Have qualified staff inspect-clean-inspect, verify polarity and measure insertion loss with appropriate instruments. Use an OTDR to locate events where appropriate, not as a sole substitute for end-to-end loss verification. Optical diagnostics are useful for trends, not a replacement for acceptance measurements.

Sources: [Cisco 10GBASE SFP+ optics, media and power ranges](https://www.cisco.com/c/en/us/products/collateral/interfaces-modules/transceiver-modules/data_sheet_c78-455693.html) · [Cisco module installation notes](https://www.cisco.com/c/en/us/td/docs/interfaces_modules/transceiver_modules/installation/note/78_15160.html) · [Fiber Optic Association reference](https://www.thefoa.org/tech/ref/contents.html).

<a id="4-video-audio-and-peripheral-data"></a>
## 🗄️ 4. Video, Audio & Peripheral Data

<a id="video-and-displays"></a>
### Video & Displays

| Signal | Typical media | What determines the run |
|---|---|---|
| HDMI | Certified passive copper, directional active copper/optical, or dedicated extender | Resolution, refresh, chroma, bit depth, HDR, HDCP, audio return and installed length. Check the certification for that specific cable length. |
| DisplayPort | Certified cable for required link rate; compatible active optical for extended runs | Source/sink capability, DP link tier, display modes and adapter direction. For USB-C DisplayPort, also verify host and dock support for the video mode, cable and lane allocation. |
| HDBaseT | Matched transmitter/receiver with specified twisted-pair cabling | Check the exact extender's mode, reach, cable construction, power, USB/serial and ARC requirements. An RJ45-shaped jack carrying HDBaseT is not an Ethernet switch port unless documented as such. |
| SDI | 75 Ω coax and impedance-rated BNC connector chain | The actual bitrate (HD/3G/6G/12G), cable model, connectors and receiver equalization determine reach. Use the cable maker's distance table, then test on the real equipment. |
| VGA/DVI legacy | Matched analog VGA or exact DVI interface | DVI-D and analog VGA are not passively interchangeable. Analog length is set by acceptable image quality and equipment; prefer an active bridge where protocols differ. |

**No one maximum length fits HDMI or DisplayPort.** Use the qualified assembly for the mode. If a run fails only at higher refresh or chroma, prove the endpoints can drive that mode through a short known-good cable. Then test the long topology including wallplates, docks, switches, couplers, sleep/wake behavior and HDCP-protected playback. Some optical AV cables are directional, don't pass all auxiliary features and still need electrical power at an endpoint. A repeater/reclocker can restore a signal inside its stated operating range; it cannot recreate data already lost upstream or add protocol features it doesn't support. For in-wall work plan how to replace the active ends.

Sources: [HDMI LA cable certification](https://www.hdmi.org/resource/cables) · [VESA certified DisplayPort components](https://vesa.org/displayport-developer/certified-components/) · [HDBaseT Alliance certified extender example](https://products.hdbaset.org/avcat/ctl18927/index.cfm?manufacturer=atlona-technologies&product=at-hdr-ex-100cea-kit) · [Belden SDI distance chart](https://www.belden.com/knowledge-hub/resources/video-distance-chart).

<a id="audio-and-peripherals"></a>
### Audio & Peripherals

- **Balanced analog XLR or TRS:** Useful for mic and line runs through noisy environments because the receiving circuit can reject common-mode interference. Verify that the equipment actually uses balanced wiring; an identical ¼-inch TRS jack may instead carry unbalanced stereo, an insert send/return or another signal. Distinguish mic level, line level and phantom power.
- **Unbalanced RCA or TS:** Suitable for short local connections where hum and radio interference are controlled. For difficult runs use a suitable balanced interface or isolation transformer. Never lift an electrical safety ground to fix hum.
- **Speaker-level cabling:** Use dedicated stranded speaker cable sized for length, load impedance and permitted voltage drop. A speaker output is not a line/mic output. Commercial 70/100 V distributed speaker systems require matching transformers, amplifier load planning and applicable wiring practices.
- **Digital audio:** AES3 commonly uses 110 Ω balanced cable; coaxial S/PDIF commonly uses 75 Ω and may use RCA. TOSLINK is optical and has different interface requirements. Match both electrical signaling and connector; physically adapting the plug is not in itself a signal conversion.
- **USB and Thunderbolt:** Use the [existing cable and feature table](./README.md#usb-usb-c-thunderbolt--lightning). Separate data rate, wattage and alternate modes. A powered hub or protocol-specific active extension can help only if it supports the target mode, topology and power behavior. For serial links, identify RS-232, RS-485 and TTL UART before testing; the pins and electrical levels are not interchangeable.

Sources: [Rane balanced and unbalanced interconnection](https://www.ranecommercial.com/legacy/note110.html) · [Rane AES3 and S/PDIF interfacing](https://www.ranecommercial.com/legacy/note149.html).

<a id="5-radio-antennas-coax-and-flat-flex-assemblies"></a>
## 🛠️ 5. Radio, Antennas, Coax & Flat-Flex Assemblies

![Schematic of a board-to-antenna path from micro-coax snap-on through a pigtail to a threaded bulkhead, alongside SMA versus RP-SMA and an unrelated FFC/FPC ZIF socket.](../../assets/diagrams/cable-rf-connectors.svg)

| Connector or medium | Typical context | Selection mistake to avoid |
|---|---|---|
| SMA and RP-SMA | External radio, antenna and instrumentation connections | “Reverse polarity” changes the center contact relative to the shell convention, not the RF signal polarity. Check the thread style **and** pin/socket before mating. |
| N-type or TNC | Common examples in outdoor, infrastructure or rugged radio assemblies | Check exact series, impedance, power/rating and sealing; environmental suitability is not implied by the connector name. |
| BNC | Bench RF (often 50 Ω) or video/SDI (often 75 Ω) | Match the impedance and connector series across the complete path. Physical fit doesn't ensure electrical match; don't force an unknown pairing. |
| F-type and RG-6 | Common in 75 Ω television and cable systems | Do not assume a mechanically adapted 75 Ω TV path matches a 50 Ω radio system. |
| Hirose U.FL, I-PEX MHF I, MHF 4 | Very small board-mounted snap-on RF connectors | I-PEX is a manufacturer, not a single plug. MHF I and MHF 4 differ; use the board/antenna part numbers and manufacturer's mating drawing. Align straight, don't drag the plug sideways, and use specified tools when possible. |
| Coax types such as RG-58, RG-6, LMR-series | Feedlines, bench jumpers, CATV/video or longer RF runs | “Coax” describes construction, not impedance, loss or weather suitability. Verify the exact product, frequency-specific attenuation, bend radius and connector compatibility. |
| FFC/FPC flex and ZIF socket | Camera/display/keyboard ribbons and some board-specific RF designs | Flex describes construction; **ZIF** means zero insertion force, a socket mechanism. These are not aliases for U.FL or MHF. Check pitch, pin count, contacts same/opposite side, insertion depth, latch, shielding and impedance if specified. |

Plan with the exact coax's attenuation at the **highest required frequency** and the actual router or radio/antenna requirements. Tiny flexible pigtails aid routing but can cost more signal per metre than a suitable larger feedline. Outdoors, strain-relieve and weatherproof per vendor procedure and get qualified advice on entry protection, grounding/bonding and local requirements. Do not transmit into an open or badly mismatched feedline; use the equipment manufacturer's approved operating and test conditions.

Sources: [Times Microwave LMR attenuation tables](https://timesmicrowave.com/wp-content/uploads/2024/04/lmr-complete-guide.pdf) · [Hirose U.FL catalog](https://www.hirose.com/product/download/?distributor=all&lang=en&series=U.FL&type=catalogue) · [I-PEX MHF I](https://www.i-pex.com/product/mhf-I) and [MHF 4](https://www.i-pex.com/product/mhf-4) · [Molex FFC/FPC connector families](https://www.molex.com/en-us/products/connectors/ffc-fpc-connectors).

<a id="6-power-drop-signal-loss-and-when-to-amplify"></a>
## 🔀 6. Power Drop, Signal Loss & When To Amplify

**Power conductors lose voltage through resistance.** For a single DC supply and return, voltage drop is `I × R_loop`, where loop resistance includes **both** directions and contacts. Dissipation is `I² × R_loop`. Example: 25 m one way, each conductor 0.05 Ω/m, at 0.5 A gives 2.5 Ω round trip, **1.25 V** drop and **0.625 W** cable heat. A nominal 12 V source would give about **10.75 V** at that load, before source tolerance and contact drop. Test at load startup/current peaks; thicker conductors, shorter paths or compliant local power may help. For parallel-pair PoE use the equipment and cable specs instead of applying this single-pair example unchanged.

**RF and optical budgets use logarithmic units.** dBm is power relative to 1 mW; dB is a ratio or gain/loss term. At matched impedance, 3 dB loss is approximately half the power; 10 dB loss leaves one tenth. Add insertion losses of connector pairs, filters, splitters and cable in dB. Hypothetical RF example: 30 m of cable specified at 0.20 dB/m and 1 dB total connector/filter loss yields **7 dB** path loss. A −72 dBm signal at the antenna port arrives near **−79 dBm** at the receiver, before other effects. That is not a reception guarantee: noise, interference, overload and receiver bandwidth matter too.

| Failure | First improvement | When a powered device is appropriate |
|---|---|---|
| Ethernet errors or low negotiated rate | Fix terminations or choose the right media; check both ports and certify the run | Switch/media converter creates new link segments when correctly designed and powered |
| PoE device reboots on load | Check class, budget, loop resistance and cable heating | Use approved local power or appropriately budgeted extender; never assume output power equals input |
| Video sparkles, blanking or handshake failures | Remove couplers/adapters and verify short run and exact mode | Rated active optical cable, extender or reclocker with verified feature support |
| Weak RF receive, no overload | Shorten or lower the loss before replacing the receiver | Receive-only low-noise amplifier near antenna can reduce the effect of downstream cable loss; filter appropriately and check headroom |
| Strong RF signals, clipping or overload | Diagnose front-end overload; use filtering or suitable attenuation | More gain can make reception worse; amplify only after diagnosing signal levels and noise |
| Weak cellular coverage | Verify whether issue is outside signal, indoor penetration or congestion | Use provider-approved and legally compliant equipment for the jurisdiction; avoid improvised transmit amplifiers |

An amplifier adds gain and noise; it cannot recover information or signal-to-noise ratio already lost before it. In an overloaded system, signal quality can improve with **less** gain. Active repeaters/regenerators and optical/electrical media converters solve interface problems, not all signal problems. For U.S. cellular boosters, check the current carrier and FCC requirements before purchase or operation; [FCC signal booster guidance and order](https://docs.fcc.gov/public/attachments/FCC-18-35A1.pdf).

<a id="7-field-acceptance-checklist"></a>
## ✅ 7. Field Acceptance Checklist

1. **Document:** Record endpoint, port, protocol, target mode/speed, expected max length, pathway, rating, installed length, connector and tester used. Photograph labels rather than sensitive rack topology when sharing.
2. **Inspect:** Check crush points, bend limits, loose latches, wrong adapter direction, connector condition, contamination, incompatible polish and swapped Tx/Rx.
3. **Prove a short baseline:** Verify with known-good media at the exact performance setting and real traffic or load. Keep original and substitute measurements separate.
4. **Test the real run:** Copper wiremap is a first pass, not a channel certificate; qualify or certify to required performance. Fiber: polarity, end-face inspection and loss. AV: repeat at intended mode and worst-case configuration. Antenna: verify cable loss and match with calibrated, appropriately rated equipment on a disconnected, safe bench; see the [NanoVNA calibration guide](../../SDR/nanovna/03-calibration.md).
5. **Check stability:** Record error counters and power or signal levels up front; exercise cold starts, load changes and reconnection under normal operating conditions.
6. **Label and retain results:** Save test date, technician, equipment and calibration status, cable ID, measured values, pass/fail criteria and corrective actions. For cyber use, prefer approved cables, inventory unexpected adapters, and review the [USB data blocker and write blocker guidance](./README.md#omg-cables-usb-data-blockers--forensic-write-blockers).

> **Design rule:** If the only way a new design works is with an undocumented adapter, a lucky cable or no remaining signal margin, redesign the run before closing the wall.

## 📎 See Also

- [LAN TAPs, Passive & Active Network Taps, SPAN & Packet Visibility](../../Documentation/network-taps-and-packet-visibility.md)
- [03 — Calibration & Reference Planes](../../SDR/nanovna/03-calibration.md)
- [Network Testers: Field Guides](../../Networking/Network-Testers/README.md): handheld testers for installed network cable and PoE

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
