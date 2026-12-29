# ⚙️ Mechanical Movements: Gears, Ratchets, Cams & Linkages

*Part of the [OpenSCAD Design & Prototyping Guide](./README.md) · [CAD & 3D Printing](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

_Last reviewed: 2026-11-29_

**Navigate:** [OpenSCAD Hub](./README.md) · [Fundamentals](./01-fundamentals.md) · [Project Structure](./02-project-structure.md) · [Mockups & Fit Checks](./03-mockups-and-fit-checks.md) · [GPS Cradle Tutorial](./04-tutorial-gps-cradle.md) · [Design for Printing](./05-design-for-printing.md) · [Shortcuts](./06-keyboard-shortcuts.md) · **Mechanical Movements**

**Prerequisites:** [Project Structure](./02-project-structure.md) (part selector, `use <lib/...>`, presets) and [Mockups & Fit Checks](./03-mockups-and-fit-checks.md#clash-testing) (the clash test).

## 🎯 Purpose

Cases and mounts hold hardware still; a lot of useful lab and security hardware has to **move**: a privacy shutter slides, a seal turns one way only, a carousel steps to the next slot, a latch throws a bolt, an antenna axis holds its angle, a test rig presses a button ten thousand times, a fixture clamps a board onto pogo pins. This page turns eight classic movements into small parametric OpenSCAD models with their design math, assertions, clash sweeps and an independent formula check, all under [`examples/mechanical-movements/`](./examples/mechanical-movements/README.md).

Every model is **original**. The movements are identified by their numbers in Henry T. Brown's *Five Hundred and Seven Mechanical Movements* (1868), and the engineering relationships come from public-domain or published engineering sources, cited where they are used.

> [!IMPORTANT]
> Everything here is verified in software, not physically printed. Clash sweeps, assertions and formulas show that the geometry and the idealized math agree; they do not show strength, wear, friction or how your printer reproduces a 1 mm module tooth. Treat every force or self-locking figure as idealized.

<a id="contents"></a>
## 📑 Table Of Contents

- [Brown's Mechanical Movements As A Design Catalog](#️-browns-mechanical-movements-as-a-design-catalog)
- [How The Examples Are Built](#-how-the-examples-are-built)
- [Library Modules & Parameters](#️-library-modules--parameters)
- [Rack & Pinion: Webcam Privacy Shutter](#️-rack--pinion-webcam-privacy-shutter)
- [Ratchet & Pawl: One-Way Seal Spool](#️-ratchet--pawl-one-way-seal-spool)
- [Intermittent Indexing: Geneva-Style Carousel](#-intermittent-indexing-geneva-style-carousel)
- [Cam & Follower: Enclosure Latch](#️-cam--follower-enclosure-latch)
- [Worm & Worm-Wheel: Antenna Positioner Axis](#-worm--worm-wheel-antenna-positioner-axis)
- [Crank-Slider & Scotch Yoke: Button-Press Rig](#️-crank-slider--scotch-yoke-button-press-rig)
- [Toggle Joint: Pogo-Pin Fixture Clamp](#-toggle-joint-pogo-pin-fixture-clamp)
- [Mangle Rack: Card Shuttle](#️-mangle-rack-card-shuttle)
- [Printing Moving Parts](#️-printing-moving-parts)
- [Verification Record](#-verification-record)
- [References](#-references)
- [See Also](#-see-also)

<a id="browns-mechanical-movements-as-a-design-catalog"></a>
## 🏗️ Brown's Mechanical Movements As A Design Catalog

Brown's book is a catalog: one page of small engravings faces one page of one- or two-sentence descriptions, numbered 1 to 507. It is useful as a **vocabulary**: when you need "rotation in, straight-line motion out" or "continuous turning in, one step per turn out", you can scan the index and find a movement that does it.

| Item | Detail |
|---|---|
| Edition cited | Henry T. Brown, *Five Hundred and Seven Mechanical Movements*, New York: Brown, Coombs & Co., 1868 ("ENTERED according to Act of Congress, in the year 1868, by HENRY T. BROWN") |
| Scans used | Internet Archive [`fivehundredands01browgoog`](https://archive.org/details/fivehundredands01browgoog) (1868, marked not in copyright) and [`bwb_C0-ALY-605`](https://archive.org/details/bwb_C0-ALY-605) (catalogued as 1868, but the scan is a 1970 limited-edition facsimile whose reproduced title page is dated 1869 and carries the 1868 entry notice; cleaner OCR and the only scan here whose OCR includes the full index); wording cross-checked against the 1908 edition [`fivehundredseven00browiala`](https://archive.org/details/fivehundredseven00browiala) |
| Copyright status | Published in 1868, so public domain in the United States. Status elsewhere depends on local law (often the author's death date); this page relies only on movement numbers, short quotations and original models |
| How it is cited | By movement number ("Brown no. 113"); page numbers are not reliable in the OCR |
| What is reused | Movement numbers and short quotations of the descriptions |
| What is not reused | No plates, engravings, scans, modern reprint covers or third-party animations. Every model and figure here is new |

Index entries worth knowing (quoted from the index of the `bwb_C0-ALY-605` facsimile; the 1908 edition has the same numbers): "Ratchets and pawls, 49, 75, 76, 78, 79, 80, 82, 206, 225, 236, 271"; "Racks and pinions, 81, 113, 114, 115, 118, 119, 127, 139, 197, 198, 199, 269, 283"; "Cams, 95, 96, 97, 117, 130, 138, 149, 150, 165, 217, 272, 276"; "Intermittent movements, 63, 64, 65, 66, 67, 68, 69, 70, 71, 73, 74, 75, 76, 88, 211, 235, 241, 364, 398"; "Toggle-joint, 140".

> [!NOTE]
> **"Geneva" in Brown means something narrower than it does today.** Brown no. 212 reads: "What is called the 'Geneva-stop,' used in Swiss watches to limit the number of revolutions in winding-up". That is stop-work that **limits** turns. The continuously indexing drive that is now usually called a Geneva drive is closest to Brown no. 68. The carousel below is modeled "after Brown no. 68", with a `stop_slot` option for the no. 212 stop-work variant.

<a id="how-the-examples-are-built"></a>
## 🧪 How The Examples Are Built

The examples follow the [section conventions](./README.md#section-conventions): millimeters, per-side `*_gap` clearances, `use <lib/...>` libraries whose modules document their local frame, one `part` selector, print orientation applied only in printable branches, and mockups only in preview and clash views.

Three additions make moving parts checkable:

| Addition | What It Does |
|---|---|
| `phase` + `$t` | `mm_phase(phase)` returns `$t` while **View → Animate** runs, otherwise the `phase` slider. The command line sets it with `-D phase=0.25` |
| Report lines | `mm_echo(demo, key, value)` prints `ECHO: "MM\|<demo>\|<key>\|<value>"` for every derived value (pitch diameter, travel, Geneva angles, lead angle, toggle advantage). `printable_parts` and `clash_phases` lines tell `check.sh` what to export and sweep |
| Clash sweep | `part="clash"` intersects each pair of parts at one phase. `check.sh` runs it at every listed phase and fails on any facet |

Abridged from `rack_pinion_shutter.scad`:

```openscad
use <lib/report.scad>
use <lib/gears.scad>

phase = 0.35;                                  // [0:0.01:1] 0 = open, 1 = closed
ph = mm_phase(phase);                          // animation or slider
theta = knob_turn * ph;                        // knob angle, degrees
mm_echo(demo, "travel_per_rev", rack_travel_per_rev(m, pinion_teeth));
if (part == "clash") {                         // must render EMPTY
    intersection() { pinion(); shutter(); }
    intersection() { shutter(); housing(); }
    intersection() { pinion(); housing(); }
}
```

```bash
cd CAD/OpenSCAD/examples/mechanical-movements
./check.sh                                     # all eight demos
python3 -B ../../../../tools/check_mechanisms_math.py --echo-dir out --summary out/summary.tsv
```

[`tools/check_mechanisms_math.py`](../../tools/check_mechanisms_math.py) reads each demo's literal parameters and presets, recomputes every reported value with separately written formulas (for example the Geneva angle from an `asin` form after Lee & Cho's eq. (14), with the wheel angle measured back from the end of engagement, while the model uses an `atan2` form), and fails on any mismatch. It also self-tests against published worked values such as KHK's worm example.

<a id="library-modules--parameters"></a>
## ⚙️ Library Modules & Parameters

Each library draws its profile flat in a documented local frame (for example `lib/ratchet.scad`: wheel axis at the origin, one radial locking face on +Y) and takes every dimension as an argument with a default. Nothing reads a global. The demo file owns the Customizer parameters, places the profiles, and adds `linear_extrude`, housings and mockups. Paired math functions return the same quantities the geometry uses, so the demo can assert and echo them.

| Library | Geometry Modules (Signature Excerpt) | Math Functions | Demo Parameters That Drive It |
|---|---|---|---|
| `lib/gears.scad` | `spur_gear_2d(m, z, pa, backlash_gap, clearance, steps)`, `rack_2d(m, n, pa, backlash_gap, clearance, back)` | `gear_pitch_d`, `gear_tip_d`, `gear_root_d`, `gear_base_d`, `gear_center_distance`, `rack_travel_per_rev`, `gear_undercut_limit` | `gear_module`, `pinion_teeth`, `pressure_angle` (14.5, 17.5 or 20), `backlash_gap`, `rack_teeth`, `knob_turn`, `lens_d`, `cover_margin` |
| `lib/ratchet.scad` | `ratchet_wheel_2d(n, tip_r, root_r)`, `ratchet_pawl_2d(tip_r, tip_h, gap, pawl_len, hub_r, pivot_rise, ...)` | `ratchet_pawl_pivot`, `pawl_moment`, `pawl_pulls_in`, `pawl_normal_offset` | `teeth`, `tip_r`, `root_r`, `pawl_tip_h`, `pawl_gap`, `pawl_len`, `pivot_rise`, `normal_margin_min`, `anchor` |
| `lib/geneva.scad` | `geneva_wheel_2d(n, c, pin_d, slot_gap, lock_inset, lock_gap, skip_slot)`, `geneva_driver_2d(n, c, pin_d, lock_inset, relief_gap)` | `geneva_crank_r`, `geneva_wheel_r`, `geneva_pin_travel`, `geneva_motion_fraction`, `geneva_wheel_angle`, `geneva_peak_speed_ratio` | `slots`, `center_c`, `pin_d`, `slot_gap`, `lock_inset`, `lock_gap`, `relief_gap`, `stop_slot` |
| `lib/cams.scad` | `plate_cam_2d(base_r, roller_r, h, rise, dwell_hi, ret, law, follower_gap, bore_d)` | `cam_lift`, `cam_lift_rate`, `cam_pressure_angle`, `cam_max_pressure_angle` | `motion_law`, `base_r`, `lift`, `rise`, `dwell_hi`, `ret`, `roller_r`, `follower_gap`, `max_pressure_angle` |
| `lib/worm.scad` | `worm(mx, z1, d1, len, pa, backlash_gap, bore_d, slices_per_turn)`, `worm_wheel(mx, z2, face_w, lead_angle, pa, backlash_gap, bore_d)` | `worm_lead`, `worm_lead_angle`, `worm_wheel_d`, `worm_center_distance`, `friction_angle`, `worm_self_locking` | `axial_module`, `worm_starts`, `worm_d`, `wheel_teeth`, `friction_mu`, `claims_self_locking` |
| `lib/linkages.scad` | `link_2d(len, w, hole_d, pin_gap)` | `crank_slider_x`, `scotch_yoke_x`, `crank_slider_harmonic_error`, `rod_max_angle`, `toggle_advantage`, `toggle_span`, `toggle_knee_offset` | Button rig: `drive`, `crank_r`, `rod_l`, `min_rod_ratio`, `button_travel`, `press_depth`. Toggle clamp: `link_l`, `alpha_open`, `alpha_closed`, `load_clearance`, `pogo_count`, `pogo_force` |
| `lib/mangle.scad` | `mangle_frame_2d(pitch, row_pins, loop_r, pin_d, rim)`, `mangle_pinion_2d(pitch, z, pin_d, bore_d)` | `mangle_stroke`, `mangle_pinion_rp`, `mangle_cycle_rad`, `mangle_center` | `pin_pitch`, `row_pins`, `pinion_lobes`, `loop_r`, `pin_d` |
| `lib/report.scad` | none | `mm_echo` (module), `mm_join`, `mm_phase` | `phase` |

Apart from the kinematic `mangle_shuttle`, every demo also has `axial_gap` between moving layers, `pivot_gap` or `pin_gap` at its pivots, `slide_gap` wherever something slides, and `plate_t` or `base_t` for the housing. The [example README](./examples/mechanical-movements/README.md#parts) lists each demo's `part` values and presets.

<a id="rack--pinion-webcam-privacy-shutter"></a>
## 🕶️ Rack & Pinion: Webcam Privacy Shutter

![OpenSCAD preview of the rack-and-pinion webcam shutter: housing plate with lens window, rack and blade, pinion with thumb knob](./images/mechanisms/rack_pinion_shutter.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 113:** "Circular into rectilinear motion, or vice versa, by means of rack and pinion." Related: no. 114 (mutilated pinion driving a top and bottom rack), no. 115 (double rack), no. 139 (internal rack in a sliding frame).

**Application:** a thumb knob turns a pinion; the rack carries a blade that covers a laptop or USB camera window. Turning the knob `knob_turn` degrees slides the blade from open to closed.

| Quantity | Relationship | Source |
|---|---|---|
| Basic rack | α = 20°, addendum 1 m, dedendum 1.25 m (clearance 0.25 m) | ISO 53:1998, Table 2 |
| Module | "Module is the unit size indicated in millimeter (mm)"; m = p / π | KHK Gear Technical Reference |
| Diameters | d = z m, da = d + 2 m, df = d − 2.5 m, base diameter d cos α | KHK Tables 4.1 and 4.5 |
| Center distance (gear pair) | a = (z1 + z2) m / 2 | KHK Table 4.1 |
| Rack travel | "One rotation of the spur gear will displace the rack l one circumferential length of the gear's reference circle", so l = π m z | KHK §4.1(3) |
| Undercut | "For pressure angle 20 degrees, the minimum number of teeth free of undercutting is 17"; the x = 0 theory gives 2 / sin² α = 17.097 | KHK; computed |

With the defaults (m = 1, z = 18, `knob_turn = 120`): pitch diameter 18 mm, travel per turn 56.549 mm, shutter travel 18.850 mm for a 10 mm requirement (`lens_d + cover_margin`).

`lib/gears.scad` draws true involute flanks from the base circle to the tip, a radial flank below the base circle and no root fillet. `backlash_gap` thins every flank along the pitch circle, so each tooth is 2 × `backlash_gap` thinner and a pinion and rack that both use it have 4 × `backlash_gap` circular backlash (0.4 mm at the default 0.10 mm). The assertions require z ≥ 17 at 20°, positive tip thickness, a rack long enough to stay engaged over the whole travel, and enough travel to clear the window.

> [!TIP]
> Small modules print poorly on FDM. Start at m = 1 with a 0.4 mm nozzle, print the pinion and a short rack first, and adjust `backlash_gap` before printing the housing.

<a id="ratchet--pawl-one-way-seal-spool"></a>
## 🖨️ Ratchet & Pawl: One-Way Seal Spool

![OpenSCAD preview of the ratchet seal spool: saw-tooth wheel with spool and hex grip, pushing pawl on its pivot, band anchor post](./images/mechanisms/ratchet_seal.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 225:** "Intermittent circular motion of the ratchet-wheel from vibratory motion of the arm carrying a pawl." Related: no. 75 (pawl on a vibrating bar), no. 206 and no. 236 (two pawls for nearly continuous motion), no. 240 ("varieties of stops for a ratchet-wheel"), and no. 121, no. 155 and no. 415 for reversible clicks.

**Application:** a spool that winds a seal wire and cannot be backed off without forcing the pawl. It is a teaching model of a one-way mechanism, **not a certified security seal**: any printed ratchet can be forced, so tamper evidence must come from a witness mark or frangible cover that you add and inspect. An elastic band from the pawl arm to the `anchor` post (a mockup in the preview) holds the pawl against the teeth.

**Pawl geometry rule.** Schwamb & Merrill (1904) §135: "the common normal to the acting surfaces of the click and tooth, or pawl and tooth, must pass inside of the axis of a pushing click or pawl ... and outside the axis of the pulling click or pawl ... the pawl would be more securely held if the normal is located according to the above rule". They add that "it will generally be sufficient to consider only the extreme positions of the pawl".

`lib/ratchet.scad` checks this as a moment sign at both extreme contact points on the locking face: the load from a counter-rotating wheel must turn the pawl tip toward the wheel axis. The Python checker uses the "normal passes between the pawl axis and the wheel axis" form instead.

| Default | Value |
|---|---|
| Teeth, click angle | 12, 30° per click |
| Tooth depth, engagement | 4 mm, 3 mm |
| Pivot offset from the line of action | 4 mm (assert ≥ `normal_margin_min`) |
| Free direction | Clockwise seen from +Z |

S&M §136 also describes a symmetric **reversible click** that "can occupy either of the positions B or B', thus giving to A a right- or a left-handed motion"; Brown no. 155 notes motion "in either direction according to the side on which the pawl works". The library's frame makes that a `mirror([1, 0])` of both wheel and pawl.

<a id="intermittent-indexing-geneva-style-carousel"></a>
## 📖 Intermittent Indexing: Geneva-Style Carousel

![OpenSCAD preview of the six-slot Geneva-style carousel: driver with locking disc and pin beside the slotted wheel with token pockets](./images/mechanisms/geneva_carousel.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 68:** "The single tooth, A, of the driving-wheel, B, acts in the notches of the wheel, C, and turns the latter the distance of one notch in every revolution of C [sic; B is meant]. No stop is necessary in this movement, as the driving-wheel, B, serves as a lock by fitting into the hollows cut in the circumference of the wheel, C, between its notches." Both scans cited above and the 1908 edition read "revolution of C". Related: no. 241 (wheel with one tooth) and no. 212, the watch "Geneva-stop" (see the note above).

**Application:** a six-pocket carousel for media cards or key tokens that steps exactly one pocket per knob turn and is locked between steps.

| Quantity | Relationship | Source |
|---|---|---|
| Crank radius | r = c sin(π / n) ("E = r/R = sin(π/n)") | Lee & Cho 2002, Appendix 1; Walsh 2001 via EngineersEdge |
| Wheel angle while engaged | θw = β0 + sin⁻¹[E sin(θd − φ0) / A], A = [1 + E² − 2E cos(θd − φ0)]^½, β0 = π / n, φ0 = π/2 − π/n (θw and θd measured from the start of engagement) | Lee & Cho 2002, eq. (14) |
| Wheel radius (zero-size pin) | b = c cos(π / n) | Derived from the tangential-entry right triangle |
| Pin travel along the slot | b − (c − r) | Derived |
| Moving fraction of a crank turn | 1/2 − 1/n (n = 4: 0.25; n = 6: 0.333) | Derived from Lee & Cho's φ0 |
| Peak wheel/crank speed ratio | r / (c − r) | Derived (slope of Lee & Cho's curve at mid-engagement) |
| Locking disc, relief, slot bottom | `lock_inset`, `relief_gap`, `slot_gap` | Design choices, proved by the clash sweep |

Schwamb & Merrill describe the same drive: "the wheel A makes one-sixth of a revolution for one turn of the driver ac, the pin b working in the slots b' causing the motion of A; while the circular portion c of the driver, coming in contact with the corresponding circular hollows ef, retains A in position when the tooth b is out of action."

Defaults (n = 6, c = 50 mm, pin 5 mm): crank radius 25 mm, wheel radius 43.301 mm, pin travel 18.301 mm, index 60°, moving fraction 0.333, peak speed ratio 1.0. The clash sweep covers mid-engagement, entry and exit (phases 0.16 and 0.84 sit just inside the ±60° engagement) and the dwell. With `stop_slot = true` one slot stays uncut, so the pin should strike the stop, which is the point of stop-work. That variant is not a preset and was not run in CI, so the clash sweep has not been shown to report it; run `part="clash"` at the engagement phases yourself to see the stop.

<a id="cam--follower-enclosure-latch"></a>
## 🖨️ Cam & Follower: Enclosure Latch

![OpenSCAD preview of the cam latch: harmonic plate cam with knob pushing a round-nosed bolt through its guide toward a lid strike](./images/mechanisms/cam_latch.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 96:** "A heart-cam. Uniform traversing motion is imparted to the horizontal bar by the rotation of the heart-shaped cam." No. 97 is the grooved version; no. 276 is a cam "of equal diameter".

**Application:** a quarter-to-half-turn knob throws a bolt into a lid strike: rise, hold (the bolt stays out over the high dwell), return, hold.

Construction follows Schwamb & Merrill §84: lay out the **pitch line** (the path of the roller axis) radially from the cam axis, then "the cam outline lies inside the dotted line ... a distance equal to the radius of the roller". The library moves it in by `roller_r + follower_gap`. S&M also note that a plain plate cam "can only drive the roller in one direction ... a spring or the weight would have to be relied upon" for the return; the return spring is a mockup.

| Motion law (`motion_law`) | Lift during the rise, u = 0 … 1 | Source |
|---|---|---|
| `uniform` | s = h u (Brown no. 96; S&M §86: the heart cam pitch line is a spiral of Archimedes) | S&M §84, §86 |
| `harmonic` | s = h (1 − cos πu) / 2 (S&M Fig. 88: "a velocity increasing from zero at the start to a maximum at the middle") | S&M §85 |
| `parabolic` | spaces "proportional to the numbers 1, 3, 5, 7, 9, 9, 7, 5, 3, 1" (uniformly accelerated, then retarded) | S&M §85 |

Pressure angle (derived for an in-line follower): φ = atan((ds/dθ) / (R0 + s)), R0 = base radius + roller radius. The default harmonic cam peaks at 13.49° on the 1° grid; `max_pressure_angle` is your own design limit, not a standard value. S&M's caution applies: a uniform-motion cam "changes suddenly ... accompanied with a perceptible shock", and the checker reports that the `uniform-heart` preset's pitch line has corners a roller cannot follow exactly (reported as a note, matching S&M's remark that the roller "will often be found to prevent the exact equivalent of the motion").

<a id="worm--worm-wheel-antenna-positioner-axis"></a>
## 🦠 Worm & Worm-Wheel: Antenna Positioner Axis

![OpenSCAD preview of the worm positioner: approximate worm between bearing blocks driving a wheel with an antenna mast](./images/mechanisms/worm_positioner.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 31:** "Worm or endless screw and a worm-wheel. This effects the same result as 29; and as it is more easily constructed, it is oftener used." No. 202 is a heavier variant; no. 275 drives a rack.

**Application:** one hand-set axis of an SDR antenna positioner: a knob on the worm shaft turns a wheel carrying a small antenna mast, 12° of output per knob turn by default.

| Quantity | Relationship | Source |
|---|---|---|
| Lead | pz = π mx z1 | KHK Table 4.26 |
| Lead angle | tan γ = z1 mx / d1 (KHK example z1 = 2, mx = 3, d1 = 44 gives 7.76517°; reproduced by the checker and the `khk-table-4-23` preset) | KHK Tables 4.23, 4.26 |
| Center distance | a = (d1 + d2) / 2, d2 = z2 mx (KHK example: 44 and 90 give 67.000) | KHK Table 4.23 |
| Self-locking (static, idealized) | "the load on the worm gear can't drive the worm if the coefficient of friction between worm gear and worm is larger than the tangent of the worm's lead angle": locks when γ < atan μ | Karvelis, Machine Design (2000) |
| Caveat | "self-lock is not always determined only by the lead angle ... If complete reverse prevention is required, use another braking mechanism" | KHK worm-gear catalog |

Defaults: mx = 1, single start, d1 = 16 mm, z2 = 30: lead 3.142 mm, lead angle 3.576°, center distance 23 mm, ratio 30. With the **illustrative** `friction_mu = 0.10` (friction angle 5.711°) the idealized rule says the axis holds, and the single-start ≤ 4° rule of thumb in KHK's catalog is also met. The design asserts this only because `claims_self_locking = true`; the `two-start` preset (7.125°) drops the claim. The rule is not a brake: vibration, lubrication and wear lower friction, so add a clamp for anything that must not move.

> [!WARNING]
> The worm is a straight-flank helicoid made with a twisted `linear_extrude`, and the wheel is a helical spur gear, not an enveloping (throated) wheel; the library notes that the wheel's helix hand is not matched to the worm. They show the arrangement and print as approximate parts; the clash test covers the housing only, not the mesh. For a positioner that must hold a real antenna, buy a matched metal worm set and use these files for the housing.

<a id="crank-slider--scotch-yoke-button-press-rig"></a>
## 🖨️ Crank-Slider & Scotch Yoke: Button-Press Rig

![OpenSCAD preview of the button-press rig: crank, connecting rod and plunger slider in its guide above a tactile switch mockup](./images/mechanisms/button_rig.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 92:** "Ordinary crank motion." **Brown no. 93:** "Crank motion, with the crank-wrist working in a slotted yoke, thereby dispensing with the oscillating connecting-rod or pitman." No. 146 adds that the yoke groove "may be so shaped as to obtain a uniform reciprocating rectilinear motion".

**Application:** a geared motor (mockup) turns the crank; the plunger presses a button or tactile switch once per turn, for endurance or debounce tests. Choose `drive = "crank_slider"` or `"scotch_yoke"`.

| Quantity | Relationship | Source |
|---|---|---|
| Crank-slider | cross-head movement from the start of the stroke: A + B − A cos θ − √(B² − A² sin² θ), A = crank, B = rod | S&M eq. (27) |
| Departure from harmonic motion | B (1 − √(1 − (A/B)² sin² θ)); "the connecting-rod is rarely made more than six or seven times as long as the crank" | S&M after eq. (34) |
| Scotch yoke | with an infinite rod the motion is "simple harmonic motion", ab (1 − cos θ) | S&M eq. (34) |
| Stroke | 2 × crank radius | Geometry |

Defaults: crank 6 mm, rod 30 mm (ratio 5), stroke 12 mm, rod angle up to 11.54°, departure from harmonic motion 0.606 mm at 90°. `press_depth` (0.2 mm) must not exceed `button_travel`, which you take from the switch data sheet (the default is a placeholder). A rigid crank always goes to the same depth: for a part you cannot afford to crush, add a spring-loaded tip.

<a id="toggle-joint-pogo-pin-fixture-clamp"></a>
## 🧪 Toggle Joint: Pogo-Pin Fixture Clamp

![OpenSCAD preview of the toggle clamp: two links on a fixed pivot driving a guided pressure plate above a board and pogo-pin mockups](./images/mechanisms/toggle_clamp.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 140:** "The toggle-joint arranged for a punching machine." **Brown no. 164:** "A knee-lever, differing slightly from the toggle-joint shown in 140. It is often used for presses and stamps, as a great force can be obtained by it."

**Application:** the pressure plate of a bed-of-nails fixture pushes a board onto spring-loaded test pins. The effort at the knee shrinks as the links straighten.

Schwamb & Merrill §109 give the toggle in moment-arm form, W = F × (as/ar) × cos α, and note that as the links come into line "the thrust along bc is theoretically infinite". For two equal links at angle α from the line of travel with the effort at the knee perpendicular to that line, frictionless pins and massless links, the statics give (derived here, consistent with Engineering ToolBox's P = F a / 2h):

```text
P / F = 1 / (2 tan α)        knee offset = L sin α        output pin = 2 L cos α from the fixed pin
```

Defaults (L = 25 mm, 40° open, 5° closed): advantage 0.596 open and 5.715 closed, plate travel 11.508 mm for an 8 mm loading requirement. For a **placeholder** load of 6 pins × 1.0 N, the ideal knee force at the stop is 1.050 N. The ratio is idealized: it grows without bound as α → 0, so the design asserts `alpha_closed > 0` and relies on a stop; friction, link stretch and frame stiffness set the real clamp force.

<a id="mangle-rack-card-shuttle"></a>
## 🖨️ Mangle Rack: Card Shuttle

![OpenSCAD preview of the mangle-rack card shuttle: pin loop frame with a lobed pinion inside and a card mockup on the frame](./images/mechanisms/mangle_shuttle.png)

*Rendered by OpenSCAD 2021.01 in [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) (OpenCSG preview with mockups). Not a photograph of a print.*

**Brown no. 197:** "What is called a 'mangle-rack.' A continuous rotation of the pinion will give a reciprocating motion to the square frame. The pinion-shaft must be free to rise and fall, to pass round the guides at the ends of the rack." Related: no. 36 (mangle-wheel), no. 54 ("Mangle or star-wheel, for producing an alternating rotary motion"), no. 198 and no. 199.

**Application:** a frame that carries a test card back and forth past a reader while a motor turns steadily in one direction.

Kinematics (derived, `lib/mangle.scad`): along each pin row the frame moves rp per radian of pinion rotation; round each end the pinion axis follows a semicircle of radius `loop_r − rp` and rises or falls by 2 (`loop_r − rp`). Defaults: stroke 32 mm, pinion pitch radius 5.093 mm, rise 7.814 mm, 2.767 pinion turns per full cycle, 72.3 % of the cycle on the straight rows.

> [!NOTE]
> This is a **kinematic teaching model**. The pinion is a lobed disc and pin-to-tooth contact is not modeled, so it has no clash test. Use it to size the stroke and the slot for the pinion shaft.

<a id="printing-moving-parts"></a>
## 🖨️ Printing Moving Parts

| Clearance | Meaning | Default |
|---|---|---|
| `backlash_gap` | Flank thinning along the pitch circle; circular backlash is four times this per pair (both flanks of both teeth) | 0.10 mm |
| `pivot_gap` | Bore over a pin or post, per side | 0.20 mm |
| `pin_gap` | Pin in a link hole or yoke slot, per side | 0.20 mm |
| `slide_gap` | Slider, bolt or blade to its guide, per side | 0.25 mm |
| `axial_gap` | Moving layer to the plate or to the next layer | 0.30 mm |
| `slot_gap`, `lock_gap`, `relief_gap`, `follower_gap`, `pawl_gap` | Mechanism-specific running clearances | 0.25–0.6 mm |

These are starting points for a tuned FDM printer, not material data or measured results. Print the smallest moving pair first (a pinion and a short rack, a pawl and two teeth), then adjust; see [Tolerances & Fits](./05-design-for-printing.md#tolerances--fits) and [Test Coupons](./03-mockups-and-fit-checks.md#test-coupons-gauges).

| Topic | Guidance | Limit to State Honestly |
|---|---|---|
| Printed involute teeth | Lay gears and racks flat so each tooth profile is drawn within a layer. Keep the module large compared with the nozzle. The defaults use m = 1; the `fine-module` preset (m = 0.8) is smaller still, so print a test pair before you rely on it | An FDM tooth in PLA or PETG is an **approximation** of the involute: the slicer turns the curve into extrusion lines and rounds the corners. Allow for less even motion and more backlash than the model shows. The library has no undercut model and no root fillet, so it is not a substitute for an ISO-toleranced gear |
| Backlash | `backlash_gap` gives 4 × `backlash_gap` circular backlash per mesh when both parts use it. Raise it if the pair binds; lower it only after a test print turns freely | Backlash adds up through a train and sets how precisely a shutter or carousel stops. The Geneva wheel avoids the problem between steps because the locking disc holds it |
| Pawl springs | The ratchet pawl is pulled into the teeth by an elastic band from the pawl arm to the `anchor` post (shown as a mockup). A printed flexure would also work but is a separate design with its own strain check ([Snap Fits](./05-design-for-printing.md#snap-fits)) | Bands relax and perish; inspect and replace them. Schwamb & Merrill: "The total stroke of the arm should exceed the effective stroke by an amount sufficient to allow the click to fall freely into place" |
| Return springs | The cam latch bolt needs a spring for its return (S&M: "a spring or the weight would have to be relied upon"); the spring is a mockup, not a printed part | Choose a real compression spring and recheck the guide length |
| Wear | Watch the small sliding contacts first: pawl tips, the Geneva pin, the cam nose and the toggle pins. Where a pin carries load, use a steel dowel or screw through a printed hole | Nothing here measured wear life or friction. The worm's `friction_mu = 0.10` is illustrative, and wear or lubrication change the real value |
| Orientation and pins | Print links, plates and wheels flat so pin holes come out round and layers are not loaded in peel ([Orientation & Strength](./05-design-for-printing.md#orientation--strength)). Pins printed as vertical posts are weak across layers | A post that is fine in a clash test can snap at the first load |
| Material | PLA is stiff and accurate for desk prototypes; PETG is tougher. See [Materials for Field Gear](./05-design-for-printing.md#materials-for-field-gear) | Neither was tested here. Check heat, creep and load for anything left clamped or under spring force |

<a id="verification-record"></a>
## ✅ Verification Record

Verified in software, not physically printed. Evidence: [`ci-run-46311702157.json`](./examples/mechanical-movements/evidence/ci-run-46311702157.json) from [CI run 46311702157](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46311702157) on Ubuntu 24.04 with the archive package `openscad` 2021.01-6build4 ("OpenSCAD version 2021.01"), 2026-11-29.

| Item | How It Was Checked | Result |
|---|---|---|
| Design checks | `check.sh`: every demo evaluated with `--hardwarnings`, default parameters and all 9 presets (17 configurations) | Pass: no `ERROR:` or `WARNING:` line |
| Printable parts | ASCII STL export of every part named in `printable_parts` | 25 parts exported, none empty |
| Clash sweeps | `part="clash"` at every phase in `clash_phases` | 39 of 39 empty across 7 demos (`clash_checks` 39); the mangle shuttle has no clash test and is counted apart (`clash_not_modeled` 1) |
| Negative controls | Clash test with one part held out of step (`theta=0`, `w_angle=0`, `s_now=0`) | 3 of 3 detected the interference |
| Formulas | [`check_mechanisms_math.py`](../../tools/check_mechanisms_math.py) recomputed every echoed value | 17 of 17 configurations match |
| Physical prints | **Not yet performed** | Record printer, material and result here after test printing |

Selected values echoed by OpenSCAD in that run (default parameters unless noted):

| Demo | Echoed Values |
|---|---|
| `rack_pinion_shutter` | pitch_d 18, tip_d 20, root_d 15.5, base_d 16.9145, undercut_limit 17.0973, travel_per_rev 56.5487, shutter_travel 18.8496, circular_backlash 0.4 (KHK 6.3: jt = Δs1 + Δs2) |
| `ratchet_seal` | click_angle 30, tooth_depth 4, engagement 3, pulls_in true, normal_offset 4 |
| `geneva_carousel` | crank_r 25, wheel_r 43.3013, pin_travel 18.3013, motion_fraction 0.333333, peak_speed_ratio 1; `four-slot`: 0.25 and 2.41421 |
| `cam_latch` | max_pressure_angle_found 13.4876 (harmonic), 10.1512 (`uniform-heart`), 16.781 (`parabolic`); lift_at_90 5.12132 |
| `worm_positioner` | lead_angle 3.57633, friction_angle 5.71059, self_locking true, center_distance 23; `khk-table-4-23`: lead_angle 7.76517, center_distance 67 |
| `button_rig` | stroke 12, rod_max_angle 11.537, harmonic_error_90 0.606123, pos_at_90 29.3939; `scotch-yoke`: pos_at_45 4.24264 |
| `toggle_clamp` | advantage_open 0.595877, advantage_closed 5.71503, plate_travel 11.5075, knee_force_closed 1.04986 |
| `mangle_shuttle` | stroke 32, pinion_rp 5.09296, pinion_rise 7.81408, cycle_turns 2.76715 |

The cam checker also reports a **note** for the `uniform-heart` preset: its pitch line has corners (minimum convex radius 0.147 mm against 4.3 mm needed), so a roller cannot follow the uniform-motion profile exactly at the ends of the rise and return.

<a id="sources"></a>
## 📚 References

- Henry T. Brown, *Five Hundred and Seven Mechanical Movements* (New York: Brown, Coombs & Co., 1868): Internet Archive [`fivehundredands01browgoog`](https://archive.org/details/fivehundredands01browgoog), [`bwb_C0-ALY-605`](https://archive.org/details/bwb_C0-ALY-605); 1908 edition [`fivehundredseven00browiala`](https://archive.org/details/fivehundredseven00browiala)
- Peter Schwamb and Allyne L. Merrill, *Elements of Mechanism* (New York: Wiley, 1904): Internet Archive [`elementsofmechan01schw`](https://archive.org/details/elementsofmechan01schw) (§84–86 cams, §109 toggle-joint, §135–136 pawls, eqs. 27 and 34)
- ISO 53:1998, *Cylindrical gears for general and heavy engineering: Standard basic rack tooth profile*, Table 2 ([iTeh sample](https://cdn.standards.iteh.ai/samples/22643/bc9977c6641d4a3b883221c74374c557/ISO-53-1998.pdf))
- KHK Gear Technical Reference: [involute profile](https://khkgears.net/new/gear_knowledge/gear_technical_reference/involute_gear_profile.html) and [calculation of gear dimensions](https://khkgears.net/new/gear_knowledge/gear_technical_reference/calculation_gear_dimensions.html); [KHK worm gears catalog (self-locking)](https://khkgears.us/media/dzccwecq/catalog-2025-worm-gears.pdf)
- J.-J. Lee and C.-C. Cho, "Improving kinematic and structural performance of Geneva mechanisms using the optimal control method", *Proc. IMechE Part C* 216 (2002), Appendix 1 ([open copy](https://scholars.lib.ntu.edu.tw/bitstreams/18cd2169-5b95-4cfc-81a4-0e2a3d272349/download))
- R. A. Walsh, *Handbook of Machining and Metal Working Calculations* (2001), as cited by [EngineersEdge: Geneva mechanism design equations](https://www.engineersedge.com/mechanics_machines/geneva_mechanism_design_equations__14919.htm)
- A. V. Karvelis, "Self-locking worm gears: fact or fiction?", [*Machine Design*, 1 March 2000](https://machinedesign.com/motors-drives/article/21834661/selflocking-worm-gears-fact-or-fiction)
- [Engineering ToolBox: toggle joint](https://www.engineeringtoolbox.com/toggle-joint-d_2077.html)

<a id="see-also"></a>
## 📎 See Also

- [Example source and parts table](./examples/mechanical-movements/README.md)
- [Mockups & Fit Checks](./03-mockups-and-fit-checks.md) · [Design for Printing](./05-design-for-printing.md) · [Project Structure](./02-project-structure.md)
- [Hardware Testing](../../HardwareTesting/README.md) (fixtures and soak rigs) · [Circuit Design](../../HardwareHacking/CircuitDesign/README.md) (enclosures and buttons) · [SDR & RF](../../SDR/README.md) (antenna mounts) · [Locksport](../../Documentation/Locksport.md) (cams, levers and detents in locks)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
