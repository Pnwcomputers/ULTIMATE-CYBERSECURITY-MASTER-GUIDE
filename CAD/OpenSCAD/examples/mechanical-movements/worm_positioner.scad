// =============================================================================
// worm_positioner.scad — one axis of a hand-set SDR antenna positioner
// After Brown (1868) no. 31: "Worm or endless screw and a worm-wheel." The
// worm's small lead angle is what can make the axis hold position when the
// knob is released; the design checks state when that idealized rule holds.
// Original parametric model.
//
// WORM GEOMETRY IS APPROXIMATE (see lib/worm.scad): the clash test covers the
// housing only, not the worm-to-wheel mesh. Self-locking here is a static,
// idealized rule, NOT a brake: add a clamp or friction brake for anything
// that must not move (KHK, "Self-locking of worm gears").
//
// Coordinate system (millimeters):
//   wheel axis on +Z through the origin; worm axis along X at y = center distance
//   housing plate top face on z = 0
//
// Parts: preview, housing, worm, wheel, mockups, clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/worm.scad>

/* [Render] */
part = "preview"; // [preview, housing, worm, wheel, mockups, clash, clash_view]
phase = 0.0;      // [0:0.01:1] one worm turn
show_mockups = true;

/* [Worm Pair] */
axial_module = 1.0;   // mx
worm_starts  = 1;     // z1
worm_d       = 16;    // worm reference (pitch) diameter d1
wheel_teeth  = 30;    // z2
pressure_angle = 20;
backlash_gap = 0.10;
worm_len     = 20;
face_w       = 6;     // wheel face width

/* [Self-Locking Claim] */
// ILLUSTRATIVE value, not measured: friction depends on materials, finish,
// lubrication and speed. Measure or look up your pair before relying on it.
friction_mu = 0.10;
claims_self_locking = true;

/* [Housing & Shaft] */
shaft_d   = 3;      // steel shaft through the worm
pivot_gap = 0.20;
axial_gap = 0.30;
plate_t   = 2;
block_t   = 4;
block_w   = 8;
post_d    = 4;
mast_d    = 8;      // antenna mast boss on the wheel
mast_h    = 12;

/* [Hidden] */
$fn = 64;
eps = 0.01;
demo = "worm_positioner";
mx = axial_module;
gamma = worm_lead_angle(mx, worm_starts, worm_d);
phi_f = friction_angle(friction_mu);
locks = worm_self_locking(mx, worm_starts, worm_d, friction_mu);
a  = worm_center_distance(mx, wheel_teeth, worm_d);
ra1 = worm_d / 2 + mx;                       // worm tip radius
ra2 = worm_wheel_d(mx, wheel_teeth) / 2 + mx;
zc = ra1 + 1;                                 // worm axis height above the plate
zw = zc - face_w / 2;                         // wheel bottom face
bx = worm_len / 2 + axial_gap;                // bearing block inner faces
ph = mm_phase(phase);
worm_rot = 360 * ph;
wheel_rot = -worm_rot * worm_starts / wheel_teeth;

// --------------------------------------------------------- design checks ---
assert(worm_starts >= 1 && wheel_teeth >= worm_starts * 10, "Use at least 10 wheel teeth per worm start");
assert(!claims_self_locking || locks,
       "Design claims self-locking but lead angle >= friction angle: lower the lead or drop the claim");
assert(a - block_w / 2 > ra2 + 1, "Bearing blocks hit the wheel: increase worm_d or block spacing");
assert(zw - axial_gap > 2, "Wheel too low for its support collar");
assert(pivot_gap > 0 && axial_gap > 0, "Moving fits need positive clearances");
assert(worm_d / 2 - 1.25 * mx > shaft_d / 2 + 1, "Worm root too thin around the shaft");

mm_echo(demo, "printable_parts", mm_join(["housing", "worm", "wheel"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.5]));
mm_echo(demo, "lead", worm_lead(mx, worm_starts));
mm_echo(demo, "lead_angle", gamma);
mm_echo(demo, "friction_angle", phi_f);
mm_echo(demo, "self_locking", locks);
mm_echo(demo, "khk_single_start_4deg", worm_starts == 1 && gamma <= 4);
mm_echo(demo, "ratio", wheel_teeth / worm_starts);
mm_echo(demo, "center_distance", a);
mm_echo(demo, "wheel_pitch_d", worm_wheel_d(mx, wheel_teeth));
mm_echo(demo, "output_deg_per_worm_turn", 360 * worm_starts / wheel_teeth);

// -------------------------------------------------------------- parts ---
module worm_part() {
    translate([-worm_len / 2, a, zc]) rotate([0, 90, 0]) rotate(worm_rot)
        worm(mx, worm_starts, worm_d, worm_len, pressure_angle, backlash_gap, shaft_d);
}

module wheel_part() {
    rotate(wheel_rot) difference() {
        union() {
            translate([0, 0, zw]) worm_wheel(mx, wheel_teeth, face_w, gamma, pressure_angle,
                                             backlash_gap, post_d + 2 * pivot_gap);
            translate([0, 0, zw + face_w - eps]) cylinder(d = mast_d, h = mast_h);
        }
        translate([0, 0, zw - 1]) cylinder(d = post_d + 2 * pivot_gap, h = face_w + mast_h + 2);
        // antenna clamp hole across the mast top
        translate([0, 0, zw + face_w + mast_h - 3]) rotate([90, 0, 0])
            cylinder(d = 3.2, h = mast_d + 2, center = true, $fn = 24);
    }
}

module housing() {
    translate([-bx - block_t - 3, -ra2 - 3, -plate_t])
        cube([2 * (bx + block_t + 3), ra2 + 3 + a + block_w / 2 + 3, plate_t]);
    cylinder(d = mast_d, h = zw - axial_gap);                   // collar under the wheel
    cylinder(d = post_d, h = zw + face_w + mast_h - 4);          // wheel post
    for (s = [-1, 1]) translate([s > 0 ? bx : -bx - block_t, a - block_w / 2, -eps])
        difference() {
            cube([block_t, block_w, zc + shaft_d / 2 + 3]);
            translate([-1, block_w / 2, zc]) rotate([0, 90, 0])
                cylinder(d = shaft_d + 2 * pivot_gap, h = block_t + 2, $fn = 24);
        }
}

module mockups() {
    color("Silver") translate([-bx - block_t - 8, a, zc]) rotate([0, 90, 0])
        cylinder(d = shaft_d, h = 2 * (bx + block_t) + 10, $fn = 24);        // steel shaft
    color("Black") translate([bx + block_t + 2, a, zc]) rotate([0, 90, 0])
        cylinder(d = 14, h = 6);                                           // knob
    color("DimGray") rotate(wheel_rot) translate([0, 0, zw + face_w + mast_h - 3]) rotate([90, 0, 0])
        cylinder(d = 3, h = 60, center = true, $fn = 16);                  // antenna element
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "worm")    worm(mx, worm_starts, worm_d, worm_len, pressure_angle, backlash_gap, shaft_d);
if (part == "wheel")   translate([0, 0, -zw]) rotate(-wheel_rot) wheel_part();
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { worm_part(); housing(); }
    intersection() { wheel_part(); housing(); }
}
if (part == "clash_view") {
    %worm_part(); %wheel_part(); %housing();
    color("Red") {
        intersection() { worm_part(); housing(); }
        intersection() { wheel_part(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("SteelBlue") worm_part();
    color("DarkOrange") wheel_part();
    if (show_mockups) mockups();
}
