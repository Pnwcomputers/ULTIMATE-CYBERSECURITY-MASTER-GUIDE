// =============================================================================
// geneva_carousel.scad — indexing carousel for media or key tokens
// After Brown (1868) no. 68 (a single tooth turns the notched wheel one notch
// per revolution, the driving wheel "serves as a lock" in the hollows between
// notches). Brown's own "Geneva-stop" (no. 212) is watch stop-work that limits
// winding; set `stop_slot` to close one slot and get that variant.
// Original parametric model.
//
// Coordinate system (millimeters):
//   driver (crank) axis on +Z through the origin; wheel axis at [c, 0]
//   housing plate top face on z = 0
//   layer 1 (crank plate) and layer 2 (wheel, locking disc) stacked above it,
//   each separated by axial_gap; the drive pin runs from layer 1 into layer 2
//
// Parts: preview, housing, wheel, driver, mockups, clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/geneva.scad>

/* [Render] */
part = "preview"; // [preview, housing, wheel, driver, mockups, clash, clash_view]
phase = 0.08;     // [0:0.01:1] one crank turn; 0 = pin deepest in a slot
show_mockups = true;

/* [Geneva Geometry] */
slots      = 6;     // [3:1:12]
center_c   = 50;    // driver axis to wheel axis
pin_d      = 5;
slot_gap   = 0.25;  // pin to slot side, per side (also below the pin at full depth)
lock_inset = 1.5;   // locking disc radius = crank radius - pin_d/2 - lock_inset
lock_gap   = 0.30;  // locking disc to wheel arc, per side
relief_gap = 0.60;  // locking-disc relief to wheel tip circle
stop_slot  = false; // true: leave slot 0 uncut (stop-work variant after Brown 212; the clash test then reports the stop)

/* [Layers & Pins] */
plate_t    = 2;
crank_t    = 3;     // layer 1
wheel_t    = 5;     // layer 2
axial_gap  = 0.30;
post_d     = 4;
pivot_gap  = 0.20;
knob_d     = 10;
knob_h     = 6;

/* [Pockets: measure your tokens] */
pocket_w = 9.2;
pocket_l = 12.6;
pocket_d = 1.6;
pocket_r0 = 14;     // pocket inner edge, from the wheel axis

/* [Hidden] */
$fn = 96;
eps = 0.01;
demo = "geneva_carousel";
n  = slots;
c  = center_c;
r  = geneva_crank_r(n, c);
b  = geneva_wheel_r(n, c);
phi0 = geneva_half_engage(n);
lock_r = geneva_lock_r(n, c, pin_d, lock_inset);
z1 = axial_gap;                         // layer 1 bottom
z2 = z1 + crank_t + axial_gap;          // layer 2 bottom
crank_plate_r = r + pin_d / 2 + 1.5;
ph = mm_phase(phase);
theta = 360 * ph;
w_angle = geneva_wheel_angle(theta, n, c);
fractions = [-0.75, -0.5, -0.25, 0, 0.25, 0.5, 0.75];

// --------------------------------------------------------- design checks ---
assert(n >= 3, "A Geneva wheel needs at least 3 slots");
assert(abs(r - c * sin(180 / n)) < 1e-9, "Crank radius must equal c sin(180/n) for tangential entry");
assert(lock_r > post_d / 2 + pivot_gap + 2, "Locking disc too small: reduce lock_inset or pin_d");
assert(geneva_slot_bottom_r(n, c, pin_d, slot_gap) > post_d / 2 + pivot_gap + 2,
       "Slots reach the wheel bore: increase center_c");
assert(crank_plate_r < c - post_d / 2 - 1, "Crank plate sweeps the wheel post");
assert(knob_d / 2 < c - b - 1, "Knob reaches into the wheel's sweep: reduce knob_d");
assert(slot_gap > 0 && lock_gap > 0 && relief_gap > 0 && axial_gap > 0, "Moving fits need positive clearances");
assert(pocket_d == 0 || pocket_r0 + pocket_l < c - lock_r - lock_gap - 0.5, "Pocket runs into the locking arcs");

mm_echo(demo, "printable_parts", mm_join(["housing", "wheel", "driver"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.05, 0.1, 0.16, 0.25, 0.5, 0.84, 0.9, 0.95]));
mm_echo(demo, "crank_r", r);
mm_echo(demo, "wheel_r", b);
mm_echo(demo, "pin_travel", geneva_pin_travel(n, c));
mm_echo(demo, "slot_bottom_r", geneva_slot_bottom_r(n, c, pin_d, slot_gap));
mm_echo(demo, "lock_r", lock_r);
mm_echo(demo, "index_angle", 360 / n);
mm_echo(demo, "motion_fraction", geneva_motion_fraction(n));
mm_echo(demo, "dwell_fraction", 1 - geneva_motion_fraction(n));
mm_echo(demo, "peak_speed_ratio", geneva_peak_speed_ratio(n, c));
for (i = [0 : len(fractions) - 1])
    mm_echo(demo, str("wheel_angle_q", i), geneva_wheel_angle(fractions[i] * phi0, n, c));

// -------------------------------------------------------------- parts ---
module wheel_2d() {
    difference() {
        geneva_wheel_2d(n, c, pin_d, slot_gap, lock_inset, lock_gap, stop_slot ? 0 : -1);
        circle(d = post_d + 2 * pivot_gap);
    }
}

// Wheel in its own frame: axis at the origin, bottom face on z = 0, slot 0 on +X.
module wheel_local() {
    difference() {
        linear_extrude(height = wheel_t) wheel_2d();
        for (k = [0 : n - 1]) rotate(k * 360 / n + 180 / n)
            translate([pocket_r0, -pocket_w / 2, wheel_t - pocket_d]) cube([pocket_l, pocket_w, pocket_d + 1]);
    }
}
module wheel() translate([c, 0, z2]) rotate(180 + w_angle) wheel_local();

module driver() {
    rotate(theta) difference() {
        union() {
            translate([0, 0, z1]) cylinder(r = crank_plate_r, h = crank_t);                      // layer 1
            // locking disc: layer 2, carried down through the layer gap onto the crank plate
            translate([0, 0, z1 + crank_t - eps]) linear_extrude(height = axial_gap + wheel_t + eps)
                geneva_driver_2d(n, c, pin_d, lock_inset, relief_gap);
            translate(concat(geneva_pin_center(n, c), [z1 + crank_t - eps]))
                cylinder(d = pin_d, h = axial_gap + wheel_t + eps, $fn = 32);                     // drive pin
            translate([0, 0, z2 + wheel_t - eps]) cylinder(d = knob_d, h = knob_h);              // knob
        }
        translate([0, 0, -1]) cylinder(d = post_d + 2 * pivot_gap, h = z2 + wheel_t + knob_h + 2);
    }
}

module housing() {
    translate([-crank_plate_r - 4, -b - 4, -plate_t]) cube([crank_plate_r + c + b + 8, 2 * b + 8, plate_t]);
    cylinder(d = post_d, h = z2 + wheel_t + knob_h - 0.5);
    translate([c, 0, 0]) cylinder(d = post_d, h = z2 + wheel_t);
}

module mockups() {
    // tokens resting in their pockets
    translate([c, 0, z2]) rotate(180 + w_angle) for (k = [0 : n - 1])
        rotate(k * 360 / n + 180 / n) color(k == 0 ? "Gold" : "Black")
            translate([pocket_r0 + 0.3, -pocket_w / 2 + 0.3, wheel_t - pocket_d + 0.1])
                cube([pocket_l - 0.6, pocket_w - 0.6, 0.8]);
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "wheel")   wheel_local();
if (part == "driver")  translate([0, 0, -z1]) rotate(-theta) driver();
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { wheel(); driver(); }
    intersection() { wheel(); housing(); }
    intersection() { driver(); housing(); }
}
if (part == "clash_view") {
    %wheel(); %driver(); %housing();
    color("Red") {
        intersection() { wheel(); driver(); }
        intersection() { wheel(); housing(); }
        intersection() { driver(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("SteelBlue") wheel();
    color("DarkOrange") driver();
    if (show_mockups) mockups();
}
