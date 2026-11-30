// =============================================================================
// cam_latch.scad — enclosure latch: a plate cam throws a sliding bolt
// After Brown (1868) no. 96 (heart cam, "uniform traversing motion") and the
// pitch-line construction in Schwamb & Merrill (1904) sections 84-86. The cam
// only pushes the bolt out; as S&M note, the return needs a spring or weight.
// Original parametric model.
//
// Coordinate system (millimeters):
//   cam axis on +Z through the origin; the bolt slides along +Y
//   housing plate top face on z = 0; cam and bolt sit axial_gap above it
//
// Parts: preview, housing, cam, bolt, mockups, clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/cams.scad>

/* [Render] */
part = "preview"; // [preview, housing, cam, bolt, mockups, clash, clash_view]
phase = 0.2;      // [0:0.01:1] one cam turn
show_mockups = true;

/* [Cam Profile] */
motion_law = "harmonic"; // [harmonic, uniform, parabolic]
base_r    = 12;    // cam base circle (low dwell) radius
lift      = 6;     // bolt throw
rise      = 120;   // degrees of cam rotation
dwell_hi  = 60;
ret       = 120;
max_pressure_angle = 35;  // your design limit, degrees (a choice, not a standard)

/* [Bolt & Housing] */
roller_r     = 4;      // round nose radius (acts as the roller)
follower_gap = 0.30;   // cam outline to nose, everywhere
bolt_len     = 26;
slide_gap    = 0.25;   // bolt side to guide wall, per side
guide_len    = 16;
wall         = 2.4;
part_t       = 5;      // cam and bolt thickness
axial_gap    = 0.30;
plate_t      = 2;
post_d       = 4;
pivot_gap    = 0.20;
knob_d       = 12;
knob_h       = 5;

/* [Hidden] */
$fn = 64;
eps = 0.01;
demo = "cam_latch";
z0 = axial_gap;
R0 = base_r + roller_r;
ph = mm_phase(phase);
theta = 360 * ph;
s_now = cam_lift(theta, lift, rise, dwell_hi, ret, motion_law);
pa_max = cam_max_pressure_angle(base_r, roller_r, lift, rise, dwell_hi, ret, motion_law);
y_g0 = base_r + lift + 2;           // guide starts beyond the cam's largest radius

// --------------------------------------------------------- design checks ---
assert(rise + dwell_hi + ret <= 360, "Cam cycle longer than one turn");
assert(rise > 0 && ret > 0, "Rise and return must take some rotation");
assert(pa_max <= max_pressure_angle, "Pressure angle above your limit: enlarge base_r or slow the rise");
assert(follower_gap > 0 && slide_gap > 0 && axial_gap > 0 && pivot_gap > 0, "Moving fits need positive clearances");
assert(base_r - follower_gap > post_d / 2 + pivot_gap + 2, "Cam too small for its bore");
assert(R0 + bolt_len > y_g0 + guide_len, "Bolt too short to stay in the guide at low dwell");
assert(knob_d / 2 < base_r, "Knob larger than the cam base circle");

mm_echo(demo, "printable_parts", mm_join(["housing", "cam", "bolt"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.85]));
mm_echo(demo, "motion_law", motion_law);
mm_echo(demo, "pitch_base_r", R0);
mm_echo(demo, "bolt_throw", lift);
mm_echo(demo, "max_pressure_angle_found", pa_max);
mm_echo(demo, "high_dwell_fraction", dwell_hi / 360);
for (a = [30, 60, 90, 150, 210, 240, 300])
    mm_echo(demo, str("lift_at_", a), cam_lift(a, lift, rise, dwell_hi, ret, motion_law));

// -------------------------------------------------------------- parts ---
module cam() {
    translate([0, 0, z0]) rotate(theta) union() {
        linear_extrude(height = part_t)
            plate_cam_2d(base_r, roller_r, lift, rise, dwell_hi, ret, motion_law,
                         follower_gap, post_d + 2 * pivot_gap);
        translate([0, 0, part_t - eps]) difference() {
            cylinder(d = knob_d, h = knob_h);
            translate([0, 0, -1]) cylinder(d = post_d + 2 * pivot_gap, h = knob_h + 2);
            translate([knob_d / 2 - 1.5, -0.6, knob_h - 0.6]) cube([2, 1.2, 1]);   // index mark
        }
    }
}

module bolt() {
    translate([0, R0 + s_now, z0]) linear_extrude(height = part_t) {
        circle(r = roller_r);
        translate([-roller_r, 0]) square([2 * roller_r, bolt_len]);
    }
}

module housing() {
    translate([-roller_r - slide_gap - wall - 4, -R0 - lift - 2, -plate_t])
        cube([2 * (roller_r + slide_gap + wall + 4), R0 + lift + 2 + y_g0 + guide_len + 2, plate_t]);
    for (s = [-1, 1]) translate([s > 0 ? roller_r + slide_gap : -roller_r - slide_gap - wall, y_g0, -eps])
        cube([wall, guide_len, z0 + part_t + eps]);
    cylinder(d = post_d, h = z0 + part_t + knob_h - 0.5);
}

module mockups() {
    // lid strike plate the bolt reaches at full throw (lid shown at the guide exit)
    color("Tan") translate([-10, R0 + bolt_len + lift - 3, z0 - 1]) cube([20, 2, part_t + 2]);
    // return spring (not modeled as a printed part)
    color("Silver") for (i = [0 : 5])
        translate([roller_r + slide_gap + wall + 1.5, y_g0 + 2 + i * 2, z0 + part_t / 2])
            rotate([90, 0, 0]) rotate_extrude($fn = 24) translate([1.5, 0]) circle(d = 0.6, $fn = 8);
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "cam")     translate([0, 0, -z0]) rotate(-theta) cam();
if (part == "bolt")    translate([0, -R0 - s_now, -z0]) bolt();
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { cam(); bolt(); }
    intersection() { bolt(); housing(); }
    intersection() { cam(); housing(); }
}
if (part == "clash_view") {
    %cam(); %bolt(); %housing();
    color("Red") {
        intersection() { cam(); bolt(); }
        intersection() { bolt(); housing(); }
        intersection() { cam(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("SteelBlue") cam();
    color("DarkOrange") bolt();
    if (show_mockups) mockups();
}
