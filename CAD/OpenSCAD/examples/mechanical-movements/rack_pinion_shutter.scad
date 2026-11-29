// =============================================================================
// rack_pinion_shutter.scad — webcam privacy shutter driven by rack and pinion
// After Brown (1868) no. 113: "Circular into rectilinear motion, or vice
// versa, by means of rack and pinion." Original parametric model.
//
// Coordinate system (millimeters):
//   pinion axis on +Z through the origin; the rack slides along X below it
//   housing plate top face on z = 0; moving parts sit axial_gap above it
//   the camera looks through the lens window in the plate, toward -Z
//
// Parts (Customizer "part" dropdown):
//   preview   assembly at `phase` (or $t when animating), camera mockup
//   housing   printable plate with pivot post and guide rail
//   shutter   printable rack with blade
//   pinion    printable pinion with thumb knob
//   mockups   camera module proxy only
//   clash     overlaps between moving and fixed parts (should be EMPTY)
//   clash_view  the same overlaps in red inside a ghosted assembly
// =============================================================================

use <lib/report.scad>
use <lib/gears.scad>

/* [Render] */
part = "preview"; // [preview, housing, shutter, pinion, mockups, clash, clash_view]
phase = 0.35;     // [0:0.01:1] 0 = open, 1 = closed
show_mockups = true;

/* [Gear Train] */
gear_module    = 1.0;  // m, millimeters (KHK: module is m = p / PI)
pinion_teeth   = 18;   // keep at or above the undercut limit (17 at 20 deg)
pressure_angle = 20;   // [14.5, 17.5, 20]
backlash_gap   = 0.10; // per flank, along the pitch circle
rack_teeth     = 16;
rack_back      = 3.0;  // rack bar thickness below the root line
gear_t         = 4.0;  // gear and rack thickness (Z)
knob_turn      = 120;  // degrees of knob rotation from open to closed

/* [Shutter & Housing] */
lens_d       = 8.0;   // camera window diameter (measure your bezel)
cover_margin = 2.0;   // blade overlap past the window edge when closed
blade_h      = 14.0;  // blade height (Y)
plate_t      = 2.0;   // housing plate thickness
rail_w       = 2.5;
slide_gap    = 0.25;  // blade edge to guide rail, per side
axial_gap    = 0.30;  // moving parts above the plate
pin_d        = 3.0;   // pivot post diameter
pivot_gap    = 0.20;  // pinion bore clearance, per side
knob_d       = 12;
knob_h       = 5;

/* [Hidden] */
$fn = 64;
eps = 0.01;
demo = "rack_pinion_shutter";
m  = gear_module;
rp = gear_pitch_d(m, pinion_teeth) / 2;
ra = gear_tip_d(m, pinion_teeth) / 2;
p  = PI * m;
travel = rack_travel_per_rev(m, pinion_teeth) * knob_turn / 360;  // shutter travel
blade_w = lens_d + 2 * cover_margin;
j  = ceil((travel + ra) / p) - 1;          // rack tooth index under the pinion at phase 0
rack_x0 = -(j + 0.5) * p;                  // rack_2d() origin at phase 0
y_rb = -rp + rack_bottom_y(m, 0.25, rack_back);  // rack bar bottom edge
lens_x = 0;
lens_y = y_rb - blade_h / 2;
rail_top = y_rb - blade_h - slide_gap;
x_min = rack_x0 - p / 2 - 3;
x_max = rack_x0 + (rack_teeth - 0.5) * p + travel + 3;
z0 = axial_gap;                            // moving-part bottom face
ph = mm_phase(phase);
theta = knob_turn * ph;                    // knob angle, degrees

// --------------------------------------------------------- design checks ---
assert(pinion_teeth >= floor(gear_undercut_limit(pressure_angle)),
       "pinion_teeth below the undercut limit: add teeth or implement profile shift");
assert(gear_tip_half_angle(m, pinion_teeth, pressure_angle, backlash_gap) > 0,
       "Pointed pinion teeth: reduce backlash_gap or change the module");
assert(backlash_gap > 0 && slide_gap > 0 && axial_gap > 0 && pivot_gap > 0,
       "Moving fits need positive clearances");
assert(travel >= lens_d + cover_margin,
       "Shutter travel too short to clear the window: increase knob_turn or teeth");
assert((rack_teeth - j - 1) * p >= ra,
       "Rack runs out under the pinion at phase 0: add rack_teeth");
assert(knob_d / 2 > pin_d / 2 + pivot_gap + 1, "Knob too small for the pivot bore");

mm_echo(demo, "printable_parts", mm_join(["housing", "shutter", "pinion"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.25, 0.5, 0.75, 1]));
mm_echo(demo, "pitch_d", gear_pitch_d(m, pinion_teeth));
mm_echo(demo, "tip_d", gear_tip_d(m, pinion_teeth));
mm_echo(demo, "root_d", gear_root_d(m, pinion_teeth));
mm_echo(demo, "base_d", gear_base_d(m, pinion_teeth, pressure_angle));
mm_echo(demo, "undercut_limit", gear_undercut_limit(pressure_angle));
mm_echo(demo, "travel_per_rev", rack_travel_per_rev(m, pinion_teeth));
mm_echo(demo, "shutter_travel", travel);
// Circular backlash at the pitch line as built: rack tooth space (p - rack
// tooth thickness) minus pinion tooth thickness, both from the same value
// spur_gear_2d() and rack_2d() use.
mm_echo(demo, "circular_backlash",
        p - gear_pitch_tooth_thickness(m, backlash_gap) - gear_pitch_tooth_thickness(m, backlash_gap));

// -------------------------------------------------------------- parts ---
module pinion() {
    translate([0, 0, z0]) rotate(-90 + theta) difference() {
        union() {
            linear_extrude(height = gear_t)
                spur_gear_2d(m, pinion_teeth, pressure_angle, backlash_gap);
            translate([0, 0, gear_t - eps]) cylinder(d = knob_d, h = knob_h);
            // grip mark on the knob
            translate([knob_d / 2 - 1.5, -0.6, gear_t + knob_h - eps]) cube([1.5, 1.2, 0.6]);
        }
        translate([0, 0, -1]) cylinder(d = pin_d + 2 * pivot_gap, h = gear_t + knob_h + 2);
    }
}

module shutter() {
    translate([travel * ph, 0, z0]) linear_extrude(height = gear_t) {
        translate([rack_x0, -rp]) rack_2d(m, rack_teeth, pressure_angle, backlash_gap, 0.25, rack_back);
        translate([lens_x - blade_w / 2 - travel, y_rb - blade_h]) square([blade_w, blade_h + eps]);
    }
}

module housing() {
    difference() {
        translate([x_min, rail_top - rail_w - 2, -plate_t])
            cube([x_max - x_min, ra + 3 - (rail_top - rail_w - 2), plate_t]);
        translate([lens_x, lens_y, -plate_t - 1]) cylinder(d = lens_d, h = plate_t + 2);
    }
    translate([x_min, rail_top - rail_w, -eps]) cube([x_max - x_min, rail_w, z0 + gear_t + eps]);
    cylinder(d = pin_d, h = z0 + gear_t + knob_h - 0.5);
}

module mockups() {
    // camera module and lens behind the plate (look-through direction -Z)
    color("DimGray") translate([lens_x - 6, lens_y - 6, -plate_t - 4]) cube([12, 12, 3.5]);
    color("Black") translate([lens_x, lens_y, -plate_t - 0.5]) cylinder(d = lens_d - 1, h = 0.4);
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "shutter") translate([0, 0, -z0]) shutter();
if (part == "pinion")  translate([0, 0, -z0]) pinion();
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { pinion(); shutter(); }
    intersection() { shutter(); housing(); }
    intersection() { pinion(); housing(); }
}
if (part == "clash_view") {
    %pinion(); %shutter(); %housing();
    color("Red") {
        intersection() { pinion(); shutter(); }
        intersection() { shutter(); housing(); }
        intersection() { pinion(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("DarkOrange") shutter();
    color("SteelBlue") pinion();
    if (show_mockups) mockups();
}
