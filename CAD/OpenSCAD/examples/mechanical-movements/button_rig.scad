// =============================================================================
// button_rig.scad — repeat-press test rig for a button or tactile switch
// After Brown (1868) no. 92 ("Ordinary crank motion") and no. 93 (crank-wrist
// "working in a slotted yoke", the Scotch yoke). Choose with `drive`.
// Original parametric model.
//
// A rigid crank drives the plunger to a fixed depth every turn; set
// press_depth from your switch's data sheet, and add a spring-loaded tip for
// anything you cannot afford to crush.
//
// Coordinate system (millimeters):
//   crank axis on +Z through the origin; the plunger moves along -Y
//   crank angle 0 = bottom dead center (plunger at full press)
//   housing plate top face on z = 0; layers 1 (crank), 2 (slider or yoke) and,
//   for the crank-slider, 3 (connecting rod) stack above it
//
// Parts: preview, housing, crank, slider, rod (crank-slider only), mockups,
//        clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/linkages.scad>

/* [Render] */
part = "preview"; // [preview, housing, crank, slider, rod, mockups, clash, clash_view]
drive = "crank_slider"; // [crank_slider, scotch_yoke]
phase = 0.15;     // [0:0.01:1] one crank turn
show_mockups = true;

/* [Linkage] */
crank_r = 6;      // stroke = 2 x crank_r
rod_l   = 30;     // pin-to-pin length (crank-slider)
min_rod_ratio = 3;  // your design floor for rod_l / crank_r (a choice)
pin_d   = 3;
pin_gap = 0.20;   // pin to hole, per side
link_w  = 7;

/* [Slider, Yoke & Plunger] */
slider_w = 10;
slider_h = 12;
yoke_wall = 2.5;
slide_gap = 0.25;
plunger_w = 4;
plunger_len = 10;
guide_wall = 2.4;

/* [Switch Under Test: measure yours] */
button_travel = 0.25;   // full travel from the data sheet (placeholder value)
press_depth   = 0.20;   // how far the tip goes past first contact at bottom dead center

/* [Layers] */
layer_t   = 4;
axial_gap = 0.30;
plate_t   = 2;
post_d    = 4;
pivot_gap = 0.20;

/* [Hidden] */
$fn = 48;
eps = 0.01;
demo = "button_rig";
yoke = drive == "scotch_yoke";
r = crank_r;
l = rod_l;
zl1 = axial_gap;
zl2 = zl1 + layer_t + axial_gap;
zl3 = zl2 + layer_t + axial_gap;
crank_disc_r = r + pin_d;
ph = mm_phase(phase);
theta = 360 * ph;
pin = [r * sin(theta), -r * cos(theta)];
function member_y(th) = yoke ? -scotch_yoke_x(r, th) : -crank_slider_x(r, l, th);
yy = member_y(theta);                         // wrist pin / slot centerline
slot_half = r + pin_d / 2 + pin_gap;
yoke_w = 2 * (slot_half + yoke_wall);
yoke_h = pin_d + 2 * pin_gap + 2 * yoke_wall;
mem_w = yoke ? yoke_w : slider_w;
mem_h = yoke ? yoke_h : slider_h;
tip_bdc = member_y(0) - mem_h / 2 - plunger_len;
button_top = tip_bdc + press_depth;
y_top = member_y(180) + mem_h / 2 + 1;        // guide extent
y_bot = member_y(0) - mem_h / 2 - 1;

// --------------------------------------------------------- design checks ---
assert(drive == "crank_slider" || drive == "scotch_yoke", "Unknown drive");
assert(press_depth > 0 && press_depth <= button_travel,
       "press_depth must be positive and within the switch's travel");
assert(yoke || l / r >= min_rod_ratio, "Connecting rod too short for your rod-ratio floor");
assert(pin_gap > 0 && slide_gap > 0 && axial_gap > 0 && pivot_gap > 0, "Moving fits need positive clearances");
assert(yoke || y_top < -crank_disc_r - 1, "Slider reaches the crank: lengthen rod_l");
assert(!yoke || mem_w / 2 + slide_gap > crank_disc_r + 0.5, "Yoke guides sweep the crank disc");

mm_echo(demo, "printable_parts", mm_join(yoke ? ["housing", "crank", "slider"] : ["housing", "crank", "slider", "rod"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.125, 0.25, 0.375, 0.5, 0.625, 0.75, 0.875]));
mm_echo(demo, "drive", drive);
mm_echo(demo, "stroke", member_y(180) - member_y(0));
mm_echo(demo, "press_depth", press_depth);
if (!yoke) {
    mm_echo(demo, "rod_ratio", l / r);
    mm_echo(demo, "rod_max_angle", rod_max_angle(r, l));
    mm_echo(demo, "harmonic_error_90", crank_slider_harmonic_error(r, l, 90));
}
for (a = [0, 45, 90, 135, 180])
    mm_echo(demo, str("pos_at_", a), yoke ? scotch_yoke_x(r, a) : crank_slider_x(r, l, a));

// -------------------------------------------------------------- parts ---
module crank() {
    rotate(theta) difference() {
        union() {
            translate([0, 0, zl1]) cylinder(r = crank_disc_r, h = layer_t);
            translate([0, -r, zl1 + layer_t - eps])
                cylinder(d = pin_d, h = (yoke ? layer_t : 2 * layer_t + axial_gap) + axial_gap + eps);
        }
        translate([0, 0, -1]) cylinder(d = post_d + 2 * pivot_gap, h = zl1 + layer_t + 2);
    }
}

module member_2d() {
    if (yoke) difference() {
        translate([-yoke_w / 2, -yoke_h / 2]) square([yoke_w, yoke_h]);
        hull() for (x = [-r, r]) translate([x, 0]) circle(d = pin_d + 2 * pin_gap);
    } else translate([-slider_w / 2, -slider_h / 2]) square([slider_w, slider_h]);
    translate([-plunger_w / 2, -mem_h / 2 - plunger_len]) square([plunger_w, plunger_len + eps]);
}

module slider() {
    translate([0, yy, zl2]) {
        linear_extrude(height = layer_t) member_2d();
        if (!yoke) translate([0, 0, layer_t - eps]) cylinder(d = pin_d, h = axial_gap + layer_t + eps);
    }
}

module rod() {
    if (!yoke) {
        ang = atan2(yy - pin[1], 0 - pin[0]);
        translate([pin[0], pin[1], zl3]) rotate(ang) linear_extrude(height = layer_t)
            link_2d(l, link_w, pin_d, pin_gap);
    }
}

module housing() {
    x_half = mem_w / 2 + slide_gap + guide_wall + 3;
    y_max = max(crank_disc_r + 3, y_top + 2);
    translate([-max(x_half, crank_disc_r + 3), tip_bdc - 8, -plate_t])
        cube([2 * max(x_half, crank_disc_r + 3), y_max - (tip_bdc - 8), plate_t]);
    cylinder(d = post_d, h = zl1 + layer_t - 0.5);
    for (s = [-1, 1]) translate([s > 0 ? mem_w / 2 + slide_gap : -mem_w / 2 - slide_gap - guide_wall, y_bot, -eps])
        cube([guide_wall, y_top - y_bot, zl2 + layer_t + eps]);
}

module mockups() {
    // 6 x 6 mm class tactile switch under test (body and actuator, measure yours)
    color("Black") translate([-3, button_top - 1 - 3.5, zl2]) cube([6, 3.5, layer_t]);
    color("Red") translate([-1.75, button_top - 1, zl2 + 0.5]) cube([3.5, 1, layer_t - 1]);
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "crank")   translate([0, 0, -zl1]) rotate(-theta) crank();
if (part == "slider")  translate([0, -yy, -zl2]) slider();
if (part == "rod" && !yoke) translate([0, 0, -zl3]) linear_extrude(height = layer_t) link_2d(l, link_w, pin_d, pin_gap);
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { crank(); slider(); }
    intersection() { crank(); housing(); }
    intersection() { slider(); housing(); }
    if (!yoke) {
        intersection() { rod(); crank(); }
        intersection() { rod(); slider(); }
        intersection() { rod(); housing(); }
    }
}
if (part == "clash_view") {
    %crank(); %slider(); %rod(); %housing();
    color("Red") {
        intersection() { crank(); slider(); }
        intersection() { slider(); housing(); }
        if (!yoke) {
            intersection() { rod(); crank(); }
            intersection() { rod(); slider(); }
        }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("DarkOrange") crank();
    color("SteelBlue") slider();
    color("Goldenrod") rod();
    if (show_mockups) mockups();
}
