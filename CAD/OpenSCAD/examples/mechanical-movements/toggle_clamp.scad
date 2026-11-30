// =============================================================================
// toggle_clamp.scad — toggle-joint press for a pogo-pin test fixture
// After Brown (1868) no. 140 ("The toggle-joint arranged for a punching
// machine") and no. 164 (knee-lever "for presses and stamps, as a great force
// can be obtained by it"). Original parametric model.
//
// The clamp force figures are IDEAL (frictionless pins, rigid links). The
// ratio 1 / (2 tan alpha) grows without bound as the links straighten, so the
// design stops at alpha_closed > 0; real force is set by friction, link and
// frame stiffness and the stop.
//
// Coordinate system (millimeters):
//   fixed pivot at [0, 2 L]; the pressure plate slides along -Y below it
//   alpha = angle of each link from the Y axis; the knee sits at +X
//   housing plate top face on z = 0; layer 1 (pressure plate), layer 2
//   (lower link) and layer 3 (upper link) stack above it
//
// Parts: preview, housing, plate, upper_link, lower_link, mockups, clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/linkages.scad>

/* [Render] */
part = "preview"; // [preview, housing, plate, upper_link, lower_link, mockups, clash, clash_view]
phase = 0.5;      // [0:0.01:1] 0 = open, 1 = clamped
show_mockups = true;

/* [Toggle] */
link_l       = 25;   // pin-to-pin, both links
alpha_open   = 40;   // degrees from the line of travel
alpha_closed = 5;    // stop angle; must stay above zero
pin_d        = 3;
pin_gap      = 0.20;
link_w       = 7;

/* [Pressure Plate & Guide] */
plate_w    = 14;
plate_h    = 12;
slide_gap  = 0.25;
guide_wall = 2.4;
load_clearance = 8;  // plate travel needed to load the board under test

/* [Fixture Load: from YOUR pogo-pin data sheet] */
pogo_count = 6;
pogo_force = 1.0;    // newtons per pin at working travel (placeholder value)

/* [Layers] */
layer_t   = 4;
axial_gap = 0.30;
base_t    = 2;
post_d    = 3;

/* [Hidden] */
$fn = 48;
eps = 0.01;
demo = "toggle_clamp";
L = link_l;
H = 2 * L;
zl1 = axial_gap;
zl2 = zl1 + layer_t + axial_gap;
zl3 = zl2 + layer_t + axial_gap;
ph = mm_phase(phase);
alpha = alpha_open + (alpha_closed - alpha_open) * ph;
function slider_y(a) = H - toggle_span(L, a);
knee = [toggle_knee_offset(L, alpha), H - L * cos(alpha)];
sy = slider_y(alpha);
travel = slider_y(alpha_open) - slider_y(alpha_closed);
clamp_load = pogo_count * pogo_force;
y_lo = slider_y(alpha_closed) - plate_h / 2 - 1;
y_hi = slider_y(alpha_open) + plate_h / 2 + 1;

// --------------------------------------------------------- design checks ---
assert(alpha_closed > 0, "alpha_closed must stay above zero (ideal force is unbounded at 0)");
assert(alpha_open > alpha_closed && alpha_open < 80, "Need alpha_closed < alpha_open < 80");
assert(travel >= load_clearance, "Plate travel below load_clearance: open the toggle further or lengthen links");
assert(pin_gap > 0 && slide_gap > 0 && axial_gap > 0, "Moving fits need positive clearances");
assert(y_hi < H - L * cos(alpha_open) - link_w / 2 - 1, "Pressure plate reaches the knee");

mm_echo(demo, "printable_parts", mm_join(["housing", "plate", "upper_link", "lower_link"]));
mm_echo(demo, "clash_phases", mm_join([0, 0.25, 0.5, 0.75, 1]));
mm_echo(demo, "advantage_open", toggle_advantage(alpha_open));
mm_echo(demo, "advantage_closed", toggle_advantage(alpha_closed));
mm_echo(demo, "plate_travel", travel);
mm_echo(demo, "knee_offset_open", toggle_knee_offset(L, alpha_open));
mm_echo(demo, "clamp_load", clamp_load);
mm_echo(demo, "knee_force_closed", clamp_load / toggle_advantage(alpha_closed));

// -------------------------------------------------------------- parts ---
module link_at(p0, p1, z) {
    translate([p0[0], p0[1], z]) rotate(atan2(p1[1] - p0[1], p1[0] - p0[0]))
        linear_extrude(height = layer_t) link_2d(L, link_w, pin_d, pin_gap);
}

module upper_link() link_at([0, H], knee, zl3);

module lower_link() {
    link_at(knee, [0, sy], zl2);
    translate([knee[0], knee[1], zl2 + layer_t - eps]) cylinder(d = pin_d, h = axial_gap + layer_t + eps);  // knee pin
}

module pressure_plate() {
    translate([0, sy, zl1]) {
        translate([-plate_w / 2, -plate_h / 2, 0]) cube([plate_w, plate_h, layer_t]);
        translate([0, 0, layer_t - eps]) cylinder(d = pin_d, h = axial_gap + layer_t + eps);         // slider pin
    }
}

module housing() {
    translate([-plate_w / 2 - slide_gap - guide_wall - 3, y_lo - 12, -base_t])
        cube([plate_w + 2 * (slide_gap + guide_wall + 3) + toggle_knee_offset(L, alpha_open) + 6,
              H + 6 - (y_lo - 12), base_t]);
    translate([0, H, 0]) cylinder(d = pin_d, h = zl3 + layer_t + 1);                                      // fixed pivot
    for (s = [-1, 1]) translate([s > 0 ? plate_w / 2 + slide_gap : -plate_w / 2 - slide_gap - guide_wall, y_lo, -eps])
        cube([guide_wall, y_hi - y_lo, zl1 + layer_t + eps]);
}

module mockups() {
    // board under test resting on pogo pins below the pressure plate (clamped pose)
    y_pcb = slider_y(alpha_closed) - plate_h / 2;
    color("ForestGreen") translate([-plate_w / 2, y_pcb - 1.6, zl1]) cube([plate_w, 1.6, layer_t]);
    color("Gold") for (i = [0 : pogo_count - 1])
        translate([-plate_w / 2 + 1 + i * (plate_w - 2) / max(1, pogo_count - 1), y_pcb - 1.6, zl1 + layer_t / 2])
            rotate([90, 0, 0]) cylinder(d = 1, h = 6, $fn = 12);
    // effort at the knee (push rod)
    color("Red") translate([knee[0], knee[1], zl3 + layer_t + 1]) rotate([0, 90, 0]) cylinder(d = 2, h = 12);
}

// ------------------------------------------------------------- output ---
if (part == "housing")    translate([0, 0, base_t]) housing();
if (part == "plate")      translate([0, -sy, -zl1]) pressure_plate();
if (part == "upper_link") linear_extrude(height = layer_t) link_2d(L, link_w, pin_d, pin_gap);
if (part == "lower_link") {   // flat, knee hole at the origin, knee pin pointing up
    linear_extrude(height = layer_t) link_2d(L, link_w, pin_d, pin_gap);
    translate([0, 0, layer_t - eps]) cylinder(d = pin_d, h = axial_gap + layer_t + eps);
}
if (part == "mockups")    mockups();
if (part == "clash") {
    intersection() { upper_link(); lower_link(); }
    intersection() { upper_link(); pressure_plate(); }
    intersection() { upper_link(); housing(); }
    intersection() { lower_link(); pressure_plate(); }
    intersection() { lower_link(); housing(); }
    intersection() { pressure_plate(); housing(); }
}
if (part == "clash_view") {
    %upper_link(); %lower_link(); %pressure_plate(); %housing();
    color("Red") {
        intersection() { upper_link(); lower_link(); }
        intersection() { lower_link(); pressure_plate(); }
        intersection() { pressure_plate(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("SteelBlue") pressure_plate();
    color("DarkOrange") lower_link();
    color("Goldenrod") upper_link();
    if (show_mockups) mockups();
}
