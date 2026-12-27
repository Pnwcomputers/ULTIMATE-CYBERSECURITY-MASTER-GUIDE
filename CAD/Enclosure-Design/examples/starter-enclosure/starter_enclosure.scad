// =============================================================================
// starter_enclosure.scad - a small PCB case that applies the enclosure design
// guides in CAD/Enclosure-Design (strength, fit, printing, edges, looks).
//
// The board is a GENERIC example, not a real product: change the numbers under
// [Board] to match hardware you have measured.
//
// Coordinate system (millimeters):
//   X/Y  case is centered; the USB-C end faces +X
//   Z    0 = outside of the floor; the lid sits on top
//
// Parts (Customizer "part" dropdown):
//   preview   assembly with ghosted hardware and a raised lid
//   base      printable tray, floor on the bed
//   lid       printable lid, outside face on the bed
//   accent    optional second-color bar for the lid recess (same frame as lid)
//   gauge     quick coupon: USB-C opening plus one insert standoff
//   closed    assembled case, nothing ghosted (used for the pictures)
//   section   cut-away at y = section_y
//   clash     overlap between printed parts and hardware (should be EMPTY)
//
// Every part prints without supports. check.sh proves the angles with
// check_overhangs.py; no physical print has been recorded yet.
// License: MIT (see LICENSE-CODE)
// =============================================================================

/* [Render] */
part = "preview"; // [preview, base, lid, accent, gauge, closed, section, clash]
lid_lift  = 18;     // [0:1:40]
section_y = 0;      // [-25:0.5:25]

/* [Board: generic example - measure yours] */
pcb_l       = 65;
pcb_w       = 42;
pcb_t       = 1.6;
pcb_r       = 3.0;   // board corner radius
hole_inset  = 3.5;   // mounting hole center to both board edges
tall_parts  = 9;     // tallest part above the board
usb_h       = 3.2;   // USB-C receptacle height above the board

/* [Fit] */
pcb_gap     = 1.2;   // board edge to wall; large because the case corners are round
headroom    = 0.5;   // free space above the tallest part
seam_gap    = 0.20;  // per side, lid tongue to base wall (snug slide)
port_gap    = 1.0;   // per side around the USB-C plug body

/* [Structure] */
line_w      = 0.45;  // slicer line width
layer_h     = 0.20;
wall        = 1.8;   // 4 lines: solid plastic, no infill inside
floor_t     = 1.6;   // 8 layers
lid_t       = 1.6;
rib_w       = 1.35;  // 3 lines = 75 % of the wall
rib_h       = 2.0;
foot        = 1.5;   // 45-degree cone at the root of posts
tongue_w    = 1.35;
tongue_h    = 2.0;

/* [Screws: M2.5 through lid and board into heat-set inserts] */
standoff_h  = 5;
insert_d    = 4.0;   // nominal hole from the insert maker's table
insert_len  = 4.0;
hole_allow  = 0.2;   // printed holes come out small; tune with the gauge
post_wall   = 1.8;   // plastic around the insert
min_insert_wall = 1.6;
screw_clear = 2.9;
csk_d       = 5.5;   // screw head diameter - measure yours
lid_post_d  = 6.2;

/* [Shape] */
corner_r    = 8;     // plan corners
edge_r      = 3;     // top and bottom edges
lid_h       = 5;     // height of the lid's side; sets the split line
reveal_d    = 0.45;  // shadow line at the seam, 0 = off
reveal_h    = 0.8;
accent      = true;
accent_size = [22, 3];
accent_pos  = [-11, 17.5];   // same line as the screws, ends on the centerline

/* [Vents] */
vents       = true;
vent_w      = 2.0;
vent_pitch  = 4.5;
vent_n      = 7;

/* [Hidden] */
$fn = 72;
eps = 0.01;
contact_eps = 0.02;                 // board rests on posts: nudge apart in clash only
usb_plug = [12.35, 6.5];            // largest USB-C plug body (USB-IF compliance doc)

// ---------------------------------------------------------------- derived ---
cav   = [pcb_l + 2 * pcb_gap, pcb_w + 2 * pcb_gap];
out   = [cav[0] + 2 * wall, cav[1] + 2 * wall];
pcb_z = floor_t + standoff_h;       // underside of the board
top_z = pcb_z + pcb_t;              // component side
H     = top_z + tall_parts + headroom + rib_h + lid_t;
base_h = H - lid_h;                 // split line
usb_z = top_z + usb_h / 2;
port  = [usb_plug[0] + 2 * port_gap, usb_plug[1] + 2 * port_gap];
port_cut = 2.4;                     // 45-degree top corners shorten the bridge
insert_hole = insert_d + hole_allow;
standoff_d  = insert_hole + 2 * post_wall;
cav_r = max(corner_r - wall, 0.1);
holes = [for (x = [-1, 1], y = [-1, 1])
            [x * (pcb_l / 2 - hole_inset), y * (pcb_w / 2 - hole_inset)]];

// --------------------------------------------------------- design checks ---
function is_multiple(a, b) = abs(a / b - round(a / b)) < 0.01;

assert(is_multiple(wall, line_w), "wall is not a whole number of line widths");
assert(is_multiple(rib_w, line_w), "rib_w is not a whole number of line widths");
assert(is_multiple(floor_t, layer_h) && is_multiple(lid_t, layer_h),
       "floor_t or lid_t is not a whole number of layers");
assert(post_wall >= min_insert_wall, "Too little plastic around the insert: raise post_wall");
assert(insert_len + 1 <= standoff_h + floor_t - 4 * layer_h,
       "Insert hole would break through the floor: raise standoff_h");
assert(edge_r <= corner_r, "edge_r must not exceed corner_r");
assert(lid_h > edge_r && base_h > edge_r, "The split line runs through a rounded edge");

// Round case corners cut across a board's corners. Worst-case distance left:
corner_gap = cav_r <= pcb_gap + pcb_r ? pcb_gap
           : cav_r - (norm([1, 1]) * (cav_r - pcb_gap - pcb_r) + pcb_r);
assert(corner_gap >= 0.3,
       "Board corner hits the rounded case corner: raise pcb_gap or lower corner_r");
assert(usb_z + port[1] / 2 + 1.5 <= base_h, "Port cuts into the rim: raise tall_parts or lower lid_h");
assert(port[0] - 2 * port_cut <= 10, "Bridge over the port is longer than 10 mm");

// Stiffness of a ribbed plate strip against the bare plate (parallel-axis
// theorem, rib pitch p, same material, bending along the ribs).
function plate_I(t, p) = p * pow(t, 3) / 12;
function ribbed_ybar(t, p, w, h) = (p * t * t / 2 + w * h * (t + h / 2)) / (p * t + w * h);
function ribbed_I(t, p, w, h) =
    let (y = ribbed_ybar(t, p, w, h))
    p * pow(t, 3) / 12 + p * t * pow(y - t / 2, 2)
    + w * pow(h, 3) / 12 + w * h * pow(t + h / 2 - y, 2);
rib_pitch = (pcb_w - 2 * hole_inset) / 2;
rib_gain  = ribbed_I(lid_t, rib_pitch, rib_w, rib_h) / plate_I(lid_t, rib_pitch);
rib_mass  = rib_w * rib_h / (rib_pitch * lid_t);
echo(str("outside size [mm]: ", out[0], " x ", out[1], " x ", H));
echo(str("board corner to case corner [mm]: ", corner_gap));
echo(str("lid ribs: ", rib_gain, " x stiffness for ", 100 * rib_mass, " % more plastic"));
echo(str("same plastic as a flat lid: ", pow(1 + rib_mass, 3), " x stiffness"));

// --------------------------------------------------------------- helpers ---
module plan(size, r, inset = 0) {
    rr = max(r - inset, 0.05);
    offset(r = rr) square([size[0] - 2 * inset - 2 * rr, size[1] - 2 * inset - 2 * rr], center = true);
}

// Edge that is round where hands touch it and never overhangs more than
// 45 degrees at the bed: a circular arc down to its 45-degree point, then the
// tangent line to the bed. Returns [inset, z] pairs.
function bed_safe_edge(R, n = 8) =
    R <= 0 ? [[0, 0]] :
    concat([[R * (2 - sqrt(2)), 0]],
           [for (i = [0 : n]) let (a = 45 * (1 - i / n)) [R * (1 - cos(a)), R * (1 - sin(a))]]);

// Solid with rounded plan corners and one bed-safe edge at z = 0.
module soft_block(size, r, R, h) {
    hull() {
        for (p = bed_safe_edge(R))
            translate([0, 0, p[1]]) linear_extrude(height = eps) plan(size, r, p[0]);
        translate([0, 0, h - eps]) linear_extrude(height = eps) plan(size, r);
    }
}

module post(d, h) {                 // post with a 45-degree reinforcing foot
    cylinder(d = d, h = h);
    cylinder(d1 = d + 2 * foot, d2 = d, h = foot);
}

module port_shape(size, cut, r = 1) {   // round bottom corners, 45-degree top corners
    w = size[0] / 2; h = size[1] / 2;
    hull() {
        for (x = [-w + r, w - r]) translate([x, -h + r]) circle(r = r);
        polygon([[-w, h - cut], [-w + cut, h], [w - cut, h], [w, h - cut]]);
    }
}

module vent_slot(h) {               // slot with a 45-degree pointed top
    w = vent_w / 2;
    polygon([[-w, 0], [w, 0], [w, h - w], [0, h], [-w, h - w]]);
}

// ----------------------------------------------------------------- parts ---
module base() {
    difference() {
        union() {
            difference() {
                soft_block(out, corner_r, edge_r, base_h);
                translate([0, 0, floor_t])
                    soft_block(cav, cav_r, max(edge_r - wall, 0), base_h);
                if (reveal_d > 0)   // shadow line: step the rim in slightly
                    translate([0, 0, base_h - reveal_h]) linear_extrude(height = reveal_h + eps)
                        difference() { plan(out + [2, 2], corner_r + 1); plan(out, corner_r, reveal_d); }
            }
            for (p = holes) translate([p[0], p[1], floor_t - eps]) post(standoff_d, standoff_h + eps);
        }
        for (p = holes) translate([p[0], p[1], pcb_z - insert_len - 1])
            cylinder(d = insert_hole, h = insert_len + 1 + eps);
        translate([cav[0] / 2 - 1, 0, usb_z]) rotate([90, 0, 90])
            linear_extrude(height = wall + 2) port_shape(port, port_cut);
        if (vents) {
            vent_row(-1, floor_t + 2, 5);          // cool air in, low
            vent_row( 1, base_h - tongue_h - 5.5, 5); // warm air out, high
        }
    }
}

module vent_row(side, z, h) {
    for (i = [0 : vent_n - 1])
        translate([(i - (vent_n - 1) / 2) * vent_pitch, side * (out[1] / 2 + 1), z])
            rotate([90, 0, 0]) translate([0, 0, side > 0 ? 0 : -wall - 2])
                linear_extrude(height = wall + 2) vent_slot(h);
}

module lid_print() {                // modeled in print pose: outside face on z = 0
    post_h = H - top_z;             // lid posts clamp the board on its standoffs
    difference() {
        union() {
            difference() {
                soft_block(out, corner_r, edge_r, lid_h);
                translate([0, 0, lid_t]) soft_block(cav, cav_r, max(edge_r - wall, 0), lid_h);
            }
            // stiff rim that continues as the locating tongue
            translate([0, 0, lid_t - eps]) linear_extrude(height = lid_h - lid_t + eps)
                difference() { plan(cav + [eps, eps], cav_r); plan(cav, cav_r, seam_gap + tongue_w); }
            translate([0, 0, lid_h - eps]) linear_extrude(height = tongue_h + eps)
                difference() { plan(cav, cav_r, seam_gap); plan(cav, cav_r, seam_gap + tongue_w); }
            for (p = holes) translate([p[0], p[1], lid_t - eps]) post(lid_post_d, post_h - lid_t + eps);
            // ribs tie the posts together
            translate([0, 0, lid_t - eps]) linear_extrude(height = rib_h + eps) {
                for (y = [-1, 0, 1]) translate([0, y * (pcb_w / 2 - hole_inset)])
                    square([cav[0] - 2, rib_w], center = true);
                for (x = [-1, 1]) translate([x * (pcb_l / 2 - hole_inset), 0])
                    square([rib_w, cav[1] - 2], center = true);
            }
        }
        for (p = holes) translate([p[0], p[1], 0]) {
            translate([0, 0, -eps]) cylinder(d = screw_clear, h = post_h + 1);
            // 45-degree countersink, on the bed: prints without support
            translate([0, 0, -eps]) cylinder(d1 = csk_d, d2 = screw_clear, h = (csk_d - screw_clear) / 2);
        }
        if (accent) accent_bar(2 * layer_h);
    }
}

module accent_bar(h) {
    translate([accent_pos[0], accent_pos[1], -eps]) linear_extrude(height = h + eps)
        plan(accent_size, accent_size[1] / 2 - 0.05);
}

module lid_placed() { translate([0, 0, H]) rotate([180, 0, 0]) lid_print(); }

// -------------------------------------------------------------- hardware ---
module board_mock(lift = 0) {
    translate([0, 0, pcb_z + lift]) color("DarkGreen") linear_extrude(height = pcb_t - 2 * lift)
        difference() { plan([pcb_l, pcb_w], pcb_r); for (p = holes) translate(p) circle(d = 2.7); }
    color("Silver") translate([pcb_l / 2 - 6.8, -4.5, top_z]) cube([7.3, 9, usb_h]);
    color("DimGray") translate([-24, -13, top_z]) cube([38, 26, tall_parts]);
}
module plug_mock() {                // largest allowed USB-C plug body
    color("SlateGray") translate([pcb_l / 2 + 0.7, 0, usb_z]) rotate([90, 0, 90])
        linear_extrude(height = 22) plan(usb_plug, 1);
}
module hardware(lift = 0) { board_mock(lift); plug_mock(); }

// ---------------------------------------------------------------- output ---
shell_c = "#5b7388"; lid_c = "#8fa5b5"; accent_c = "#e08a2e";

module cut(c) { color(c) render(convexity = 8) intersection() { children(); translate([-100, section_y, -50]) cube(200); } }

module colored_lid() {
    color(lid_c) lid_placed();
    if (accent) color(accent_c) translate([0, 0, H]) rotate([180, 0, 0]) accent_bar(2 * layer_h - 0.02);
}

if (part == "preview") {
    color(shell_c) base();
    translate([0, 0, lid_lift]) colored_lid();
    hardware();
} else if (part == "base") {
    base();
} else if (part == "lid") {
    lid_print();
} else if (part == "accent") {
    translate([0, 0, eps]) accent_bar(2 * layer_h - eps);
} else if (part == "gauge") {
    intersection() {
        base();
        translate([pcb_l / 2 - 9, -out[1] / 2 - 1, -1]) cube([30, out[1] / 2 + 10, 60]);
    }
} else if (part == "closed") {
    color(shell_c) base();
    colored_lid();
} else if (part == "section") {
    cut(shell_c) base();
    cut(lid_c) lid_placed();
    cut("DarkGreen") board_mock();
} else if (part == "clash") {
    intersection() {
        union() { base(); lid_placed(); }
        hardware(contact_eps);
    }
}
