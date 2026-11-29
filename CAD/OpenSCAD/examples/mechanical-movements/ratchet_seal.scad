// =============================================================================
// ratchet_seal.scad — one-way ratchet spool for a tamper-evident wire seal
// After Brown (1868) no. 225: "Intermittent circular motion of the
// ratchet-wheel from vibratory motion of the arm carrying a pawl" (here the
// pawl is a holding click), with the pawl geometry checked against Schwamb &
// Merrill (1904) section 135. Original parametric model.
//
// A TEACHING MODEL, NOT A CERTIFIED SECURITY SEAL. It shows one-way motion
// and makes loosening obvious only if you add your own witness mark or
// frangible cover; a printed ratchet can be forced.
//
// Coordinate system (millimeters):
//   wheel axis on +Z through the origin; one locking face on +Y
//   housing plate top face on z = 0; wheel and pawl sit axial_gap above it
//   the wheel turns freely CLOCKWISE (seen from +Z) and locks counterclockwise
//
// Parts: preview, housing, wheel, pawl, mockups, clash, clash_view
// =============================================================================

use <lib/report.scad>
use <lib/ratchet.scad>

/* [Render] */
part = "preview"; // [preview, housing, wheel, pawl, mockups, clash, clash_view]
show_mockups = true;

/* [Ratchet] */
teeth      = 12;
tip_r      = 20;    // tooth crest radius
root_r     = 16;    // tooth root radius
wheel_t    = 5;
pawl_tip_h = 3.0;   // how far the pawl reaches below the crest circle
pawl_gap   = 0.30;  // pawl front face to locking face at rest
pawl_len   = 28;    // pivot to locking face, along X
pawl_hub_r = 4;
pivot_rise = 4;     // pivot height above the crest circle
normal_margin_min = 1.0;  // required pivot offset from the line of action

/* [Spool, Pins & Housing] */
spool_d   = 14;
spool_h   = 6;
wire_d    = 1.2;    // seal wire hole through the spool
hex_af    = 8;      // across-flats of the hex grip on top
hex_h     = 4;
wheel_pin_d = 4;
pin_d     = 3;
pivot_gap = 0.20;   // bore clearance, per side
axial_gap = 0.30;
plate_t   = 2;
anchor    = [-24, 8];   // elastic-band anchor post (pulls the pawl into the teeth)

/* [Hidden] */
$fn = 64;
eps = 0.01;
demo = "ratchet_seal";
z0 = axial_gap;
pivot = ratchet_pawl_pivot(tip_r, pawl_len, pivot_rise);
f_on_pawl = [-1, 0];                 // wheel pushing counterclockwise on the face at +Y
c_lo = [0, tip_r - pawl_tip_h];      // contact extremes on the face
c_hi = [0, tip_r];
pulls_in = pawl_pulls_in(pivot, c_lo, f_on_pawl, c_lo) && pawl_pulls_in(pivot, c_hi, f_on_pawl, c_hi);
normal_offset = min(pawl_normal_offset(pivot, c_lo, f_on_pawl),
                    pawl_normal_offset(pivot, c_hi, f_on_pawl));

// --------------------------------------------------------- design checks ---
assert(teeth >= 6, "Use at least 6 teeth");
assert(pawl_tip_h < tip_r - root_r, "Pawl tip deeper than the tooth: reduce pawl_tip_h");
assert(pulls_in, "Tooth load would push the pawl out (Schwamb & Merrill 135): raise the pivot");
assert(normal_offset >= normal_margin_min, "Pivot too close to the line of action");
assert(pawl_gap > 0 && pivot_gap > 0 && axial_gap > 0, "Moving fits need positive clearances");
assert(norm(anchor) > tip_r + 2, "Band anchor post inside the wheel's sweep");

mm_echo(demo, "printable_parts", mm_join(["housing", "wheel", "pawl"]));
mm_echo(demo, "clash_phases", mm_join([0]));
mm_echo(demo, "click_angle", 360 / teeth);
mm_echo(demo, "tooth_depth", tip_r - root_r);
mm_echo(demo, "engagement", pawl_tip_h);
mm_echo(demo, "pulls_in", pulls_in);
mm_echo(demo, "normal_offset", normal_offset);
mm_echo(demo, "free_rotation", "clockwise");

// -------------------------------------------------------------- parts ---
module wheel() {
    translate([0, 0, z0]) difference() {
        union() {
            linear_extrude(height = wheel_t) ratchet_wheel_2d(teeth, tip_r, root_r);
            translate([0, 0, wheel_t - eps]) cylinder(d = spool_d, h = spool_h + eps);
            translate([0, 0, wheel_t + spool_h - eps]) cylinder(d = hex_af / cos(30), h = hex_h + eps, $fn = 6);
        }
        translate([0, 0, -1]) cylinder(d = wheel_pin_d + 2 * pivot_gap, h = wheel_t + spool_h + hex_h + 2);
        // seal wire passes straight through the spool
        translate([0, 0, wheel_t + spool_h / 2]) rotate([0, 90, 0])
            cylinder(d = wire_d, h = spool_d + 2, center = true, $fn = 24);
    }
}

module pawl() {
    translate([0, 0, z0]) linear_extrude(height = wheel_t) difference() {
        ratchet_pawl_2d(tip_r, pawl_tip_h, pawl_gap, pawl_len, pawl_hub_r, pivot_rise);
        translate(pivot) circle(d = pin_d + 2 * pivot_gap);
    }
}

module housing() {
    translate([-pawl_len - pawl_hub_r - 4, -tip_r - 4, -plate_t])
        cube([pawl_len + pawl_hub_r + tip_r + 8, 2 * tip_r + pivot_rise + pawl_hub_r + 8, plate_t]);
    cylinder(d = wheel_pin_d, h = z0 + wheel_t + spool_h + hex_h - 0.5);
    translate(pivot) cylinder(d = pin_d, h = z0 + wheel_t + 2);
    translate(anchor) cylinder(d = 3, h = z0 + wheel_t + 2);
}

module mockups() {
    // elastic band from the pawl arm to the anchor post, and the seal wire
    band_from = [pivot[0] + pawl_len / 2, pivot[1] - 2];
    color("Peru") hull() {
        translate([band_from[0], band_from[1], z0 + wheel_t / 2]) sphere(d = 1.2, $fn = 12);
        translate([anchor[0], anchor[1], z0 + wheel_t / 2]) sphere(d = 1.2, $fn = 12);
    }
    color("Silver") translate([0, 0, z0 + wheel_t + spool_h / 2]) rotate([0, 90, 0])
        cylinder(d = wire_d * 0.8, h = 2 * tip_r + 20, center = true, $fn = 12);
}

// ------------------------------------------------------------- output ---
if (part == "housing") translate([0, 0, plate_t]) housing();
if (part == "wheel")   translate([0, 0, -z0]) wheel();
if (part == "pawl")    translate([0, 0, -z0]) pawl();
if (part == "mockups") mockups();
if (part == "clash") {
    intersection() { wheel(); pawl(); }
    intersection() { wheel(); housing(); }
    intersection() { pawl(); housing(); }
}
if (part == "clash_view") {
    %wheel(); %pawl(); %housing();
    color("Red") {
        intersection() { wheel(); pawl(); }
        intersection() { wheel(); housing(); }
        intersection() { pawl(); housing(); }
    }
}
if (part == "preview") {
    color("SlateGray") housing();
    color("SteelBlue") wheel();
    color("DarkOrange") pawl();
    if (show_mockups) mockups();
}
