// =============================================================================
// gears.scad — involute spur gears and a matching straight rack
// Load with:  use <lib/gears.scad>
// Units: millimeters; angles in degrees (OpenSCAD trig works in degrees).
//
// Proportions follow the ISO 53 standard basic rack (alpha = 20 deg,
// addendum 1 m, dedendum 1.25 m, so tip-to-root clearance 0.25 m) and the KHK
// standard spur gear table: d = z m, da = d + 2 m, df = d - 2.5 m,
// a = (z1 + z2) m / 2. Teeth are drawn without profile shift and without an
// undercut model, so keep z at or above gear_undercut_limit() (17 teeth at 20 deg
// in KHK's table). The root fillet is not modeled (a radial flank runs from
// the base circle to the root circle).
//
// backlash_gap: every flank is thinned by this amount, measured along the
// pitch circle (pitch line on the rack), so each tooth is 2 x backlash_gap
// thinner than the standard PI m / 2 (gear_pitch_tooth_thickness()). KHK
// Technical Data section 6.3 gives the circular backlash of a pair whose tooth
// thicknesses are reduced by ds1 and ds2 as jt = ds1 + ds2, so a pinion and rack
// (or two gears) that both use it have jt = 4 x backlash_gap at the standard
// center distance, and normal backlash jn = jt cos(alpha) (KHK Table 6.1).
// =============================================================================

// ------------------------------------------------------------------ math ---
function gear_pitch_d(m, z) = z * m;
function gear_tip_d(m, z)   = z * m + 2 * m;
function gear_root_d(m, z)  = z * m - 2.5 * m;
function gear_base_d(m, z, pa = 20) = z * m * cos(pa);
function gear_center_distance(m, z1, z2) = (z1 + z2) * m / 2;
// Rack travel for one pinion turn: one circumference of the reference circle.
function rack_travel_per_rev(m, z) = PI * m * z;
// Theoretical minimum teeth without undercut for x = 0 (2 / sin^2 alpha).
function gear_undercut_limit(pa = 20) = 2 / pow(sin(pa), 2);
// Involute function in radians: inv(a) = tan(a) - a.
function involute(a_deg) = tan(a_deg) - a_deg * PI / 180;

function _polar(r, a) = [r * cos(a), r * sin(a)];
// Half tooth angle (degrees) at radius r for circular thickness s at the pitch circle.
function _half_angle(r, rp, rb, s, pa) =
    (s / (2 * rp) + involute(pa) - involute(acos(min(1, rb / r)))) * 180 / PI;
// Circular tooth thickness at the pitch circle (or rack pitch line) after both
// flanks are thinned by backlash_gap. spur_gear_2d() and rack_2d() build their
// teeth from this value.
function gear_pitch_tooth_thickness(m, backlash_gap = 0.1) = PI * m / 2 - 2 * backlash_gap;
// Half tooth angle at the tip circle; it must stay positive (no pointed teeth).
function gear_tip_half_angle(m, z, pa = 20, backlash_gap = 0.1) =
    _half_angle(z * m / 2 + m, z * m / 2, z * m / 2 * cos(pa),
                gear_pitch_tooth_thickness(m, backlash_gap), pa);

// ------------------------------------------------------------- geometry ---
// spur_gear_2d(): Local frame: gear axis at the origin, tooth 0 centered on +X,
// teeth numbered counterclockwise. 2D, so extrude it yourself.
module spur_gear_2d(m = 1, z = 18, pa = 20, backlash_gap = 0.1, clearance = 0.25,
                    steps = 8) {
    rp = z * m / 2;
    rb = rp * cos(pa);
    ra = rp + m;
    rf = rp - (1 + clearance) * m;
    s  = gear_pitch_tooth_thickness(m, backlash_gap);
    r0 = max(rb, rf);
    rr = rf - 0.5 * m;                 // tooth polygon dips below the root circle
    flank = [for (i = [0 : steps]) r0 + (ra - r0) * i / steps];
    tooth = concat(
        [for (r = flank) _polar(r, -_half_angle(r, rp, rb, s, pa))],
        [for (i = [steps : -1 : 0]) _polar(flank[i], _half_angle(flank[i], rp, rb, s, pa))],
        [_polar(rr, _half_angle(r0, rp, rb, s, pa)), _polar(rr, -_half_angle(r0, rp, rb, s, pa))]);
    union() {
        circle(r = rf, $fn = max(48, 4 * z));
        for (k = [0 : z - 1]) rotate(k * 360 / z) polygon(tooth);
    }
}

// rack_2d(): Local frame: pitch line on y = 0, teeth point +Y, tooth k is
// centered on x = k * PI * m for k = 0 .. n - 1. The bar below the teeth is
// `back` thick, measured from the root line y = -(1 + clearance) m.
module rack_2d(m = 1, n = 10, pa = 20, backlash_gap = 0.1, clearance = 0.25, back = 3) {
    p  = PI * m;
    s  = gear_pitch_tooth_thickness(m, backlash_gap);
    yt = m;
    yb = -(1 + clearance) * m;
    function w(y) = s / 2 - y * tan(pa);
    union() {
        for (k = [0 : n - 1]) translate([k * p, 0])
            polygon([[-w(yb), yb], [w(yb), yb], [w(yt), yt], [-w(yt), yt]]);
        translate([-p / 2, yb - back]) square([n * p, back + 0.01]);
    }
}

// Rack bar bottom edge (y) in the rack_2d() frame.
function rack_bottom_y(m = 1, clearance = 0.25, back = 3) = -(1 + clearance) * m - back;
