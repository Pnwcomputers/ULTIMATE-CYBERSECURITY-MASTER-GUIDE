// =============================================================================
// ratchet.scad — saw-tooth ratchet wheel and a pushing pawl
// Load with:  use <lib/ratchet.scad>
// Units: millimeters; angles in degrees.
//
// Local frame (shared by every module here): wheel axis at the origin, one
// radial locking face lies on the +Y axis (angle 90 deg), from root_r up to
// tip_r. Faces repeat every 360 / n degrees. The material just clockwise of
// each face is the tooth crest, so the wheel turns freely CLOCKWISE (the
// pawl rides up the slope and drops) and is blocked COUNTERCLOCKWISE.
//
// The pawl rests in the gap just counterclockwise of the face on +Y, with its
// front face `gap` short of the locking face. Its pivot sits at
// ratchet_pawl_pivot(), above and to the -X side of the tip.
// =============================================================================

function _rpolar(r, a) = [r * cos(a), r * sin(a)];

// ratchet_wheel_2d(): sawtooth outline, faces at 90 + k * 360 / n degrees.
module ratchet_wheel_2d(n = 12, tip_r = 20, root_r = 16) {
    polygon([for (k = [0 : n - 1], j = [0, 1])
                 _rpolar(j == 0 ? tip_r : root_r, 90 + k * 360 / n)]);
}

function ratchet_pawl_pivot(tip_r = 20, pawl_len = 28, pivot_rise = 4) =
    [-pawl_len, tip_r + pivot_rise];

// ratchet_pawl_2d(): hull of the pivot hub and a rectangular tip that reaches
// tip_h below the tip circle. The pivot bore is cut by the caller (so the
// same outline serves the printed part and the clash test).
module ratchet_pawl_2d(tip_r = 20, tip_h = 3, gap = 0.3, pawl_len = 28,
                       hub_r = 4, pivot_rise = 4, tip_w = 3, tip_over = 1.5) {
    pv = ratchet_pawl_pivot(tip_r, pawl_len, pivot_rise);
    hull() {
        translate(pv) circle(r = hub_r);
        translate([-gap - tip_w, tip_r - tip_h]) square([tip_w, tip_h + tip_over]);
    }
}

// Schwamb & Merrill (1904) section 135: the common normal at the contact must
// pass inside the axis of a pushing pawl so the tooth load holds the pawl in
// engagement. Tested here as a moment sign: the load from the wheel on the
// pawl at contact point c acts along direction f; the pawl tip at `tip`
// must be driven toward the wheel axis (the origin).
function _cross2(a, b) = a[0] * b[1] - a[1] * b[0];
function pawl_moment(pivot, c, f) = _cross2(c - pivot, f);
// Tip velocity direction for that moment: sign(M) * k x (tip - pivot).
function pawl_tip_dir(pivot, c, f, tip) =
    let(m = pawl_moment(pivot, c, f), v = tip - pivot)
    sign(m) * [-v[1], v[0]];
function pawl_pulls_in(pivot, c, f, tip) = pawl_tip_dir(pivot, c, f, tip) * (-tip) > 0;
// Perpendicular distance from the pivot to the line of action through c along f.
function pawl_normal_offset(pivot, c, f) = abs(pawl_moment(pivot, c, f)) / norm(f);
