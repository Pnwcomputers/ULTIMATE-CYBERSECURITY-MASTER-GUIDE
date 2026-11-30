// =============================================================================
// mangle.scad — kinematics and a teaching model of a pin "mangle rack"
// Load with:  use <lib/mangle.scad>
// Units: millimeters; angles in degrees.
//
// After Brown (1868) no. 197: a continuously turning pinion drives a frame
// back and forth; the pinion shaft rises and falls in a slot to pass round
// the ends. Here the frame carries a closed loop of pins: two straight rows
// at y = +/- loop_r joined by semicircles of radius loop_r. The pinion (pitch
// radius rp) rolls inside the loop.
//
// Kinematics (derived): along a row the frame moves rp per radian of pinion
// rotation; round an end the pinion center travels a semicircle of radius
// (loop_r - rp) about the end center and the pinion turns (loop_r - rp) / rp
// times the angle it travels (rolling inside a circle). One full cycle takes
//   2 L / rp + 2 PI (loop_r - rp) / rp   radians of pinion rotation,
// where L = (row_pins - 1) * pitch is the stroke.
// TOOTH CONTACT IS NOT MODELED: the pinion is drawn as a lobed disc. This is
// a kinematic teaching model with no clash test between pins and pinion.
// =============================================================================

function mangle_stroke(pitch, row_pins) = (row_pins - 1) * pitch;
function mangle_pinion_rp(pitch, z) = z * pitch / (2 * PI);
function mangle_cycle_rad(pitch, row_pins, z, loop_r) =
    let(L = mangle_stroke(pitch, row_pins), rp = mangle_pinion_rp(pitch, z))
    2 * L / rp + 2 * PI * (loop_r - rp) / rp;

// Pinion center relative to the frame, [x, y], for pinion rotation q (degrees).
// x = 0 .. L along the rows; the frame's absolute x is the negative of this.
function mangle_center(q, pitch, row_pins, z, loop_r) =
    let(L = mangle_stroke(pitch, row_pins), rp = mangle_pinion_rp(pitch, z),
        e = loop_r - rp,
        T = mangle_cycle_rad(pitch, row_pins, z, loop_r),
        a = (q * PI / 180) - T * floor((q * PI / 180) / T),
        s1 = L / rp, s2 = s1 + PI * e / rp, s3 = s2 + L / rp)
    a < s1 ? [a * rp, -e] :
    a < s2 ? let(phi = -90 + (a - s1) * rp / e * 180 / PI) [L + e * cos(phi), e * sin(phi)] :
    a < s3 ? [L - (a - s2) * rp, e] :
    let(phi = 90 + (a - s3) * rp / e * 180 / PI) [e * cos(phi), e * sin(phi)];

// mangle_frame_2d(): Local frame: loop centered on y = 0, rows from x = 0 to
// x = L. Pins are circles of pin_d on the loop; the frame plate is a ring
// outside the loop, `rim` wide, with an inner clearance of pin_d.
module mangle_frame_pins_2d(pitch = 4, row_pins = 9, loop_r = 9, pin_d = 1.6) {
    L = mangle_stroke(pitch, row_pins);
    ne = max(2, round(PI * loop_r / pitch));
    for (i = [0 : row_pins - 1], s = [-1, 1]) translate([i * pitch, s * loop_r]) circle(d = pin_d);
    for (j = [1 : ne - 1]) {
        a = 90 + 180 * j / ne;
        translate([loop_r * cos(a), loop_r * sin(a)]) circle(d = pin_d);
        translate([L - loop_r * cos(a), loop_r * sin(a)]) circle(d = pin_d);
    }
}
module mangle_frame_2d(pitch = 4, row_pins = 9, loop_r = 9, pin_d = 1.6, rim = 4) {
    L = mangle_stroke(pitch, row_pins);
    difference() {
        hull() for (x = [0, L]) translate([x, 0]) circle(r = loop_r + pin_d + rim);
        hull() for (x = [0, L]) translate([x, 0]) circle(r = loop_r + pin_d / 2);
    }
}

// mangle_pinion_2d(): lobed disc, pitch radius rp, z lobes, axis at the origin.
module mangle_pinion_2d(pitch = 4, z = 8, pin_d = 1.6, bore_d = 3) {
    rp = mangle_pinion_rp(pitch, z);
    difference() {
        union() {
            circle(r = rp - pin_d / 2);
            for (k = [0 : z - 1]) rotate(k * 360 / z + 180 / z)
                translate([rp - pin_d / 2, 0]) circle(d = pitch - pin_d);
        }
        circle(d = bore_d);
    }
}
