// =============================================================================
// worm.scad — approximate worm and worm wheel, plus the self-locking math
// Load with:  use <lib/worm.scad>
// Units: millimeters; angles in degrees.
//
// Math (KHK Gear Technical Reference, axial-module worm pair):
//   lead pz = PI * mx * z1, wheel pitch diameter d2 = z2 * mx,
//   lead angle gamma: tan(gamma) = z1 * mx / d1  (KHK example: z1 = 2, mx = 3,
//   d1 = 44 gives 7.76517 deg), center distance a = (d1 + d2) / 2 (KHK example:
//   d1 = 44, d2 = 90, a = 67).
// Self-locking (idealized, static): the wheel cannot back-drive the worm when
// the friction coefficient exceeds tan(gamma) (Karvelis, Machine Design, 2000),
// i.e. gamma < atan(mu). KHK warns this is not determined by the lead angle
// alone; use a brake where reverse motion must be prevented.
//
// GEOMETRY IS APPROXIMATE. The worm is an exact straight-flank helicoid built
// with a twisted linear_extrude; the wheel is a helical involute spur gear,
// not an enveloping (throated) wheel, and its helix hand is not matched to the
// worm. Use these for visualization and fixtures, not for a meshing check.
// =============================================================================

use <gears.scad>

function worm_lead(mx, z1) = PI * mx * z1;
function worm_lead_angle(mx, z1, d1) = atan(z1 * mx / d1);
function worm_wheel_d(mx, z2) = z2 * mx;
function worm_center_distance(mx, z2, d1) = (d1 + z2 * mx) / 2;
function friction_angle(mu) = atan(mu);
function worm_self_locking(mx, z1, d1, mu) = worm_lead_angle(mx, z1, d1) < friction_angle(mu);

// Thread radius at axial position u for a straight-flank axial profile.
function _thread_r(u, px, rp, mx, pa, gap) =
    let(uu = abs(u - px * round(u / px)),
        ra = rp + mx, rf = rp - 1.25 * mx,
        r = rp + (px / 4 - gap - uu) / tan(pa))
    max(rf, min(ra, r));

// worm_section_2d(): transverse section of the worm at z = 0.
module worm_section_2d(mx = 1, z1 = 1, d1 = 16, pa = 20, backlash_gap = 0.1,
                       bore_d = 3, samples = 120) {
    px = PI * mx;
    pz = px * z1;
    outer = [for (i = [0 : samples - 1])
                 let(phi = 360 * i / samples,
                     r = _thread_r(phi / 360 * pz, px, d1 / 2, mx, pa, backlash_gap))
                 [r * cos(phi), r * sin(phi)]];
    hole = [for (i = [0 : 31]) [bore_d / 2 * cos(i * 360 / 32), bore_d / 2 * sin(i * 360 / 32)]];
    polygon(concat(outer, hole), [[for (i = [0 : samples - 1]) i],
                                  [for (i = [samples + 31 : -1 : samples]) i]]);
}

// worm(): Local frame: worm axis on +Z from z = 0 to z = len.
module worm(mx = 1, z1 = 1, d1 = 16, len = 20, pa = 20, backlash_gap = 0.1,
            bore_d = 3, slices_per_turn = 36) {
    pz = worm_lead(mx, z1);
    linear_extrude(height = len, twist = -360 * len / pz,
                   slices = ceil(len / pz * slices_per_turn))
        worm_section_2d(mx, z1, d1, pa, backlash_gap, bore_d);
}

// worm_wheel(): Local frame: wheel axis on +Z, bottom face on z = 0, tooth 0 on +X.
module worm_wheel(mx = 1, z2 = 30, face_w = 6, lead_angle = 3.6, pa = 20,
                  backlash_gap = 0.1, bore_d = 3) {
    r2 = z2 * mx / 2;
    linear_extrude(height = face_w, twist = face_w * tan(lead_angle) / r2 * 180 / PI,
                   slices = 6)
        difference() {
            spur_gear_2d(mx, z2, pa, backlash_gap);
            circle(d = bore_d);
        }
}
