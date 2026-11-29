// =============================================================================
// geneva.scad — external Geneva wheel and driver with a locking disc
// Load with:  use <lib/geneva.scad>
// Units: millimeters; angles in degrees.
//
// n slots, center distance c between the driver (crank) axis and the wheel axis.
// Sourced relation (Lee & Cho 2002, Appendix 1; Walsh 2001 via EngineersEdge):
//   crank radius r = c * sin(180 / n)     (pin enters the slot tangentially)
// Derived here from that geometry, not quoted from a source:
//   pin-to-wheel-center distance at entry b = c * cos(180 / n)  (wheel_r)
//   pin travel along the slot = b - (c - r)
//   moving fraction of one crank turn = 1/2 - 1/n
//   wheel angle while engaged: w = -atan2(r sin(l), c - r cos(l)), where l is the
//   crank angle from the line of centers. Lee & Cho's eq. (14) is
//   theta_w = beta0 + asin(E sin(theta_d - phi0) / A), with theta_w and theta_d
//   measured from the start of engagement (theta_w = 0 at theta_d = 0 and
//   2 beta0 at theta_d = 2 phi0). With theta_d = l + phi0, w = theta_w - beta0
//   up to sign: the model turns the wheel clockwise (negative), so
//   w = beta0 - theta_w, i.e. the same curve mirrored and shifted by beta0.
//   locking disc radius, its relief and the slot-bottom allowance are design
//   choices (lock_inset, relief_gap, slot_gap), checked by the clash sweep.
// =============================================================================

function geneva_crank_r(n, c) = c * sin(180 / n);
function geneva_wheel_r(n, c) = c * cos(180 / n);
function geneva_pin_travel(n, c) = geneva_wheel_r(n, c) - (c - geneva_crank_r(n, c));
function geneva_motion_fraction(n) = 1 / 2 - 1 / n;
function geneva_half_engage(n) = 90 - 180 / n;          // phi0, degrees of crank
function geneva_lock_r(n, c, pin_d, lock_inset) = geneva_crank_r(n, c) - pin_d / 2 - lock_inset;
function geneva_slot_bottom_r(n, c, pin_d, slot_gap) =
    c - geneva_crank_r(n, c) - pin_d / 2 - slot_gap;
// Peak wheel/crank speed ratio, at l = 0 (derivative of w): r / (c - r).
function geneva_peak_speed_ratio(n, c) =
    geneva_crank_r(n, c) / (c - geneva_crank_r(n, c));

// Wheel rotation (degrees, clockwise negative) for crank angle th (degrees,
// counterclockwise from the line of centers). Continuous over many turns.
function geneva_wheel_angle(th, n, c) =
    let(r = geneva_crank_r(n, c), phi0 = geneva_half_engage(n),
        t = th + phi0, rev = floor(t / 360), l = t - 360 * rev - phi0)
    (l <= phi0 ? -atan2(r * sin(l), c - r * cos(l)) : -180 / n) - rev * 360 / n;

// geneva_wheel_2d(): Local frame: wheel axis at the origin, slot 0 points +X,
// slots every 360 / n degrees counterclockwise. Locking arcs are centered
// midway between slots at distance c (where the driver axis sits during a dwell).
// skip_slot = k leaves slot k uncut (stop-work variant); -1 cuts every slot.
module geneva_wheel_2d(n = 6, c = 40, pin_d = 5, slot_gap = 0.25, lock_inset = 1.5,
                       lock_gap = 0.3, skip_slot = -1) {
    b  = geneva_wheel_r(n, c);
    sw = pin_d / 2 + slot_gap;
    sb = geneva_slot_bottom_r(n, c, pin_d, slot_gap);
    lr = geneva_lock_r(n, c, pin_d, lock_inset);
    difference() {
        circle(r = b);
        for (k = [0 : n - 1]) rotate(k * 360 / n) {
            if (k != skip_slot) {
                translate([sb, -sw]) square([b - sb + 5, 2 * sw]);
                translate([sb, 0]) circle(r = sw);
            }
            rotate(180 / n) translate([c, 0]) circle(r = lr + lock_gap);
        }
    }
}

// geneva_driver_2d(): Local frame: crank axis at the origin, the pin (not
// included; see geneva_pin_center()) on +X at radius r. The locking disc is
// relieved by a circle of radius wheel_r + relief_gap centered at distance c
// on +X, so the wheel can turn while the pin is engaged.
module geneva_driver_2d(n = 6, c = 40, pin_d = 5, lock_inset = 1.5, relief_gap = 0.6) {
    difference() {
        circle(r = geneva_lock_r(n, c, pin_d, lock_inset));
        translate([c, 0]) circle(r = geneva_wheel_r(n, c) + relief_gap);
    }
}
function geneva_pin_center(n, c) = [geneva_crank_r(n, c), 0];
