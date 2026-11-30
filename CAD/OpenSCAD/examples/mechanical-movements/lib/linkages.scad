// =============================================================================
// linkages.scad — crank-slider, Scotch yoke, toggle joint and plain links
// Load with:  use <lib/linkages.scad>
// Units: millimeters; angles in degrees.
//
// Crank-slider (Schwamb & Merrill 1904, eq. 27, written as the pin distance
// from the crank axis): x = r cos(th) + sqrt(l^2 - r^2 sin^2(th)), th measured
// from the line of stroke toward the slider. Stroke = 2 r.
// Scotch yoke (S&M eq. 34, infinite rod): x = r cos(th), simple harmonic motion.
// Toggle joint, two equal links of length L, each at angle alpha from the line
// of output travel, ideal pins, effort F at the knee perpendicular to that
// line (derived statics; matches Engineering ToolBox P = F a / 2 h):
//   P / F = 1 / (2 tan(alpha)),  knee offset = L sin(alpha),
//   output pin distance from the fixed pin = 2 L cos(alpha).
// The ratio is ideal: it grows without bound as alpha -> 0. Friction, link
// stretch and the end stop set the real limit.
// =============================================================================

function crank_slider_x(r, l, th) = r * cos(th) + sqrt(l * l - pow(r * sin(th), 2));
function scotch_yoke_x(r, th) = r * cos(th);
// Departure from harmonic motion (S&M, after eq. 34): l (1 - sqrt(1 - (r/l)^2 sin^2 th)).
function crank_slider_harmonic_error(r, l, th) =
    l * (1 - sqrt(1 - pow(r / l * sin(th), 2)));
function rod_max_angle(r, l) = asin(r / l);

function toggle_advantage(alpha) = 1 / (2 * tan(alpha));
function toggle_span(L, alpha) = 2 * L * cos(alpha);
function toggle_knee_offset(L, alpha) = L * sin(alpha);

// link_2d(): Local frame: first hole at the origin, second hole on +X at `len`.
// Holes are cut with hole_d + 2 * pin_gap.
module link_2d(len = 30, w = 6, hole_d = 3, pin_gap = 0.2) {
    difference() {
        hull() { circle(d = w); translate([len, 0]) circle(d = w); }
        for (x = [0, len]) translate([x, 0]) circle(d = hole_d + 2 * pin_gap);
    }
}
