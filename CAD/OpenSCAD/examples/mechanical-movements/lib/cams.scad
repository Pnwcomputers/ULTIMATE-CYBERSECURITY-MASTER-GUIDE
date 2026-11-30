// =============================================================================
// cams.scad — plate cam for a radial (in-line) roller follower
// Load with:  use <lib/cams.scad>
// Units: millimeters; angles in degrees.
//
// Construction after Schwamb & Merrill (1904) sections 84-86: the pitch line is
// the path of the roller axis, laid out radially from the cam axis; the cam
// outline lies inside the pitch line by the roller radius. Here the outline is
// moved in by roller_r + follower_gap so the clash test sees a real clearance.
//
// Cycle (cam angle th, degrees): rise over `rise`, high dwell `dwell_hi`,
// return over `ret`, low dwell for the rest of the turn.
// Motion laws: "uniform"   s = h u                      (S&M 84; Brown 96)
//              "harmonic"  s = h (1 - cos(180 u)) / 2   (S&M 85, Fig. 88)
//              "parabolic" uniformly accelerated then retarded (S&M 85)
// where u runs 0..1 over the rise. The return mirrors the rise.
// Pressure angle (derived, in-line follower): atan((ds/dth) / (R0 + s)),
// with ds/dth in mm per radian and R0 = base_r + roller_r.
// =============================================================================

function _law(u, law) =
    law == "uniform"  ? u :
    law == "harmonic" ? (1 - cos(180 * u)) / 2 :
    (u < 0.5 ? 2 * u * u : 1 - 2 * (1 - u) * (1 - u));      // parabolic
// d(law)/du
function _law_rate(u, law) =
    law == "uniform"  ? 1 :
    law == "harmonic" ? PI / 2 * sin(180 * u) :
    (u < 0.5 ? 4 * u : 4 * (1 - u));

function _wrap360(th) = th - 360 * floor(th / 360);

// Follower lift (mm) at cam angle th.
function cam_lift(th, h, rise, dwell_hi, ret, law) =
    let(t = _wrap360(th))
    t < rise ? h * _law(t / rise, law) :
    t < rise + dwell_hi ? h :
    t < rise + dwell_hi + ret ? h * (1 - _law((t - rise - dwell_hi) / ret, law)) :
    0;

// ds/dth in mm per radian.
function cam_lift_rate(th, h, rise, dwell_hi, ret, law) =
    let(t = _wrap360(th))
    t < rise ? h * _law_rate(t / rise, law) / (rise * PI / 180) :
    t < rise + dwell_hi ? 0 :
    t < rise + dwell_hi + ret ? -h * _law_rate((t - rise - dwell_hi) / ret, law) / (ret * PI / 180) :
    0;

function cam_pressure_angle(th, base_r, roller_r, h, rise, dwell_hi, ret, law) =
    atan(cam_lift_rate(th, h, rise, dwell_hi, ret, law) /
         (base_r + roller_r + cam_lift(th, h, rise, dwell_hi, ret, law)));

// Largest |pressure angle| on a 1-degree grid (th = 0, 1, ..., 359).
function cam_max_pressure_angle(base_r, roller_r, h, rise, dwell_hi, ret, law) =
    max([for (th = [0 : 359])
             abs(cam_pressure_angle(th, base_r, roller_r, h, rise, dwell_hi, ret, law))]);

// plate_cam_2d(): Local frame: cam axis at the origin; the follower moves on
// +Y. At cam rotation 0 the follower sees the start of the rise. Rotate the
// cam by +th (counterclockwise) to get the follower lift cam_lift(th).
module plate_cam_2d(base_r = 12, roller_r = 4, h = 6, rise = 120, dwell_hi = 60,
                    ret = 120, law = "harmonic", follower_gap = 0.3, bore_d = 0) {
    r0 = base_r + roller_r;
    pitch = [for (th = [0 : 359])
                 let(r = r0 + cam_lift(th, h, rise, dwell_hi, ret, law))
                 [r * cos(90 - th), r * sin(90 - th)]];
    difference() {
        offset(r = -(roller_r + follower_gap)) polygon(pitch);
        if (bore_d > 0) circle(d = bore_d);
    }
}
