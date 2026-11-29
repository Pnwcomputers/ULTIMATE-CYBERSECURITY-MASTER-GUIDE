// =============================================================================
// mangle_shuttle.scad — reciprocating card shuttle for a reader test bench
// After Brown (1868) no. 197: "What is called a 'mangle-rack.' A continuous
// rotation of the pinion will give a reciprocating motion to the square
// frame. The pinion-shaft must be free to rise and fall, to pass round the
// guides at the ends of the rack." Original parametric model.
//
// KINEMATIC TEACHING MODEL: the pinion is a lobed disc and pin-to-tooth
// contact is not modeled, so this example has no clash test. Use it to size
// the stroke and the pinion's rise and fall (see lib/mangle.scad).
//
// Coordinate system (millimeters):
//   pinion axis on +Z at x = 0; it moves only along Y (in a vertical slot)
//   the pin frame slides along X; its loop is centered on y = 0
//
// Parts: preview, frame, pinion, mockups
// =============================================================================

use <lib/report.scad>
use <lib/mangle.scad>

/* [Render] */
part = "preview"; // [preview, frame, pinion, mockups]
phase = 0.1;      // [0:0.01:1] one full shuttle cycle
show_mockups = true;

/* [Mangle Rack] */
pin_pitch = 4;
row_pins  = 9;
pinion_lobes = 8;
loop_r    = 9;      // half the distance between the two pin rows
pin_d     = 1.6;
rim       = 4;
layer_t   = 4;
bore_d    = 3;

/* [Hidden] */
$fn = 48;
demo = "mangle_shuttle";
L  = mangle_stroke(pin_pitch, row_pins);
rp = mangle_pinion_rp(pin_pitch, pinion_lobes);
T  = mangle_cycle_rad(pin_pitch, row_pins, pinion_lobes, loop_r);
ph = mm_phase(phase);
q  = ph * T * 180 / PI;                       // pinion rotation, degrees
cc = mangle_center(q, pin_pitch, row_pins, pinion_lobes, loop_r);

// --------------------------------------------------------- design checks ---
assert(row_pins >= 2, "Need at least two pins per row");
assert(loop_r > rp + pin_d, "Pinion too large to turn inside the end loops");
assert(pinion_lobes >= 6, "Use at least 6 pinion lobes");

mm_echo(demo, "printable_parts", mm_join(["frame", "pinion"]));
mm_echo(demo, "clash_phases", "");
mm_echo(demo, "stroke", L);
mm_echo(demo, "pinion_rp", rp);
mm_echo(demo, "pinion_rise", 2 * (loop_r - rp));
mm_echo(demo, "cycle_turns", T / (2 * PI));
mm_echo(demo, "row_fraction", (2 * L / rp) / T);

// -------------------------------------------------------------- parts ---
module frame() {
    linear_extrude(height = layer_t) {
        mangle_frame_2d(pin_pitch, row_pins, loop_r, pin_d, rim);
        mangle_frame_pins_2d(pin_pitch, row_pins, loop_r, pin_d);
    }
}
module pinion() linear_extrude(height = layer_t) mangle_pinion_2d(pin_pitch, pinion_lobes, pin_d, bore_d);

module mockups() {
    // card riding on the frame, and the pinion's vertical slot
    color("White") translate([-cc[0] - 10, loop_r + pin_d + rim, layer_t]) cube([L + 20, 2, 0.8]);
    color("DimGray") translate([-bore_d / 2 - 0.5, -(loop_r - rp) - 2, -2]) cube([bore_d + 1, 2 * (loop_r - rp) + 4, 1]);
}

// ------------------------------------------------------------- output ---
if (part == "frame")   frame();
if (part == "pinion")  pinion();
if (part == "mockups") mockups();
if (part == "preview") {
    color("SteelBlue") translate([-cc[0], 0, 0]) frame();
    color("DarkOrange") translate([0, cc[1], 0]) rotate(-q) pinion();
    if (show_mockups) mockups();
}
