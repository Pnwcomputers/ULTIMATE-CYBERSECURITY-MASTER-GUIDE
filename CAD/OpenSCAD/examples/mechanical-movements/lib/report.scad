// =============================================================================
// report.scad — machine-readable design reports and animation phase
// Load with:  use <lib/report.scad>
// Units: millimeters and degrees. No geometry is created when this file is used.
// =============================================================================

// One report line per derived value. check.sh and tools/check_mechanisms_math.py
// read lines of the form   ECHO: "MM|<demo>|<key>|<value>"
// so keep keys lowercase with underscores and never print units in the value.
module mm_echo(demo, key, value) {
    echo(str("MM|", demo, "|", key, "|", value));
}

// Join a list of strings or numbers with commas (used for part and phase lists).
function mm_join(list, i = 0) =
    i >= len(list) ? ""
    : str(list[i], i < len(list) - 1 ? "," : "", mm_join(list, i + 1));

// Animation phase in [0, 1). View > Animate drives $t; with animation off
// ($t = 0) the Customizer `phase` slider is used instead, and the command line
// sets it with -D phase=0.25.
function mm_phase(phase) = ($t > 0) ? $t : phase;
