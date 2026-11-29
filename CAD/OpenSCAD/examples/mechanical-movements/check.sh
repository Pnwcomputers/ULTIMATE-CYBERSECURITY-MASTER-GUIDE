#!/usr/bin/env bash
# =============================================================================
# check.sh — design checks, STL export and clash sweeps for every mechanism
#
# Usage:   ./check.sh                       # every demo
#          ./check.sh geneva_carousel       # one or more named demos
#          ./check.sh --png                 # also render preview PNGs (needs a
#                                           # display: prefix with xvfb-run -a)
#
# For each demo it:
#   1. evaluates the design checks (default parameters and every preset in
#      <demo>.json) and fails on any ERROR or WARNING line,
#   2. exports every printable part named in the demo's "printable_parts"
#      report line as ASCII STL and fails if one is empty,
#   3. runs part="clash" at every phase in the "clash_phases" report line and
#      fails unless the result is empty,
#   4. runs negative controls: the same clash test with one moving part held
#      out of step (its derived angle overridden with -D). These MUST report
#      clash facets, which shows the sweep can detect an interference.
# Results go to out/; out/summary.tsv is read by tools/check_mechanisms_math.py.
# Requires the `openscad` binary on PATH (tested with 2021.01) and python3.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")"
OUT=out
PNG=0
if [[ "${1:-}" == "--png" ]]; then
    PNG=1
    shift
fi
ALL=(rack_pinion_shutter ratchet_seal geneva_carousel cam_latch worm_positioner button_rig toggle_clamp mangle_shuttle)
if [[ $# -gt 0 ]]; then DEMOS=("$@"); else DEMOS=("${ALL[@]}"); fi

mkdir -p "$OUT" "$OUT/png"
SUMMARY="$OUT/summary.tsv"
: > "$SUMMARY"

fail() { echo "FAIL: $*" >&2; exit 1; }

# Negative controls: demo|label|phase|override (the override desynchronizes a part).
NEGATIVE=(
    'rack_pinion_shutter|pinion-not-turned|0.55|theta=0'
    'geneva_carousel|wheel-not-driven|0.08|w_angle=0'
    'cam_latch|bolt-not-lifted|0.25|s_now=0'
)

report_value() {   # report_value <echo file> <demo> <key>
    sed -n "s/^ECHO: \"MM|$2|$3|\(.*\)\"$/\1/p" "$1" | head -n 1
}

echo_check() {     # echo_check <demo> <label> [extra openscad args...]
    local demo="$1" label="$2"; shift 2
    local file="$OUT/${demo}__${label}.echo"
    echo "==> $demo [$label] design checks -> $file"
    openscad --hardwarnings -o "$file" "$@" "$demo.scad"
    if grep -Eq '^(ERROR|WARNING):' "$file"; then
        cat "$file" >&2
        fail "$demo [$label]: OpenSCAD reported an error or warning."
    fi
    grep -q "^ECHO: \"MM|$demo|" "$file" || fail "$demo [$label]: no report lines"
    printf 'echo\t%s\t%s\tpass\n' "$demo" "$label" >> "$SUMMARY"
}

for demo in "${DEMOS[@]}"; do
    [[ -f "$demo.scad" ]] || fail "unknown demo $demo"

    # 1. Design checks: defaults, then every saved preset.
    echo_check "$demo" default
    if [[ -f "$demo.json" ]]; then
        while IFS= read -r preset; do
            echo_check "$demo" "$preset" -p "$demo.json" -P "$preset"
        done < <(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["parameterSets"]))' "$demo.json")
    fi
    defaults="$OUT/${demo}__default.echo"

    # 2. Printable parts as ASCII STL.
    IFS=',' read -r -a parts <<< "$(report_value "$defaults" "$demo" printable_parts)"
    [[ ${#parts[@]} -gt 0 ]] || fail "$demo: no printable_parts report"
    for p in "${parts[@]}"; do
        stl="$OUT/${demo}_${p}.stl"
        echo "==> $demo part=$p -> $stl"
        openscad --hardwarnings -o "$stl" --export-format asciistl -D "part=\"$p\"" "$demo.scad"
        facets=$(grep -c 'facet normal' "$stl" || true)
        [[ "$facets" -gt 0 ]] || fail "$demo part=$p exported no facets"
        printf 'export\t%s\t%s\t%s\n' "$demo" "$p" "$facets" >> "$SUMMARY"
    done

    # 3. Clash sweep: accept an empty ASCII STL or OpenSCAD's explicit empty result.
    IFS=',' read -r -a phases <<< "$(report_value "$defaults" "$demo" clash_phases)"
    if [[ ${#phases[@]} -eq 0 ]]; then
        printf 'clash\t%s\tnone\tnot-modeled\n' "$demo" >> "$SUMMARY"
    fi
    for ph in "${phases[@]}"; do
        clash_file="$OUT/${demo}_clash_${ph}.stl"
        clash_log="$OUT/${demo}_clash_${ph}.log"
        rm -f "$clash_file"
        echo "==> $demo clash at phase=$ph"
        if LC_ALL=C openscad --hardwarnings -o "$clash_file" --export-format asciistl \
                -D 'part="clash"' -D "phase=$ph" "$demo.scad" >"$clash_log" 2>&1; then
            if [[ ! -s "$clash_file" ]] ||
                ! grep -q '^solid[[:space:]]' "$clash_file" ||
                ! grep -q '^endsolid[[:space:]]' "$clash_file"; then
                fail "$demo phase=$ph: no valid ASCII STL for the clash check. See $clash_log."
            fi
            if grep -q 'facet normal' "$clash_file"; then
                fail "$demo phase=$ph: clash facets found. Open $demo.scad with part=\"clash_view\"."
            fi
        elif [[ -e "$clash_file" ]] ||
            ! grep -Fxq 'Current top level object is empty.' "$clash_log" ||
            grep -Eq '^(ERROR|WARNING):' "$clash_log"; then
            cat "$clash_log" >&2
            fail "$demo phase=$ph: clash check could not complete."
        fi
        printf 'clash\t%s\t%s\tempty\n' "$demo" "$ph" >> "$SUMMARY"
    done

    # 4. Negative controls for this demo: the clash output must NOT be empty.
    for row in "${NEGATIVE[@]}"; do
        IFS='|' read -r ndemo label nph override <<< "$row"
        [[ "$ndemo" == "$demo" ]] || continue
        neg_file="$OUT/${demo}_negative_${label}.stl"
        echo "==> $demo negative control $label ($override at phase=$nph)"
        if ! LC_ALL=C openscad -o "$neg_file" --export-format asciistl -D 'part="clash"' \
                -D "phase=$nph" -D "$override" "$demo.scad" >"$OUT/${demo}_negative_${label}.log" 2>&1 ||
            ! grep -q 'facet normal' "$neg_file"; then
            fail "$demo negative control $label found no clash: the sweep is not sensitive"
        fi
        printf 'negative\t%s\t%s\tdetected\n' "$demo" "$label" >> "$SUMMARY"
    done

    # 5. Optional preview image (OpenCSG preview; needs an X display).
    if [[ "$PNG" -eq 1 ]]; then
        png="$OUT/png/$demo.png"
        echo "==> $demo preview -> $png"
        openscad -o "$png" --imgsize=960,720 --viewall --autocenter "$demo.scad"
        printf 'png\t%s\t%s\trendered\n' "$demo" "$png" >> "$SUMMARY"
    fi
done
echo "PASS: design checks, exports and clash sweeps for: ${DEMOS[*]}"
