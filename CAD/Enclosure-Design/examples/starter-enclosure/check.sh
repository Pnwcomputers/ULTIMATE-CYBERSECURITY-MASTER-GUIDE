#!/usr/bin/env bash
# =============================================================================
# check.sh - export the printable parts and prove what can be proved in software
#
# Usage:   ./check.sh                                   # default parameters
#          ./check.sh -D pcb_l=80                       # extra -D overrides
#          ./check.sh -p starter_enclosure.json -P no-vents
#
# Checks: 1. design assertions   2. no surface needs support in its print pose
#         3. hardware does not touch the case   4. deliberate mistakes are caught
# Exit code 0 = all passed. It does not replace a test print.
# Requires: openscad (2021.01 or newer) and python3 on PATH.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")"
SCAD=starter_enclosure.scad
OUT=out
mkdir -p "$OUT"
rm -f "$OUT"/*.stl "$OUT"/*.log "$OUT"/*.echo

fail() { echo "FAIL: $*" >&2; exit 1; }

export_part() {   # export_part <part> <name> [extra args...]
    local part="$1" name="$2"; shift 2
    LC_ALL=C openscad --hardwarnings -o "$OUT/$name.stl" --export-format asciistl \
        "$@" -D "part=\"$part\"" "$SCAD" >"$OUT/$name.log" 2>&1
}

clash_is_empty() {   # 0 = empty, 1 = clash found, 2 = unknown
    local name="$1"
    if grep -Eq '^(ERROR|WARNING):' "$OUT/$name.log"; then return 2; fi
    if grep -Fxq 'Current top level object is empty.' "$OUT/$name.log"; then return 0; fi
    if [[ -s "$OUT/$name.stl" ]]; then
        if grep -q 'facet normal' "$OUT/$name.stl"; then return 1; else return 0; fi
    fi
    return 2
}

echo "==> design checks"
openscad --hardwarnings -o "$OUT/checks.echo" "$@" "$SCAD"
cat "$OUT/checks.echo"
if grep -Eq '^(ERROR|WARNING):' "$OUT/checks.echo"; then fail "design check reported a problem"; fi

echo "==> exporting parts (about half a minute)"
pids=()
for part in base lid gauge clash; do export_part "$part" "$part" "$@" & pids+=("$!"); done
# Negative control: a port cut too tight for the plug must be reported.
export_part clash control_port "$@" -D port_gap=-0.2 & pids+=("$!")
for pid in "${pids[@]}"; do wait "$pid" || true; done   # results are read from the files below

for part in base lid gauge; do
    [[ -s "$OUT/$part.stl" ]] || { cat "$OUT/$part.log" >&2; fail "$part did not export"; }
done
if ! grep -Fq 'accent=false' <<<"$*"; then
    export_part accent accent "$@" || echo "note: no accent part exported"
fi

echo "==> support check"
python3 -B check_overhangs.py "$OUT/base.stl" "$OUT/lid.stl" "$OUT/gauge.stl" || fail "a part would need support"

echo "==> clash check"
state=0; clash_is_empty clash || state=$?
case "$state" in
    0) echo "PASS clash: hardware does not touch the case" ;;
    1) fail "hardware touches the case. Open $OUT/clash.stl to see where." ;;
    *) cat "$OUT/clash.log" >&2; fail "clash check could not complete" ;;
esac

echo "==> negative controls"
state=0; clash_is_empty control_port || state=$?
[[ "$state" -eq 1 ]] || fail "a port that is too tight was not reported"
echo "PASS control: a port smaller than the plug is reported as a clash"
openscad -o "$OUT/control_insert.echo" "$@" -D post_wall=1 "$SCAD" >"$OUT/control_insert.log" 2>&1 || true
grep -qs 'Too little plastic around the insert' "$OUT"/control_insert.* ||
    fail "too little plastic around an insert was not reported"
echo "PASS control: too little plastic around an insert stops the build"
echo "All checks passed. STLs are in $OUT/"
