#!/usr/bin/env python3
"""Independent math check for CAD/OpenSCAD/examples/mechanical-movements.

Stdlib only. The OpenSCAD demos print their derived values as report lines
(``ECHO: "MM|<demo>|<key>|<value>"``). This script reads each demo's literal
parameters (and its saved presets), recomputes the same quantities with
formulas written separately from the textbook forms (Schwamb & Merrill 1904,
Lee & Cho 2002, KHK, ISO 53), and compares them with the echoed values.

Modes:
  (no arguments)          self-test against published worked values and print
                          the expected report values for every demo/preset
  --echo-dir DIR          compare fresh .echo files written by check.sh
  --evidence-out FILE     write a CI evidence manifest (with --echo-dir)
  --check-evidence FILE   recompute from the current sources and compare with
                          the values recorded in a committed manifest

The checks are software checks of geometry and idealized formulas. They say
nothing about how a printed part behaves.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import math
import os
import platform
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "CAD/OpenSCAD/examples/mechanical-movements"
IMAGES = ROOT / "CAD/OpenSCAD/images/mechanisms"
DEMOS = ["rack_pinion_shutter", "ratchet_seal", "geneva_carousel", "cam_latch",
         "worm_positioner", "button_rig", "toggle_clamp", "mangle_shuttle"]
NEGATIVE_CONTROLS = 3          # rows of NEGATIVE=() in check.sh
STRUCTURAL_KEYS = {"printable_parts", "clash_phases"}
REL_TOL = 1e-5
ABS_TOL = 1e-5
SCOPE = ("Software checks of original parametric OpenSCAD teaching models: design assertions, "
         "STL export of printable parts, clash sweeps at listed phases, and an independent "
         "recomputation of idealized textbook formulas. Verified in software, not physically "
         "printed; no material, friction, strength or fatigue behavior is tested.")

ASSIGN = re.compile(r'^([a-z_][a-z0-9_]*)\s*=\s*([^;]+);')


# ----------------------------------------------------------------- inputs ---
def parse_literal(text: str):
    text = text.strip()
    if text in ("true", "false"):
        return text == "true"
    if text.startswith('"') and text.endswith('"') and text.count('"') == 2:
        return text[1:-1]
    if text.startswith("["):
        try:
            return json.loads(text)
        except ValueError:
            return None
    try:
        return float(text)
    except ValueError:
        return None


def scad_params(demo: str) -> dict:
    params = {}
    for line in (EXAMPLE / f"{demo}.scad").read_text(encoding="utf-8").splitlines():
        if line.startswith("/* [Hidden] */"):
            break
        m = ASSIGN.match(line)
        if m:
            value = parse_literal(m.group(2).split("//")[0])
            if value is not None:
                params[m.group(1)] = value
    return params


def presets(demo: str) -> dict:
    path = EXAMPLE / f"{demo}.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data["parameterSets"]


def apply_preset(params: dict, overrides: dict) -> dict:
    out = dict(params)
    for key, raw in overrides.items():
        if key not in params:
            raise KeyError(f"preset sets unknown parameter {key}")
        base = params[key]
        if isinstance(base, bool):
            out[key] = raw == "true"
        elif isinstance(base, float):
            out[key] = float(raw)
        else:
            out[key] = raw
    return out


def configurations() -> list[tuple[str, str, dict]]:
    rows = []
    for demo in DEMOS:
        base = scad_params(demo)
        rows.append((demo, "default", base))
        for name, overrides in presets(demo).items():
            rows.append((demo, name, apply_preset(base, overrides)))
    return rows


def tracked_inputs() -> list[str]:
    files = sorted(p for p in EXAMPLE.rglob("*")
                   if p.is_file() and p.suffix in (".scad", ".json", ".sh")
                   and "out" not in p.relative_to(EXAMPLE).parts
                   and "evidence" not in p.relative_to(EXAMPLE).parts)
    rels = [str(p.relative_to(ROOT)) for p in files]
    rels.append(str(Path(__file__).resolve().relative_to(ROOT)))
    return sorted(rels)


def input_hashes() -> list[dict]:
    return [{"path": rel, "sha256": hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()}
            for rel in tracked_inputs()]


# ------------------------------------------------------------ formulas ---
d2r = math.radians
r2d = math.degrees


def lee_cho_eq14(theta_d: float, n: int) -> float:
    """Lee & Cho (2002) App. 1, eq. (14), radians:
    theta_w = beta0 + asin(E sin(theta_d - phi0) / A), A = sqrt(1 + E^2 - 2 E cos(theta_d - phi0)),
    E = sin(pi / n), beta0 = pi / n, phi0 = pi / 2 - pi / n. Both angles are measured from the
    start of engagement: theta_w(0) = 0 and theta_w(2 phi0) = 2 beta0."""
    beta0 = math.pi / n
    phi0 = math.pi / 2 - math.pi / n
    e = math.sin(math.pi / n)
    a = math.sqrt(1 + e * e - 2 * e * math.cos(theta_d - phi0))
    return beta0 + math.asin(e * math.sin(theta_d - phi0) / a)


def lee_cho_wheel(theta_d: float, n: int) -> float:
    """Mirrored convention used by this checker: 2 beta0 - theta_w(eq. 14), i.e. the wheel
    angle measured back from the end of engagement (beta0 - asin(...)); 2 pi / n at
    theta_d = 0 and 0 at theta_d = 2 phi0. Not the paper's own sign convention."""
    return 2 * math.pi / n - lee_cho_eq14(theta_d, n)


def circular_backlash(m: float, flank_gap_pinion: float, flank_gap_rack: float) -> float:
    """Circular backlash jt at the pitch line of a pinion and rack at the standard mounting.

    KHK Technical Data, sec. 6.3 "Tooth Thickness and Backlash": reducing the tooth
    thickness of the two members by ds1 and ds2 gives jt = ds1 + ds2 along the pitch
    circle. Here each member's standard thickness is p / 2 = pi m / 2 (ISO 53 basic rack)
    and `backlash_gap` thins each of its two flanks, so ds = 2 * gap per member.
    Written as tooth space minus tooth thickness so it does not reuse the OpenSCAD form.
    """
    pitch = math.pi * m
    s_pinion = pitch / 2 - (flank_gap_pinion + flank_gap_pinion)   # two thinned flanks
    s_rack = pitch / 2 - (flank_gap_rack + flank_gap_rack)
    ds1, ds2 = pitch / 2 - s_pinion, pitch / 2 - s_rack
    jt = ds1 + ds2                                                 # KHK 6.3: jt = ds1 + ds2
    assert math.isclose(jt, (pitch - s_rack) - s_pinion, abs_tol=1e-12)
    return jt


def cam_law(u: float, law: str) -> float:
    if law == "uniform":
        return u
    if law == "harmonic":                       # projection of a point on a semicircle (S&M Fig. 88)
        return 0.5 - 0.5 * math.cos(math.pi * u)
    # parabolic: spaces 1, 3, 5, ... from rest to mid-stroke, then mirrored (S&M 85)
    return 2 * u * u if u < 0.5 else 1 - 2 * (1 - u) ** 2


def cam_law_slope(u: float, law: str) -> float:
    if law == "uniform":
        return 1.0
    if law == "harmonic":
        return 0.5 * math.pi * math.sin(math.pi * u)
    return 4 * u if u < 0.5 else 4 * (1 - u)


def cam_segments(p: dict):
    rise, dwell, ret = p["rise"], p["dwell_hi"], p["ret"]
    return rise, rise + dwell, rise + dwell + ret


def cam_s(th: float, p: dict) -> float:
    h, law = p["lift"], p["motion_law"]
    t = th % 360
    a, b, c = cam_segments(p)
    if t < a:
        return h * cam_law(t / p["rise"], law)
    if t < b:
        return h
    if t < c:
        return h - h * cam_law((t - b) / p["ret"], law)
    return 0.0


def cam_ds(th: float, p: dict) -> float:
    """ds/dtheta in mm per radian, right-continuous at segment joints."""
    h, law = p["lift"], p["motion_law"]
    t = th % 360
    a, b, c = cam_segments(p)
    if t < a:
        return h * cam_law_slope(t / p["rise"], law) / d2r(p["rise"])
    if t < b:
        return 0.0
    if t < c:
        return -h * cam_law_slope((t - b) / p["ret"], law) / d2r(p["ret"])
    return 0.0


def cam_pitch_min_convex_radius(p: dict, step: float = 0.05) -> float:
    """Smallest radius of curvature on convex parts of the pitch curve (polar form)."""
    r0 = p["base_r"] + p["roller_r"]
    worst = math.inf
    n = int(round(360 / step))
    h = d2r(step)
    for i in range(n):
        th = i * step
        r = r0 + cam_s(th, p)
        rp = (cam_s(th + step, p) - cam_s(th - step, p)) / (2 * h)
        rpp = (cam_s(th + step, p) - 2 * cam_s(th, p) + cam_s(th - step, p)) / (h * h)
        k = (r * r + 2 * rp * rp - r * rpp) / (r * r + rp * rp) ** 1.5
        if k > 0:
            worst = min(worst, 1 / k)
    return worst


def expected(demo: str, p: dict) -> dict:
    e: dict = {}
    if demo == "rack_pinion_shutter":
        m, z, pa = p["gear_module"], p["pinion_teeth"], p["pressure_angle"]
        e["pitch_d"] = z * m                                   # KHK Table 4.1: d = z m
        e["tip_d"] = z * m + 2 * m                             # da = d + 2 m
        e["root_d"] = z * m - 2.5 * m                          # df = d - 2.5 m
        e["base_d"] = z * m * math.cos(d2r(pa))                # KHK Table 4.5: d cos(alpha)
        e["undercut_limit"] = 2 / math.sin(d2r(pa)) ** 2
        e["travel_per_rev"] = math.pi * z * m                  # one reference circumference
        e["shutter_travel"] = math.pi * z * m * p["knob_turn"] / 360
        e["circular_backlash"] = circular_backlash(m, p["backlash_gap"], p["backlash_gap"])
    elif demo == "ratchet_seal":
        yp = p["tip_r"] + p["pivot_rise"]
        contacts = [p["tip_r"] - p["pawl_tip_h"], p["tip_r"]]
        e["click_angle"] = 360 / p["teeth"]
        e["tooth_depth"] = p["tip_r"] - p["root_r"]
        e["engagement"] = p["pawl_tip_h"]
        # S&M 135, pushing pawl: the (horizontal) contact normal must pass
        # between the pawl axis and the wheel axis ("inside" the pawl axis).
        e["pulls_in"] = all(0 < yc < yp for yc in contacts)
        e["normal_offset"] = min(yp - yc for yc in contacts)
        e["free_rotation"] = "clockwise"
    elif demo == "geneva_carousel":
        n, c = int(p["slots"]), p["center_c"]
        r = c * math.sin(math.pi / n)
        b = math.sqrt(c * c - r * r)
        e["crank_r"] = r
        e["wheel_r"] = b
        e["pin_travel"] = b - (c - r)
        e["slot_bottom_r"] = c - r - p["pin_d"] / 2 - p["slot_gap"]
        e["lock_r"] = r - p["pin_d"] / 2 - p["lock_inset"]
        e["index_angle"] = 360 / n
        e["motion_fraction"] = 2 * (math.pi / 2 - math.pi / n) / (2 * math.pi)
        e["dwell_fraction"] = 1 - e["motion_fraction"]
        phi0 = math.pi / 2 - math.pi / n
        hh = 1e-6
        e["peak_speed_ratio"] = abs(lee_cho_wheel(phi0 + hh, n) - lee_cho_wheel(phi0 - hh, n)) / (2 * hh)
        for i, f in enumerate([-0.75, -0.5, -0.25, 0, 0.25, 0.5, 0.75]):
            e[f"wheel_angle_q{i}"] = r2d(lee_cho_wheel(phi0 + f * phi0, n) - math.pi / n)
    elif demo == "cam_latch":
        e["motion_law"] = p["motion_law"]
        r0 = p["base_r"] + p["roller_r"]
        e["pitch_base_r"] = r0
        e["bolt_throw"] = p["lift"]
        e["max_pressure_angle_found"] = max(abs(r2d(math.atan(cam_ds(t, p) / (r0 + cam_s(t, p)))))
                                            for t in range(360))
        e["high_dwell_fraction"] = p["dwell_hi"] / 360
        for a in (30, 60, 90, 150, 210, 240, 300):
            e[f"lift_at_{a}"] = cam_s(a, p)
    elif demo == "worm_positioner":
        mx, z1, d1, z2 = p["axial_module"], p["worm_starts"], p["worm_d"], p["wheel_teeth"]
        lead = math.pi * mx * z1                               # KHK Table 4.26: pz = pi mx z1
        gamma = r2d(math.atan(lead / (math.pi * d1)))          # tan(gamma) = pz / (pi d1)
        phi = r2d(math.atan(p["friction_mu"]))
        e["lead"] = lead
        e["lead_angle"] = gamma
        e["friction_angle"] = phi
        e["self_locking"] = p["friction_mu"] > math.tan(d2r(gamma))   # Karvelis 2000
        e["khk_single_start_4deg"] = z1 == 1 and gamma <= 4
        e["ratio"] = z2 / z1
        e["center_distance"] = (d1 + z2 * mx) / 2
        e["wheel_pitch_d"] = z2 * mx
        e["output_deg_per_worm_turn"] = 360 * z1 / z2
    elif demo == "button_rig":
        a_, b_ = p["crank_r"], p["rod_l"]
        yoke = p["drive"] == "scotch_yoke"
        e["drive"] = p["drive"]
        e["stroke"] = 2 * a_
        e["press_depth"] = p["press_depth"]
        if not yoke:
            e["rod_ratio"] = b_ / a_
            e["rod_max_angle"] = r2d(math.asin(a_ / b_))
            e["harmonic_error_90"] = b_ * (1 - math.sqrt(1 - (a_ / b_) ** 2))
        for t in (0, 45, 90, 135, 180):
            th = d2r(t)
            if yoke:
                moved = a_ * (1 - math.cos(th))                             # S&M eq. 34
                e[f"pos_at_{t}"] = a_ - moved
            else:
                moved = a_ + b_ - a_ * math.cos(th) - math.sqrt(b_ ** 2 - a_ ** 2 * math.sin(th) ** 2)  # S&M eq. 27
                e[f"pos_at_{t}"] = a_ + b_ - moved
    elif demo == "toggle_clamp":
        L = p["link_l"]

        def knee_x(al):
            return L * math.sin(d2r(al))

        def slider_y(al):
            return 2 * L - 2 * L * math.cos(d2r(al))

        def advantage(al, h=1e-6):    # virtual work: P dy = F dx
            return abs((knee_x(al + h) - knee_x(al - h)) / (slider_y(al + h) - slider_y(al - h)))

        e["advantage_open"] = advantage(p["alpha_open"])
        e["advantage_closed"] = advantage(p["alpha_closed"])
        e["plate_travel"] = slider_y(p["alpha_open"]) - slider_y(p["alpha_closed"])
        e["knee_offset_open"] = knee_x(p["alpha_open"])
        e["clamp_load"] = p["pogo_count"] * p["pogo_force"]
        e["knee_force_closed"] = e["clamp_load"] / e["advantage_closed"]
    elif demo == "mangle_shuttle":
        pitch, n, z, loop_r = p["pin_pitch"], p["row_pins"], p["pinion_lobes"], p["loop_r"]
        L = (n - 1) * pitch
        rp = z * pitch / (2 * math.pi)
        rows = 2 * L / rp
        ends = 2 * math.pi * (loop_r - rp) / rp
        e["stroke"] = L
        e["pinion_rp"] = rp
        e["pinion_rise"] = 2 * (loop_r - rp)
        e["cycle_turns"] = (rows + ends) / (2 * math.pi)
        e["row_fraction"] = rows / (rows + ends)
    else:
        raise KeyError(demo)
    return e


def extra_checks(demo: str, p: dict) -> list[dict]:
    """Checks that only this script performs (no matching OpenSCAD echo)."""
    out = []
    if demo == "geneva_carousel":
        n, c = int(p["slots"]), p["center_c"]
        r = c * math.sin(math.pi / n)
        phi0 = math.pi / 2 - math.pi / n
        worst = 0.0
        for i in range(-1000, 1001):
            l = phi0 * i / 1000
            ours = math.atan2(r * math.sin(l), c - r * math.cos(l))
            worst = max(worst, abs(-ours - (lee_cho_wheel(phi0 + l, n) - math.pi / n)))
        out.append({"name": "geneva_atan2_matches_lee_cho", "value": worst, "status": "pass" if worst < 1e-9 else "fail"})
    if demo == "cam_latch":
        radius = cam_pitch_min_convex_radius(p)
        need = p["roller_r"] + p["follower_gap"]
        status = "pass" if radius > need else ("note" if p["motion_law"] == "uniform" else "fail")
        out.append({"name": "pitch_curve_min_convex_radius", "value": radius, "limit": need, "status": status})
    if demo == "worm_positioner":
        gamma = r2d(math.atan(2 * 3 / 44))
        out.append({"name": "khk_table_4_23_lead_angle", "value": gamma,
                    "status": "pass" if abs(gamma - 7.76517) < 5e-6 else "fail"})
        out.append({"name": "khk_table_4_23_center_distance", "value": (44 + 30 * 3) / 2,
                    "status": "pass" if (44 + 30 * 3) / 2 == 67 else "fail"})
    if demo == "toggle_clamp":
        L, al = p["link_l"], p["alpha_closed"]
        a_, h_ = L * math.cos(d2r(al)), L * math.sin(d2r(al))
        ratio = a_ / (2 * h_)                                  # Engineering ToolBox P = F a / 2 h
        out.append({"name": "toolbox_a_over_2h_matches", "value": ratio,
                    "status": "pass" if math.isclose(ratio, 1 / (2 * math.tan(d2r(al))), rel_tol=1e-12) else "fail"})
    return out


# ---------------------------------------------------------- comparisons ---
def parse_echo(path: Path, demo: str) -> tuple[dict, list[str]]:
    values, problems = {}, []
    prefix = f'ECHO: "MM|{demo}|'
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(("ERROR:", "WARNING:")):
            problems.append(line)
        elif line.startswith(prefix) and line.endswith('"'):
            key, _, value = line[len(prefix):-1].partition("|")
            values[key] = value
    return values, problems


def same(expect, echoed: str) -> bool:
    if isinstance(expect, bool):
        return echoed == ("true" if expect else "false")
    if isinstance(expect, str):
        return echoed == expect
    try:
        got = float(echoed)
    except ValueError:
        return False
    return math.isclose(got, expect, rel_tol=REL_TOL, abs_tol=ABS_TOL)


def compare(demo: str, p: dict, echoed: dict) -> dict:
    exp = expected(demo, p)
    rows, mismatches = {}, []
    for key, value in exp.items():
        got = echoed.get(key)
        rows[key] = got
        if got is None or not same(value, got):
            mismatches.append({"key": key, "expected": value, "echoed": got})
    unexpected = sorted(set(echoed) - set(exp) - STRUCTURAL_KEYS)
    for key in unexpected:
        mismatches.append({"key": key, "expected": None, "echoed": echoed[key]})
    for key in STRUCTURAL_KEYS:
        if key not in echoed:
            mismatches.append({"key": key, "expected": "present", "echoed": None})
    return {"values": rows, "mismatches": mismatches}


def selftest() -> list[str]:
    """Published worked values; returns a list of failures."""
    fails = []

    def check(name, got, want, tol=1e-6):
        if not math.isclose(got, want, rel_tol=0, abs_tol=tol):
            fails.append(f"{name}: got {got}, want {want}")

    check("KHK Table 4.23 lead angle", r2d(math.atan(2 * 3 / 44)), 7.76517, 5e-6)
    check("undercut limit at 20 deg", 2 / math.sin(d2r(20)) ** 2, 17.097, 5e-4)
    check("Geneva n=4 motion fraction", 0.5 - 1 / 4, 0.25)
    check("Geneva n=6 motion fraction", 0.5 - 1 / 6, 1 / 3)
    check("Lee & Cho eq. 14 start of engagement n=6", lee_cho_eq14(0, 6), 0, 1e-12)
    check("Lee & Cho eq. 14 end of engagement n=6", lee_cho_eq14(2 * (math.pi / 2 - math.pi / 6), 6),
          2 * math.pi / 6, 1e-12)
    # KHK Technical Data 6.3 worked example: ds1 = ds2 = 0.1 mm gives jt = 0.2 and
    # jn = jt cos 20 deg = 0.1879. A 0.05 mm flank gap thins each tooth by 0.1 mm.
    check("KHK 6.3 jt", circular_backlash(1.0, 0.05, 0.05), 0.2, 1e-12)
    check("KHK 6.3 jn", circular_backlash(1.0, 0.05, 0.05) * math.cos(d2r(20)), 0.1879, 5e-5)
    check("Lee & Cho end of engagement n=6", lee_cho_wheel(0, 6), 2 * math.pi / 6, 1e-12)
    check("Lee & Cho start of engagement n=6", lee_cho_wheel(2 * (math.pi / 2 - math.pi / 6), 6), 0, 1e-12)
    # Karvelis (2000): lead 5 deg, mu 0.13 locks; mu 0.08 can back-drive.
    if not (0.13 > math.tan(d2r(5)) and not 0.08 > math.tan(d2r(5))):
        fails.append("Karvelis worked example")
    check("Karvelis friction angle mu=0.13", r2d(math.atan(0.13)), 7.4, 0.05)
    # S&M eq. 27 at 90 degrees equals the pin-position form.
    a_, b_ = 6, 30
    cn = a_ + b_ - math.sqrt(b_ ** 2 - a_ ** 2)
    check("S&M eq. 27 at 90 deg", a_ + b_ - cn, math.sqrt(b_ ** 2 - a_ ** 2))
    return fails


def load_summary(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run_echo_dir(echo_dir: Path) -> list[dict]:
    results = []
    for demo, preset, params in configurations():
        path = echo_dir / f"{demo}__{preset}.echo"
        row = {"demo": demo, "preset": preset}
        if not path.exists():
            row.update(status="missing", values={}, mismatches=[], problems=[])
        else:
            echoed, problems = parse_echo(path, demo)
            cmp = compare(demo, params, echoed)
            row.update(values=cmp["values"], mismatches=cmp["mismatches"], problems=problems,
                       status="pass" if not cmp["mismatches"] and not problems else "fail")
        row["extra_checks"] = extra_checks(demo, params)
        if any(c["status"] == "fail" for c in row["extra_checks"]) and row["status"] == "pass":
            row["status"] = "fail"
        results.append(row)
    return results


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def clash_summary(clash: list[dict]) -> dict:
    """Count only clash tests that ran ('empty' or 'clash'); report 'not-modeled' rows apart."""
    ran = [c for c in clash if c["result"] in ("empty", "clash")]
    return {"clash_checks": len(ran),
            "clash_empty": sum(c["result"] == "empty" for c in ran),
            "clash_not_modeled": sum(c["result"] == "not-modeled" for c in clash)}


def build_evidence(results, summary_rows, png_dir: Path | None, versions: dict) -> dict:
    exports = [{"demo": r[1], "part": r[2], "facets": int(r[3])} for r in summary_rows if r[0] == "export"]
    clash = [{"demo": r[1], "phase": r[2], "result": r[3]} for r in summary_rows if r[0] == "clash"]
    echo_rows = [{"demo": r[1], "preset": r[2], "result": r[3]} for r in summary_rows if r[0] == "echo"]
    negative = [{"demo": r[1], "control": r[2], "result": r[3]} for r in summary_rows if r[0] == "negative"]
    images = []
    if png_dir and png_dir.is_dir():
        for png in sorted(png_dir.glob("*.png")):
            images.append({"name": png.name, "sha256": sha256(png), "bytes": png.stat().st_size})
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    complete = bool(results) and all(r["status"] == "pass" for r in results)
    for demo in DEMOS:
        parts_ok = any(e["demo"] == demo for e in exports)
        clash_ok = any(c["demo"] == demo for c in clash)
        complete = complete and parts_ok and clash_ok
    complete = complete and all(c["result"] in ("empty", "not-modeled") for c in clash)
    complete = complete and len(negative) == NEGATIVE_CONTROLS and all(n["result"] == "detected" for n in negative)
    return {
        "schema_version": 1,
        "example": "pnwc-cad-mechanical-movements",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "evidence_origin": "ci-observed" if run_id else "local",
        "scope_statement": SCOPE,
        "git_commit": os.environ.get("GITHUB_SHA"),
        "ci_run_url": f"{server}/{repo}/actions/runs/{run_id}" if run_id else None,
        "runner": {"python": platform.python_version(), "platform": platform.platform()},
        "tools": versions,
        "inputs": input_hashes(),
        "results": results,
        "echo_runs": echo_rows,
        "exports": exports,
        "clash": clash,
        "negative_controls": negative,
        "images": images,
        "summary": clash_summary(clash) | {
            "overall": "pass" if complete else "fail", "complete": complete,
            "configurations": len(results), "exports": len(exports),
            "negative_controls": len(negative)},
    }


def check_evidence(path: Path) -> list[str]:
    """Recompute expectations from the current sources against recorded values."""
    evidence = json.loads(path.read_text(encoding="utf-8"))
    problems = []
    params = {(d, s): p for d, s, p in configurations()}
    recorded = {(r["demo"], r["preset"]): r for r in evidence["results"]}
    if set(recorded) != set(params):
        problems.append("configurations differ from the current demos and presets")
    for key, p in params.items():
        row = recorded.get(key)
        if row is None:
            continue
        cmp = compare(key[0], p, {k: v for k, v in row["values"].items() if v is not None}
                      | {k: "" for k in STRUCTURAL_KEYS})
        if cmp["mismatches"]:
            problems.append(f"{key}: {cmp['mismatches']}")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--echo-dir", type=Path)
    ap.add_argument("--summary", type=Path)
    ap.add_argument("--png-dir", type=Path)
    ap.add_argument("--versions", type=Path, help="JSON file with recorded tool versions")
    ap.add_argument("--evidence-out", type=Path)
    ap.add_argument("--require-complete", action="store_true")
    ap.add_argument("--check-evidence", type=Path)
    args = ap.parse_args(argv)

    fails = selftest()
    for f in fails:
        print(f"SELFTEST FAIL: {f}", file=sys.stderr)
    if fails:
        return 1

    if args.check_evidence:
        problems = check_evidence(args.check_evidence)
        for p in problems:
            print(f"EVIDENCE MISMATCH: {p}", file=sys.stderr)
        print("evidence matches current sources" if not problems else "evidence is stale")
        return 1 if problems else 0

    if not args.echo_dir:
        for demo, preset, p in configurations():
            print(f"[{demo} / {preset}]")
            for key, value in expected(demo, p).items():
                print(f"  {key} = {value}")
            for c in extra_checks(demo, p):
                print(f"  (extra) {c['name']} = {c['value']} [{c['status']}]")
        print("selftest: pass")
        return 0

    results = run_echo_dir(args.echo_dir)
    for r in results:
        print(f"{r['status']:7} {r['demo']} / {r['preset']}")
        for m in r["mismatches"]:
            print(f"        mismatch {m}")
        for c in r["extra_checks"]:
            print(f"        extra {c['name']} = {c['value']} [{c['status']}]")
    versions = json.loads(args.versions.read_text(encoding="utf-8")) if args.versions else {}
    evidence = build_evidence(results, load_summary(args.summary) if args.summary else [], args.png_dir, versions)
    if args.evidence_out:
        args.evidence_out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(f"summary: {evidence['summary']}")
    if args.require_complete and not evidence["summary"]["complete"]:
        return 1
    return 0 if all(r["status"] == "pass" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
