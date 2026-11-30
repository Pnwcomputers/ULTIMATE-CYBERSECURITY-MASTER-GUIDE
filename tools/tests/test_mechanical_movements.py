"""Offline contract tests for CAD/OpenSCAD/examples/mechanical-movements.

Stdlib only; OpenSCAD is not run here (the cad-mechanisms workflow does that).
These tests check the demo structure (part selector, presets, no mockups in
printable branches, file modes), the independent math checker against
published worked values, the CI workflow's pins, that committed evidence and
preview images match the current sources, and that the docs never claim more
than software verification.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "CAD/OpenSCAD/examples/mechanical-movements"
GUIDE = ROOT / "CAD/OpenSCAD/07-mechanical-movements.md"
IMAGES = ROOT / "CAD/OpenSCAD/images/mechanisms"
WORKFLOW = ROOT / ".github/workflows/cad-mechanisms.yml"
GUIDE_TESTS = ROOT / ".github/workflows/guide-tests.yml"
PRODUCING = "PNWC_MECHANISMS_PRODUCING_EVIDENCE"
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # v\d+\.\d+\.\d+$")


def load_checker():
    spec = importlib.util.spec_from_file_location("mm_checker", ROOT / "tools/check_mechanisms_math.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load_checker()


def committed_evidence() -> list[Path]:
    return sorted((EXAMPLE / "evidence").glob("*.json"))


def part_list(text: str) -> list[str]:
    m = re.search(r'^part = "preview"; // \[([^\]]+)\]$', text, re.M)
    return [p.strip() for p in m.group(1).split(",")] if m else []


def printable_parts(text: str) -> list[str]:
    m = re.search(r'mm_echo\(demo, "printable_parts", mm_join\((?:yoke \? )?\[([^\]]+)\]', text)
    return re.findall(r'"([a-z_]+)"', m.group(1)) if m else []


class DemoStructureTests(unittest.TestCase):
    def test_every_demo_exists_with_part_selector(self):
        for demo in CHECKER.DEMOS:
            text = (EXAMPLE / f"{demo}.scad").read_text(encoding="utf-8")
            parts = part_list(text)
            self.assertIn("preview", parts, demo)
            self.assertIn("mockups", parts, demo)
            for p in printable_parts(text):
                self.assertIn(p, parts, f"{demo}: printable part {p} missing from the dropdown")
                self.assertIn(f'part == "{p}"', text, f"{demo}: no branch for {p}")
            if demo != "mangle_shuttle":
                self.assertIn("clash", parts, demo)
                self.assertIn('part == "clash"', text, demo)

    def test_check_sh_runs_every_demo(self):
        text = (EXAMPLE / "check.sh").read_text(encoding="utf-8")
        m = re.search(r"^ALL=\(([^)]*)\)$", text, re.M)
        self.assertEqual(m.group(1).split(), CHECKER.DEMOS)
        self.assertIn("--hardwarnings", text)
        self.assertIn("Current top level object is empty.", text)
        negatives = re.findall(r"^    '([a-z_]+)\|[a-z-]+\|[0-9.]+\|[a-z_]+=0'$", text, re.M)
        self.assertEqual(len(negatives), CHECKER.NEGATIVE_CONTROLS)
        for demo in negatives:
            self.assertIn(demo, CHECKER.DEMOS)

    def test_no_mockups_in_printable_branches(self):
        for demo in CHECKER.DEMOS:
            text = (EXAMPLE / f"{demo}.scad").read_text(encoding="utf-8")
            for p in printable_parts(text):
                for line in text.splitlines():
                    if line.startswith(f'if (part == "{p}"'):
                        self.assertNotIn("mock", line, f"{demo}: mockup in printable branch {p}")
                        self.assertNotIn("%", line, f"{demo}: ghost modifier in printable branch {p}")

    def test_clearances_are_named_gap_and_positive(self):
        for demo in CHECKER.DEMOS:
            params = CHECKER.scad_params(demo)
            gaps = {k: v for k, v in params.items() if k.endswith("_gap")}
            if demo != "mangle_shuttle":
                self.assertTrue(gaps, demo)
            for key, value in gaps.items():
                self.assertGreater(value, 0, f"{demo}.{key}")

    def test_libraries_document_frames_and_are_used_not_included(self):
        for lib in sorted((EXAMPLE / "lib").glob("*.scad")):
            text = lib.read_text(encoding="utf-8")
            self.assertIn("Load with:  use <lib/", text, lib.name)
            if "module " in text and lib.name != "report.scad":
                self.assertIn("Local frame", text, lib.name)
        for demo in CHECKER.DEMOS:
            text = (EXAMPLE / f"{demo}.scad").read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?m)^include <lib/", demo)
            self.assertIn("Original parametric model", text, demo)
            self.assertRegex(text, r"Brown \(1868\) no\. \d+", demo)

    def test_presets_parse_and_name_known_parameters(self):
        for demo in CHECKER.DEMOS:
            path = EXAMPLE / f"{demo}.json"
            if not path.exists():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["fileFormatVersion"], "1")
            params = CHECKER.scad_params(demo)
            for name, values in data["parameterSets"].items():
                for key, value in values.items():
                    self.assertIsInstance(value, str, f"{demo}/{name}/{key}")
                    self.assertIn(key, params, f"{demo}/{name}/{key}")

    def test_file_modes_and_no_generated_output(self):
        tracked = subprocess.run(["git", "ls-files", "-s", "--", str(EXAMPLE.relative_to(ROOT))],
                                 cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
        for line in tracked:
            mode, _, _, path = line.split(maxsplit=3)
            self.assertNotIn("/out/", path)
            self.assertNotIn("__pycache__", path)
            self.assertEqual(mode, "100755" if path.endswith("check.sh") else "100644", path)
        self.assertTrue(os.stat(EXAMPLE / "check.sh").st_mode & stat.S_IXUSR)


class MathTests(unittest.TestCase):
    def test_selftest_published_values(self):
        self.assertEqual(CHECKER.selftest(), [])

    def test_every_configuration_has_expectations(self):
        rows = CHECKER.configurations()
        self.assertGreaterEqual(len(rows), len(CHECKER.DEMOS))
        for demo, preset, params in rows:
            exp = CHECKER.expected(demo, params)
            self.assertTrue(exp, f"{demo}/{preset}")
            for c in CHECKER.extra_checks(demo, params):
                self.assertIn(c["status"], ("pass", "note"), f"{demo}/{preset}: {c}")

    def test_geneva_formulas(self):
        for n in range(3, 13):
            self.assertAlmostEqual(CHECKER.lee_cho_wheel(0, n) - CHECKER.lee_cho_wheel(math.pi - 2 * math.pi / n, n),
                                   2 * math.pi / n, places=12)
        exp = CHECKER.expected("geneva_carousel", CHECKER.apply_preset(CHECKER.scad_params("geneva_carousel"),
                                                                     {"slots": "4"}))
        self.assertAlmostEqual(exp["motion_fraction"], 0.25)
        self.assertAlmostEqual(exp["peak_speed_ratio"], math.sqrt(2) / (2 - math.sqrt(2)), places=6)

    def test_geneva_eq14_sign_and_mirrored_convention(self):
        for n in range(3, 13):
            phi0, beta0 = math.pi / 2 - math.pi / n, math.pi / n
            self.assertAlmostEqual(CHECKER.lee_cho_eq14(0, n), 0, places=12)
            self.assertAlmostEqual(CHECKER.lee_cho_eq14(2 * phi0, n), 2 * beta0, places=12)
            for f in (0.1, 0.5, 1.3):
                self.assertAlmostEqual(CHECKER.lee_cho_wheel(f * phi0, n),
                                       2 * beta0 - CHECKER.lee_cho_eq14(f * phi0, n), places=12)

    def test_toggle_and_worm_rules(self):
        p = CHECKER.scad_params("toggle_clamp")
        exp = CHECKER.expected("toggle_clamp", p)
        self.assertAlmostEqual(exp["advantage_closed"], 1 / (2 * math.tan(math.radians(p["alpha_closed"]))), places=6)
        w = CHECKER.expected("worm_positioner", CHECKER.apply_preset(
            CHECKER.scad_params("worm_positioner"),
            {"axial_module": "3", "worm_starts": "2", "worm_d": "44", "wheel_teeth": "30"}))
        self.assertAlmostEqual(w["lead_angle"], 7.76517, places=5)
        self.assertEqual(w["center_distance"], 67)

    def test_pawl_rule_flags_a_low_pivot(self):
        p = dict(CHECKER.scad_params("ratchet_seal"), pivot_rise=-2.0)
        self.assertFalse(CHECKER.expected("ratchet_seal", p)["pulls_in"])

    def test_compare_detects_wrong_echo(self):
        p = CHECKER.scad_params("rack_pinion_shutter")
        good = {k: (str(v).lower() if isinstance(v, bool) else str(v))
                for k, v in CHECKER.expected("rack_pinion_shutter", p).items()}
        good.update(printable_parts="x", clash_phases="0")
        self.assertEqual(CHECKER.compare("rack_pinion_shutter", p, good)["mismatches"], [])
        bad = dict(good, pitch_d="19")
        self.assertTrue(CHECKER.compare("rack_pinion_shutter", p, bad)["mismatches"])


def scad_function(path: Path, name: str):
    """Translate a one-line arithmetic OpenSCAD function into a Python callable."""
    text = path.read_text(encoding="utf-8")
    m = re.search(rf"^function {name}\(([^)]*)\)\s*=\s*([^;]+);", text, re.M)
    if m is None:
        raise AssertionError(f"{name} not found in {path.name}")
    return eval(f"lambda {m.group(1)}: {m.group(2).replace('PI', 'math.pi')}", {"math": math})


class BacklashTests(unittest.TestCase):
    """The echoed backlash must be what the gear geometry builds, derived independently."""

    GEARS = EXAMPLE / "lib/gears.scad"
    SHUTTER = EXAMPLE / "rack_pinion_shutter.scad"

    def echo_expression(self) -> str:
        text = self.SHUTTER.read_text(encoding="utf-8")
        m = re.search(r'mm_echo\(demo, "circular_backlash",\s*(.+?)\);', text, re.S)
        self.assertIsNotNone(m)
        self.assertRegex(text, r"(?m)^m  = gear_module;$")
        self.assertRegex(text, r"(?m)^p  = PI \* m;$")
        return " ".join(m.group(1).split())

    def scad_echo_value(self, params: dict) -> float:
        thickness = scad_function(self.GEARS, "gear_pitch_tooth_thickness")
        m = params["gear_module"]
        env = {"math": math, "m": m, "p": math.pi * m, "backlash_gap": params["backlash_gap"],
               "gear_pitch_tooth_thickness": thickness}
        return eval(self.echo_expression().replace("PI", "math.pi"), env)

    def test_gear_and_rack_teeth_use_the_echoed_thickness(self):
        text = self.GEARS.read_text(encoding="utf-8")
        for module in ("spur_gear_2d", "rack_2d"):
            body = text.split(f"module {module}(", 1)[1].split("\n}\n", 1)[0]
            self.assertIn("s  = gear_pitch_tooth_thickness(m, backlash_gap);", body, module)
        # rack_2d: w(y) = s / 2 - y tan(pa), so the tooth is s thick on the pitch line y = 0.
        self.assertIn("function w(y) = s / 2 - y * tan(pa);", text)
        self.assertIn("translate([rack_x0, -rp]) rack_2d(", self.SHUTTER.read_text(encoding="utf-8"))

    def test_echo_matches_independent_khk_derivation(self):
        for demo, preset, params in CHECKER.configurations():
            if demo != "rack_pinion_shutter":
                continue
            echoed = self.scad_echo_value(params)
            independent = CHECKER.expected(demo, params)["circular_backlash"]
            self.assertAlmostEqual(echoed, independent, places=9, msg=preset)
            self.assertAlmostEqual(independent, 4 * params["backlash_gap"], places=9, msg=preset)

    def test_a_per_tooth_echo_would_be_caught(self):
        p = CHECKER.scad_params("rack_pinion_shutter")
        wrong = 2 * p["backlash_gap"]           # one member's reduction only
        self.assertFalse(CHECKER.same(CHECKER.expected("rack_pinion_shutter", p)["circular_backlash"],
                                      str(wrong)))

    def test_khk_worked_example(self):
        self.assertAlmostEqual(CHECKER.circular_backlash(1.0, 0.05, 0.05), 0.2, places=12)


class ClashSummaryTests(unittest.TestCase):
    def test_not_modeled_rows_are_not_counted_as_checks(self):
        rows = [["clash", "a", "0", "empty"], ["clash", "a", "0.5", "empty"],
                ["clash", "mangle_shuttle", "none", "not-modeled"]]
        ev = CHECKER.build_evidence([], rows, None, {})
        self.assertEqual(ev["summary"]["clash_checks"], 2)
        self.assertEqual(ev["summary"]["clash_empty"], 2)
        self.assertEqual(ev["summary"]["clash_not_modeled"], 1)
        self.assertEqual(len(ev["clash"]), 3)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_permissions_and_triggers(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read$")
        self.assertNotIn("pull_request_target", self.text)
        self.assertNotRegex(self.text, r":\s*write(-all)?\b")
        self.assertEqual(self.text.count("permissions:"), 1)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("id-token", self.text)
        for path in ("'CAD/OpenSCAD/examples/mechanical-movements/**'", "'tools/check_mechanisms_math.py'",
                     "'tools/tests/test_mechanical_movements.py'", "'.github/workflows/cad-mechanisms.yml'"):
            self.assertEqual(self.text.count(path), 2, path)
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("runs-on: ubuntu-24.04", self.text)

    def test_actions_are_sha_pinned(self):
        uses = [l for l in self.text.splitlines() if "uses:" in l]
        self.assertTrue(uses)
        for line in uses:
            self.assertRegex(line, SHA_PIN)
        self.assertIn("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", self.text)
        self.assertIn("persist-credentials: false", self.text)

    def test_openscad_version_is_pinned_and_checked(self):
        self.assertIn("OPENSCAD_DEB_VERSION: 2021.01-6build4", self.text)
        self.assertIn('"openscad=${OPENSCAD_DEB_VERSION}"', self.text)
        self.assertIn('test "$installed" = "$OPENSCAD_DEB_VERSION"', self.text)
        self.assertIn("--require-complete", self.text)

    def test_producing_evidence_skip_only_in_this_workflow(self):
        self.assertIn(f"{PRODUCING}=1", self.text)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            if path != WORKFLOW:
                self.assertNotIn(PRODUCING, path.read_text(encoding="utf-8"), path.name)

    def test_guide_tests_watch_the_example(self):
        self.assertIn("'CAD/OpenSCAD/examples/mechanical-movements/**'", GUIDE_TESTS.read_text(encoding="utf-8"))


class EvidenceClaimTests(unittest.TestCase):
    """Docs may only claim what committed evidence shows."""

    def docs(self) -> str:
        return ((EXAMPLE / "README.md").read_text(encoding="utf-8") + GUIDE.read_text(encoding="utf-8"))

    def test_docs_never_overclaim(self):
        text = self.docs().lower()
        for phrase in ("print-verified", "physically tested", "field-tested", "certified seal",
                       "tamper-proof", "guarantees", "fail-safe brake"):
            self.assertNotIn(phrase, text, phrase)
        for phrase in ("verified in software, not physically printed", "not a brake", "idealized"):
            self.assertIn(phrase, text, phrase)

    def test_docs_cite_brown_numbers_used_by_demos(self):
        text = self.docs()
        for demo in CHECKER.DEMOS:
            src = (EXAMPLE / f"{demo}.scad").read_text(encoding="utf-8")
            for number in re.findall(r"Brown \(1868\) no\. (\d+)", src):
                self.assertIn(f"no. {number}", text, f"{demo}: Brown no. {number} not cited in docs")
        self.assertIn("fivehundredands01browgoog", text)
        self.assertNotIn("507movements.com/", text.replace("https://507movements.com/", ""))

    def test_committed_images_were_rendered_by_ci(self):
        images = sorted(IMAGES.glob("*.png")) if IMAGES.exists() else []
        files = committed_evidence()
        if not files:
            self.assertEqual(images, [], "preview images committed without CI evidence")
            return
        recorded = {}
        for path in files:
            for row in json.loads(path.read_text(encoding="utf-8"))["images"]:
                recorded[row["name"]] = row["sha256"]
        for img in images:
            self.assertIn(img.name, recorded, img.name)
            self.assertEqual(hashlib.sha256(img.read_bytes()).hexdigest(), recorded[img.name], img.name)

    def test_committed_evidence_matches_current_inputs(self):
        # The cad-mechanisms workflow sets this so a source change can still
        # produce fresh evidence; guide-tests and `make tests` keep enforcing
        # it, so stale evidence cannot be merged.
        if os.environ.get(PRODUCING) == "1":
            self.skipTest("CI run is producing fresh evidence")
        files = committed_evidence()
        current = {row["path"]: row["sha256"] for row in CHECKER.input_hashes()}
        for path in files:
            self.assertRegex(path.name, r"^ci-run-\d+\.json$")
            evidence = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(evidence["evidence_origin"], "ci-observed", path.name)
            self.assertRegex(evidence["ci_run_url"] or "", r"^https://github\.com/.+/actions/runs/\d+$")
            self.assertIn(path.stem.split("-")[-1], evidence["ci_run_url"])
            recorded = {row["path"]: row["sha256"] for row in evidence["inputs"]}
            self.assertEqual(recorded, current, f"{path.name} is stale: input hashes changed")
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])
            self.assertEqual(evidence["tools"]["openscad_deb"], "2021.01-6build4")
            self.assertEqual(CHECKER.check_evidence(path), [])
            self.assertIn("not physically printed", evidence["scope_statement"])
            self.assertIn(evidence["ci_run_url"], self.docs())


if __name__ == "__main__":
    unittest.main()
