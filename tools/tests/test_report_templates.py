"""Regression tests for the report templates and their validator; offline, stdlib only."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "tools/validate_report_templates.py"
spec = spec_from_file_location("report_templates", PATH)
mod = module_from_spec(spec)
spec.loader.exec_module(mod)

SPEC_EXAMPLE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V31 = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N"


class Cvss4Grammar(unittest.TestCase):
    def errors(self, vector):
        return mod.parse_cvss4(vector)[1]

    def test_specification_example_is_valid(self):
        self.assertEqual(self.errors(SPEC_EXAMPLE), [])

    def test_all_optional_groups_in_table_23_order(self):
        vector = (BASE + "/E:P/CR:H/IR:M/AR:L/MAV:A/MAC:H/MAT:P/MPR:L/MUI:A"
                  "/MVC:L/MVI:N/MVA:H/MSC:L/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:M/U:Amber")
        self.assertEqual(self.errors(vector), [])

    def test_missing_base_metric(self):
        problems = self.errors(BASE.replace("/SA:N", ""))
        self.assertTrue(any("missing mandatory Base metric(s) SA" in p for p in problems), problems)

    def test_out_of_order(self):
        problems = self.errors("CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
        self.assertTrue(any("out of Table 23 order" in p for p in problems), problems)

    def test_threat_after_environmental_is_out_of_order(self):
        self.assertTrue(any("order" in p for p in self.errors(BASE + "/CR:H/E:A")))

    def test_duplicate_metric(self):
        self.assertTrue(any("more than once" in p for p in self.errors(BASE + "/E:A/E:P")))

    def test_invalid_values(self):
        for bad in (BASE.replace("UI:N", "UI:R"),        # v3.1 value, not v4.0
                    BASE + "/MVC:S",                       # S only for MSI and MSA
                    BASE + "/U:amber",                     # case-sensitive
                    BASE + "/E:F"):
            with self.subTest(bad=bad):
                self.assertTrue(any("not a valid value" in p for p in self.errors(bad)), bad)

    def test_unknown_metric_and_prefix(self):
        self.assertTrue(any("unknown metric 'S2'" in p for p in self.errors(BASE + "/S2:N")))
        self.assertTrue(any("prefix" in p for p in self.errors(BASE.replace("4.0", "4.1"))))
        self.assertTrue(any("malformed" in p for p in self.errors(BASE + "/E")))


class Nomenclature(unittest.TestCase):
    def label(self, vector):
        metrics, problems = mod.parse_cvss4(vector)
        self.assertEqual(problems, [])
        return mod.cvss4_nomenclature(metrics)

    def test_labels(self):
        self.assertEqual(self.label(BASE), "CVSS-B")
        self.assertEqual(self.label(BASE + "/E:A"), "CVSS-BT")
        self.assertEqual(self.label(BASE + "/CR:H"), "CVSS-BE")
        self.assertEqual(self.label(BASE + "/E:U/MAV:L"), "CVSS-BTE")

    def test_not_defined_and_supplemental_do_not_change_label(self):
        self.assertEqual(self.label(BASE + "/E:X/CR:X/S:P/U:Red"), "CVSS-B")


class Cvss31Grammar(unittest.TestCase):
    def test_valid_and_any_order(self):
        self.assertEqual(mod.parse_cvss31(V31)[1], [])
        reordered = "CVSS:3.1/A:N/I:L/C:L/S:U/UI:N/PR:H/AC:L/AV:N/E:F/RL:O/RC:C/MS:C"
        self.assertEqual(mod.parse_cvss31(reordered)[1], [])

    def test_errors(self):
        self.assertTrue(any("S" in p and "missing" in p for p in mod.parse_cvss31(V31.replace("/S:U", ""))[1]))
        self.assertTrue(any("not a valid value" in p for p in mod.parse_cvss31(V31.replace("UI:N", "UI:P"))[1]))
        self.assertTrue(any("more than once" in p for p in mod.parse_cvss31(V31 + "/AV:L")[1]))
        self.assertTrue(any("unsupported" in p for p in mod.validate_vector("CVSS:3.0/AV:N")))

    def test_vectors_found_in_prose(self):
        text = f"See `{V31}`, and the v4 example {SPEC_EXAMPLE}."
        self.assertEqual(mod.vectors_in(text), [V31, SPEC_EXAMPLE])


class RatingScale(unittest.TestCase):
    def test_boundaries(self):
        cases = {0.0: "None", 0.1: "Low", 3.9: "Low", 4.0: "Medium", 6.9: "Medium",
                 7.0: "High", 8.9: "High", 9.0: "Critical", 10.0: "Critical"}
        for score, rating in cases.items():
            self.assertEqual(mod.rating_for(score), rating, score)


class Repository(unittest.TestCase):
    def test_committed_templates_and_examples_pass(self):
        report = mod.validate(ROOT)
        self.assertEqual({k: v for k, v in report.items() if v}, {})

    def test_every_template_has_an_example_and_is_indexed(self):
        schema = mod.load_schema(ROOT)
        index = (ROOT / "Templates/README.md").read_text(encoding="utf-8")
        self.assertEqual(len(schema["templates"]), 9)
        for spec_ in schema["templates"].values():
            for key in ("template", "example"):
                rel = Path(spec_[key]).relative_to("Templates").as_posix()
                self.assertIn(f"(./{rel})", index, rel)

    def test_cli_exit_status(self):
        done = subprocess.run([sys.executable, "-B", str(PATH)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("0 problem(s)", done.stdout)

    def test_guide_tests_workflow_runs_validator(self):
        workflow = (ROOT / ".github/workflows/guide-tests.yml").read_text(encoding="utf-8")
        self.assertIn("- 'Templates/**'", workflow)
        self.assertIn("python3 -B tools/validate_report_templates.py", workflow)


class Mutations(unittest.TestCase):
    """Each change to a copy of Templates/ must produce a specific error."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="report-templates-"))
        shutil.copytree(ROOT / "Templates", self.tmp / "Templates")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def edit(self, rel, old, new):
        path = self.tmp / "Templates" / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture text missing from {rel}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def problems(self):
        return [p for errors in mod.validate(self.tmp).values() for p in errors]

    def assert_problem(self, fragment):
        problems = self.problems()
        self.assertTrue(any(fragment in p for p in problems), problems)

    def test_unmodified_copy_passes(self):
        self.assertEqual(self.problems(), [])

    def test_unfilled_placeholder_in_example(self):
        self.edit("examples/executive-summary-example.md", "| PNWC-EX-2026-001 |", "| {{engagement_id}} |")
        self.assert_problem("unfilled placeholder '{{engagement_id}}'")

    def test_missing_field_row(self):
        self.edit("examples/executive-summary-example.md", "| Audience (`audience`) |", "| Audience |")
        self.assert_problem("field 'audience' must appear exactly once")

    def test_non_reserved_values(self):
        self.edit("examples/incident-timeline-example.md", "TCP 192.0.2.10:40000", "TCP 10.1.2.3:40000")
        self.edit("examples/incident-timeline-example.md", "ir-lead@example.test", "ir-lead@corp.example.net.invalidx")
        problems = self.problems()
        self.assertTrue(any("address 10.1.2.3 is not in" in p for p in problems), problems)
        self.assertTrue(any("e-mail domain corp.example.net.invalidx" in p for p in problems), problems)

    def test_url_host_not_allowlisted(self):
        self.edit("examples/security-assessment-report-example.md", "Supply-chain fixture assessment, technical report",
                  "See https://tracker.vendor.invalidhost.io/x")
        self.assert_problem("URL host tracker.vendor.invalidhost.io")

    def test_wrong_nomenclature(self):
        self.edit("examples/vulnerability-finding-example.md", "| CVSS-B |", "| CVSS-BT |")
        self.assert_problem("make it CVSS-B")

    def test_rating_mismatch(self):
        self.edit("examples/vulnerability-finding-example.md", "(`cvss_v4_rating`) | Critical |", "(`cvss_v4_rating`) | High |")
        self.assert_problem("score 9.3 is rated Critical")

    def test_score_out_of_range_is_reported_not_crash(self):
        self.edit("examples/vulnerability-finding-example.md", "(`cvss_v4_score`) | 9.3 |", "(`cvss_v4_score`) | 10.5 |")
        self.assert_problem("score 10.5 is outside the CVSS range 0.0-10.0")

    def test_invalid_vector_in_field(self):
        self.edit("examples/vulnerability-finding-example.md", "/SC:N/SI:N/SA:N`", "/SC:N/SI:N`")
        self.assert_problem("missing mandatory Base metric(s) SA")

    def test_enum_violation(self):
        self.edit("examples/retest-and-closure-report-example.md", "| fixed |\n| F-002", "| resolved |\n| F-002")
        self.assert_problem("value 'resolved' is not one of")

    def test_bad_timestamp(self):
        self.edit("examples/incident-timeline-example.md", "| 2026-11-29T15:00:00Z |", "| 2026-11-29 15:00 |")
        self.assert_problem("field 'declared_utc'")

    def test_missing_and_reordered_headings(self):
        self.edit("examples/executive-summary-example.md", "## 🔑 Key Findings", "## Key Findings")
        self.assert_problem("missing required heading '## 🔑 Key Findings'")

    def test_headings_out_of_order(self):
        path = self.tmp / "Templates/examples/remediation-tracker-example.md"
        text = path.read_text(encoding="utf-8")
        text = text.replace("## 🗂️ Tracker Record", "## TMP").replace("## 🧾 Change Log", "## 🗂️ Tracker Record") \
            .replace("## TMP", "## 🧾 Change Log")
        path.write_text(text, encoding="utf-8")
        self.assert_problem("out of order")

    def test_template_section_without_guidance(self):
        self.edit("incident-timeline.md", "<!-- RS.AN-06: every action", "RS.AN-06: every action")
        self.assert_problem("section '🧾 Response Actions Log' has no <!-- --> guidance comment")

    def test_undeclared_and_duplicate_placeholders(self):
        self.edit("executive-summary.md", "| {{decision_requested}} |", "| {{decision_requested}} {{budget}} |")
        self.edit("retest-and-closure-report.md", "| {{approver}} |", "| {{approver}} {{tester}} |")
        problems = self.problems()
        self.assertTrue(any("'{{budget}}' is not declared" in p for p in problems), problems)
        self.assertTrue(any("'{{tester}}' must appear exactly once (found 2)" in p for p in problems), problems)

    def test_template_front_matter_rejected(self):
        path = self.tmp / "Templates/vulnerability-finding.md"
        path.write_text("---\ntitle: x\n---\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
        self.assert_problem("no front matter")

    def test_custody_transfer_for_unknown_item(self):
        self.edit("examples/evidence-and-chain-of-custody-example.md", "| EV-EX-002 | 2026-11-29T15:10:00Z", "| EV-EX-009 | 2026-11-29T15:10:00Z")
        self.assert_problem("unknown evidence_id 'EV-EX-009'")

    def test_dimension_missing(self):
        self.edit("examples/detection-validation-report-example.md", "| latency | not-tested |", "| rule trigger | not-tested |")
        self.assert_problem("must list 'latency' exactly once")

    def test_non_pass_result_needs_triage(self):
        self.edit("examples/cloud-configuration-assessment-example.md", "| MS.AAD.7.1v1 | inconclusive |", "| MS.AAD.1.1v1 | inconclusive |")
        self.assert_problem("results row 'MS.AAD.7.1v1' has no matching triage row")

    def test_accepted_outcome_requires_acceptance_reference(self):
        self.edit("examples/retest-and-closure-report-example.md", "| fixed |\n| F-002", "| accepted |\n| F-002")
        self.assert_problem("'risk_acceptance_reference' must be recorded")

    def test_risk_profile_must_add_up(self):
        self.edit("examples/executive-summary-example.md", "| Critical | 1 | 1 | 0 |", "| Critical | 2 | 1 | 0 |")
        self.assert_problem("profile_count 2 != sum of parts 1")

    def test_csv_header_and_rows(self):
        self.edit("remediation-tracker.csv", "finding_id,asset", "id,asset")
        self.edit("examples/remediation-tracker-example.csv", "2026-12-04", "2026-12-05")
        problems = self.problems()
        self.assertTrue(any("remediation-tracker.csv: header must be" in p for p in problems), problems)
        self.assertTrue(any("rows differ from the 'items' table" in p for p in problems), problems)

    def test_csv_value_rules(self):
        self.edit("examples/remediation-tracker-example.csv", ",accomplished,fixed,", ",done,fixed,")
        self.edit("examples/remediation-tracker-example.md", "| accomplished | fixed |", "| done | fixed |")
        self.assert_problem("value 'done' is not one of")

    def test_undeclared_file(self):
        (self.tmp / "Templates/examples/stray.md").write_text("# Stray\n", encoding="utf-8")
        self.assert_problem("Templates/examples/stray.md: not declared")


if __name__ == "__main__":
    unittest.main()
