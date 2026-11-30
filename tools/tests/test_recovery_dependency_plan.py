"""Offline contract tests for the synthetic recovery dependency-plan lab."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "IncidentResponse/Recovery/labs/dependency-plan"
VALIDATOR = LAB / "validate_plan.py"
PLAN = LAB / "plan.example.json"
EVIDENCE = LAB / "evidence/example-plan-report.json"


def load_validator():
    spec = importlib.util.spec_from_file_location("recovery_dependency_plan", VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


validator = load_validator()


def sample() -> tuple[dict, bytes]:
    return validator.read_plan(PLAN)


def analyze(plan: dict, raw: bytes | None = None) -> dict:
    if raw is None:
        raw = (json.dumps(plan, indent=2) + "\n").encode()
    return validator.analyze(plan, raw)


class ValidPlanTests(unittest.TestCase):
    def test_example_has_expected_waves_and_critical_path(self):
        plan, raw = sample()
        report = analyze(plan, raw)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(
            report["waves"],
            [
                ["offline-key-store", "recovery-communications", "recovery-network"],
                ["backup-service", "time-source"],
                ["directory-dns"],
                ["build-system", "database"],
                ["order-application"],
            ],
        )
        self.assertEqual(
            report["critical_path"],
            ["recovery-network", "time-source", "directory-dns", "database", "order-application"],
        )
        self.assertEqual(report["critical_path_estimate_minutes"], 180)
        self.assertEqual(report["warnings"], [])
        self.assertIn("not measured RTOs", report["evidence_boundary"])

    def test_every_service_has_two_acceptance_dimensions_and_no_secret_value(self):
        plan, _ = sample()
        serialized = json.dumps(plan).lower()
        for prohibited in ("password_value", "secret_value", "private_key", "access_token"):
            self.assertNotIn(prohibited, serialized)
        for service in plan["services"]:
            check_types = {check["type"] for check in service["acceptance_checks"]}
            self.assertTrue({"functional", "security"} <= check_types, service["id"])
            self.assertTrue(service["evidence_required"], service["id"])

    def test_committed_evidence_is_exact_regeneration(self):
        plan, raw = sample()
        expected = analyze(plan, raw)
        committed = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(committed, expected)


class InvalidPlanTests(unittest.TestCase):
    def test_unknown_dependency_fails(self):
        plan, _ = sample()
        plan["services"][-1]["dependencies"].append("missing-service")
        report = analyze(plan)
        self.assertFalse(report["valid"])
        self.assertTrue(any("unknown dependency missing-service" in item for item in report["errors"]))
        self.assertNotIn("waves", report)

    def test_cycle_is_reported_with_path(self):
        plan, _ = sample()
        directory = next(item for item in plan["services"] if item["id"] == "directory-dns")
        directory["dependencies"].append("order-application")
        report = analyze(plan)
        self.assertFalse(report["valid"])
        cycle = next(item for item in report["errors"] if item.startswith("dependency cycle:"))
        self.assertIn("directory-dns", cycle)
        self.assertIn("order-application", cycle)

    def test_self_dependency_duplicate_ids_and_later_tier_fail(self):
        plan, _ = sample()
        first = plan["services"][0]
        first["dependencies"] = [first["id"]]
        plan["services"][1]["id"] = first["id"]
        plan["services"][2]["dependencies"] = ["order-application"]
        report = analyze(plan)
        self.assertFalse(report["valid"])
        joined = "\n".join(report["errors"])
        self.assertIn("cannot depend on itself", joined)
        self.assertIn("duplicate service ID", joined)
        self.assertIn("has a later tier", joined)

    def test_missing_security_check_fails(self):
        plan, _ = sample()
        plan["services"][0]["acceptance_checks"] = [
            check
            for check in plan["services"][0]["acceptance_checks"]
            if check["type"] != "security"
        ]
        report = analyze(plan)
        self.assertFalse(report["valid"])
        self.assertTrue(any("requires a security check" in item for item in report["errors"]))

    def test_estimate_over_target_is_warning_not_observation(self):
        plan, _ = sample()
        plan["services"][-1]["target_rto_minutes"] = 100
        report = analyze(plan)
        self.assertTrue(report["valid"])
        self.assertEqual(len(report["warnings"]), 1)
        self.assertIn("planning estimate 180m exceeds target RTO 100m", report["warnings"][0])

    def test_duplicate_json_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "duplicate.json"
            path.write_text('{"schema_version": 1, "schema_version": 2}', encoding="utf-8")
            with self.assertRaises(validator.DuplicateKeyError):
                validator.read_plan(path)


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(VALIDATOR), *args],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_cli_json_and_markdown(self):
        result = self.run_cli(str(PLAN))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["valid"])
        rendered = self.run_cli(str(PLAN), "--format", "markdown")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn("Planning-only graph analysis", rendered.stdout)
        self.assertIn("Recovery Waves", rendered.stdout)

    def test_cli_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            output.write_text("keep", encoding="utf-8")
            result = self.run_cli(str(PLAN), "--output", str(output))
            self.assertEqual(result.returncode, 3)
            self.assertIn("refusing to overwrite", result.stderr)
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")

    def test_invalid_cli_returns_two(self):
        plan, _ = sample()
        broken = copy.deepcopy(plan)
        broken["services"][0]["dependencies"] = ["missing"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            result = self.run_cli(str(path))
            self.assertEqual(result.returncode, 2)
            self.assertFalse(json.loads(result.stdout)["valid"])


if __name__ == "__main__":
    unittest.main()
