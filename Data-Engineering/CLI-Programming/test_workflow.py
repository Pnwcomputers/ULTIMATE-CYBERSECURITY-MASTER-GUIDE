#!/usr/bin/env python3
"""Regression checks for the local, synthetic CLI programming examples."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PYTHON = sys.executable
FIXTURE = HERE / "fixtures" / "inventory.csv"


def run(*command: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, input=input_text, capture_output=True, text=True,
        encoding="utf-8", cwd=HERE, timeout=20, check=False,
    )


class WorkflowTest(unittest.TestCase):
    def test_summary_and_provenance(self):
        args = ("bash", "run_inventory.sh", str(FIXTURE))
        result = run(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {
            "schema_version": 1,
            "source_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
            "total": 3, "current": 1, "stale": 1, "unknown": 1, "needs_review": 2,
        })
        self.assertEqual(run(*args).stdout, result.stdout)

    def test_bad_inventory_cannot_emit_partial_output(self):
        invalid = "fixtures/inventory-invalid.csv"
        for result in (
            run(PYTHON, "offline_records.py", "inventory", invalid),
            run("bash", "run_inventory.sh", invalid),
        ):
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("duplicate asset_id", result.stderr)

    def test_saved_html(self):
        result = run(PYTHON, "offline_records.py", "html", "fixtures/sample.html")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["title"], "Operations & Backup")

    def test_size_limit(self):
        with tempfile.TemporaryDirectory() as scratch:
            oversized = Path(scratch) / "oversized export"
            oversized.write_bytes(b"x" * (1024 * 1024 + 1))
            result = run(PYTHON, "offline_records.py", "inventory", str(oversized))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("input exceeds", result.stderr)

    def test_consumer_rejects_wrong_contract_and_empty_input(self):
        args = ("node", "backup_summary.mjs")
        for data in ('{"schema_version": 2}\n', "", "not JSON\n"):
            with self.subTest(data=data):
                result = run(*args, input_text=data)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("backup_summary:", result.stderr)

    def test_template_emits_read_only_plan(self):
        args = (PYTHON, "review_template.py")
        result = run(*args, "Backup review", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "schema_version": 1, "label": "Backup review",
            "dry_run": True, "state_changes": False,
        })
        result = run(*args, " ")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
