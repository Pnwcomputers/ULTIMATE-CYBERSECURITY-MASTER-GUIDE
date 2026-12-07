"""Offline black-box checks for the PowerShell JSONL consumer."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
POWERSHELL = os.environ.get("PNWC_POWERSHELL") or shutil.which("pwsh") or shutil.which("powershell")


@unittest.skipUnless(POWERSHELL, "PowerShell executable not available")
class PowerShellSummaryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = subprocess.run(
            [sys.executable, "offline_records.py", "inventory", "fixtures/inventory.csv"],
            cwd=HERE, capture_output=True, check=True, timeout=20,
        )
        cls.produced = result.stdout
        cls.rows = [json.loads(line) for line in result.stdout.splitlines()]

    def run_cli(self, data=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private [fixture].jsonl"
            if data is not None:
                path.write_bytes(data)
            return self.invoke("-InputPath", str(path))

    @staticmethod
    def invoke(*options):
        return subprocess.run(
            [POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive",
             "-File", str(HERE / "Get-BackupSummary.ps1"), *options],
            cwd=HERE, capture_output=True, check=False, timeout=30,
        )

    def assert_failure(self, data, message):
        result = self.run_cli(data)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(message, result.stderr)
        self.assertNotIn(b"private [fixture]", result.stderr)

    def test_accepts_producer_output_and_utf8_bom_crlf(self):
        variants = (self.produced, b"\xef\xbb\xbf" + b"\r\n".join(self.produced.splitlines()) + b"\r\n")
        for payload in variants:
            with self.subTest(bom=payload.startswith(b"\xef")):
                result = self.run_cli(payload)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(json.loads(result.stdout), {
                    "schema_version": 1, "source_sha256": self.rows[0]["source_sha256"],
                    "total": 3, "current": 1, "stale": 1, "unknown": 1, "needs_review": 2,
                })

    def test_duplicate_mixed_hash_or_wrong_status_never_publishes_partial_result(self):
        for update, expected in [
            ({"asset_id": self.rows[0]["asset_id"]}, b"duplicate asset IDs"),
            ({"source_sha256": "f" * 64}, b"Mixed source hashes"),
            ({"backup_status": "UNKNOWN"}, b"Invalid inventory contract"),
            ({"schema_version": True}, b"Invalid inventory contract"),
        ]:
            with self.subTest(update=update):
                revised = {**self.rows[1], **update}
                payload = "\n".join(map(json.dumps, (self.rows[0], revised))).encode()
                self.assert_failure(payload, expected)

    def test_parse_error_does_not_echo_supplied_content(self):
        result = self.run_cli(self.produced + b'{"private-marker": }\n')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Invalid JSON", result.stderr)
        self.assertNotIn(b"private-marker", result.stderr)

    def test_empty_missing_oversize_and_invalid_encoding_fail_cleanly(self):
        cases = [
            (b"", b"no records"), (None, b"Cannot open"),
            (b"x" * (8 * 1024 * 1024 + 1), b"8 MiB"), (b"\xff", b"valid UTF-8"),
        ]
        for i, (data, expected) in enumerate(cases):
            with self.subTest(case=i):
                self.assert_failure(data, expected)

    def test_missing_argument_exits_without_prompting(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
