"""The soak and full-suite RAM tests must fail on memtester's real error text ("FAILURE: 0x... != 0x...")."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import full_hw_suite as suite  # noqa: E402
import stress_soak as soak  # noqa: E402

BAD = "FAILURE: 0x00000000ffffffff != 0x00000000fffffffb at physical address 0x0000000012345678."


class MemtesterPhaseTests(unittest.TestCase):
    def run_phase(self, body):
        poller = mock.Mock()
        poller.peak_cpu_temp.return_value = 40.0
        poller.has_fresh_temperature.return_value = True
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "memtester"
            fake.write_text("#!/bin/sh\necho 'Loop 1/1:'\n" + body)
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ['PATH']}"}), contextlib.redirect_stdout(out):
                return soak.run_memtester(1, 1, poller), out.getvalue()

    def test_failure_line_fails_the_phase_and_is_shown(self):
        result, shown = self.run_phase(f"echo '{BAD}'\nexit 2\n")
        self.assertFalse(result["passed"])
        self.assertEqual(result["failed_lines"], [BAD])
        self.assertIn(BAD, shown)

    def test_clean_run_passes(self):
        result, _ = self.run_phase("echo '  Compare XOR         : ok'\necho 'Done.'\n")
        self.assertTrue(result["passed"])

    def test_full_suite_reports_a_failure_line(self):
        for lines, errors in (([BAD], 1), (["  Compare XOR         : ok"], 0)):
            ram = suite.RAMTest()
            with mock.patch.object(ram, "run_cmd", return_value=""), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(ram, "run_streaming", return_value=(lines, 0)):
                ram.run()
            self.assertEqual(len(ram.data["errors"]), errors)


if __name__ == "__main__":
    unittest.main()
