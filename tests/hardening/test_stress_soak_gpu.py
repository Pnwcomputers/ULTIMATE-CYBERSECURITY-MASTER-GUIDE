"""The soak test must not pass a GPU that did no work, or that was stopped early by the CPU thermal cutoff."""
import collections
import contextlib
import datetime
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import stress_soak as soak  # noqa: E402

HEADER = "GPU 0: NVIDIA GeForce GTX 1660 SUPER (UUID: GPU-test)"
WORK = "10.0%  proc'd: 17 (2548 Gflop/s)   errors: 0   temps: 52 C"
FAULT = "10.0%  proc'd: 17 (2548 Gflop/s)   errors: 9   temps: 52 C"


class SoakGpuTests(unittest.TestCase):
    def gpu_check(self, *output, overheat):
        """Run the real combined phase with fake tools; return (GPU check, overall verdict)."""
        poller, watcher = mock.Mock(), mock.Mock()
        temps = [40.0]
        poller.peak_cpu_temp.side_effect = lambda: temps[0]
        poller.has_fresh_temperature.return_value = True
        poller.summary.return_value = {}
        poller.time_above.return_value = 0
        watcher.throttle_count.return_value = watcher.hw_error_count.return_value = 0
        watcher.sysfs_throttle_delta.return_value = None
        watcher.throttle_events = watcher.hw_errors = []
        real_sleep = soak.time.sleep

        def sleep(_seconds):
            real_sleep(0.6)
            if overheat:
                temps[0] = 100.0

        with tempfile.TemporaryDirectory() as tmp:
            tail = "exec sleep 20\n" if overheat else ""
            scripts = {"stress-ng": tail, "fio": tail,
                       "gpu-burn": "cat <<'X'\n" + "\n".join(output) + "\nX\n" + tail}
            for name, body in scripts.items():
                Path(tmp, name).write_text("#!/bin/sh\n" + body)
                Path(tmp, name).chmod(0o755)
            now = datetime.datetime.now()
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ['PATH']}"}), \
                    mock.patch.object(soak, "_gpu_burn_dir", return_value=tmp), \
                    mock.patch.object(soak, "FIO_DIR", tmp), mock.patch.object(soak, "REPORT_DIR", tmp), \
                    mock.patch.object(soak.time, "sleep", sleep), \
                    contextlib.redirect_stdout(io.StringIO()):
                result = soak.run_combined_stress(20 if overheat else 1, poller, watcher)
                soak.write_report(collections.defaultdict(int, label="test"), "", now, now, "", poller, watcher,
                                  {"ran": True, "passed": True}, result, "", False)
        checks = [c for c in soak._last_result["checks"] if c["name"].startswith("GPU")]
        self.assertEqual(len(checks), 1)
        return checks[0], soak._last_result["verdict"]

    def test_no_work_is_not_a_pass(self):
        for overheat in (True, False):
            check, _ = self.gpu_check(HEADER, overheat=overheat)
            self.assertEqual(check["status"], "INFO")
            self.assertIn("finished no work", check["detail"])

    def test_clean_work_cut_short_is_not_judged(self):
        check, _ = self.gpu_check(HEADER, WORK, overheat=True)
        self.assertEqual(check["status"], "INFO")
        self.assertIn("thermal cutoff", check["detail"])

    def test_compute_error_fails_even_when_cut_short(self):
        check, verdict = self.gpu_check(HEADER, FAULT, overheat=True)
        self.assertEqual((check["status"], verdict), ("FAIL", "FAIL"))

    def test_clean_full_run_passes(self):
        check, verdict = self.gpu_check(HEADER, WORK, "GPU 0: OK", overheat=False)
        self.assertEqual((check["status"], verdict), ("PASS", "PASS"))


if __name__ == "__main__":
    unittest.main()
