"""A load tool stuck on a slow drive after a full run is REVIEW, not FAIL; real failures still fail."""
import collections
import contextlib
import datetime
import io
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import stress_soak as soak  # noqa: E402

# Finds the --log-file argument, records it, then writes the given text to the log.
LOG = 'while [ "$1" != --log-file ]; do shift; done\necho "$2" > "%s/log-path"\ncat > "$2" <<\'X\'\n%s\nX\n'
FIO_LOG = 'for a; do case "$a" in --output=*) cat > "${a#--output=}" <<\'X\'\n%s\nX\n;; esac; done\n'
FIO_CLEAN = "soak: (groupid=0, jobs=2): err= 0: pid=1: Tue Dec 29 18:33:07 2026"
FIO_ERRORS = (      # fio 3.43's own wording
    "fio: io_u error on file /x: Input/output error: write offset=0, buflen=4096",
    "soak: (groupid=0, jobs=2): err= 5 (file:io_u.c:2057, func=io_u error, error=Input/output error): pid=1:",
    "soak: (groupid=0, jobs=2): err=28 (file:io_u.c:2057, func=io_u error, error=No space left on device): pid=1:",
)
CUT_OFF = "stress-ng: info:  [1] skipped: 0"          # where the real log stopped on 2026-12-23
STUCK = "exec sleep 20\n"
STUCK_THEN_CLEAN = "trap 'exit 0' TERM\nsleep 20 &\nwait\n"


class StuckExitTests(unittest.TestCase):
    def run_soak(self, stress_log=CUT_OFF, stress_tail="", fio="", cpu_temp=40.0):
        """Run the real combined phase with fake tools; return ({check: status}, verdict, report text)."""
        poller, watcher = mock.Mock(), mock.Mock()
        poller.peak_cpu_temp.return_value = cpu_temp
        poller.has_fresh_temperature.return_value = True
        poller.summary.return_value = {}
        poller.fan_summary.return_value = []
        poller.time_above.return_value = 0
        watcher.throttle_count.return_value = watcher.hw_error_count.return_value = 0
        watcher.sysfs_throttle_delta.return_value = None
        watcher.throttle_events = watcher.hw_errors = []
        real_sleep = soak.time.sleep
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in {"stress-ng": LOG % (tmp, stress_log) + stress_tail, "fio": fio}.items():
                Path(tmp, name).write_text("#!/bin/sh\n" + body)
                Path(tmp, name).chmod(0o755)
            now = datetime.datetime.now()
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ['PATH']}"}), \
                    mock.patch.object(soak, "GPU_LOAD", "none"), mock.patch.object(soak, "EXIT_GRACE_S", 0.5), \
                    mock.patch.object(soak, "FIO_DIR", tmp), mock.patch.object(soak, "REPORT_DIR", tmp), \
                    mock.patch.object(soak.time, "sleep", lambda s: real_sleep(min(s, 0.3))), \
                    contextlib.redirect_stdout(io.StringIO()):
                result = soak.run_combined_stress(1, poller, watcher)
                report = soak.write_report(collections.defaultdict(int, label="test"), "", now, now, "", poller,
                                           watcher, {"ran": True, "passed": True}, result, "", False)
            text = Path(report).read_text()
            self.log_path = Path(tmp, "log-path").read_text().strip()
            self.fio_dir = tmp
        return ({c["name"]: c["status"] for c in soak._last_result["checks"]}, soak._last_result["verdict"], text)

    def test_stuck_after_full_run_is_review(self):
        for tail in (STUCK, STUCK_THEN_CLEAN):
            checks, verdict, text = self.run_soak(stress_tail=tail)
            self.assertEqual((checks["stress-ng Stability"], verdict), ("REVIEW", "REVIEW"))
            self.assertIn("Overall Verdict: ⚠️ REVIEW", text)

    def test_stuck_fio_is_review(self):
        checks, verdict, _ = self.run_soak(fio=STUCK)
        self.assertEqual((checks["fio Storage Workload"], verdict), ("REVIEW", "REVIEW"))
        self.assertEqual(checks["stress-ng Stability"], "PASS")

    def test_logged_errors_fail_even_when_stuck(self):
        for line in ("stress-ng: fail:  [2] vm: detected 1 bit error", "stress-ng: info:  [1] failed: 1: vm (1)"):
            checks, verdict, _ = self.run_soak(stress_log=line, stress_tail=STUCK)
            self.assertEqual((checks["stress-ng Stability"], verdict), ("FAIL", "FAIL"))

    def test_bad_exit_still_fails(self):
        checks, verdict, _ = self.run_soak(stress_tail="exit 2\n")
        self.assertEqual((checks["stress-ng Stability"], verdict), ("FAIL", "FAIL"))

    def test_clean_run_passes(self):
        checks, verdict, text = self.run_soak(stress_log="stress-ng: info:  [1] failed: 0")
        self.assertEqual((checks["stress-ng Stability"], checks["fio Storage Workload"], verdict),
                         ("PASS", "PASS", "PASS"))
        self.assertIn("failed: 0", text)        # the log was still collected

    def run_cutoff_soak(self, fio_log=FIO_CLEAN, **kwargs):
        """Like run_soak, but the CPU is at its limit, so the cutoff stops stress-ng (exit 0) and fio (exit 128)."""
        stop = "trap 'exit %d' TERM\n: > \"$0-ready\"\nsleep 20 &\nwait\n"
        real_popen = soak.subprocess.Popen

        def popen(cmd, *args, **kwargs):
            proc = real_popen(cmd, *args, **kwargs)
            if cmd[0] in ("stress-ng", "fio"):      # let the fake set its trap before the cutoff stops it
                ready, end = Path(soak.FIO_DIR, f"{cmd[0]}-ready"), time.monotonic() + 5
                while not ready.exists() and time.monotonic() < end:
                    threading.Event().wait(0.01)
            return proc

        with mock.patch.object(soak.subprocess, "Popen", popen):
            return self.run_soak(stress_tail=stop % 0, fio=FIO_LOG % fio_log + stop % 128, cpu_temp=100.0, **kwargs)

    def test_clean_exit_after_thermal_cutoff_is_not_a_full_run(self):
        checks, verdict, text = self.run_cutoff_soak()      # as on the bench on 2026-12-29
        self.assertEqual((checks["stress-ng Stability"], checks["CPU Temperature"], verdict),
                         ("INFO", "FAIL", "FAIL"))
        self.assertIn("Stopped early by the thermal cutoff (exit 0); not judged", text)
        self.assertEqual(checks["fio Storage Workload"], "INFO")
        self.assertIn("Stopped early by the thermal cutoff (exit 128); not judged", text)
        self.assertNotIn("Completed full duration", text.split("stress-ng Stability")[1].split("\n")[0])

    def test_error_logged_before_thermal_cutoff_fails(self):
        for line in ("stress-ng: fail:  [2] vm: detected 1 bit error", "stress-ng: info:  [1] failed: 1: vm (1)"):
            checks, _, text = self.run_cutoff_soak(stress_log=line)
            self.assertEqual(checks["stress-ng Stability"], "FAIL")
            self.assertIn("Reported a failure before the thermal cutoff stopped it (exit 0)", text)

    def test_drive_error_logged_before_thermal_cutoff_fails(self):
        for line in FIO_ERRORS:
            checks, _, text = self.run_cutoff_soak(fio_log=line)
            self.assertEqual((checks["fio Storage Workload"], checks["stress-ng Stability"]), ("FAIL", "INFO"))
            self.assertIn("Reported a failure before the thermal cutoff stopped it (exit 128)", text)

    def test_drive_error_fails_even_when_stuck(self):
        checks, verdict, _ = self.run_soak(fio=FIO_LOG % FIO_ERRORS[0] + STUCK)
        self.assertEqual((checks["fio Storage Workload"], verdict), ("FAIL", "FAIL"))

    @unittest.skipUnless(soak._fs_type("/dev/shm") == "tmpfs", "needs a RAM-backed /dev/shm")
    def test_log_is_kept_off_the_tested_drive_and_removed(self):
        self.run_soak()
        self.assertTrue(self.log_path.startswith("/dev/shm/"))
        self.assertFalse(os.path.exists(os.path.dirname(self.log_path)))

    def test_log_falls_back_to_the_test_folder(self):
        with mock.patch.object(soak, "_fs_type", return_value="ext4"):
            self.run_soak()
            self.assertTrue(self.log_path.startswith(self.fio_dir))


if __name__ == "__main__":
    unittest.main()
