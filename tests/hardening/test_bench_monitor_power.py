"""The monitor window must show the CPU power that the (root) test run publishes, and never a stale figure."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import bench_live as bl  # noqa: E402
import bench_monitor as monitor  # noqa: E402
import bench_run as br  # noqa: E402

TEST = {"label": "Demo test", "est_s": 60, "started": 0, "phase": ""}


class MonitorPowerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.rapl = Path(tmp.name, "energy_uj")

    def cpu_line(self, stats=None):
        """The monitor's CPU and Peaks lines, as a user who cannot read the power sensor."""
        with mock.patch.object(bl, "RAPL", str(Path(self.dir, "unreadable"))):
            stats = stats or bl.LiveStats()
            text = re.sub(r"\033\[\d+m", "", monitor.render(stats, self.dir, time.time()))
        lines = text.splitlines()
        return next(ln for ln in lines if ln.startswith("CPU ")), next(ln for ln in lines if ln.startswith("Peaks"))

    def publish(self, watts, age=0.0):
        Path(self.dir, "live.json").write_text(
            json.dumps({"updated": time.time() - age, "tests": [TEST], "cpu_watts": watts}))

    def test_published_power_is_shown_and_peaks(self):
        with mock.patch.object(bl, "RAPL", str(Path(self.dir, "unreadable"))):
            stats = bl.LiveStats()
        self.publish(217.4)
        self.assertIn("  217 W", self.cpu_line(stats)[0])
        self.publish(90.0)
        cpu, peaks = self.cpu_line(stats)
        self.assertIn("  90 W", cpu)
        self.assertIn("217 W", peaks)

    def test_stale_or_missing_power_is_not_shown(self):
        self.publish(217.4, age=monitor.POWER_FRESH_S + 5)
        self.assertIn("power: no reading", self.cpu_line()[0])
        self.publish(None)
        self.assertIn("power: no reading", self.cpu_line()[0])
        # live.json from a console started before this version
        Path(self.dir, "live.json").write_text(json.dumps({"updated": time.time(), "tests": [TEST]}))
        self.assertIn("power: no reading", self.cpu_line()[0])

    def test_no_test_running(self):
        self.assertIn("power: shown during tests", self.cpu_line()[0])

    def test_counter_wrap(self):
        top = Path(self.dir, "max")
        top.write_text("1000000000")
        self.rapl.write_text("999000000")
        with mock.patch.object(bl, "RAPL", str(self.rapl)), mock.patch.object(bl, "RAPL_MAX", str(top)), \
                mock.patch.object(bl.time, "monotonic", side_effect=[10.0, 12.0]):
            power = bl.CpuPower()
            self.rapl.write_text("399000000")
            self.assertAlmostEqual(power.read(), 200.0)

    def test_running_stage_publishes_power(self):
        """Real run_script_stage with a stand-in sensor adding about 150 J/s."""
        stop, seen, t0 = threading.Event(), [], time.monotonic()
        self.rapl.write_text("0")

        def sensor():
            while not stop.wait(0.02):
                tmp = Path(self.dir, "energy.tmp")
                tmp.write_text(str(int((time.monotonic() - t0) * 150e6)))
                os.replace(tmp, self.rapl)

        def watch():
            while not stop.wait(0.05):
                watts = monitor.read_live(self.dir)[1]
                if watts is not None:
                    seen.append(watts)

        threads = [threading.Thread(target=f) for f in (sensor, watch)]
        with mock.patch.object(bl, "RAPL", str(self.rapl)), mock.patch.object(br, "PUBLISH_EVERY_S", 0.3), \
                mock.patch.object(br.bp, "start_recorder", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()):
            for t in threads:
                t.start()
            try:
                br.run_script_stage("cpu", [sys.executable, "-c", "import time; time.sleep(2)"], False, self.dir,
                                    os.path.join(self.dir, "result_cpu.json"))
            finally:
                stop.set()
                for t in threads:
                    t.join()
        self.assertTrue(seen)
        self.assertAlmostEqual(sorted(seen)[len(seen) // 2], 150, delta=40)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "live.json")))


if __name__ == "__main__":
    unittest.main()
