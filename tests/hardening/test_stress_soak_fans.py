"""Fan speed is logged beside temperature, never mistaken for one, and never changes the verdict."""
import collections
import contextlib
import csv
import datetime
import io
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import stress_soak as soak  # noqa: E402

PKG = "coretemp-isa-0000/Package id 0"


def fake_hwmon(root, files):
    for name, text in files.items():
        path = Path(root, name)
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)


class ReadFansTests(unittest.TestCase):
    def read(self, files):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(soak, "HWMON_DIR", tmp):
            fake_hwmon(tmp, files)
            return soak.read_fans()

    def test_speed_and_drive(self):
        fans = self.read({"hwmon3/name": "nct6687\n", "hwmon3/fan1_input": "2010\n", "hwmon3/pwm1": "255\n",
                          "hwmon3/fan10_input": "0\n", "hwmon3/pwm10": "bad\n"})
        self.assertEqual(fans, {"nct6687/fan1": (2010, 100), "nct6687/fan10": (0, None)})

    def test_unreadable_missing_and_duplicate_chips(self):
        self.assertEqual(self.read({}), {})
        fans = self.read({"hwmon1/name": "x", "hwmon1/fan1_input": "", "hwmon1/fan2_input": "5",
                          "hwmon2/name": "x", "hwmon2/fan2_input": "6"})
        self.assertEqual(fans, {"x/fan2": (5, None), "x-hwmon2/fan2": (6, None)})


class PollerAndReportTests(unittest.TestCase):
    def poll(self, samples, tmp):
        """Run the real polling thread over (temp, fans) samples; return (poller, csv rows)."""
        path, feed = Path(tmp, "t.csv"), iter(samples)
        poller, current = soak.SensorPoller(str(path)), {}

        def sample():
            try:
                current["temp"], current["fans"] = next(feed)
            except StopIteration:
                poller.running = False
                return {}
            return {PKG: current["temp"]}
        real_sleep = time.sleep
        with mock.patch.object(poller, "_sample", sample), \
                mock.patch.object(soak, "read_fans", lambda: current["fans"]), \
                mock.patch.object(soak.time, "sleep", lambda s: real_sleep(0)):
            poller.start()
            poller._thread.join(10)
        with path.open() as fh:
            return poller, list(csv.DictReader(fh))

    def report(self, poller, tmp):
        watcher = mock.Mock()
        watcher.throttle_count.return_value = watcher.hw_error_count.return_value = 0
        watcher.sysfs_throttle_delta.return_value = None
        watcher.throttle_events = watcher.hw_errors = []
        now = datetime.datetime.now()
        with mock.patch.object(soak, "REPORT_DIR", tmp), contextlib.redirect_stdout(io.StringIO()):
            path = soak.write_report(collections.defaultdict(int, label="test"), "", now, now, "", poller, watcher,
                                     {"ran": True, "passed": True}, {}, "", False)
        checks = {c["name"]: c for c in soak._last_result["checks"]}
        return checks, Path(path).read_text()

    def test_logged_and_reported_at_cpu_peak(self):
        with tempfile.TemporaryDirectory() as tmp:
            poller, rows = self.poll([(30.0, {"n/fan1": (800, 27), "n/fan2": (0, 60)}),
                                      (95.0, {"n/fan1": (1500, 70), "n/fan2": (0, 60)}),
                                      (91.0, {"n/fan1": (1700, 80), "n/fan2": (0, 60)}),
                                      (60.0, {"n/fan1": (1900, 90), "n/fan2": (0, 60)})], tmp)
            checks, text = self.report(poller, tmp)
        self.assertEqual([r["n/fan1 RPM"] for r in rows], ["800", "1500", "1700", "1900"])
        self.assertEqual(rows[1]["n/fan1 drive %"], "70")
        self.assertEqual(poller.peak_cpu_temp(), 95.0)
        self.assertEqual(list(poller.summary()), [PKG])
        self.assertEqual(checks["Fan Speed"]["status"], "INFO")
        self.assertIn("1600 RPM (75% drive) near the CPU's 95°C peak, range 800-1900 RPM", checks["Fan Speed"]["detail"])
        self.assertIn("| n/fan1 | 800 | 1475 | 1900 | 1600 | 75% |", text)
        self.assertNotIn("n/fan2", text)

    def test_board_without_fan_readings(self):
        with tempfile.TemporaryDirectory() as tmp:
            poller, rows = self.poll([(40.0, {})], tmp)
            checks, text = self.report(poller, tmp)
        self.assertEqual(list(rows[0]), ["timestamp", PKG])
        self.assertEqual(checks["Fan Speed"]["status"], "INFO")
        self.assertIn("No fan speed reported", checks["Fan Speed"]["detail"])
        self.assertIn("no fan speed reported", text)


if __name__ == "__main__":
    unittest.main()
