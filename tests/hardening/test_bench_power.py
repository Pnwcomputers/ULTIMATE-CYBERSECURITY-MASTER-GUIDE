"""Tests for the bench console's PMD2 power meter support, using a simulated meter on a pseudo-terminal."""
import contextlib
import csv
import io
import os
import select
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
import bench_menu as menu  # noqa: E402
import bench_monitor as monitor  # noqa: E402
import bench_power as bp  # noqa: E402
import bench_run as br  # noqa: E402


def frame(eps_v=12.2, eps_a=10.0, atx5v=5.05):
    rails = [(12.25, 1.0), (atx5v, 2.0), (5.07, 0.1), (3.3, 1.0), (0, 0),
             (eps_v, eps_a), (12.2, 0), (12.2, 0), (12.2, 0), (12.2, 5.0)]
    raw = [3274, 0]
    for v, a in rails:
        raw += [round(v * 1000), round(a * 1000), round(v * a * 1000)]
    return bp.FRAME.pack(*raw, 0, 0, 0, 0, *[0] * len(bp.RAILS))


class FakeMeter:
    """Answers PMD2 commands on a pseudo-terminal."""

    def __init__(self, product=bp.PRODUCT_PMD2, greeting=b"", drop_every=0):
        self.master, self.slave = os.openpty()
        self.port = os.ttyname(self.slave)
        self.product, self.drop_every, self.reads, self.commands = product, drop_every, 0, set()
        self.frame = frame()
        if greeting:
            os.write(self.master, greeting)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            if not select.select([self.master], [], [], 0.05)[0]:
                continue
            for cmd in os.read(self.master, 64):
                self.commands.add(cmd)
                if cmd == 1:
                    os.write(self.master, bytes([bp.VENDOR_ELMOR, self.product, 0]))
                elif cmd == 4:
                    self.reads += 1
                    cut = self.drop_every and self.reads % self.drop_every == 0
                    os.write(self.master, self.frame[:40] if cut else self.frame)

    def close(self):
        self.stop.set()
        self.thread.join()
        os.close(self.master)
        os.close(self.slave)


class MeterCase(unittest.TestCase):
    def meter(self, **kw):
        m = FakeMeter(**kw)
        self.addCleanup(m.close)
        return m


class FrameTests(unittest.TestCase):
    def test_frame_size_matches_vendor_struct(self):
        self.assertEqual(bp.FRAME.size, 122)

    def test_values_and_groups(self):
        r = bp.parse_frame(frame())
        self.assertEqual(r["rails"]["eps1"], (12.2, 10.0, 122.0))
        self.assertAlmostEqual(r["watts"]["cpu"], 122.0)
        self.assertAlmostEqual(r["watts"]["gpu"], 61.0)
        self.assertAlmostEqual(r["watts"]["total"], sum(r["watts"][g] for g in bp.GROUPS))

    def test_short_or_garbled_reply_is_rejected(self):
        for bad in (b"", frame()[:-1], b"\x7f" * bp.FRAME.size):
            with self.assertRaises(bp.MeterError):
                bp.parse_frame(bad)


class PortTests(MeterCase):
    def test_greeting_in_buffer_does_not_break_identification(self):
        m = self.meter(greeting=b"ElmorLabs PMD2\x00")
        meter = bp.open_meter(m.port)
        self.addCleanup(meter.close)
        self.assertAlmostEqual(meter.read()["rails"]["pcie3"][1], 5.0)

    def test_only_read_commands_are_sent(self):
        m = self.meter()
        meter = bp.open_meter(m.port)
        meter.read()
        meter.close()
        self.assertEqual(m.commands, {1, 4})

    def test_other_devices_are_refused(self):
        with self.assertRaisesRegex(bp.MeterError, "PMD2X"):
            bp.open_meter(self.meter(product=bp.PRODUCT_PMD2X).port)
        with self.assertRaisesRegex(bp.MeterError, "did not identify"):
            bp.open_meter(self.meter(product=0x42).port)

    def test_missing_permission_explains_the_fix(self):
        with mock.patch.object(bp.os, "open", side_effect=PermissionError(13, "denied")):
            with self.assertRaisesRegex(bp.MeterError, "uucp"):
                bp.open_meter("/dev/ttyACM9")

    def test_no_meter(self):
        with mock.patch.object(bp, "find_ports", return_value=[]):
            self.assertFalse(bp.PowerRecorder().start())
            self.assertIsNone(bp.start_recorder("/nonexistent", "cpu"))


class RecorderTests(MeterCase):
    def test_two_readers_never_mix_replies(self):
        m = self.meter()
        recs = [bp.PowerRecorder(port=m.port), bp.PowerRecorder(port=m.port)]
        self.assertTrue(all(r.start() for r in recs))
        time.sleep(1.0)
        for s in [r.stop() for r in recs]:
            self.assertGreater(s["samples"], 10)
            self.assertEqual(s["dropped"], 0)
            self.assertEqual(s["rails"]["eps1"]["v_min"], 12.2)

    def test_summary_csv_and_live_reading(self):
        m = self.meter(drop_every=10)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "power_cpu.csv")
            rec = bp.PowerRecorder(csv_path=path, port=m.port)
            self.assertTrue(rec.start())
            time.sleep(1.3)
            live = rec.latest()
            m.frame = frame(eps_v=11.0, eps_a=20.0)
            time.sleep(0.6)
            s = rec.stop()
            with open(path) as fh:
                rows = list(csv.DictReader(fh))
        self.assertAlmostEqual(live["watts"]["cpu"]["avg"], 122.0)
        self.assertGreater(s["dropped"], 0)
        self.assertEqual(s["watts"]["cpu"]["max"], 220.0)
        self.assertEqual(s["rails"]["eps1"]["v_min"], 11.0)
        self.assertFalse(s["rails"]["eps1"]["in_spec"])
        self.assertTrue(s["rails"]["atx5v"]["in_spec"])
        self.assertFalse(s["rails"]["eps2"]["in_use"])
        self.assertIsNone(s["rails"]["eps2"]["in_spec"])
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual(float(rows[0]["cpu_w_avg"]), 122.0)

    def test_unplugged_meter_is_noted_and_the_run_still_reports(self):
        m = self.meter()
        rec = bp.PowerRecorder(port=m.port)
        self.assertTrue(rec.start())
        time.sleep(0.3)
        with mock.patch.object(bp.PMD2, "read", side_effect=OSError(5, "Input/output error")):
            time.sleep(0.3)
        s = rec.stop()
        self.assertGreater(s["samples"], 0)
        self.assertIn("lost the power meter", s["note"])


def summary(**kw):
    t = bp._Totals()
    t.add(bp.parse_frame(frame(**kw)))
    return {"meter": "ElmorLabs PMD2", **t.summary(), "seconds": 60, "dropped": 0, "coverage_pct": 100,
            "csv": "power_cpu.csv", "note": ""}


class ConsoleTests(MeterCase):
    def stage(self, power, started="2026-01-01 10:00:00"):
        return {"verdict": "PASS", "checks": [], "artifacts": {}, "duration_s": 60, "started": started, "power": power}

    def test_run_script_stage_attaches_power_without_changing_the_verdict(self):
        m = self.meter()
        code = "import json,sys,time; time.sleep(.5); json.dump({'verdict':'PASS','checks':[]}, open(sys.argv[1],'w'))"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bp, "find_ports", return_value=[m.port]), \
                contextlib.redirect_stdout(io.StringIO()):
            out = os.path.join(tmp, "r.json")
            r = br.run_script_stage("cpu", [sys.executable, "-c", code, out], True, tmp, out)
            self.assertTrue(os.path.exists(os.path.join(tmp, "power_cpu.csv")))
        self.assertEqual(r["verdict"], "PASS")
        self.assertGreater(r["power"]["samples"], 0)

    def test_run_script_stage_without_a_meter(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bp, "find_ports", return_value=[]), \
                contextlib.redirect_stdout(io.StringIO()):
            r = br.run_script_stage("cpu", [sys.executable, "-c", ""], True, tmp, os.path.join(tmp, "r.json"))
            self.assertEqual([f for f in os.listdir(tmp) if f.startswith("power_")], [])
        self.assertIsNone(r["power"])

    def test_concurrent_run_shares_one_meter(self):
        m = self.meter()

        def cmd(key, json_path, quiet=False):
            code = "import json,sys,time; time.sleep(.5); json.dump({'verdict':'PASS','checks':[]}, open(sys.argv[1],'w'))"
            return [sys.executable, "-c", code, json_path], True
        menu.S.update({"profile": "quick", "monitor_window": False, **menu.DEFAULTS["quick"]})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bp, "find_ports", return_value=[m.port]), \
                mock.patch.object(menu, "STATE", menu.new_state("x")), mock.patch.object(menu, "SESSION", tmp), \
                mock.patch.object(menu, "runnable", side_effect=lambda k: k), \
                mock.patch.object(menu, "ensure_session"), mock.patch.object(menu, "chown_tree"), \
                mock.patch.object(menu, "build_cmd", side_effect=cmd), \
                mock.patch.object(menu.bc, "tool_exists", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            menu.run_concurrent(["cpu", "gpu"])
            stages = menu.STATE["stages"]
            self.assertEqual([f for f in os.listdir(tmp) if f.startswith("power_")], ["power_cpu+gpu.csv"])
        self.assertEqual({k: v["verdict"] for k, v in stages.items()}, {"cpu": "PASS", "gpu": "PASS"})
        self.assertEqual(len(bp.report_rows(stages)), 1)

    def test_tests_run_together_share_one_row(self):
        p = {**summary(), "csv": "power_cpu+gpu.csv"}
        rows = bp.report_rows({"cpu": self.stage(p), "gpu": self.stage(p), "ram": self.stage(None)})
        self.assertEqual([r[0] for r in rows], ["cpu + gpu"])
        self.assertEqual(len(rows[0]), len(bp.REPORT_HEAD))

    def test_summary_md_has_power_only_when_measured(self):
        state = {"started": "x", "profile": "quick", "stages": {"cpu": self.stage(summary(atx5v=4.5))}}
        with tempfile.TemporaryDirectory() as tmp:
            text = Path(br.write_summary(tmp, state, ["cpu"], "PASS")).read_text()
            self.assertIn("## PSU Power", text)
            self.assertIn("outside the ATX", text)
            state["stages"]["cpu"].pop("power")        # sessions saved by older versions
            self.assertNotIn("PSU Power", Path(br.write_summary(tmp, state, ["cpu"], "PASS")).read_text())

    def test_findings_report_and_monitor_show_power(self):
        menu.S.update({"profile": "quick", **menu.DEFAULTS["quick"]})
        state = {**menu.new_state("x"), "stages": {"cpu": self.stage(summary())}}
        with mock.patch.object(menu, "STATE", state), mock.patch.object(menu, "system_facts", return_value=[]):
            blocks, verdict = menu.build_report_blocks()
        self.assertEqual(verdict, "PASS")
        self.assertIn(("h2", "PSU power"), blocks)
        self.assertIn("PSU power", menu.render_html(blocks, "t"))
        live = {**summary(), "peak": {"total": 250.0}}
        self.assertIn("peak 250 W", bp.live_line(live))
        self.assertIn("CPU EPS1", "\n".join(monitor.power_lines(live)))
        self.assertNotIn("CPU EPS2", "\n".join(monitor.power_lines(live)))
        self.assertEqual(monitor.power_lines(None), [])
        self.assertIsNone(bl.LiveStats().power)


if __name__ == "__main__":
    unittest.main()
