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
import bench_common as bc  # noqa: E402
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


class UnpoweredInputTests(unittest.TestCase):
    def reading(self, volts, amps):
        r = bp.parse_frame(frame())
        r["rails"]["hpwr"] = (volts, amps, volts * amps)
        return r

    def test_current_noise_on_an_empty_connector_is_not_a_fault(self):
        t = bp._Totals()
        t.add(self.reading(0.0, 0.08))      # seen on the bench with nothing plugged in
        rail = t.summary()["rails"]["hpwr"]
        self.assertFalse(rail["in_use"])
        self.assertIsNone(rail["in_spec"])

    def test_a_powered_input_that_drops_to_zero_is_still_a_fault(self):
        t = bp._Totals()
        t.add(self.reading(12.1, 8.0))
        t.add(self.reading(0.0, 0.0))
        rail = t.summary()["rails"]["hpwr"]
        self.assertTrue(rail["in_use"])
        self.assertFalse(rail["in_spec"])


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


class PhaseTests(unittest.TestCase):
    def main_after(self, *lines):
        t = bl.PhaseTracker()
        for line in lines:
            t.feed(line)
        return t.main

    def test_real_headers(self):
        for line, name in (("[Idle baseline] 15s", "Idle baseline"),
                           ("[2/6] Vulkan VRAM stability test (memtest_vulkan)...", "Vulkan VRAM stability test (memtest_vulkan)"),
                           ("[3] Pattern test (memtester)", "Pattern test (memtester)"),
                           ("  PHASE 2 — Combined Stress Soak (9m 00s)", "PHASE 2 — Combined Stress Soak"),
                           ("[REPORT] Compiling PNWC NVIDIA diagnostic report...", "Writing the report")):
            self.assertEqual(self.main_after(line), name)

    def test_tool_chatter_is_not_a_phase(self):
        self.assertEqual(self.main_after("[4/6] OpenGL rendering/load test (glmark2)...", "       [texture] texture-filter=linear: FPS: 1",
                                         "    [stress-ng] stress-ng: info", "  [░░░░]   0.0%  stress", "[OK] Done", "[!] Note"),
                         "OpenGL rendering/load test (glmark2)")

    def test_fan_test_keeps_its_outer_phase(self):
        self.assertEqual(self.main_after("PHASE 1 — Automatic fan run (start 27C, fan [42]%)", "[5/6] NVIDIA CUDA compute stress (gpu-burn)..."),
                         "PHASE 1 — Automatic fan run > NVIDIA CUDA compute stress (gpu-burn)")


class ErrorLineTests(unittest.TestCase):
    def test_real_error_lines(self):
        for line in ("    [job 1] FAILURE: 0x00000000ffffffff != 0x00000000fffffffb at physical address 0x1234.",
                     "Error found. Mode NEXT_RE_READ, total errors 0x1 out of 0x2 (0.0%)", "\tGPU 0: FAULTY",
                     "  1.2%  proc'd: 17 (2699 Gflop/s)   errors: 12   temps: 38 C",
                     "FATAL ERROR: Rounding was 0.5, expected less than 0.4", "Report Error: miscompare : DIMM Unknown : 1 : 3s",
                     "stress-ng: fail:  [123] cpu: verification failed"):
            self.assertTrue(bc.ERROR_LINE_RE.search(line), line)

    def test_healthy_lines(self):
        for line in ("  1.2%  proc'd: 17 (2699 Gflop/s)   errors: 0   temps: 38 C", "stress-ng: info:  [7552] failed: 0",
                     "  Any 'FAILURE' line = bad RAM or unstable XMP/EXPO.", "    Watching for FAILURE lines - none is good.",
                     "No FAULTY verdict or nonzero error count parsed", "Stats: Found 0 hardware incidents", "\tGPU 0: OK"):
            self.assertFalse(bc.ERROR_LINE_RE.search(line), line)

    def test_run_stream_shows_errors_a_tester_filters_out(self):
        for echo in (False, ("Loop",)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                bc.run_stream(["printf", "quiet\\nFAILURE: 0x1 != 0x2 at offset 0x3\\n"], timeout=10, echo=echo)
            self.assertIn("FAILURE: 0x1", out.getvalue())
            self.assertNotIn("quiet", out.getvalue())


class SnapshotTests(MeterCase):
    def test_phases_and_error_snapshot_in_a_stage(self):
        m = self.meter()
        code = ("import json,sys,time; p=lambda s: print(s, flush=True); p('[Idle baseline] 1s'); time.sleep(1.3); "
                "p('[All-core load] 1s'); time.sleep(1.3); p('FAILURE: 0x1 != 0x2 at offset 0x3'); p('FAILURE: 0x1 != 0x4 at offset 0x5');"
                "json.dump({'verdict':'FAIL','checks':[]}, open(sys.argv[1],'w'))")
        timer = threading.Timer(1.9, lambda: setattr(m, "frame", frame(eps_v=11.0, eps_a=20.0)))
        timer.start()
        self.addCleanup(timer.cancel)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bp, "find_ports", return_value=[m.port]), \
                mock.patch.object(bp, "kernel_errors", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
            out = os.path.join(tmp, "r.json")
            r = br.run_script_stage("cpu", [sys.executable, "-c", code, out], True, tmp, out)
            with open(os.path.join(tmp, "power_cpu.csv")) as fh:
                self.assertIn("All-core load", {row["phase"] for row in csv.DictReader(fh)})
            r.update({"duration_s": 3, "started": "x"})
            text = Path(br.write_summary(tmp, {"started": "x", "profile": "quick", "stages": {"cpu": r}}, ["cpu"], "FAIL")).read_text()
        phases = {p["name"]: p for p in r["power"]["phases"]}
        self.assertEqual(phases["Idle baseline"]["watts"]["cpu"]["max"], 122.0)
        self.assertEqual(phases["All-core load"]["watts"]["cpu"]["max"], 220.0)
        [err] = r["power"]["errors"]
        self.assertEqual((err["count"], err["phase"], err["source"]), (2, "All-core load", "test"))
        self.assertIn("CPU EPS1 11.00", bp.error_reading(err))
        self.assertIn("### Power by test phase", text)
        self.assertIn("### Power just before errors", text)

    def test_late_kernel_error_uses_readings_from_its_own_time(self):
        rec = bp.PowerRecorder()
        now = time.time()
        for age, v in ((30, 12.2), (20, 11.0), (3, 12.2)):
            reading = bp.parse_frame(frame(eps_v=v))
            rec._run.add(reading)
            rec._ring.append((now - age, f"phase {age}", reading))
        with mock.patch.object(bp, "kernel_errors", return_value=[(now - 19, "NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus")]):
            rec._poll_kernel()
        [ev] = rec._event_summaries()
        self.assertEqual((ev["phase"], ev["samples"], ev["source"]), ("phase 20", 1, "kernel"))
        self.assertIn("11.00", bp.error_reading(ev))
        rec.mark("too old", "test", now - 300)
        self.assertIn("No meter readings", bp.error_reading(rec._event_summaries()[0]))

    def test_input_that_lost_its_current_is_still_judged(self):
        rec = bp.PowerRecorder()
        rec._run.add(bp.parse_frame(frame()))
        rec._ring.append((time.time(), "", bp.parse_frame(frame(eps_v=0.0, eps_a=0.0))))
        rec.mark("x", "test")
        self.assertIn("CPU EPS1", bp.error_reading(rec._event_summaries()[0]))

    def test_kernel_messages_are_filtered_and_timed(self):
        journal = ("100.5 host kernel: mce: [Hardware Error]: Machine check events logged\n"
                   "101.0 host kernel: mce: CPU0: Core temperature above threshold, cpu clock throttled\n"
                   "102.0 host kernel: wlo1: associated\n-- No entries --\n103.25 host kernel: NVRM: Xid (PCI:1): 79\n")
        with mock.patch.object(bc, "run_capture", return_value=(0, journal)):
            self.assertEqual(bp.kernel_errors(100.5), [(103.25, "NVRM: Xid (PCI:1): 79")])
            self.assertEqual(len(bp.kernel_errors(99)), 2)

    def test_old_sessions_without_details_still_render(self):
        self.assertEqual(bp.detail_tables({"cpu": {"verdict": "PASS", "power": summary()}, "ram": {"verdict": "PASS"}}), [])

    def test_half_written_log_lines_wait_for_the_rest(self):
        rec = mock.Mock()
        with tempfile.NamedTemporaryFile("w") as log:
            p = {"log_path": log.name, "prog": bl.Progress("x", 10)}
            for part in ("[3] Pattern te", "st (memtester)\nFAILURE: 0x1 "):
                log.write(part)
                log.flush()
                menu._feed_from_log(p, rec, "RAM")
            self.assertEqual(p["prog"].phases.main, "Pattern test (memtester)")
            self.assertEqual(rec.feed_line.call_count, 1)
            log.write("!= 0x2 at offset 0x3\n")
            log.flush()
            menu._feed_from_log(p, rec, "RAM")
        rec.feed_line.assert_called_with("FAILURE: 0x1 != 0x2 at offset 0x3", "RAM")


if __name__ == "__main__":
    unittest.main()
