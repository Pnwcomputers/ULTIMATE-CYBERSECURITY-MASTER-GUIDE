"""Tests for the bench console's CPU and RAM deep tests (no root, load or special hardware needed)."""
import contextlib
import io
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import bench_live as bl  # noqa: E402
import bench_menu as menu  # noqa: E402
import cpu_deep_tester as cpu  # noqa: E402
import deep_common as dc  # noqa: E402
import ram_deep_tester as ram  # noqa: E402
import ram_fault_finder as rff  # noqa: E402


def ddr4_spd(part=b"TEST-3200C16", serial=b"\x01\x02\x03\x04"):
    d = bytearray(512)
    d[2], d[4], d[12], d[13] = 0x0C, 0x05, 0x01, 0x03          # DDR4, 8 Gbit, x8 one rank, 64-bit
    d[18], d[125] = 0x08, 0xC2                                 # 0.938 ns: 2133 MT/s
    d[24] = d[25] = d[26] = 0x6E                               # 13.75 ns
    d[27], d[28] = 0x11, 0x08                                  # tRAS 33 ns
    d[320:322], d[323:325], d[325:329] = b"\x80\xce", b"\x24\x31", serial
    d[329:349], d[350:352] = part.ljust(20), b"\x80\xce"
    d[384:387] = b"\x0c\x4a\x01"
    p = 393
    d[p], d[p + 3], d[p + 8], d[p + 9], d[p + 10], d[p + 12] = 0xA3, 0x05, 0x50, 0x5A, 0x5A, 0xB4
    for lo, hi in ((0, 126), (128, 254)):
        crc = ram.crc16(bytes(d[lo:hi]))
        d[hi], d[hi + 1] = crc & 0xFF, crc >> 8
    return d


def ddr5_spd():
    d = bytearray(1024)
    d[2], d[4], d[6], d[234], d[235] = 0x12, 0x04, 0x20, 0x00, 0x22   # DDR5, 16 Gbit, x8, one rank, 2 x 32-bit
    for i, v in ((20, 416), (30, 16000), (32, 16000), (34, 16000), (36, 32000)):
        d[i], d[i + 1] = v & 0xFF, v >> 8
    d[521:551] = b"DDR5-TEST".ljust(30)
    d[640:642], d[832:836] = b"\x0c\x4a", b"EXPO"
    crc = ram.crc16(bytes(d[0:510]))
    d[510], d[511] = crc & 0xFF, crc >> 8
    return d


def dimm(slot="A2", speed=3200, part="TEST-3200C16"):
    return {"slot": slot, "configured_speed": speed, "part_number": part, "type": "DDR4"}


class Spd(unittest.TestCase):
    def test_ddr4_and_xmp(self):
        s = ram.decode_spd(bytes(ddr4_spd()))
        self.assertEqual((s["type"], s["size_gb"], s["ranks"], s["jedec_mts"]), ("DDR4", 8, 1, 2133))
        self.assertEqual((s["maker"], s["chips"], s["part"], s["made"]), ("Samsung", "Samsung", "TEST-3200C16", "2024 week 31"))
        self.assertTrue(s["crc_ok"])
        self.assertEqual(s["profiles"], [{"name": "XMP 1", "mts": 3200, "volts": 1.35, "timings": "16-18-18-36"}])

    def test_ddr5(self):
        s = ram.decode_spd(bytes(ddr5_spd()))
        self.assertEqual((s["type"], s["size_gb"], s["jedec_mts"], s["part"]), ("DDR5", 16, 4800, "DDR5-TEST"))
        self.assertEqual([p["name"] for p in s["profiles"]], ["XMP 3.0", "EXPO"])
        self.assertTrue(s["crc_ok"])

    def test_corrupt_unknown_and_short_data(self):
        d = ddr4_spd()
        d[24] ^= 1
        self.assertFalse(ram.decode_spd(bytes(d))["crc_ok"])
        self.assertIsNone(ram.decode_spd(b"\x00" * 512))
        self.assertIsNone(ram.decode_spd(b""))

    def test_judging(self):
        a, b = ({"address": n, **ram.decode_spd(bytes(ddr4_spd(serial=s)))} for n, s in (("50", b"\x01" * 4), ("52", b"\x02" * 4)))
        self.assertNotIn("REVIEW", [c["status"] for c in ram.judge_spd([a, b], [dimm()])])
        names = {c["name"]: c["status"] for c in ram.judge_spd([a, {**b, "chips": "Micron", "serial": a["serial"]}], [dimm(part="OTHER")])}
        for name in ("Matched Sticks", "Serial Numbers", "SPD vs BIOS"):
            self.assertEqual(names[name], "REVIEW", name)
        blank = [{**a, "serial": "00000000"}, {**b, "serial": "00000000"}]
        self.assertNotIn("Serial Numbers", [c["name"] for c in ram.judge_spd(blank, [])])


class Memory(unittest.TestCase):
    def test_bandwidth_judgement(self):
        two = [dimm("A2"), dimm("B2")]
        self.assertEqual(ram.judge_bandwidth(45.0, two)[0], "PASS")
        self.assertEqual(ram.judge_bandwidth(24.0, two)[0], "REVIEW")
        self.assertIn("share a channel", ram.judge_bandwidth(24.0, two)[1])
        self.assertEqual(ram.judge_bandwidth(22.0, two[:1])[0], "PASS")
        self.assertEqual(ram.judge_bandwidth(45.0, [])[0], "INFO")

    def test_stream_and_sat_parsing(self):
        self.assertAlmostEqual(ram.stream_gbs(["x stream: memory rate: 2000.0 MB read/sec, 1000.0 MB write/sec, 9 Mflop"] * 2), 6.0)
        done = "Stats: Completed: 373130.00M in 10.00s 37306.79MB/s, with {} hardware incidents, {} errors"
        self.assertEqual(ram.parse_sat([done.format(0, 0), "Status: PASS - please verify"])[0::2], ("PASS", "37306.79MB/s"))
        self.assertEqual(ram.parse_sat([done.format(1, 1), "Status: FAIL - test discovered HW problems"])[0], "FAIL")
        self.assertEqual(ram.parse_sat([done.format(0, 3)])[0], "FAIL")
        self.assertEqual(ram.parse_sat(["killed"])[0], "none")

    def retention(self, damage=None):
        real, reads = ram.fill_chunk, []

        def fill(kind, index, base):
            # The second call for a chunk is the expected value at check time: change it to stand in for a flipped bit.
            out = real(kind, index, base)
            reads.append(kind)
            if damage and kind == damage and reads.count(kind) == 4:
                out = out[:777] + bytes([out[777] ^ 0x10]) + out[778:]
            return out
        buf = io.StringIO()
        with mock.patch.object(ram, "fill_chunk", fill), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            ram.retention_worker(2, 0, 1)
        return json.loads(buf.getvalue())

    def test_retention_worker(self):
        self.assertEqual(self.retention()["errors"], [])
        for kind in ("zeros", "random"):
            errors = self.retention(kind)["errors"]
            self.assertEqual([(e["fill"], e["offset"]) for e in errors], [(kind, ram.MIB + 777)])
            self.assertEqual(errors[0]["expected"] ^ errors[0]["read"], 0x10)

    def test_random_fill_differs_between_chunks(self):
        base = random.Random(1).randbytes(ram.MIB + 4096)
        self.assertNotEqual(ram.fill_chunk("random", 0, base), ram.fill_chunk("random", 1, base))
        self.assertEqual(len(ram.fill_chunk("random", 99, base)), ram.MIB)

    def test_hot_judgement(self):
        ok, bad = {"fail_lines": [], "ok": True}, {"fail_lines": ["x"], "ok": False}
        self.assertEqual(ram.judge_hot(ok, ok)[0], "PASS")
        self.assertIn("heat-related", ram.judge_hot(ok, bad)[1])
        self.assertIn("already present cold", ram.judge_hot(bad, bad)[1])
        self.assertEqual(ram.judge_hot(ok, None)[0], "REVIEW")


class Cpu(unittest.TestCase):
    def test_verify_comparison(self):
        def r(h, changed=()):
            return {"loops": 1, "digests": {"sha256": h}, "changed": list(changed)}
        self.assertEqual(cpu.compare_verify({0: r("a"), 1: r("a")}), ([], []))
        self.assertEqual(cpu.compare_verify({0: r("a"), 1: r("a"), 2: r("b")})[0], ["CPU 2: sha256 gave a different answer"])
        self.assertEqual(cpu.compare_verify({0: r("a", ["sha256"]), 1: r("a")})[0], ["CPU 0: sha256 changed between loops"])
        self.assertEqual(cpu.compare_verify({0: r("a"), 1: None})[1], ["CPU 1"])

    def test_workloads_repeat(self):
        a, b = cpu.verify_workloads(False), cpu.verify_workloads(False)
        for name in a:
            self.assertEqual(a[name](), b[name](), name)

    def test_limiting_factor(self):
        self.assertEqual(cpu.limiting_factor(4000, 5200, 230, 241, 5, 100, 100), "heat")
        self.assertEqual(cpu.limiting_factor(4000, 5200, 240, 241, 0, 80, 100), "power limit")
        self.assertEqual(cpu.limiting_factor(5000, 5200, 150, 241, 0, 80, 100), "nothing")
        self.assertEqual(cpu.limiting_factor(4000, 5200, None, 241, 0, 80, 100), "unknown")

    def test_mprime_error_lines(self):
        for bad in ("FATAL ERROR: Rounding was 0.5, expected less than 0.4", "Hardware failure detected running 36K FFT size, consult stress.txt file.",
                    "Torture Test completed 4 tests in 1 minutes - 2 errors, 0 warnings."):
            self.assertTrue(dc.MPRIME_BAD.search(bad), bad)
        for good in ("Self-test 36K passed!", "Torture Test completed 14 tests in 1 minutes - 0 errors, 0 warnings."):
            self.assertFalse(dc.MPRIME_BAD.search(good), good)

    def judged(self, **kw):
        ctx = mock.Mock(spec=dc.Context, checks=[], failures=[])
        ctx.check = lambda *a: dc.Context.check(ctx, *a)
        stage = {"fail_lines": [], "interrupted": False, "thermal_abort": False, "rc": 0, "timed_out": False, "ok": True, **kw}
        dc.Context.judge(ctx, "x", stage, "good")
        return ctx.checks[0]["status"]

    def test_stage_verdicts(self):
        self.assertEqual(self.judged(), "PASS")
        self.assertEqual(self.judged(fail_lines=["fail: wrong"], ok=False, interrupted=True), "FAIL")
        self.assertEqual(self.judged(rc=-11, ok=False), "FAIL")
        self.assertEqual(self.judged(rc=-15, ok=False, interrupted=True), "REVIEW")
        self.assertEqual(self.judged(rc=3, ok=False), "INFO")


class Mprime(unittest.TestCase):
    def run_stage(self, lines, results, timed_out=True):
        ctx = dc.Context("quick", os.devnull)

        def fake(cmd, timeout, cwd, **_kw):
            self.assertEqual(cmd[0], "taskset")
            Path(cwd, "results.txt").write_text("\n".join(results))
            self.conf = Path(cwd, "prime.txt").read_text()
            return lines, 0, timed_out
        with mock.patch.object(dc.bc, "run_stream", fake), contextlib.redirect_stdout(io.StringIO()):
            ctx.judge_mprime("m", ctx.mprime("k", "t", 60, ctx.cores[:1], 4, 32))
        return ctx.checks[0]

    def test_verdicts(self):
        done = "[Worker] Torture Test completed {} tests in 1 minutes - {} errors, 0 warnings."
        ok = self.run_stage([done.format(2, 0)], ["Self-test 4K passed!", "Self-test 5K passed!"])
        self.assertEqual((ok["status"], ok["detail"]), ("PASS", "2 FFT self-test(s) passed in 1m 00s"))
        self.assertIn("EnableSetAffinity=0", self.conf)
        self.assertEqual(self.run_stage([done.format(0, 0)], [])["status"], "REVIEW")
        self.assertEqual(self.run_stage([done.format(1, 1)], ["Self-test 4K passed!", "FATAL ERROR: Rounding was 0.5"])["status"], "FAIL")
        self.assertEqual(self.run_stage(["Segmentation fault"], ["Self-test 4K passed!"], timed_out=False)["status"], "FAIL")


class Baselines(unittest.TestCase):
    def test_slow_results_are_flagged_and_not_stored(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"PNWC_BASELINES": os.path.join(tmp, "b.json")}):
            self.assertEqual(dc.compare_baseline("c", {"s": 100})["s"]["status"], "INFO")
            self.assertEqual(dc.compare_baseline("c", {"s": 98})["s"]["status"], "PASS")
            self.assertEqual(dc.compare_baseline("c", {"s": 50})["s"]["status"], "REVIEW")
            self.assertEqual(dc.load_baselines()["c"]["s"], [100, 98])
            self.assertIn("first result", dc.baseline_checks("p", dc.compare_baseline("other", {"s": 1}))[0]["detail"])


class FaultFinder(unittest.TestCase):
    @staticmethod
    def run_(verdict, *sticks, xmp=False):
        return {"sticks": [{"id": i, "slot": s} for i, s in sticks], "xmp": xmp, "verdict": verdict}

    def check(self, status, words, *runs):
        d = rff.diagnose(list(runs))
        self.assertEqual(d["status"], status, d)
        self.assertIn(words, d["finding"] + " | " + d["next"])

    def test_paths(self):
        r = self.run_
        both = r("FAIL", ("s1", "A2"), ("s2", "B2"))
        self.check("REVIEW", "no finished runs")
        self.check("REVIEW", "no finished runs", r("INCOMPLETE", ("s1", "A2")))
        self.check("PASS", "no errors", r("PASS", ("s1", "A2"), ("s2", "B2")))
        self.check("REVIEW", "turn XMP/EXPO off", r("FAIL", ("s1", "A2"), ("s2", "B2"), xmp=True))
        self.check("FAIL", "only with XMP", r("FAIL", ("s1", "A2"), ("s2", "B2"), xmp=True), r("PASS", ("s1", "A2"), ("s2", "B2")))
        self.check("REVIEW", "s1 alone", both)
        self.check("REVIEW", "s2 alone in A2", both, r("PASS", ("s1", "A2")))
        self.check("FAIL", "faulty: s2", both, r("PASS", ("s1", "A2")), r("FAIL", ("s2", "A2")))
        self.check("REVIEW", "test s2 alone in A2", both, r("FAIL", ("s1", "A2")))
        self.check("REVIEW", "different slot", both, r("FAIL", ("s1", "A2")), r("FAIL", ("s2", "A2")))
        self.check("FAIL", "slot A2", both, r("FAIL", ("s1", "A2")), r("FAIL", ("s2", "A2")), r("PASS", ("s1", "B2")))
        self.check("FAIL", "not the RAM", both, r("FAIL", ("s1", "A2")), r("FAIL", ("s2", "A2")), r("FAIL", ("s1", "B2")))
        self.check("REVIEW", "B2 is untested", both, r("PASS", ("s1", "A2")), r("PASS", ("s2", "A2")))
        self.check("FAIL", "fail together", both, r("PASS", ("s1", "A2")), r("PASS", ("s2", "B2")))
        self.check("REVIEW", "intermittent", both, r("FAIL", ("s1", "A2")), r("PASS", ("s1", "A2")))
        self.check("REVIEW", "known-good", r("FAIL", ("s1", "A2")))


class Console(unittest.TestCase):
    def setUp(self):
        menu.S.clear()
        menu.S.update({"profile": "quick", "keep_going": False, "monitor_window": False, **menu.DEFAULTS["quick"]})
        menu.STATE = menu.new_state("x")
        menu.SESSION = ""

    def test_tables_agree(self):
        listed = [k for _, keys in menu.SECTIONS for k in keys]
        self.assertEqual(sorted(listed), sorted(menu.PICKABLE))
        self.assertEqual(set(menu.CPU_DEEP.values()), set(cpu.TESTS))
        self.assertEqual(set(menu.RAM_DEEP.values()), set(ram.TESTS))
        self.assertEqual(set(cpu.durations()), set(cpu.TESTS))
        self.assertEqual(set(ram.durations()), set(ram.TESTS))
        self.assertLessEqual(menu.SOLO | menu.RAM_HOGS, set(menu.PICKABLE))
        for title, _about, tests, how in menu.GROUPS.values():
            self.assertLessEqual(set(tests), set(menu.PICKABLE), title)
            self.assertEqual(len(tests), len(set(tests)), title)
            if how == "together":
                self.assertFalse(set(tests) & menu.SOLO, title)
                self.assertLessEqual(len(set(tests) & menu.RAM_HOGS), 1, title)

    def test_every_deep_test_has_a_command_and_estimate(self):
        for key in [*menu.CPU_DEEP, *menu.RAM_DEEP]:
            for profile in menu.br.PROFILES:
                menu.S["profile"] = profile
                cmd, has_json = menu.build_cmd(key, "x.json")
                self.assertTrue(has_json)
                self.assertTrue(os.path.isfile(cmd[1]))
                self.assertGreater(bl.estimate_s(key, cmd), 0)
                self.assertNotEqual(bl.estimate_s(key, cmd), 600, f"{key} fell back to the default estimate")

    def test_running_together_drops_conflicting_tests(self):
        with mock.patch.object(menu, "ensure_session", side_effect=RuntimeError("would start")), \
                mock.patch.object(menu, "runnable", side_effect=lambda k: list(k)), contextlib.redirect_stdout(io.StringIO()) as out:
            menu.run_concurrent(["cpubench", "rambw", "soak"])          # nothing left to run
            self.assertRaises(RuntimeError, menu.run_concurrent, ["ramsat", "ramimc", "cpucache"])
        self.assertIn("keeping RAM controller traffic", out.getvalue())

    def test_custom_groups_ignore_bad_entries(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(menu, "groups_path", return_value=os.path.join(tmp, "a", "g.json")):
            self.assertEqual(menu.load_groups(), {})
            menu.save_groups({"mine": {"tests": ["cpu", "gone", "memtest86"], "how": "odd"}, "empty": {"tests": ["gone"]}})
            self.assertEqual(menu.load_groups(), {"mine": {"tests": ["cpu"], "how": "sequence"}})

    def test_advice_exists_for_deep_failures(self):
        fallback = menu.advice_for("none", {"name": "x", "status": "FAIL"})
        for key, name in (("cpucores", "Per-Core Stability"), ("cpuswing", "Load Swing 0.5s"), ("cpuvector", "mprime Medium FFT (L2)"),
                          ("cpucache", "L3 Cache"), ("cpuverify", "Result Comparison, all cores"), ("cputorture", "mprime Blend"),
                          ("ramsat", "Memory Traffic"), ("rampatterns", "Pattern Sweep"), ("ramretention", "Data Retention"),
                          ("ramhot", "Hot Memory"), ("ramimc", "mprime Large FFT"), ("ramfinder", "Cause"), ("memtest86", "Boot Memory Test")):
            self.assertNotEqual(menu.advice_for(key, {"name": name, "status": "FAIL"}), fallback, key)


if __name__ == "__main__":
    unittest.main()
