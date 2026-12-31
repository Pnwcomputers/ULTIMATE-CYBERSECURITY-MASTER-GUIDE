"""The NVIDIA GPU tester must not pass a card whose tests did not run or barely loaded it."""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "py"))
import nvidia_gpu_tester as ngt  # noqa: E402

PASS_LINE = "          NO ERRORS           written:    2.0GB  426.6GB/s      checked:    4.0GB  426.7GB/s     00:00:00.014"


def tester(vram=11554, power=283.0, **tests):
    t = ngt.NvidiaGPUTester(0)
    t.data["static_info"] = {"memory.total": "12282", "power.limit": "285.00", "pcie.link.gen.current": "1",
                             "pcie.link.gen.max": "4", "pcie.link.width.current": "16", "pcie.link.width.max": "16"}
    mon = ngt.NvidiaMonitor(0, "", ["pcie.link.gen.current", "temperature.gpu", "power.draw", "utilization.gpu",
                                    "memory.used", "clocks.current.graphics", "clocks_event_reasons.active"])
    for phase, used, watts in (("memtest_vulkan", vram, 190.0), ("gpu_burn", 10600, power)):
        mon.phase = phase
        for _ in range(12):
            mon._ingest(["4", "60", str(watts), "100", str(used), "2500", "0x0"])
    t.data["load_summary"] = mon.summary()
    t.data["tests"] = {"memtest_vulkan": "NO DATA ERRORS PARSED", "gpu_burn": "Result: No FAULTY verdict", **tests}
    return t


def statuses(t):
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(ngt, "REPORT_DIR", tmp), \
            contextlib.redirect_stdout(io.StringIO()):
        t.build_report()
    return t.data["verdict"], {c["name"]: c["status"] for c in t.data["checks"]}


class CoverageTests(unittest.TestCase):
    def test_full_run_passes_and_pcie_uses_load_speed(self):
        verdict, checks = statuses(tester())
        self.assertEqual(verdict, "PASS", checks)
        self.assertEqual(checks["PCIe Link"], "PASS")
        self.assertEqual(checks["VRAM Coverage"], "PASS")
        self.assertEqual(checks["Sustained Power (gpu-burn)"], "PASS")

    def test_partial_vram_is_review(self):
        verdict, checks = statuses(tester(vram=4339))
        self.assertEqual((verdict, checks["VRAM Coverage"]), ("REVIEW", "REVIEW"))

    def test_low_power_is_review(self):
        self.assertEqual(statuses(tester(power=150.0))[1]["Sustained Power (gpu-burn)"], "REVIEW")

    def test_benchmark_without_result_is_review(self):
        t = tester(vkmark="Result: No score parsed.")
        self.assertEqual(statuses(t)[1]["Vulkan Rendering (vkmark)"], "REVIEW")

    def test_missing_tool_is_review_but_operator_skip_is_not(self):
        self.assertEqual(statuses(tester(vkmark="SKIPPED - vkmark not installed."))[1]["Tests Not Run"], "REVIEW")
        self.assertNotIn("Tests Not Run", statuses(tester(vkmark="SKIPPED by operator flag."))[1])

    def test_power_swing_and_video_results(self):
        t = tester()
        t.data["power_swing"] = {"good": ngt.SWING_CYCLES - 1, "faults": []}
        t.data["video_engines"] = ("FAIL", "frames differ")
        verdict, checks = statuses(t)
        self.assertEqual((verdict, checks["Power Swing"]), ("FAIL", "REVIEW"))


class RunnerTests(unittest.TestCase):
    def run_stage(self, results, call):
        t = ngt.NvidiaGPUTester(0)
        t._which = lambda _b: True
        t.runner.run_streaming = mock.Mock(side_effect=results)
        with contextlib.redirect_stdout(io.StringIO()):
            call(t)
        return t

    def test_vkmark_moves_past_unsupported_present_modes(self):
        bad = (["Error: Selected present mode Immediate is not supported by the used Vulkan physical device."], False, 1)
        t = self.run_stage([bad, (["vkmark Score: 6640"], False, 0)], lambda t: t.run_vkmark("x11", 60))
        self.assertTrue(t.data["vkmark_ok"])
        self.assertIn("Score: 6640", t.data["tests"]["vkmark"])
        t = self.run_stage([bad] * len(ngt.VKMARK_PRESENT_MODES), lambda t: t.run_vkmark("x11", 60))
        self.assertFalse(t.data["vkmark_ok"])

    def test_memtest_without_a_completed_pass_is_not_verified(self):
        t = self.run_stage([(["memtest_vulkan v0.6.90"], True, None)], lambda t: t.run_memtest_vulkan(60))
        self.assertTrue(t.data["tests"]["memtest_vulkan"].startswith("NOT VERIFIED"))
        t = self.run_stage([([PASS_LINE], True, None)], lambda t: t.run_memtest_vulkan(60))
        self.assertTrue(t.data["tests"]["memtest_vulkan"].startswith("NO DATA ERRORS"))


if __name__ == "__main__":
    unittest.main()
