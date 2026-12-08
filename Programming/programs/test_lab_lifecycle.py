import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from lab_lifecycle import publish_owned_report, summarize


class LifecycleTests(unittest.TestCase):
    def test_normal_cleanup(self):
        with TemporaryDirectory() as directory:
            p = Path(directory)
            (p / "sample.txt").write_text("synthetic", encoding="utf-8")
            self.assertTrue(p.exists())
        self.assertFalse(p.exists())

    def test_exception_cleanup(self):
        with self.assertRaisesRegex(RuntimeError, "simulated"):
            with TemporaryDirectory() as directory:
                p = Path(directory)
                raise RuntimeError("simulated")
        self.assertFalse(p.exists())

    def test_deterministic(self):
        self.assertEqual(summarize(["ok", "error"]), summarize(["error", "ok"]))

    def test_invalid(self):
        with self.assertRaises(ValueError):
            summarize(["unexpected"])

    def test_idempotence(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            self.assertTrue(publish_owned_report(p, ["ok"]))
            self.assertFalse(publish_owned_report(p, ["ok"]))
            self.assertEqual(list(p.iterdir()), [p / "report.json"])

    def test_failed_replace_preserves_previous(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            publish_owned_report(p, ["ok"])
            old = (p / "report.json").read_bytes()
            with patch("lab_lifecycle.os.replace", side_effect=OSError("simulated")):
                with self.assertRaises(OSError):
                    publish_owned_report(p, ["error"])
            self.assertEqual((p / "report.json").read_bytes(), old)
            self.assertEqual(list(p.iterdir()), [p / "report.json"])


if __name__ == "__main__":
    unittest.main()
