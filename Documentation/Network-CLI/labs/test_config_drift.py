"""Offline tests for exact snapshot comparison."""
import tempfile
import unittest
from pathlib import Path
from config_drift import compare


class ConfigDriftTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.left = Path(self.temp.name) / "left.txt"
        self.right = Path(self.temp.name) / "right.txt"
        self.left.write_bytes(b"permit lab-a\ndeny lab-b\n")

    def test_identical(self):
        self.right.write_bytes(self.left.read_bytes())
        result, code = compare(self.left, self.right)
        self.assertEqual((result["status"], code), ("identical", 0))

    def test_order_change(self):
        self.right.write_bytes(b"deny lab-b\npermit lab-a\n")
        result, code = compare(self.left, self.right)
        self.assertEqual((result["status"], code), ("drift", 1))

    def test_missing(self):
        self.assertEqual(compare(self.left, self.right)[1], 2)

    def test_empty(self):
        self.right.write_bytes(b"  \n")
        self.assertEqual(compare(self.left, self.right)[1], 2)

    def test_invalid_utf8(self):
        self.right.write_bytes(b"\xff")
        self.assertEqual(compare(self.left, self.right)[1], 2)


if __name__ == "__main__":
    unittest.main()
