import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "check_cross_file_duplicates.py"


def paragraph(seed):
    return " ".join(f"{seed}word{n}" for n in range(30))


class CrossFileDuplicateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_tool(self, first, second, config=None):
        (self.root / "a.md").write_text(first, encoding="utf-8")
        (self.root / "b.md").write_text(second, encoding="utf-8")
        if config is not None:
            (self.root / "metadata").mkdir(exist_ok=True)
            (self.root / "metadata/duplicates-allowlist.json").write_text(json.dumps(config), encoding="utf-8")
        return subprocess.run([sys.executable, "-B", str(TOOL), str(self.root)], capture_output=True, text=True, encoding="utf-8", check=False)

    def test_three_shared_blocks_fail_and_one_does_not(self):
        text = "\n\n".join(paragraph(s) for s in ("x", "y", "z"))
        result = self.run_tool("# A\n\n" + text, "# B\n\n" + text)
        self.assertEqual(result.returncode, 1)
        self.assertIn("a.md and b.md share 3 long blocks", result.stdout)
        self.assertEqual(self.run_tool(paragraph("x"), paragraph("x")).returncode, 0)

    def test_code_blocks_count(self):
        code = "\n".join(f"```bash\n{paragraph(s)}\n```\n" for s in ("x", "y", "z"))
        self.assertEqual(self.run_tool(code, code).returncode, 1)

    def test_allow_list_has_a_ceiling(self):
        text = "\n\n".join(paragraph(s) for s in ("x", "y", "z"))
        entry = {"pages": ["*.md"], "reason": "template", "max_blocks": 3}
        self.assertEqual(self.run_tool(text, text, {"allowed": [entry]}).returncode, 0)
        result = self.run_tool(text, text, {"allowed": [{**entry, "max_blocks": 2}]})
        self.assertEqual(result.returncode, 1)
        self.assertIn("ceiling is 2", result.stdout)

    def test_standard_notice_is_ignored_and_reason_is_required(self):
        text = "\n\n".join(paragraph(s) for s in ("x", "y", "z"))
        self.assertEqual(self.run_tool(text, text, {"standard_notices": ["xword0 xword1"], "allowed": []}).returncode, 0)
        self.assertEqual(self.run_tool(text, text, {"allowed": [{"pages": ["*.md"], "max_blocks": 9}]}).returncode, 1)


if __name__ == "__main__":
    unittest.main()
