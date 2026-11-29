"""Regression tests for fenced Markdown code parsing."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "check_markdown_code_blocks.py"
spec = importlib.util.spec_from_file_location("check_markdown_code_blocks", SOURCE)
checker = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = checker
spec.loader.exec_module(checker)


class MarkdownCodeBlockTests(unittest.TestCase):
    def inspect_text(self, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(text, encoding="utf-8")
            return checker.inspect(root)

    def test_valid_python_and_shell_parse(self):
        counts, failures = self.inspect_text(
            "```python\nprint('ok')\n```\n\n```bash\nprintf '%s\\n' ok\n```\n"
        )
        self.assertEqual(counts["python"], 1)
        self.assertEqual(counts["bash"], 1)
        self.assertEqual(failures, [])

    def test_invalid_labeled_examples_fail(self):
        _, failures = self.inspect_text(
            "```python\nif True print('bad')\n```\n\n"
            "```bash\naws example --id <placeholder>\n```\n"
        )
        self.assertEqual([failure.language for failure in failures], ["python", "bash"])

    def test_text_fence_is_not_treated_as_executable(self):
        _, failures = self.inspect_text(
            "```text\naws example --id <placeholder>\n```\n"
        )
        self.assertEqual(failures, [])

    def test_unclosed_fence_fails(self):
        _, failures = self.inspect_text("before\n```python\nprint('ok')\n")
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].line, 2)
        self.assertIn("unclosed", failures[0].error)


if __name__ == "__main__":
    unittest.main()
