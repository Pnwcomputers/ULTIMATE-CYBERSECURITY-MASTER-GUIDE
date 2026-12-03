"""Candidate reporting regressions; never execute repository teaching samples."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.markdown_table_candidates import table_has_empty_cell
from tools import maintenance_candidate_triage as triage
from tools import repository_quality_audit as quality


class TableCandidateTests(unittest.TestCase):
    def test_literal_pipes_do_not_create_blank_cells(self):
        for row in (r"| A \| | B |", r"| A \\\| | B |", "| A | `cmd | sed` | B |",
                    "| A | ``cmd || sed`` | B |", "|---|---|", "Not a | table | row"):
            with self.subTest(row=row):
                self.assertFalse(table_has_empty_cell(row))

    def test_real_blanks_at_edges_and_after_escaped_backslashes_remain(self):
        for row in ("|| A |", "| A ||", "| A | | B |", r"| A \\| | B |",
                    "| Case |  | Reviewer |", "| Owner | `cmd | sed` | |"):
            with self.subTest(row=row):
                self.assertTrue(table_has_empty_cell(row))

    def test_scanners_agree_without_hiding_templates_or_fenced_examples(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "form-template.md").write_text(
                r"| Literal \| | Complete |" + "\n"
                "|| Blank first cell |\n"
                "| Blank last cell ||\n"
                r"| Escaped backslash \\| | Complete |" + "\n"
                "~~~text\n| Fenced example | |\n~~~\n"
                "| Required operator input | |\n",
                encoding="utf-8",
            )
            original = (root / "form-template.md").read_bytes()
            _, errors, candidates = quality.inspect(root)
            records = triage.scan_root(root)
            self.assertEqual([], errors)
            self.assertEqual([2, 3, 4, 8], [row[1] for row in candidates if row[2] == "empty-table-cell"])
            self.assertEqual([2, 3, 4, 8], [row["line"] for row in records if row["kind"] == "empty-table-cell"])
            self.assertTrue(all(row["classification"] == "template-candidate-review" for row in records))
            self.assertEqual(original, (root / "form-template.md").read_bytes())

    def test_quality_report_counts_shown_and_omitted_candidates(self):
        root = Path("fixture")
        candidates = [("form.md", n, "empty-table-cell", "| Input | |") for n in range(1, 4)]
        from collections import Counter
        self.assertIn("First 3 of 3 candidates:", quality.render(root, Counter(), [], candidates, 60))
        truncated = quality.render(root, Counter(), [], candidates, 2)
        self.assertIn("First 2 of 3 candidates:", truncated)
        self.assertIn("Additional candidates omitted: 1", truncated)
        self.assertIn("First 0 of 0 candidates:", quality.render(root, Counter(), [], [], 60))

    def test_standalone_cli_imports_work_outside_the_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixture.md").write_text("| Operator input | |\n", encoding="utf-8")
            for source, args in ((quality.__file__, ["--max-items", "60"]),
                                 (triage.__file__, ["--format", "json"])):
                with self.subTest(source=source):
                    result = subprocess.run([sys.executable, "-B", source, "--root", str(root), *args],
                                            cwd=root, capture_output=True, text=True, timeout=10)
                    self.assertEqual(0, result.returncode, result.stderr)
                    if source == quality.__file__:
                        self.assertIn("First 1 of 1 candidates:", result.stdout)
                    else:
                        self.assertEqual(1, json.loads(result.stdout)["count"])


if __name__ == "__main__":
    unittest.main()
