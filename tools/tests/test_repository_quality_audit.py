"""Unit fixtures for the offline repository QA review queue."""
import importlib.util
import json
from collections import Counter
from pathlib import Path
import shutil
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "repository_quality_audit.py"
spec = importlib.util.spec_from_file_location("tools.repository_quality_audit", SOURCE)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class QualityInventoryTests(unittest.TestCase):
    def test_markers_outside_fences_are_review_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Example\nTODO: finish\n~~~bash\n# TODO intentional fixture\n~~~\n| A |  |\n",
                encoding="utf-8"
            )
            (root / "good.py").write_text("print('ok')\n")
            counts, errors, candidates = audit.inspect(root)
            self.assertEqual(counts["markdown"], 1)
            self.assertEqual(counts["python"], 1)
            self.assertEqual(errors, [])
            self.assertEqual(sum(c[2] == "incomplete-marker" for c in candidates), 1)
            self.assertEqual(sum(c[2] == "empty-table-cell" for c in candidates), 1)

    def test_bad_python_is_reported_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.py").write_text("if False\n  pass\n")
            _, errors, _ = audit.inspect(root)
            self.assertTrue(any("python syntax" in message for _, message in errors))

    @unittest.skipUnless(shutil.which("bash"), "Bash unavailable")
    def test_bad_shell_is_reported_without_executing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.sh").write_text("if true; then\n  echo unexpected\n")
            _, errors, _ = audit.inspect(root)
            self.assertTrue(any("bash syntax" in message for _, message in errors))

    def test_recorded_dispositions_apply_only_to_unchanged_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Documentation").mkdir()
            (root / "Repo-Reports" / "maintenance").mkdir(parents=True)
            (root / "Scripts" / "GO").mkdir(parents=True)
            (root / "form.md").write_text("| Operator | |\n| Changed | |\n", encoding="utf-8")
            (root / "Scripts" / "GO" / "old.py").write_text("print 'legacy'\n")
            (root / "Repo-Reports" / "maintenance" / "AUDIT-QUEUE-DISPOSITIONS.json").write_text(json.dumps({
                "entries": [{"path": "form.md", "kind": "empty-table-cell",
                             "excerpt": "| Operator | |", "classification": "intentional-operator-input"},
                            {"path": "form.md", "kind": "empty-table-cell",
                             "excerpt": "| Changed before edit | |", "classification": "intentional-operator-input"}]
            }), encoding="utf-8")
            (root / "Scripts" / "GO" / "archive_manifest.json").write_text(json.dumps({
                "entries": [{"path": "old.py", "python3_ast": "fails-legacy-syntax",
                             "disposition": "historical-only"}]
            }), encoding="utf-8")
            _, errors, candidates = audit.inspect(root)
            self.assertEqual(errors, [])
            unreviewed, reviewed = audit.split_reviewed(candidates, audit.load_dispositions(root))
            self.assertEqual([c[3] for c in unreviewed], ["| Changed | |"])
            self.assertEqual(sorted(c[4] for c in reviewed),
                             ["archived-historical-only", "intentional-operator-input"])
            report = audit.render(root, Counter(), errors, unreviewed, 10, reviewed)
            self.assertIn("Unreviewed candidates: 1 | Previously reviewed and unchanged: 2", report)

    def test_missing_disposition_files_leave_every_candidate_unreviewed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("TODO: finish\n", encoding="utf-8")
            _, _, candidates = audit.inspect(root)
            unreviewed, reviewed = audit.split_reviewed(candidates, audit.load_dispositions(root))
            self.assertEqual(len(unreviewed), 1)
            self.assertEqual(reviewed, [])


if __name__ == "__main__":
    unittest.main()

