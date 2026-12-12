"""Offline tests for tools/content_freshness_audit.py (synthetic files only)."""
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import content_freshness_audit as cfa  # noqa: E402

TODAY = dt.date(2026, 12, 7)


class ContentFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_report(self, **kw):
        pages = [cfa.scan(self.root, rel, TODAY) for rel in cfa.tracked_markdown(self.root)]
        return cfa.build_report(pages, TODAY, kw.get("review_days", 180),
                                kw.get("claim_days", 120), 25)

    def test_reads_iso_and_long_review_dates(self):
        self.write("a.md", "_Last reviewed: 2026-11-24_\n")
        self.write("b.md", "Reviewed November 3, 2026 against vendor docs.\n")
        pages = {p.path: p for p in (cfa.scan(self.root, r, TODAY) for r in ("a.md", "b.md"))}
        self.assertEqual(pages["a.md"].reviewed, dt.date(2026, 11, 24))
        self.assertEqual(pages["b.md"].reviewed, dt.date(2026, 11, 3))

    def test_newest_review_date_wins_and_future_dates_are_ignored(self):
        self.write("a.md", "_Last reviewed: 2025-01-01_\n\n_Last reviewed: 2026-10-01_\n"
                           "_Last reviewed: 2030-01-01_\n")
        self.assertEqual(cfa.scan(self.root, "a.md", TODAY).reviewed, dt.date(2026, 10, 1))

    def test_stale_pages_and_aged_claims_are_queued(self):
        self.write("old.md", "_Last reviewed: 2026-01-02_\n")
        self.write("fresh.md", "_Last reviewed: 2026-12-01_\n")
        self.write("tool.md", "- **Latest release:** 1.2.3 (2026-03-01).\n")
        report, due = self.run_report()
        self.assertIn("`old.md` last reviewed 2026-01-02", report)
        self.assertNotIn("`fresh.md` last reviewed", report)
        self.assertIn("`tool.md:1` (dated 2026-03-01)", report)
        self.assertEqual(due, 2)

    def test_missing_dates_and_undated_claims_count_distinct_pages(self):
        self.write("AI/a.md", "# Guide\nLatest version: 1.2\nCurrent release: 1.2\n")
        self.write("AI/b.md", "# Guide\n_Last reviewed: 2026-12-01_\nLatest release: check upstream\n")
        report, due = self.run_report()
        self.assertEqual(due, 2)
        self.assertIn("| Undated version/release claim candidates | 3 |", report)
        self.assertIn("| Distinct pages queued for review | 2 |", report)
        self.assertIn("| `AI` | 2 | 1 | 2 | 0 |", report)

    def test_fenced_examples_and_body_mentions_are_not_review_markers(self):
        self.write("a.md", "# Guide\n~~~text\n_Last reviewed: 2026-12-01_\nLatest version\n# Not a heading\n~~~\n" + "\n" * 60 + "Reviewed December 1, 2026\n")
        page = cfa.scan(self.root, "a.md", TODAY)
        self.assertIsNone(page.reviewed)
        self.assertEqual(page.undated, [])
        self.assertEqual(page.h1_count, 1)

    def test_future_review_and_case_insensitive_month(self):
        self.write("a.md", "# Guide\nReviewed november 3, 2026\n_Last reviewed: 2030-01-01_\n")
        page = cfa.scan(self.root, "a.md", TODAY)
        self.assertEqual(page.reviewed, dt.date(2026, 11, 3))
        self.assertEqual(page.future_reviews, [(3, dt.date(2030, 1, 1))])
        self.assertEqual(self.run_report()[1], 1)

    def test_live_maintenance_documents_and_generated_exclusions(self):
        self.write("Repo-Reports/maintenance/README.md", "# Maintenance\n")
        self.write("DOCUMENTATION_INDEX.md", "# Catalog\n")
        self.write("Programming/script-index.md", "# Catalog\n")
        self.assertEqual(cfa.tracked_markdown(self.root), ["Repo-Reports/maintenance/README.md"])

    def test_inventory_hash_layout_and_claim_text_privacy(self):
        self.write("Big/README.md", "# Title\n# Another heading\nLatest version: @someone\n" + "x" * 50000)
        page = cfa.scan(self.root, "Big/README.md", TODAY)
        data = cfa.inventory([page], [], TODAY, 180, 120)
        self.assertEqual(len(data["pages"][0]["sha256"]), 64)
        self.assertEqual(len(data["pages"][0]["layout_candidates"]), 2)
        self.assertNotIn("@someone", self.run_report()[0])
        self.assertEqual(data["pages"][0]["signals"]["undated_claim_lines"], [3])

    def test_historical_records_are_skipped(self):
        self.write("Repo-Reports/AUDIT.md", "_Last reviewed: 2020-01-01_\n")
        self.write("CHANGELOG.md", "current release 1.0 (2020-01-01)\n")
        self.write("Repo-Reports/audits/EXTERNAL-LINK-AUDIT-2026-11-11.md", "audit 2020-01-01\n")
        self.assertEqual(cfa.tracked_markdown(self.root), [])

    def test_unreviewed_pages_are_listed_largest_first(self):
        self.write("small.md", "x\n")
        self.write("large.md", "y" * 5000 + "\n")
        report, due = self.run_report()
        self.assertLess(report.index("`large.md`"), report.index("`small.md`"))
        self.assertEqual(due, 2)


if __name__ == "__main__":
    unittest.main()
