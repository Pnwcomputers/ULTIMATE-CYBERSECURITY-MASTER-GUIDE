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

    def test_historical_records_are_skipped(self):
        self.write("Reports/AUDIT.md", "_Last reviewed: 2020-01-01_\n")
        self.write("CHANGELOG.md", "current release 1.0 (2020-01-01)\n")
        self.write("Reports/audits/EXTERNAL-LINK-AUDIT-2026-11-11.md", "audit 2020-01-01\n")
        self.assertEqual(cfa.tracked_markdown(self.root), [])

    def test_unreviewed_pages_are_listed_largest_first(self):
        self.write("small.md", "x\n")
        self.write("large.md", "y" * 5000 + "\n")
        report, due = self.run_report()
        self.assertLess(report.index("`large.md`"), report.index("`small.md`"))
        self.assertEqual(due, 0)


if __name__ == "__main__":
    unittest.main()
