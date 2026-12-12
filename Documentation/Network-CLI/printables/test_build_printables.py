"""Tests for build_printables.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_printables as b  # noqa: E402


def sheet(blocks: list[dict]) -> dict:
    return {
        "meta": {"reviewed": "2026-01-01", "footer": "Footer."},
        "sheets": [{"id": "sample", "title": "Sample <Sheet>", "subtitle": "Sub `x`",
                    "orientation": "portrait", "columns": 2, "blocks": blocks}],
    }


class Shipped(unittest.TestCase):
    def setUp(self) -> None:
        self.outputs = b.build()

    def test_generated_html_matches_source(self) -> None:
        for name, content in self.outputs.items():
            on_disk = (HERE / name).read_bytes().decode("utf-8").replace("\r\n", "\n")
            self.assertEqual(on_disk, content, f"{name} is stale; run build_printables.py --write")

    def test_no_orphan_html(self) -> None:
        self.assertEqual(sorted(p.name for p in HERE.glob("*.html")), sorted(self.outputs))

    def test_every_sheet_sets_orientation_only_and_is_self_contained(self) -> None:
        for name, content in self.outputs.items():
            self.assertRegex(content, r"@page \{ size: (portrait|landscape); margin: 0\.45in; \}", name)
            for forbidden in ("<script", "<link", "<img", "http://", "https://", "url(", "@import"):
                self.assertNotIn(forbidden, content, f"{name} contains {forbidden}")

    def test_readme_lists_every_sheet(self) -> None:
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        for name in self.outputs:
            self.assertIn(f"]({name})", readme)


class Guards(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._original = b.SHEETS
        b.SHEETS = Path(self._tmp.name) / "sheets.json"

    def tearDown(self) -> None:
        b.SHEETS = self._original
        self._tmp.cleanup()

    def build(self, blocks: list[dict]) -> dict[str, str]:
        b.SHEETS.write_text(json.dumps(sheet(blocks)), encoding="utf-8")
        return b.build()

    def test_sourced_command_is_accepted(self) -> None:
        out = self.build([{"type": "table", "head": ["Platform", "Command"],
                           "row_sources": [["../arista-eos.md"]],
                           "rows": [["Arista EOS", "`show version`"]]}])
        self.assertIn("<code>show version</code>", out["sample.html"])

    def test_unsourced_command_is_rejected(self) -> None:
        with self.assertRaises(b.SheetError) as caught:
            self.build([{"type": "table", "head": ["Platform", "Command"],
                         "row_sources": [["../arista-eos.md"]],
                         "rows": [["Arista EOS", "`show everything now`"]]}])
        self.assertIn("`show everything now` (Arista EOS) is not on ../arista-eos.md", str(caught.exception))

    def test_missing_source_page_is_rejected(self) -> None:
        with self.assertRaises(b.SheetError):
            self.build([{"type": "table", "head": ["Platform", "Command"],
                         "row_sources": [["../no-such-platform.md"]],
                         "rows": [["Nothing", "`show version`"]]}])

    def test_row_sources_must_cover_every_row(self) -> None:
        with self.assertRaises(b.SheetError):
            self.build([{"type": "table", "head": ["Platform", "Command"],
                         "row_sources": [],
                         "rows": [["Arista EOS", "`show version`"]]}])

    def test_filter_outside_catalog_is_rejected(self) -> None:
        with self.assertRaises(b.SheetError) as caught:
            self.build([{"type": "catalog", "filters": ["tcp.port == 443", "made.up.field == 1"]}])
        self.assertIn("made.up.field == 1", str(caught.exception))
        self.assertNotIn("`tcp.port == 443`", str(caught.exception))

    def test_ragged_table_is_rejected(self) -> None:
        with self.assertRaises(b.SheetError):
            self.build([{"type": "table", "head": ["A", "B"], "rows": [["only one cell"]]}])

    def test_unknown_block_type_is_rejected(self) -> None:
        with self.assertRaises(b.SheetError):
            self.build([{"type": "video"}])

    def test_text_is_escaped(self) -> None:
        out = self.build([{"type": "list", "title": "A & B", "items": ["<b>bold</b> and `a < b`"]}])["sample.html"]
        self.assertIn("<title>Sample &lt;Sheet&gt;</title>", out)
        self.assertIn("<h2>A &amp; B</h2>", out)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt; and <code>a &lt; b</code>", out)
        self.assertNotIn("<b>", out)

    def test_form_block_draws_requested_lines(self) -> None:
        out = self.build([{"type": "form", "fields": [["Symptom", 3], "Ticket"]}])["sample.html"]
        self.assertEqual(out.count('<div class="field">'), 2)
        self.assertEqual(out.count('<i class="line"></i>'), 2)

    def test_invalid_json_is_reported(self) -> None:
        b.SHEETS.write_text("{not json", encoding="utf-8")
        with self.assertRaises(b.SheetError):
            b.build()


if __name__ == "__main__":
    unittest.main()
