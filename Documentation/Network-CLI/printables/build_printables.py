#!/usr/bin/env python3
"""Build or check the printable reference sheets (US Letter, also fits A4).

Content lives in sheets.json. Each sheet becomes one self-contained HTML
file with print styles laid out for US Letter paper that also fit A4: no
scripts, no fonts or images loaded from anywhere, so it prints the same
offline. The styles set orientation and margins and leave the paper size to
the print dialog.

Two guards keep the sheets honest:

* A table with "row_sources" may quote a command only if that command
  appears as a code span on one of the platform pages named for its row.
* A "catalog" block may list a Wireshark display filter only if it is in
  ../protocols/wireshark-filters.tsv, which CI compiles with TShark.

    python build_printables.py            check that the HTML is current
    python build_printables.py --write    regenerate the HTML

Standard library only. Exit 0 when current, 1 when stale or invalid.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHEETS = HERE / "sheets.json"
CATALOG = HERE.parent / "protocols" / "wireshark-filters.tsv"
CODE = re.compile(r"`([^`]+)`")

CSS = """
@page { size: %(orientation)s; margin: 0.45in; }
* { box-sizing: border-box; }
html { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 7.6pt; color: #000; background: #fff; }
body { margin: 0 auto; padding: 0.45in; max-width: %(width)s; }
header { border-bottom: 1.5pt solid #000; margin-bottom: 5pt; padding-bottom: 3pt; }
h1 { font-size: 14pt; margin: 0; }
header p { margin: 1pt 0 0; font-size: 8pt; }
main { column-count: %(columns)d; column-gap: 12pt; }
section { break-inside: avoid; margin: 0 0 6pt; }
h2 { font-size: 9pt; margin: 0 0 2pt; padding: 1pt 3pt; background: #e6e6e6; border-left: 3pt solid #000; }
table { width: 100%%; border-collapse: collapse; }
th, td { border: 0.5pt solid #777; padding: 1pt 3pt; text-align: left; vertical-align: top; }
th { background: #f2f2f2; font-weight: 600; }
tr { break-inside: avoid; }
code, pre { font-family: Consolas, "DejaVu Sans Mono", Menlo, monospace; font-size: 7pt; }
code { white-space: nowrap; }
td code { white-space: normal; overflow-wrap: anywhere; }
pre { margin: 0; padding: 3pt; border: 0.5pt solid #777; white-space: pre-wrap; }
ul, ol { margin: 0; padding-left: 13pt; }
li { margin: 0 0 1pt; }
p.note { margin: 0; padding: 2pt 3pt; border: 0.5pt solid #000; }
.field { display: flex; align-items: flex-end; gap: 5pt; height: 17.5pt; }
.field span { font-weight: 600; font-size: 8pt; white-space: nowrap; }
.field i { flex: 1; border-bottom: 0.5pt solid #000; }
i.line { display: block; height: 17.5pt; border-bottom: 0.5pt solid #000; }
section.blank td { height: 17pt; }
footer { border-top: 0.5pt solid #000; margin-top: 4pt; padding-top: 2pt; font-size: 6.5pt; }
@media print { body { padding: 0; max-width: none; } }
"""


class SheetError(Exception):
    """sheets.json is malformed or quotes something without a source."""


UNSOURCED: list[str] = []


def inline(text: str) -> str:
    """Escape text and turn `code` spans into <code> elements."""
    parts = re.split(r"(`[^`]+`)", str(text))
    out = []
    for part in parts:
        if len(part) > 2 and part.startswith("`") and part.endswith("`"):
            out.append(f"<code>{html.escape(part[1:-1])}</code>")
        else:
            out.append(html.escape(part))
    return "".join(out)


def normalize(command: str) -> str:
    return " ".join(command.replace("\\|", "|").split())


def page_spans(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    if path not in cache:
        spans: set[str] = set()
        fenced = False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("```"):
                fenced = not fenced
            elif fenced:
                spans.add(normalize(line))
            else:
                spans.update(normalize(span) for span in CODE.findall(line))
        cache[path] = spans
    return cache[path]


def load_catalog() -> dict[str, str]:
    with CATALOG.open(encoding="utf-8", newline="") as handle:
        catalog: dict[str, str] = {}
        for row in csv.DictReader(handle, delimiter="\t"):
            # A filter can appear on several pages; the protocol page comes
            # first in the catalog and carries the general description.
            catalog.setdefault(row["display_filter"], row["name"])
        return catalog


def render_table(sheet_id: str, block: dict, cache: dict[Path, set[str]]) -> str:
    head, rows = block["head"], block["rows"]
    sources = block.get("row_sources")
    if sources is not None and len(sources) != len(rows):
        raise SheetError(f"{sheet_id}: row_sources must have one entry per row")
    out = ["<table>", "<thead><tr>" + "".join(f"<th>{inline(h)}</th>" for h in head) + "</tr></thead>", "<tbody>"]
    for index, row in enumerate(rows):
        if len(row) != len(head):
            raise SheetError(f"{sheet_id}: row {index + 1} of '{block.get('title')}' has {len(row)} cells, expected {len(head)}")
        if sources is not None:
            backed: set[str] = set()
            for page in sources[index]:
                target = (HERE / page).resolve()
                if not target.is_file():
                    raise SheetError(f"{sheet_id}: source page {page} does not exist")
                backed |= page_spans(target, cache)
            for cell in row[1:]:
                for command in CODE.findall(str(cell)):
                    if normalize(command) not in backed:
                        UNSOURCED.append(
                            f"{sheet_id}: `{command}` ({row[0]}) is not on {', '.join(sources[index])}")
        out.append("<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in row) + "</tr>")
    out += ["</tbody>", "</table>"]
    return "\n".join(out)


def render_block(sheet_id: str, block: dict, catalog: dict[str, str], cache: dict[Path, set[str]]) -> str:
    kind = block.get("type")
    out = ['<section class="blank">' if block.get("blank") else "<section>"]
    if block.get("title"):
        out.append(f"<h2>{inline(block['title'])}</h2>")
    if kind == "table":
        out.append(render_table(sheet_id, block, cache))
    elif kind == "catalog":
        out += ["<table>", "<thead><tr><th>Display filter</th><th>Shows</th></tr></thead>", "<tbody>"]
        for expression in block["filters"]:
            if expression not in catalog:
                UNSOURCED.append(f"{sheet_id}: filter `{expression}` is not in {CATALOG.name}")
                continue
            out.append(f"<tr><td><code>{html.escape(expression)}</code></td>"
                       f"<td>{html.escape(catalog[expression])}</td></tr>")
        out += ["</tbody>", "</table>"]
    elif kind == "list":
        tag = "ol" if block.get("ordered") else "ul"
        out.append(f"<{tag}>" + "".join(f"<li>{inline(item)}</li>" for item in block["items"]) + f"</{tag}>")
    elif kind == "pre":
        out.append(f"<pre>{html.escape(block['text'])}</pre>")
    elif kind == "form":
        for field in block["fields"]:
            label, lines = (field, 1) if isinstance(field, str) else (field[0], int(field[1]))
            out.append(f"<div class=\"field\"><span>{inline(label)}</span><i></i></div>"
                       + "<i class=\"line\"></i>" * (lines - 1))
    elif kind == "note":
        out.append(f"<p class=\"note\">{inline(block['text'])}</p>")
    else:
        raise SheetError(f"{sheet_id}: unknown block type {kind!r}")
    out.append("</section>")
    return "\n".join(out)


def render_sheet(sheet: dict, meta: dict, catalog: dict[str, str], cache: dict[Path, set[str]]) -> str:
    sheet_id = sheet["id"]
    if not re.fullmatch(r"[a-z0-9-]+", sheet_id):
        raise SheetError(f"sheet id {sheet_id!r} must be lowercase letters, digits and dashes")
    orientation = sheet.get("orientation", "portrait")
    if orientation not in ("portrait", "landscape"):
        raise SheetError(f"{sheet_id}: orientation must be portrait or landscape")
    css = CSS % {
        "orientation": orientation,
        "width": "8.5in" if orientation == "portrait" else "11in",
        "columns": int(sheet.get("columns", 1)),
    }
    blocks = "\n".join(render_block(sheet_id, block, catalog, cache) for block in sheet["blocks"])
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{html.escape(sheet['title'])}</title>",
        f"<style>{css}</style>",
        "</head>",
        "<body>",
        "<header>",
        f"<h1>{html.escape(sheet['title'])}</h1>",
        f"<p>{inline(sheet['subtitle'])}</p>",
        "</header>",
        "<main>",
        blocks,
        "</main>",
        f"<footer>{inline(meta['footer'])} Reviewed {html.escape(meta['reviewed'])}. "
        f"Generated from sheets.json by build_printables.py; edit the source, not this file.</footer>",
        "</body>",
        "</html>",
        "",
    ])


def build() -> dict[str, str]:
    try:
        data = json.loads(SHEETS.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SheetError(f"sheets.json: {error}") from None
    catalog = load_catalog()
    UNSOURCED.clear()
    cache: dict[Path, set[str]] = {}
    outputs: dict[str, str] = {}
    for sheet in data["sheets"]:
        name = f"{sheet['id']}.html"
        if name in outputs:
            raise SheetError(f"duplicate sheet id {sheet['id']!r}")
        outputs[name] = render_sheet(sheet, data["meta"], catalog, cache)
    if not outputs:
        raise SheetError("sheets.json defines no sheets")
    if UNSOURCED:
        raise SheetError("unsourced content:\n  " + "\n  ".join(UNSOURCED))
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the HTML files")
    args = parser.parse_args()
    try:
        outputs = build()
    except (SheetError, KeyError) as error:
        print(f"Sheet error: {error}", file=sys.stderr)
        return 1
    stale = []
    for name, content in outputs.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content.encode("utf-8"))
        elif not path.exists() or path.read_bytes().decode("utf-8").replace("\r\n", "\n") != content:
            stale.append(name)
    extra = sorted(p.name for p in HERE.glob("*.html") if p.name not in outputs)
    if args.write:
        print(f"Wrote {len(outputs)} sheets")
        return 0
    for name in stale:
        print(f"STALE  {name}; run: python build_printables.py --write", file=sys.stderr)
    for name in extra:
        print(f"ORPHAN {name} has no entry in sheets.json", file=sys.stderr)
    if stale or extra:
        return 1
    print(f"{len(outputs)} sheets are current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
