"""Shared, offline line-level table candidate checks; not a Markdown renderer.

Used by both maintenance inventories. No files, examples or URLs are executed.
Inline code keeps the inventories' conservative treatment; blank template fields
remain review candidates rather than being suppressed by their path or content.
"""
from __future__ import annotations

import re

INLINE = re.compile(r"`+[^`]*`+")


def table_has_empty_cell(line: str) -> bool:
    """Detect blanks between unescaped pipes, retaining blank edge cells."""
    cleaned = INLINE.sub("INLINE_CODE", line).strip()
    if not cleaned.startswith("|"):
        return False
    cells: list[str] = []
    start = backslashes = 0
    for index, char in enumerate(cleaned):
        # A pipe after an odd backslash run is literal. After an even run,
        # the backslashes escape each other and the pipe still separates cells.
        if char == "|" and backslashes % 2 == 0:
            cells.append(cleaned[start:index])
            start = index + 1
        backslashes = backslashes + 1 if char == "\\" else 0
    cells.append(cleaned[start:])
    # Remove at most one optional outer delimiter on each side. strip('|')
    # would also remove genuine adjacent empty first/last cells.
    if cells and cells[0] == "":
        cells.pop(0)
    if cells and cells[-1] == "":
        cells.pop()
    return len(cells) >= 2 and any(not cell.strip() for cell in cells)
