"""Shared helpers: bounded file reads, findings and plain-text tables."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
SEVERITIES = ("fail", "warn", "unknown", "info")


class InputError(Exception):
    """Input is missing, unreadable, malformed or outside the expected shape."""


@dataclass(frozen=True)
class Finding:
    severity: str  # fail | warn | unknown | info
    device: str
    check: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def read_text(path: Path) -> str:
    """Read a UTF-8 text file with a size ceiling; never follows a device link."""
    try:
        if not path.is_file():
            raise InputError(f"not a regular file: {path.name}")
        if path.stat().st_size > MAX_BYTES:
            raise InputError(f"file larger than {MAX_BYTES} bytes: {path.name}")
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {path.name}: {type(exc).__name__}") from exc


def load_json(path: Path):
    try:
        return json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path.name}: line {exc.lineno}") from exc


def exit_code(findings: list[Finding]) -> int:
    """0 = nothing to act on, 1 = fail/warn findings, 2 = unknown state present.

    Unknown wins: a result that could not be established must never be read as
    a clean one, even when other checks passed or failed normally.
    """
    severities = {item.severity for item in findings}
    if "unknown" in severities:
        return 2
    if severities & {"fail", "warn"}:
        return 1
    return 0


def sort_findings(findings: list[Finding]) -> list[Finding]:
    order = {name: index for index, name in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), f.device, f.check, f.detail))


def text_table(headers: list[str], rows: list[list[object]]) -> str:
    cells = [[str(value) for value in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()
    rule = "  ".join("-" * w for w in widths)
    body = ["  ".join(v.ljust(widths[i]) for i, v in enumerate(row)).rstrip() for row in cells]
    return "\n".join([line, rule, *body])


def md_cell(value: object) -> str:
    """Escape a value for a single Markdown table cell."""
    text = str(value).replace("\\", "\\\\").replace("|", "\\|")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(text.split()) or "-"


def md_table(headers: list[str], rows: list[list[object]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    out.extend("| " + " | ".join(md_cell(v) for v in row) + " |" for row in rows)
    return "\n".join(out)


def findings_table(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."
    rows = [[f.severity, f.device, f.check, f.detail] for f in sort_findings(findings)]
    return text_table(["SEVERITY", "DEVICE", "CHECK", "DETAIL"], rows)
