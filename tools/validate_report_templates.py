#!/usr/bin/env python3
"""Validate the report templates in Templates/ against Templates/schema.json.

Offline and standard-library only. It checks structure, not report quality:

* each template has its required headings in order, a guidance comment in
  every required section, and exactly the declared {{field}} placeholders;
* each filled example under Templates/examples/ has the same headings, no
  placeholders left, a value for every field and table, and values that
  match the schema's enumerations and formats;
* every CVSS v4.0 vector string follows the FIRST v4.0 grammar (metric names,
  allowed values, all Base metrics, Table 23 order, no duplicates), every
  CVSS v3.1 vector follows the v3.1 grammar, and a declared CVSS-B/BT/BE/BTE
  label and qualitative rating agree with the vector and score;
* IPv4 addresses, e-mail domains and URL hosts use reserved documentation
  values or an allowlisted primary-source host.

It does not compute CVSS scores; record the score your calculator or the
upstream advisory gave and its source.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "Templates/schema.json"

# CVSS v4.0 Table 23 (specification document v1.2): order and allowed values.
CVSS4_METRICS: list[tuple[str, str, tuple[str, ...]]] = [
    ("AV", "base", ("N", "A", "L", "P")),
    ("AC", "base", ("L", "H")),
    ("AT", "base", ("N", "P")),
    ("PR", "base", ("N", "L", "H")),
    ("UI", "base", ("N", "P", "A")),
    ("VC", "base", ("H", "L", "N")),
    ("VI", "base", ("H", "L", "N")),
    ("VA", "base", ("H", "L", "N")),
    ("SC", "base", ("H", "L", "N")),
    ("SI", "base", ("H", "L", "N")),
    ("SA", "base", ("H", "L", "N")),
    ("E", "threat", ("X", "A", "P", "U")),
    ("CR", "environmental", ("X", "H", "M", "L")),
    ("IR", "environmental", ("X", "H", "M", "L")),
    ("AR", "environmental", ("X", "H", "M", "L")),
    ("MAV", "environmental", ("X", "N", "A", "L", "P")),
    ("MAC", "environmental", ("X", "L", "H")),
    ("MAT", "environmental", ("X", "N", "P")),
    ("MPR", "environmental", ("X", "N", "L", "H")),
    ("MUI", "environmental", ("X", "N", "P", "A")),
    ("MVC", "environmental", ("X", "H", "L", "N")),
    ("MVI", "environmental", ("X", "H", "L", "N")),
    ("MVA", "environmental", ("X", "H", "L", "N")),
    ("MSC", "environmental", ("X", "H", "L", "N")),
    ("MSI", "environmental", ("X", "S", "H", "L", "N")),
    ("MSA", "environmental", ("X", "S", "H", "L", "N")),
    ("S", "supplemental", ("X", "N", "P")),
    ("AU", "supplemental", ("X", "N", "Y")),
    ("R", "supplemental", ("X", "A", "U", "I")),
    ("V", "supplemental", ("X", "D", "C")),
    ("RE", "supplemental", ("X", "L", "M", "H")),
    ("U", "supplemental", ("X", "Clear", "Green", "Amber", "Red")),
]

# CVSS v3.1 Table 15: allowed values. Order is recommended, not required.
CVSS31_METRICS: dict[str, tuple[str, tuple[str, ...]]] = {
    "AV": ("base", ("N", "A", "L", "P")),
    "AC": ("base", ("L", "H")),
    "PR": ("base", ("N", "L", "H")),
    "UI": ("base", ("N", "R")),
    "S": ("base", ("U", "C")),
    "C": ("base", ("H", "L", "N")),
    "I": ("base", ("H", "L", "N")),
    "A": ("base", ("H", "L", "N")),
    "E": ("temporal", ("X", "H", "F", "P", "U")),
    "RL": ("temporal", ("X", "U", "W", "T", "O")),
    "RC": ("temporal", ("X", "C", "R", "U")),
    "CR": ("environmental", ("X", "H", "M", "L")),
    "IR": ("environmental", ("X", "H", "M", "L")),
    "AR": ("environmental", ("X", "H", "M", "L")),
    "MAV": ("environmental", ("X", "N", "A", "L", "P")),
    "MAC": ("environmental", ("X", "L", "H")),
    "MPR": ("environmental", ("X", "N", "L", "H")),
    "MUI": ("environmental", ("X", "N", "R")),
    "MS": ("environmental", ("X", "U", "C")),
    "MC": ("environmental", ("X", "N", "L", "H")),
    "MI": ("environmental", ("X", "N", "L", "H")),
    "MA": ("environmental", ("X", "N", "L", "H")),
}

# Qualitative severity rating scale shared by CVSS v3.1 and v4.0.
RATINGS = (("None", 0.0, 0.0), ("Low", 0.1, 3.9), ("Medium", 4.0, 6.9),
           ("High", 7.0, 8.9), ("Critical", 9.0, 10.0))

PLACEHOLDER = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")
FIELD_ROW = re.compile(r"^\|\s*[^|]*?\(`([a-z][a-z0-9_]*)`\)\s*\|\s*(.*?)\s*\|\s*$")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
CVSS_TOKEN = re.compile(r"CVSS:\d+\.\d+/[^\s`|)<>\"',;]*")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.]*\d)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
URL_HOST = re.compile(r"https?://([^/\s)>|`\"']+)")
RESERVED_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


# ---------------------------------------------------------------- CVSS

def parse_cvss4(vector: str) -> tuple[dict[str, str], list[str]]:
    """Return (metrics, errors) for a CVSS v4.0 vector string."""
    errors: list[str] = []
    parts = vector.split("/")
    if parts[0] != "CVSS:4.0":
        return {}, [f"{vector}: prefix must be CVSS:4.0"]
    index = {name: i for i, (name, _, _) in enumerate(CVSS4_METRICS)}
    allowed = {name: values for name, _, values in CVSS4_METRICS}
    metrics: dict[str, str] = {}
    last = -1
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or not name or not value:
            errors.append(f"{vector}: malformed component '{part}'")
            continue
        if name not in index:
            errors.append(f"{vector}: unknown metric '{name}'")
            continue
        if name in metrics:
            errors.append(f"{vector}: metric '{name}' appears more than once")
            continue
        if value not in allowed[name]:
            errors.append(f"{vector}: '{value}' is not a valid value for {name} "
                          f"(allowed: {', '.join(allowed[name])})")
        if index[name] < last:
            errors.append(f"{vector}: metric '{name}' is out of Table 23 order")
        last = max(last, index[name])
        metrics[name] = value
    missing = [n for n, group, _ in CVSS4_METRICS if group == "base" and n not in metrics]
    if missing:
        errors.append(f"{vector}: missing mandatory Base metric(s) {', '.join(missing)}")
    return metrics, errors


def cvss4_nomenclature(metrics: dict[str, str]) -> str:
    """CVSS-B, -BT, -BE or -BTE from the metric groups actually set (not X)."""
    groups = {group for name, group, _ in CVSS4_METRICS
              if metrics.get(name, "X") != "X"}
    label = "CVSS-B"
    if "threat" in groups:
        label += "T"
    if "environmental" in groups:
        label += "E"
    return label


def parse_cvss31(vector: str) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    parts = vector.split("/")
    if parts[0] != "CVSS:3.1":
        return {}, [f"{vector}: prefix must be CVSS:3.1"]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or not name or not value:
            errors.append(f"{vector}: malformed component '{part}'")
            continue
        if name not in CVSS31_METRICS:
            errors.append(f"{vector}: unknown metric '{name}'")
            continue
        if name in metrics:
            errors.append(f"{vector}: metric '{name}' appears more than once")
            continue
        if value not in CVSS31_METRICS[name][1]:
            errors.append(f"{vector}: '{value}' is not a valid value for {name}")
        metrics[name] = value
    missing = [n for n, (group, _) in CVSS31_METRICS.items()
               if group == "base" and n not in metrics]
    if missing:
        errors.append(f"{vector}: missing mandatory Base metric(s) {', '.join(missing)}")
    return metrics, errors


def validate_vector(vector: str) -> list[str]:
    if vector.startswith("CVSS:4.0/"):
        return parse_cvss4(vector)[1]
    if vector.startswith("CVSS:3.1/"):
        return parse_cvss31(vector)[1]
    return [f"{vector}: unsupported CVSS version (this validator checks 4.0 and 3.1)"]


def rating_for(score: float) -> str:
    for name, low, high in RATINGS:
        if low <= score <= high:
            return name
    raise ValueError(f"score {score} is outside 0.0-10.0")


def leading_vector(value: str) -> str:
    """The CVSS vector a field value starts with (optionally in backticks)."""
    match = re.match(r"`?(CVSS:[^`\s]+)`?(?:\s|$)", value.strip())
    return match.group(1) if match else value.strip()


def vectors_in(text: str) -> list[str]:
    return [token.rstrip(".") for token in CVSS_TOKEN.findall(text)]


# ---------------------------------------------------------------- Markdown

def strip_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def headings(text: str) -> list[tuple[int, str, int]]:
    """(level, text, line number) for headings outside fenced code."""
    found, marker = [], None
    for number, line in enumerate(text.splitlines(), 1):
        fence = FENCE.match(line)
        if fence:
            mark = fence.group(1)
            if marker is None:
                marker = mark
            elif mark[0] == marker[0] and len(mark) >= len(marker):
                marker = None
            continue
        if marker is None:
            match = HEADING.match(line)
            if match:
                found.append((len(match.group(1)), match.group(2), number))
    return found


def split_row(line: str) -> list[str]:
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [cell.strip() for cell in body.split("|")]


def find_table(text: str, columns: list[str]) -> list[list[str]] | None:
    """Rows of the first table whose header cells equal `columns`."""
    lines = text.splitlines()
    for i, line in enumerate(lines[:-1]):
        if line.lstrip().startswith("|") and split_row(line) == columns:
            if not re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1]):
                continue
            rows = []
            for row in lines[i + 2:]:
                if not row.lstrip().startswith("|"):
                    break
                rows.append(split_row(row))
            return rows
    return None


def field_values(text: str) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for line in text.splitlines():
        match = FIELD_ROW.match(line)
        if match:
            values.setdefault(match.group(1), []).append(match.group(2))
    return values


def sections(text: str, required: list[str]) -> dict[str, str]:
    """Body text under each required H2 heading, up to the next H2."""
    lines = text.splitlines()
    marks = [(n - 1, t) for level, t, n in headings(text) if level == 2]
    out = {}
    for pos, (start, title) in enumerate(marks):
        end = marks[pos + 1][0] if pos + 1 < len(marks) else len(lines)
        if title in required:
            out[title] = "\n".join(lines[start + 1:end])
    return out


# ---------------------------------------------------------------- rules

def check_value(key: str, value: str, schema: dict) -> list[str]:
    rules = schema.get("field_rules", {})
    rule = rules.get(key)
    if rule is None:
        for suffix, suffix_rule in schema.get("suffix_rules", {}).items():
            if key.endswith(suffix):
                rule = suffix_rule
                break
    if not value.strip():
        return [f"field '{key}' is empty"]
    if rule is None:
        return []
    value = value.strip()
    if value in rule.get("also", []):
        return []
    if "enum" in rule and value not in rule["enum"]:
        return [f"field '{key}' value '{value}' is not one of: {', '.join(rule['enum'])}"]
    if "pattern" in rule and not re.fullmatch(rule["pattern"], value):
        return [f"field '{key}' value '{value}' does not match {rule['pattern']}"]
    kind = rule.get("cvss")
    if kind:
        token = leading_vector(value)
        if kind == "4.0" and not token.startswith("CVSS:4.0/"):
            return [f"field '{key}' must hold a CVSS:4.0 vector"]
        if kind == "3.1" and not token.startswith("CVSS:3.1/"):
            return [f"field '{key}' must hold a CVSS:3.1 vector"]
        return validate_vector(token)
    return []


def check_reserved(text: str, schema: dict) -> list[str]:
    errors = []
    reserved = schema["reserved"]
    suffixes = tuple(reserved["domain_suffixes"])
    hosts = set(reserved["allowed_url_hosts"])
    for match in IPV4.finditer(text):
        token = match.group(0)
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if not any(net.subnet_of(r) for r in RESERVED_NETS):
            errors.append(f"address {token} is not in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24")
    for match in EMAIL.finditer(text):
        domain = match.group(1).lower()
        if not (domain.endswith(suffixes) or domain in reserved["domains"]):
            errors.append(f"e-mail domain {domain} is not a reserved example domain")
    for match in URL_HOST.finditer(text):
        host = match.group(1).split(":")[0].lower()
        if host.endswith(suffixes) or host in reserved["domains"] or host in hosts:
            continue
        errors.append(f"URL host {host} is neither reserved nor an allowlisted source host")
    return errors


def cross_checks(spec: dict, fields: dict[str, str], tables: dict[str, list[dict[str, str]]]) -> list[str]:
    errors = []
    for check in spec.get("cross_checks", []):
        kind = check["type"]
        if kind == "nomenclature":
            vector = leading_vector(fields.get(check["vector"], ""))
            label = fields.get(check["label"], "")
            if vector.startswith("CVSS:4.0/"):
                metrics, problems = parse_cvss4(vector)
                if not problems and label != cvss4_nomenclature(metrics):
                    errors.append(f"'{check['label']}' is {label} but the vector's metric groups "
                                  f"make it {cvss4_nomenclature(metrics)}")
            elif label not in check.get("unscored", []):
                errors.append(f"'{check['label']}' is {label} without a CVSS:4.0 vector")
        elif kind == "rating":
            score, rating = fields.get(check["score"], ""), fields.get(check["rating"], "")
            if re.fullmatch(r"\d{1,2}\.\d", score):
                if not 0.0 <= float(score) <= 10.0:
                    errors.append(f"score {score} is outside the CVSS range 0.0-10.0")
                    continue
                expected = rating_for(float(score))
                if rating != expected:
                    errors.append(f"score {score} is rated {expected} on the CVSS scale, not {rating}")
        elif kind == "references":
            known = {row[check["target_key"]] for row in tables.get(check["target"], [])}
            for row in tables.get(check["source"], []):
                if row[check["source_key"]] not in known:
                    errors.append(f"{check['source']} row refers to unknown "
                                  f"{check['target_key']} '{row[check['source_key']]}'")
        elif kind == "covers":
            values = [row[check["key"]] for row in tables.get(check["table"], [])]
            for required in check["values"]:
                if values.count(required) != 1:
                    errors.append(f"table '{check['table']}' must list '{required}' exactly once")
        elif kind == "every_row_matching":
            table = tables.get(check["table"], [])
            wanted = {row[check["key"]] for row in table
                      if row[check["when_key"]] not in check["except_values"]}
            have = {row[check["target_key"]] for row in tables.get(check["target"], [])}
            for value in sorted(wanted - have):
                errors.append(f"{check['table']} row '{value}' has no matching {check['target']} row")
        elif kind == "sum":
            for row in tables.get(check["table"], []):
                try:
                    total = int(row[check["total"]])
                    parts = sum(int(row[p]) for p in check["parts"])
                except ValueError:
                    continue
                if total != parts:
                    errors.append(f"{check['table']} row '{row[check['label']]}': "
                                  f"{check['total']} {total} != sum of parts {parts}")
        elif kind == "requires_when":
            for row in tables.get(check["table"], []):
                if row[check["key"]] in check["values"]:
                    value = fields.get(check["field"], "")
                    if not value or value in check["forbidden"]:
                        errors.append(f"'{check['field']}' must be recorded because a row is "
                                      f"'{row[check['key']]}'")
        else:
            errors.append(f"schema: unknown cross check type '{kind}'")
    return errors


# ---------------------------------------------------------------- files

def validate_template(name: str, spec: dict, schema: dict, root: Path) -> list[str]:
    path = root / spec["template"]
    if not path.is_file():
        return [f"{spec['template']}: missing"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    first = next((line for line in text.splitlines() if line.strip()), "")
    if not first.startswith("# "):
        errors.append("first line must be a single H1 (no front matter)")
    if not re.search(r"^_Last reviewed: \d{4}-\d{2}-\d{2}_$", text, re.M):
        errors.append("missing '_Last reviewed: YYYY-MM-DD_' line")
    if text.count("<!--") != text.count("-->"):
        errors.append("unbalanced <!-- --> guidance comments")
    found = [t for level, t, _ in headings(text) if level == 2]
    for heading in schema["template_core_headings"]:
        if heading not in found:
            errors.append(f"missing core heading '## {heading}'")
    errors += order_errors(found, spec["required_headings"])
    for title, body in sections(text, spec["required_headings"]).items():
        if "<!--" not in body:
            errors.append(f"section '{title}' has no <!-- --> guidance comment")
    declared = list(spec.get("fields", []))
    for table in spec.get("tables", []):
        declared += table["keys"]
    visible = strip_comments(text)
    used = PLACEHOLDER.findall(visible)
    for key in sorted(set(used) - set(declared)):
        errors.append(f"placeholder '{{{{{key}}}}}' is not declared in the schema")
    for key in declared:
        if used.count(key) != 1:
            errors.append(f"placeholder '{{{{{key}}}}}' must appear exactly once (found {used.count(key)})")
    values = field_values(visible)
    for key in spec.get("fields", []):
        if values.get(key) != [f"{{{{{key}}}}}"]:
            errors.append(f"field row for '{key}' must read | Label (`{key}`) | {{{{{key}}}}} |")
    for table in spec.get("tables", []):
        rows = find_table(visible, table["columns"])
        if rows is None:
            errors.append(f"table '{table['id']}' with columns {table['columns']} not found")
        elif [f"{{{{{k}}}}}" for k in table["keys"]] not in rows:
            errors.append(f"table '{table['id']}' needs a placeholder row for {table['keys']}")
    if "## Related Files" not in text:
        errors.append("missing '## Related Files' footer section")
    errors += [f"CVSS: {e}" for v in vectors_in(text) for e in validate_vector(v)]
    errors += check_reserved(text, schema)
    return [f"{spec['template']}: {e}" for e in errors]


def order_errors(found: list[str], required: list[str]) -> list[str]:
    errors = [f"missing required heading '## {h}'" for h in required if h not in found]
    present = [h for h in found if h in required]
    if not errors and present != required:
        errors.append("required headings are out of order: " + " / ".join(present))
    return errors


def validate_example(name: str, spec: dict, schema: dict, root: Path) -> list[str]:
    path = root / spec["example"]
    if not path.is_file():
        return [f"{spec['example']}: missing"]
    text = path.read_text(encoding="utf-8")
    visible = strip_comments(text)
    errors: list[str] = []
    if not text.lstrip().startswith("# "):
        errors.append("first line must be a single H1")
    if not re.search(r"^> \[!NOTE\]\n> \*\*Synthetic example", text, re.M):
        errors.append("missing '> [!NOTE]' banner starting '**Synthetic example'")
    template_link = Path(spec["template"]).name
    if f"(../{template_link})" not in text:
        errors.append(f"must link back to its template (../{template_link})")
    found = [t for level, t, _ in headings(text) if level == 2]
    errors += order_errors(found, spec["required_headings"])
    for leftover in PLACEHOLDER.findall(visible):
        errors.append(f"unfilled placeholder '{{{{{leftover}}}}}'")
    values = field_values(visible)
    fields: dict[str, str] = {}
    for key in spec.get("fields", []):
        got = values.get(key, [])
        if len(got) != 1:
            errors.append(f"field '{key}' must appear exactly once (found {len(got)})")
            continue
        fields[key] = got[0]
        errors += check_value(key, got[0], schema)
    tables: dict[str, list[dict[str, str]]] = {}
    for table in spec.get("tables", []):
        rows = find_table(visible, table["columns"])
        if not rows:
            errors.append(f"table '{table['id']}' is missing or has no rows")
            continue
        parsed = []
        for row in rows:
            if len(row) != len(table["keys"]):
                errors.append(f"table '{table['id']}' row has {len(row)} cells, expected {len(table['keys'])}")
                continue
            record = dict(zip(table["keys"], row))
            for key, value in record.items():
                errors += check_value(key, value, schema)
            parsed.append(record)
        if len(parsed) < table.get("min_rows", 1):
            errors.append(f"table '{table['id']}' needs at least {table.get('min_rows', 1)} row(s)")
        tables[table["id"]] = parsed
    errors += cross_checks(spec, fields, tables)
    errors += [f"CVSS: {e}" for v in vectors_in(text) for e in validate_vector(v)]
    errors += check_reserved(text, schema)
    return [f"{spec['example']}: {e}" for e in errors]


def validate_csv(spec: dict, schema: dict, root: Path) -> list[str]:
    errors: list[str] = []
    columns = spec["columns"]
    owner = schema["templates"][spec["template_id"]]
    table = next(t for t in owner["tables"] if t["id"] == spec["table_id"])
    if len(columns) != len(table["keys"]):
        errors.append(f"schema: CSV columns do not map 1:1 onto table '{table['id']}'")
        return errors
    template_text = strip_comments((root / owner["template"]).read_text(encoding="utf-8"))
    if f"`{','.join(columns)}`" not in template_text:
        errors.append(f"{owner['template']}: must show the CSV header `{','.join(columns)}`")
    for label, rel, filled in (("template", spec["template"], False), ("example", spec["example"], True)):
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel}: missing")
            continue
        text = path.read_text(encoding="utf-8")
        rows = list(csv.reader(text.splitlines()))
        if not rows or rows[0] != columns:
            errors.append(f"{rel}: header must be {','.join(columns)}")
            continue
        if len(rows) < 2:
            errors.append(f"{rel}: needs at least one data row")
        for number, row in enumerate(rows[1:], 2):
            if len(row) != len(columns):
                errors.append(f"{rel}:{number}: {len(row)} cells, expected {len(columns)}")
                continue
            if not filled:
                if row != [f"{{{{{k}}}}}" for k in table["keys"]]:
                    errors.append(f"{rel}:{number}: template row must hold the table placeholders")
                continue
            for key, value in zip(table["keys"], row):
                errors += [f"{rel}:{number}: {e}" for e in check_value(key, value, schema)]
            if PLACEHOLDER.search(",".join(row)):
                errors.append(f"{rel}:{number}: unfilled placeholder")
        errors += [f"{rel}: {e}" for e in check_reserved(text, schema)]
        errors += [f"{rel}: CVSS: {e}" for v in vectors_in(text) for e in validate_vector(v)]
    # The CSV example and the Markdown example must describe the same items.
    md_path = root / owner["example"]
    md_rows = (find_table(strip_comments(md_path.read_text(encoding="utf-8")), table["columns"]) or []) \
        if md_path.is_file() else []
    csv_rows = list(csv.reader((root / spec["example"]).read_text(encoding="utf-8").splitlines()))[1:] \
        if (root / spec["example"]).is_file() else []
    if md_rows and csv_rows and md_rows != csv_rows:
        errors.append(f"{spec['example']}: rows differ from the '{table['id']}' table in {owner['example']}")
    return errors


def load_schema(root: Path) -> dict:
    return json.loads((root / SCHEMA).read_text(encoding="utf-8"))


def validate(root: Path = ROOT) -> dict[str, list[str]]:
    schema = load_schema(root)
    report: dict[str, list[str]] = {}
    for name, spec in schema["templates"].items():
        report[name] = validate_template(name, spec, schema, root) + validate_example(name, spec, schema, root)
    for name, spec in schema.get("csv_companions", {}).items():
        report[f"csv:{name}"] = validate_csv(spec, schema, root)
    listed = {spec[k] for spec in schema["templates"].values() for k in ("template", "example")}
    listed |= {spec[k] for spec in schema.get("csv_companions", {}).values() for k in ("template", "example")}
    extra = []
    for path in sorted((root / "Templates").rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and path.suffix in {".md", ".csv"} and rel not in listed \
                and rel not in schema.get("unvalidated_pages", []):
            extra.append(f"{rel}: not declared in {SCHEMA}")
        if path.is_file() and path.suffix in {".md", ".csv"}:
            if rel in schema.get("unvalidated_pages", []):
                extra += [f"{rel}: {e}" for e in check_reserved(path.read_text(encoding="utf-8"), schema)]
                extra += [f"{rel}: CVSS: {e}" for v in vectors_in(path.read_text(encoding="utf-8"))
                          for e in validate_vector(v)]
    report["inventory"] = extra
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    report = validate(args.root.resolve())
    problems = sum(len(v) for v in report.values())
    if args.json:
        print(json.dumps({"problems": problems, "report": report}, indent=2))
    else:
        for name, errors in report.items():
            print(f"{'FAIL' if errors else 'ok  '} {name}")
            for error in errors:
                print(f"     - {error}")
        print(f"{len(report)} checks, {problems} problem(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
