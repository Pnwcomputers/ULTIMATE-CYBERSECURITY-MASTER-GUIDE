#!/usr/bin/env python3
"""Check metadata/pages.yml and generate the browse pages and JSON export from it.

The metadata lives beside the guides rather than in front matter, because GitHub
draws front matter as a table above the page. Every value has to be supported by
the page it describes: technique IDs must be cited there, an evidence status must
quote the page's own statement, and titles and review dates are read from the page
instead of being typed twice. Standard library only; no network access.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import posixpath
import re
import sys
from urllib.parse import quote, unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wiki import clean_title  # noqa: E402
from content_freshness_audit import (  # noqa: E402
    GENERATED, H1, REVIEW, exclusion, markdown_inventory, prose_lines, to_date)

ROOT = Path(__file__).resolve().parents[1]
DATA = "metadata/pages.yml"
VOCABULARY = "metadata/vocabulary.json"
TECHNIQUES = "metadata/attack-techniques.json"
EXPORT = "metadata/pages.json"
VIEWS = ("metadata/by-role.md", "metadata/by-level.md", "metadata/by-evidence.md", "metadata/by-technique.md")
FIELDS = {"roles": list, "level": str, "time": str, "evidence": str,
          "evidence_quote": str, "attack": list, "variants": list}
NOT_GUIDES = ("metadata/", "Repo-Reports/", ".github/", "tests/", "tools/")
# MITRE ATLAS IDs (AML.T0000) are a different catalogue and must not match.
TECHNIQUE = re.compile(r"(?<![\w.])T\d{4}(?:\.\d{3})?(?![\w.]*\w)")
DURATION = re.compile(r"\d+(?:-\d+)? (?:min|h|days?)")
PAGE_LINE = re.compile(r"^(\S.*\.md):$")
FIELD_LINE = re.compile(r"^  ([a-z_]+): (\S.*)$")
LINK = re.compile(r"\]\(([^)\s]+)")
LAB_RECORD = re.compile(r"verification record|LAB-VERIFICATION-MATRIX", re.I)


def parse(text: str) -> tuple[dict[str, dict], list[str]]:
    """Read the small YAML subset pages.yml uses: page keys, then plain, quoted or [list] fields."""
    pages: dict[str, dict] = {}
    errors: list[str] = []
    current: dict | None = None
    previous = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        where = f"{DATA}:{number}"
        if not line or line.lstrip().startswith("#"):
            continue
        if match := PAGE_LINE.match(line):
            page = match[1]
            if page in pages:
                errors.append(f"{where}: {page} is listed twice")
            elif page.casefold() < previous.casefold():
                errors.append(f"{where}: keep pages in alphabetical order; {page} is out of place")
            previous = page
            current = pages.setdefault(page, {})
            continue
        match = FIELD_LINE.match(line)
        if not match or current is None:
            errors.append(f"{where}: expected 'path.md:' or '  field: value'")
            continue
        name, value = match.groups()
        if name not in FIELDS:
            errors.append(f"{where}: unknown field '{name}'; use one of {', '.join(FIELDS)}")
            continue
        if name in current:
            errors.append(f"{where}: field '{name}' is repeated")
            continue
        if value.startswith("["):
            parsed = [item.strip() for item in value[1:-1].split(",")] if value.endswith("]") else None
            if not parsed or not all(parsed) or len(set(parsed)) != len(parsed):
                errors.append(f"{where}: '{name}' needs a one-line list such as [a, b] without repeats")
                continue
        elif value.startswith('"'):
            try:
                parsed = json.loads(value)
            except ValueError:
                errors.append(f"{where}: '{name}' has a broken quoted string")
                continue
        else:
            parsed = value
            if re.search(r": | #|^[\[\]{}&*!|>'%@`,-]", value):
                errors.append(f"{where}: put the value of '{name}' in double quotes")
                continue
        if not isinstance(parsed, FIELDS[name]):
            errors.append(f"{where}: '{name}' should be a {'list' if FIELDS[name] is list else 'single value'}")
            continue
        current[name] = parsed
    return pages, errors


def linked(page: str, text: str) -> set[str]:
    out = set()
    for target in LINK.findall(text):
        path = unquote(target.split("#")[0])
        if path and not re.match(r"[a-z][a-z0-9+.-]*:", path, re.I):
            out.add(posixpath.normpath(posixpath.join(posixpath.dirname(page), path)))
    return out


def section_roles(page: str, vocabulary: dict) -> list[str]:
    rules = vocabulary["section_roles"]
    best = max((prefix for prefix in rules if page.startswith(prefix)), key=len, default=None)
    return rules[best] if best else []


def lint(root: Path, pages: dict[str, dict], vocabulary: dict, techniques: dict) -> list[str]:
    errors = []
    known = set(markdown_inventory(root))
    roles, levels, evidence = vocabulary["roles"], vocabulary["levels"], vocabulary["evidence"]
    for prefix, names in vocabulary["section_roles"].items():
        errors += [f"{VOCABULARY}: section {prefix} uses unknown role '{r}'" for r in names if r not in roles]
        if not any(page.startswith(prefix) for page in known):
            errors.append(f"{VOCABULARY}: section {prefix} matches no page")
    for page, entry in pages.items():
        def fail(message: str) -> None:
            errors.append(f"{page}: {message}")
        if page not in known:
            fail("no such page; paths are case-sensitive")
            continue
        if not entry:
            fail("has no fields; add one or remove the entry")
        text = (root / page).read_text(encoding="utf-8-sig")
        for role in entry.get("roles", []):
            if role not in roles:
                fail(f"unknown role '{role}'; use one of {', '.join(roles)}")
        if "level" in entry and entry["level"] not in levels:
            fail(f"unknown level '{entry['level']}'; use one of {', '.join(levels)}")
        if "time" in entry and not DURATION.fullmatch(entry["time"]):
            fail("time should look like '30 min', '2-4 h' or '3 days'")
        if ("evidence" in entry) != ("evidence_quote" in entry):
            fail("evidence and evidence_quote go together: quote the page's own statement")
        elif "evidence" in entry:
            if entry["evidence"] not in evidence:
                fail(f"unknown evidence status '{entry['evidence']}'; use one of {', '.join(evidence)}")
            if entry["evidence_quote"] not in text:
                fail("evidence_quote is no longer on the page; check the page's status, then update both")
            if entry["evidence"] in ("lab", "production") and not LAB_RECORD.search(text):
                fail(f"'{entry['evidence']}' needs a Verification Record on the page or a link to the lab matrix")
        cited = set(TECHNIQUE.findall(text))
        for technique in entry.get("attack", []):
            record = techniques["techniques"].get(technique)
            if technique not in cited:
                fail(f"{technique} is not cited on the page")
            if not record:
                fail(f"{technique} is not in ATT&CK v{techniques['version']}")
            elif record["status"] != "active":
                now = f"; now {record['replaced_by']}" if record.get("replaced_by") else ""
                fail(f"{technique} is {record['status']} in ATT&CK v{techniques['version']}{now}")
        for variant in entry.get("variants", []):
            if variant not in known:
                fail(f"variant {variant} does not exist")
                continue
            if "variants" in pages.get(variant, {}):
                fail(f"variant {variant} lists variants too; only the canonical page should")
            if variant not in linked(page, text):
                fail(f"should link to its variant {variant}")
            if page not in linked(variant, (root / variant).read_text(encoding="utf-8-sig")):
                fail(f"variant {variant} should link back to this canonical page")
    return errors


def details(root: Path, page: str) -> tuple[str, str | None]:
    title, reviewed = "", None
    for number, line in prose_lines((root / page).read_text(encoding="utf-8-sig")):
        if not title and H1.match(line):
            title = re.sub(r"^[^\w(]+", "", clean_title(line))
        if not reviewed and number <= 60 and (match := REVIEW.match(line)) and (date := to_date(match)):
            reviewed = date.isoformat() if date <= dt.date.today() else None
    return title or posixpath.basename(page), reviewed


def link(root: Path, page: str) -> str:
    title = details(root, page)[0].replace("[", "(").replace("]", ")").replace("|", "/")
    return f"[{title}](../{quote(page, safe='/')})"


def plain(quote_text: str) -> str:
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", quote_text).replace("|", "/")


def views(root: Path, pages: dict[str, dict], vocabulary: dict, techniques: dict) -> dict[str, str]:
    roles, levels, evidence = vocabulary["roles"], vocabulary["levels"], vocabulary["evidence"]
    known = markdown_inventory(root)

    def note(page: str) -> str:
        entry = pages.get(page, {})
        parts = [levels[entry["level"]]["label"]] if "level" in entry else []
        parts += [entry["time"]] if "time" in entry else []
        parts += [evidence[entry["evidence"]]["label"]] if "evidence" in entry else []
        return " · ".join(parts)

    def document(title: str, intro: list[str], body: list[str]) -> str:
        return "\n".join([
            f"# {title}", "", f"<!-- Generated by tools/guide_metadata.py from {DATA}. Do not edit. -->", "",
            *intro, "", *body, "", "---", "",
            "[Guide Metadata](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | "
            "[Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)", ""])

    seeded = ("Only guides with an entry in [pages.yml](./pages.yml) are listed, so a missing guide means "
              "\"not labelled yet\", not \"does not qualify\".")
    out = {}

    body = []
    for key, role in roles.items():
        sections = [p for p, names in vocabulary["section_roles"].items() if key in names]
        rows = []
        for prefix in sections:
            index = next((p for p in known if p.casefold() == (prefix + "readme.md").casefold()), None)
            if index:
                rows.append(f"| {link(root, index)} | Section index: `{prefix}` |")
        for page, entry in pages.items():
            if key in entry.get("roles", section_roles(page, vocabulary)):
                extra = note(page)
                if extra or "roles" in entry:
                    rows.append(f"| {link(root, page)} | {extra or '`' + posixpath.dirname(page) + '/`'} |")
        if rows:
            body += [f"## {role['label']}", "", role["description"], "", "| Guide | Details |", "|---|---|", *rows, ""]
    out[VIEWS[0]] = document("Browse Guides By Role", [
        "Section indexes come first because they cover the most ground; individually labelled guides follow. "
        "For a step-by-step route, use the paths in [Start Here](../START_HERE.md#-choose-your-path).", "", seeded], body[:-1])

    body = []
    for key, level in levels.items():
        rows = [f"| {link(root, p)} | {', '.join(roles[r]['label'] for r in e.get('roles', section_roles(p, vocabulary))) or '—'} |"
                for p, e in pages.items() if e.get("level") == key]
        if rows:
            body += [f"## {level['label']}", "", level["description"], "", "| Guide | Roles |", "|---|---|", *rows, ""]
    out[VIEWS[1]] = document("Browse Guides By Level", [seeded], body[:-1])

    body = []
    for key, status in evidence.items():
        rows = [f"| {link(root, p)} | \"{plain(e['evidence_quote'])}\" |"
                for p, e in pages.items() if e.get("evidence") == key]
        if rows:
            body += [f"## {status['label']}", "", status["description"], "", "| Guide | What The Page Says |", "|---|---|", *rows, ""]
    out[VIEWS[2]] = document("Browse Guides By Evidence Status", [
        "Statuses follow the [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md#evidence--confidence-labels). "
        "Each row quotes the guide's own statement. A status covers what that statement covers and nothing more.", "", seeded], body[:-1])

    users: dict[str, list[str]] = {}
    for page, entry in pages.items():
        for technique in entry.get("attack", []):
            users.setdefault(technique, []).append(page)
    rows = []
    for technique in sorted(users):
        record = techniques["techniques"][technique]
        url = "https://attack.mitre.org/techniques/" + technique.replace(".", "/")
        rows.append(f"| [{technique}]({url}) {record['name']} | " + " · ".join(link(root, p) for p in users[technique]) + " |")
    out[VIEWS[3]] = document("Browse Guides By ATT&CK Technique", [
        f"Guides that cite a [MITRE ATT&CK](https://attack.mitre.org/) technique, checked against ATT&CK v{techniques['version']}. "
        "A citation means the guide discusses the technique; it is not a claim of detection or test coverage.", "", seeded, "",
        techniques["notice"]], ["| Technique | Guides |", "|---|---|", *rows])
    return out


def export(root: Path, pages: dict[str, dict], vocabulary: dict, techniques: dict) -> str:
    items = []
    for page in markdown_inventory(root):
        if page in GENERATED or page.startswith(NOT_GUIDES) or exclusion(page):
            continue
        title, reviewed = details(root, page)
        entry = pages.get(page, {})
        item = {"path": page, "title": title, "last_reviewed": reviewed,
                "roles": entry.get("roles", section_roles(page, vocabulary))}
        item.update({k: v for k, v in entry.items() if k != "roles"})
        items.append(item)
    head = {"about": f"Generated by tools/guide_metadata.py from {DATA}. last_reviewed is read from each page; null means the page has no standard review line.",
            "attack_version": techniques["version"], "attack_notice": techniques["notice"]}
    lines = ",\n".join("    " + json.dumps(item, ensure_ascii=False) for item in items)
    return json.dumps(head, ensure_ascii=False, indent=2)[:-2] + f',\n  "pages": [\n{lines}\n  ]\n}}\n'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Fail on invalid metadata or stale browse pages; write nothing")
    args = parser.parse_args()
    vocabulary = json.loads((ROOT / VOCABULARY).read_text(encoding="utf-8"))
    techniques = json.loads((ROOT / TECHNIQUES).read_text(encoding="utf-8"))
    pages, errors = parse((ROOT / DATA).read_text(encoding="utf-8"))
    errors += lint(ROOT, pages, vocabulary, techniques)
    if errors:
        print("\n".join(errors))
        print(f"Guide metadata: {len(errors)} problems. Field rules are in metadata/README.md.")
        return 1
    wanted = views(ROOT, pages, vocabulary, techniques)
    exported = export(ROOT, pages, vocabulary, techniques)

    def current(name: str, text: str) -> bool:
        path = ROOT / name
        return path.is_file() and path.read_text(encoding="utf-8") == text

    if args.check:
        stale = [name for name, text in wanted.items() if not current(name, text)]
        if not current(EXPORT, exported):
            # Changes whenever any title or review date does, so housekeeping refreshes it weekly.
            print(f"note: {EXPORT} is behind; weekly housekeeping will refresh it")
        if stale:
            print("Out of date: " + ", ".join(stale) + ". Run python tools/guide_metadata.py")
            return 1
        print(f"Guide metadata: {len(pages)} pages checked, browse pages current.")
        return 0
    for name, text in {**wanted, EXPORT: exported}.items():
        (ROOT / name).write_text(text, encoding="utf-8")
    print(f"Guide metadata: {len(pages)} pages checked; wrote {len(wanted)} browse pages and {EXPORT}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
