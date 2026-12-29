#!/usr/bin/env python3
"""Check that section pages and guides follow the layout in STYLE_GUIDE.md, section 5.

Section pages are the README files below the repository root. Each one opens with
the same block (title, navigation, banner, review line and notices), then the same
five headings, then its own content, and ends with See Also and the footer.

Guides are the other Markdown pages. They open with a title, a "Jump to" line when the
page has a checklist, commands or a quick reference, and Purpose; then their own topics;
then See Also and the footer. Field pages (checklists and cheat sheets) are shorter at
the top, so the part people need on site comes first.

The main README has its own layout on purpose and is not checked here.

    python3 tools/check_page_layout.py                 # report problems
    python3 tools/check_page_layout.py --fix-contents  # rewrite contents lists and jump lines first

check_section_navigation.py covers where the navigation links point.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

OPENING = ["🎯 Purpose", "⚙️ Function", "🏆 Goal", "📋 When To Use", "📑 Table Of Contents"]
CONTENTS, SEE_ALSO = OPENING[-1], "📎 See Also"
# When a page has these near its end, they come in this order.
CLOSING = ["⚠️ Security & Legal Disclaimer", "🤝 Contributing", "📚 Resources",
           "🔗 Quick Links", "📊 Repository Statistics"]
STANDARD = {
    "overview": "🧭 Overview", "prerequisites": "🧰 Prerequisites",
    "quick reference": "⚡ Quick Reference", "quick start": "⚡ Quick Start",
    "start here": "🚀 Start Here", "troubleshooting": "🩹 Troubleshooting",
    "limitations": "⚠️ Limitations", "verification record": "✅ Verification Record",
    "best practices": "⭐ Best Practices", "acknowledgments": "🌟 Acknowledgments",
    "feedback & support": "💬 Feedback & Support", "contents": CONTENTS,
    "references": "📚 References", "see also & sources": "📎 See Also & Sources",
}
STANDARD.update({re.sub(r"^\W+", "", h).lower(): h for h in [*OPENING, SEE_ALSO, *CLOSING]})
STANDARD.update(dict.fromkeys((
    "related", "related files", "related guides", "related sections", "related resources",
    "related reading", "related references", "related repository guides", "related flows",
    "related workflows"), SEE_ALSO))
# Not guides: the main README (its own layout), generated files, forms meant to be copied, dated records and archives.
NOT_GUIDES = re.compile(
    r"^(\.github/|Templates/|Cyberdeck/templates/|Repo-Reports/(audits/|[^/]+$)|Scripts/GO/|metadata/"
    r"|(README|LEGAL|NOTICE|CHANGELOG|DOCUMENTATION_INDEX|GLOSSARY)\.md$"
    r"|Programming/script-index\.md$|Compliance/pci-scope-review-template\.md$"
    r"|Documentation/Network-Architecture/templates/)")
# Pages people open on site: checklists, cheat sheets and quick references.
FIELD = re.compile(r"^Checklists/|cheat|quick-reference|field-reference|master-filters", re.I)
# Headings worth reaching in one tap from the top of a guide.
JUMP = re.compile(
    r"checklist|cheat sheet|\bquick|commands?\b|troubleshoot|decision (path|tree)|filters\b|at a glance"
    r"|worksheet|\bprocedures?\b|step[- ]by[- ]step|lookup|what to check|flowchart", re.I)
JUMP_LABEL, JUMP_LIMIT, LONG_GUIDE = "**⚡ Jump to:** ", 6, 300
# Small words that headings also capitalize, as in "When To Use"; "and" is written "&".
SMALL_WORD = re.compile(r"(?<= )(a|an|and|as|at|by|for|from|in|of|on|or|the|to|with)(?= )")
LITERAL = re.compile(r"`[^`]*`|\]\([^)]*\)|<[^>]*>|\"[^\"]*\"")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
ANCHOR = re.compile(r'^\s*(<a id="[^"]+"\s*></a>\s*)+$')


def prose(lines):
    """Yield (index, line) for lines outside fenced code."""
    fence = ""
    for i, line in enumerate(lines):
        mark = FENCE.match(line)
        if mark and not fence:
            fence = mark.group(1)
        elif mark and mark.group(1)[0] == fence[0] and len(mark.group(1)) >= len(fence) \
                and not line.strip().strip(fence[0]):
            fence = ""
        elif not fence:
            yield i, line


def plain(heading):
    """Heading text without its emoji, links or code marks, as shown in a contents list."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    return re.sub(r"^[^\w`(]+", "", text).strip()


def fragment(heading):
    """GitHub's heading address. The invisible U+FE0F after some emoji is kept."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"\*\*|`|(?<!\w)[*_]|[*_](?!\w)", "", text).strip().lower()
    return "".join(c for c in text if c in " -_\ufe0f\u200d\u20e3" or c.isalnum()).replace(" ", "-")


def sections(lines):
    return [(i, line[3:].strip()) for i, line in prose(lines) if line.startswith("## ")]


def addresses(lines):
    """Map each heading's line to its GitHub address, numbering repeats as GitHub does."""
    used, found = {}, {}
    for i, line in prose(lines):
        match = re.match(r"#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not match:
            continue
        base = name = fragment(match.group(1))
        while name in used:
            used[base] += 1
            name = f"{base}-{used[base]}"
        used[name] = 0
        found[i] = name
    return found


def expected_contents(lines, heads):
    names, where = [h for _, h in heads], addresses(lines)
    after = heads[names.index(CONTENTS) + 1:] if CONTENTS in names else []
    return [f"- [{plain(h)}](#{where[i]})" for i, h in after]


def listed_contents(lines):
    """Top-level contents entries without the short descriptions some of them carry."""
    return [re.sub(r"(\]\(#[^)]*\)): .*$", r"\1", line) for line in lines if line.startswith("- ")]


def expected_jump(lines, heads):
    where = addresses(lines)
    skip = {*OPENING, SEE_ALSO, "📎 See Also & Sources", "📚 References"}
    links = [f"[{plain(h)}](#{where[i]})" for i, h in heads if h not in skip and JUMP.search(plain(h))]
    return JUMP_LABEL + " · ".join(links[:JUMP_LIMIT]) if links else None


def contents_span(lines, heads):
    start = next(i for i, h in heads if h == CONTENTS) + 1
    end = next((i for i, _ in heads if i > start), len(lines))
    while end > start and (not lines[end - 1].strip() or ANCHOR.match(lines[end - 1])):
        end -= 1
    return start, end


def fix_contents(text):
    """Rewrite the contents list, keeping descriptions and the indented entries under each entry."""
    lines = text.split("\n")
    heads = sections(lines)
    if CONTENTS not in [h for _, h in heads]:
        return text
    start, end = contents_span(lines, heads)
    full, nested, notes, current = {}, {}, [], None
    for line in lines[start:end]:
        if line.startswith("- "):
            current = listed_contents([line])[0]
            full[current] = line
        elif re.match(r"\s+- ", line) and current:
            nested.setdefault(current, []).append(line)
        elif line.strip():
            notes.append(line)
    fresh = []
    for entry in expected_contents(lines, heads):
        fresh += [full.get(entry, entry), *nested.pop(entry, [])]
    if nested:
        raise ValueError(f"indented contents entries have lost their parent: {nested}")
    return "\n".join(lines[:start] + [""] + fresh + ([""] + notes if notes else []) + lines[end:])


def fix_jump(text):
    """Write the "Jump to" line: update it, add it above the first heading, or drop it."""
    lines = text.split("\n")
    heads = sections(lines)
    wanted, top = expected_jump(lines, heads), heads[0][0] if heads else 0
    old = [i for i in range(top) if lines[i].startswith(JUMP_LABEL)]
    if old:
        lines[old[0]:old[0] + (1 if wanted else 2)] = [wanted] if wanted else []
    elif wanted:
        while top > 0 and (not lines[top - 1].strip() or ANCHOR.match(lines[top - 1])):
            top -= 1
        lines[top:top] = ["", wanted]
    return "\n".join(lines)


def standard_names(lines):
    for i, line in prose(lines):
        small = SMALL_WORD.search(LITERAL.sub("x", line)) if re.match(r"#{1,6} ", line) else None
        if small:
            use = "&" if small.group() == "and" else small.group().capitalize()
            yield i + 1, f"write '{use}' instead of '{small.group()}' in '{line}'"
    for i, heading in sections(lines):
        wanted = STANDARD.get(plain(heading).lower().replace(" and ", " & "))
        if wanted and wanted != heading:
            yield i + 1, f"heading '{heading}' should be '{wanted}'"


def heading_style(lines, heads):
    for i, heading in heads:
        if re.match(r"[\w`\[]", heading):
            yield i + 1, f"heading '{heading}' needs an emoji"
        j = i - 1
        while j > 0 and (not lines[j].strip() or ANCHOR.match(lines[j])):
            j -= 1
        if lines[j].strip() == "---" and heading != OPENING[0]:
            yield j + 1, f"remove the rule above '{heading}'; the heading already draws one"


def check_section(text):
    lines = text.split("\n")
    problems = list(standard_names(lines))
    heads = sections(lines)
    names = [h for _, h in heads]
    if names[:len(OPENING)] != OPENING:
        problems.append((heads[0][0] + 1 if heads else 1,
                         "the page must open with: " + ", ".join(OPENING)))
    if not names or names[-1] != SEE_ALSO:
        problems.append((heads[-1][0] + 1 if heads else 1, f"the last heading must be '{SEE_ALSO}'"))

    top = lines[:heads[0][0] if heads else len(lines)]
    while top and (not top[-1].strip() or ANCHOR.match(top[-1])):
        top.pop()
    shape = re.sub(r"<!-- (section-navigation|/section-navigation) -->", r"@\1", "\n".join(top))
    order = [("title", re.search(r"^# (.*)$", shape, re.M)),
             ("navigation", re.search(r"^@section-navigation$", shape, re.M)),
             ("banner", re.search(r'^<div align="center">$(.*?)^</div>$', shape, re.M | re.S)),
             ("rule under the banner", re.search(r"^---$", shape, re.M))]
    missing = [name for name, found in order if not found]
    if missing:
        problems.append((1, "missing at the top: " + ", ".join(missing)))
    else:
        if [m.start() for _, m in order] != sorted(m.start() for _, m in order):
            problems.append((1, "the top must run: " + ", ".join(name for name, _ in order)))
        title, _, banner, rule = (m for _, m in order)
        if re.match(r"\w", title.group(1)):
            problems.append((1, "the title needs an emoji"))
        for part, pattern in (("tagline", r"^\*\*[^*]"), ("'Part of' line", r"Part of "),
                              ("badge", r"img\.shields\.io|^\*\*Section:\*\*")):
            if not re.search(pattern, banner.group(1), re.M):
                problems.append((1, f"the banner needs a {part}"))
        for line in shape[rule.end():].split("\n"):
            if line.strip() and not line.startswith((">", "_Last reviewed:", "**Prerequisites:**", "**CI ")):
                problems.append((1, "only the review line, notices and prerequisites go between the banner "
                                    f"and Purpose: {line[:60]!r}"))
                break

    problems += heading_style(lines, heads)
    closing = [h for h in names if h in CLOSING]
    if closing != sorted(closing, key=CLOSING.index):
        problems.append((1, "closing headings out of order; use: " + ", ".join(CLOSING)))
    if CONTENTS in names:
        start, end = contents_span(lines, heads)
        if listed_contents(lines[start:end]) != expected_contents(lines, heads):
            problems.append((start, "contents list differs from the headings; run "
                                    "python3 tools/check_page_layout.py --fix-contents"))
    return problems


def check_guide(path, text):
    lines = text.split("\n")
    problems = list(standard_names(lines))
    heads = sections(lines)
    names = [h for _, h in heads]
    levels = [(i, len(re.match("#+", line).group()), line) for i, line in prose(lines)
              if re.match(r"#{1,6} ", line)]
    if not lines[0].startswith("# "):
        problems.append((1, "the page must start with its '#' title"))
    elif re.match(r"[\w`\[]", lines[0][2:]):
        problems.append((1, "the title needs an emoji"))
    for i, level, line in levels[1:]:
        if level == 1:
            problems.append((i + 1, "a page has one '#' title; use '##' for its parts"))
    for (_, before, _), (i, level, line) in zip(levels, levels[1:]):
        if level > before + 1:
            problems.append((i + 1, f"'{line}' skips a heading level"))

    field = bool(FIELD.search(path))
    opening = [OPENING[0], OPENING[3], CONTENTS] if field else OPENING
    if names[:1] != [OPENING[0]]:
        problems.append((heads[0][0] + 1 if heads else 1, f"the first heading must be '{OPENING[0]}'"))
    present = [h for h in opening if h in names]
    if names[:len(present)] != present:
        problems.append((1, "these headings come first, in this order: " + ", ".join(present)))
    if field and [h for h in OPENING[1:3] if h in names[:len(present) + 1]] and len(names) > len(present) + 1:
        problems.append((1, "on a checklist or cheat sheet, Function and Goal go after the working part"))
    if CONTENTS in names:
        start, end = contents_span(lines, heads)
        if listed_contents(lines[start:end]) != expected_contents(lines, heads):
            problems.append((start, "contents list differs from the headings; run "
                                    "python3 tools/check_page_layout.py --fix-contents"))
    elif len(lines) > LONG_GUIDE:
        problems.append((1, f"a guide over {LONG_GUIDE} lines needs '{CONTENTS}'"))
    top = lines[:heads[0][0] if heads else len(lines)]
    jump = [line for line in top if line.startswith(JUMP_LABEL)]
    wanted = expected_jump(lines, heads)
    if jump != ([wanted] if wanted else []):
        problems.append((1, f"the 'Jump to' line above Purpose should read: {wanted}" if wanted
                         else "remove the 'Jump to' line; the page has nothing for it to reach"))
    if not names or not names[-1].startswith(SEE_ALSO):
        problems.append((heads[-1][0] + 1 if heads else 1, f"the last heading must be '{SEE_ALSO}'"))
    problems += heading_style(lines, heads)

    tail = text.rstrip().split("\n")[-3:]
    if len(tail) < 3 or tail[0] != "<!-- guide-footer -->" or tail[2] != "<!-- /guide-footer -->":
        problems.append((text.rstrip().count("\n") + 1, "the page must end with the marked guide footer"))
    return problems


def is_section(path):
    return "/" in path and path.lower().endswith("/readme.md")


def check(path, text):
    if is_section(path):
        return check_section(text)
    return [] if NOT_GUIDES.match(path) else check_guide(path, text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--fix-contents", action="store_true",
                        help="rewrite contents lists and jump lines, then check")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    raw = subprocess.check_output(["git", "ls-files", "-z", "--", "*.md"], cwd=root)
    pages = problems = 0
    for path in sorted(p.decode("utf-8") for p in raw.split(b"\0") if p):
        text = (root / path).read_text(encoding="utf-8")
        if args.fix_contents and (is_section(path) or not NOT_GUIDES.match(path)):
            fixed = fix_contents(text) if is_section(path) else fix_jump(fix_contents(text))
            if fixed != text:
                (root / path).write_text(fixed, encoding="utf-8")
                text = fixed
        pages += 1
        for line, message in check(path, text):
            problems += 1
            print(f"{path}:{line}: {message}")
    print(f"Page layout: {pages} Markdown pages; {problems} problems.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
