#!/usr/bin/env python3
"""Check that section pages and guides follow the layout in STYLE_GUIDE.md, section 5.

Section pages are the README files below the repository root. Each one opens with
the same block (title, navigation, banner, review line and notices), then the same
five headings, then its own content, and ends with See Also and the footer.

Guides are the other Markdown pages. They keep their own structure; only the shared
headings (for example "See Also") and the footer have to match.

    python3 tools/check_page_layout.py                 # report problems
    python3 tools/check_page_layout.py --fix-contents  # rewrite contents lists first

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
# Not guides: generated files, forms meant to be copied, dated records and archives.
NOT_GUIDES = re.compile(
    r"^(\.github/|Templates/|Cyberdeck/templates/|Repo-Reports/(audits/|[^/]+$)|Scripts/GO/|metadata/"
    r"|(README|LEGAL|NOTICE|CHANGELOG|DOCUMENTATION_INDEX|GLOSSARY)\.md$"
    r"|Programming/script-index\.md$|Compliance/pci-scope-review-template\.md$"
    r"|Documentation/Network-Architecture/templates/)")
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


def expected_contents(heads):
    names = [h for _, h in heads]
    after = names[names.index(CONTENTS) + 1:] if CONTENTS in names else []
    return [f"- [{plain(h)}](#{fragment(h)})" for h in after]


def contents_span(lines, heads):
    start = next(i for i, h in heads if h == CONTENTS) + 1
    end = next((i for i, _ in heads if i > start), len(lines))
    while end > start and (not lines[end - 1].strip() or ANCHOR.match(lines[end - 1])):
        end -= 1
    return start, end


def fix_contents(text):
    """Rewrite the contents list, keeping indented entries under the entry they follow."""
    lines = text.split("\n")
    heads = sections(lines)
    if CONTENTS not in [h for _, h in heads]:
        return text
    start, end = contents_span(lines, heads)
    nested, current = {}, None
    for line in lines[start:end]:
        if line.startswith("- "):
            current = line
        elif line.strip() and current:
            nested.setdefault(current, []).append(line)
    fresh = []
    for entry in expected_contents(heads):
        fresh += [entry, *nested.pop(entry, [])]
    if nested:
        raise ValueError(f"indented contents entries have lost their parent: {nested}")
    return "\n".join(lines[:start] + [""] + fresh + lines[end:])


def standard_names(lines):
    for i, heading in sections(lines):
        wanted = STANDARD.get(plain(heading).lower().replace(" and ", " & "))
        if wanted and wanted != heading:
            yield i + 1, f"heading '{heading}' should be '{wanted}'"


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

    for i, heading in heads:
        if re.match(r"[\w`\[]", heading):
            problems.append((i + 1, f"heading '{heading}' needs an emoji"))
        j = i - 1
        while j > 0 and (not lines[j].strip() or ANCHOR.match(lines[j])):
            j -= 1
        if lines[j].strip() == "---" and heading != OPENING[0]:
            problems.append((j + 1, f"remove the rule above '{heading}'; the heading already draws one"))
    closing = [h for h in names if h in CLOSING]
    if closing != sorted(closing, key=CLOSING.index):
        problems.append((1, "closing headings out of order; use: " + ", ".join(CLOSING)))
    if CONTENTS in names:
        start, end = contents_span(lines, heads)
        listed = [line for line in lines[start:end] if line.startswith("- ")]
        if listed != expected_contents(heads):
            problems.append((start, "contents list differs from the headings; run "
                                    "python3 tools/check_page_layout.py --fix-contents"))
    return problems


def check_guide(text):
    problems = list(standard_names(text.split("\n")))
    tail = text.rstrip().split("\n")[-3:]
    if len(tail) < 3 or tail[0] != "<!-- guide-footer -->" or tail[2] != "<!-- /guide-footer -->":
        problems.append((text.rstrip().count("\n") + 1, "the page must end with the marked guide footer"))
    return problems


def check(path, text):
    if "/" in path and path.lower().endswith("/readme.md"):
        return check_section(text)
    return [] if NOT_GUIDES.match(path) else check_guide(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--fix-contents", action="store_true",
                        help="rewrite the contents list of every section page, then check")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    raw = subprocess.check_output(["git", "ls-files", "-z", "--", "*.md"], cwd=root)
    pages = problems = 0
    for path in sorted(p.decode("utf-8") for p in raw.split(b"\0") if p):
        text = (root / path).read_text(encoding="utf-8")
        if args.fix_contents and "/" in path and path.lower().endswith("/readme.md"):
            fixed = fix_contents(text)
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
