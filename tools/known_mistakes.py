#!/usr/bin/env python3
"""Stop known mistakes from coming back.

Checks the guides and scripts for three things:

1. the wrong commands and missing warnings listed in tools/known-mistakes.toml;
2. shell blocks whose commands are all commented out, so pasting them does nothing;
3. scripts copied from another project that NOTICE.md does not credit.

    python -B tools/known_mistakes.py             report; exit 1 when something is found
    python -B tools/known_mistakes.py --fix       apply the entries that have one safe answer
    python -B tools/known_mistakes.py --add-source NAME URL LICENSE FOLDER
                                                  record another project's scripts (hashes only)

It reads files and never runs them. Python 3.11 or newer, standard library only.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
RULES = "tools/known-mistakes.toml"
SOURCES = "tools/known-sources.json"
NOTICE = "NOTICE.md"

SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".ps1", ".bat", ".cmd", ".c", ".go", ".rb", ".pl", ".js"}
SHELL_LANGS = {"bash", "sh", "shell", "zsh", "console"}
# Archived code, generated text, dated reports, and the files that quote the mistakes.
SKIP_PREFIXES = ("Scripts/GO/", "Repo-Reports/", "metadata/", "tools/known", "tools/tests/", "tests/")
SKIP_FILES = {"CHANGELOG.md", "DOCUMENTATION_INDEX.md"}

FENCE = re.compile(r"^\s*(?:>\s*)*(`{3,}|~{3,})\s*([\w+-]*)")
ALLOW = re.compile(r"known-mistake-ok:\s*([a-z0-9-]+)")
# A header that names an outside author or project. Checked in the first lines of a script.
FOREIGN = re.compile(
    r"(?i)\b(?:copied|adapted|taken|borrowed|ported|derived)\s+from\b.*(?:https?://|github\.com)|"
    r"\blicen[sc]e:|\bSPDX-License-Identifier:|\bcopyright\s+(?:\(c\)|©|\d{4})")
OWNER = re.compile(r"(?i)pacific northwest computers|pnw ?computers|\bPNWC\b|pienkowski")

# Hashes kept per outside file (the lowest ones, a stable sample), and how many must be present.
KEEP, MIN_SHARED, MIN_RATIO = 40, 5, 0.6


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str
    source: str = ""
    fixable: bool = False


@dataclass
class Rule:
    id: str
    why: str
    source: str
    pattern: re.Pattern
    fix: str | None = None
    langs: frozenset = frozenset()
    prose: bool = False
    unless: re.Pattern | None = None

    def applies(self, lang: str | None) -> bool:
        """*lang* is a code block's label, "script" for a script file, or None for prose."""
        if lang is None:
            return self.prose
        return not self.langs or lang in self.langs


def load_rules(root: Path = ROOT) -> tuple[list[Rule], dict]:
    data = tomllib.loads((root / RULES).read_text(encoding="utf-8"))
    rules = []
    for item in data["mistake"]:
        rules.append(Rule(
            id=item["id"], why=item["why"], source=item["source"], pattern=re.compile(item["pattern"]),
            fix=item.get("fix"), langs=frozenset(item.get("langs", ())), prose=item.get("prose", False),
            unless=re.compile(item["unless"]) if "unless" in item else None))
    return rules, data["commented_commands"]


def tracked(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0")
            if p and not p.startswith(SKIP_PREFIXES) and p not in SKIP_FILES]


def read(path: Path) -> str:
    """Text with its own line endings kept, so a fix changes nothing else."""
    with path.open(encoding="utf-8", errors="surrogateescape", newline="") as handle:
        return handle.read()


def labelled_lines(path: str, text: str):
    """Yield (index, line, language, block start index or None, is a fence line)."""
    lines = text.split("\n")
    if not path.endswith(".md"):
        for index, line in enumerate(lines):
            yield index, line, "script", None, False
        return
    fence, lang, start = "", None, None
    for index, line in enumerate(lines):
        match = FENCE.match(line)
        if match and not fence:
            fence, lang, start = match.group(1), match.group(2).lower() or "text", index
            yield index, line, None, start, True
        elif match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence) and not match.group(2):
            yield index, line, None, start, True
            fence, lang, start = "", None, None
        else:
            yield index, line, lang, start, False


def allowed(lines: list[str], index: int, start: int | None, rule: str) -> bool:
    """True when the line before this one, or before its code block, allows *rule*."""
    for spot in {index, index - 1, start - 1 if start is not None else index}:
        if spot >= 0 and rule in ALLOW.findall(lines[spot]):
            return True
    return False


def check_text(path: str, text: str, rules: list[Rule], commented: dict, fix: bool = False) -> tuple[list[Finding], str]:
    """Return the findings for one file and its text, corrected when *fix* is set."""
    lines = text.split("\n")
    active = [r for r in rules if r.pattern.search(text) or "^" in r.pattern.pattern]
    active = [r for r in active if not (r.unless and r.unless.search(text))]
    findings, block = [], []
    commands = set(commented["commands"])
    for index, line, lang, start, is_fence in labelled_lines(path, text):
        if is_fence:
            if block and start != index:
                hit = commented_command(block, commands)
                if hit is not None and not allowed(lines, hit, start, "commented-commands"):
                    findings.append(Finding(path, hit + 1, "commented-commands", commented["why"], commented["source"]))
            block = []
            continue
        if lang in SHELL_LANGS:
            block.append((index, line))
        for rule in active:
            if not rule.applies(lang) or not rule.pattern.search(line.rstrip("\r")):
                continue
            if allowed(lines, index, start, rule.id):
                continue
            findings.append(Finding(path, index + 1, rule.id, rule.why, rule.source, rule.fix is not None))
            if fix and rule.fix is not None:
                line = lines[index] = rule.pattern.sub(rule.fix, line)
    return findings, "\n".join(lines)


def commented_command(block: list[tuple[int, str]], commands: set[str]) -> int | None:
    """Line of the first commented command when nothing in the block would run."""
    first = None
    for index, line in block:
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.startswith("#") or stripped.startswith("#!"):
            return None
        words = stripped.lstrip("#").split()
        # "nmap finds hosts" is a sentence; a command is followed by an option, a path, an address or nothing.
        if first is None and words and words[0] in commands and (
                len(words) == 1 or re.match(r"[-\[/<$\"'\d]|\S*[./:_=]\S|\S*\d|(?:start|stop|enum|dns|install)$", words[1])):
            first = index
    return first


# --- Copied scripts ---------------------------------------------------------

def fingerprint(text: str) -> set[str]:
    """Short hashes of the meaningful lines; comments, blanks and very short lines are left out."""
    found = set()
    for line in text.splitlines():
        line = re.sub(r"\s+", " ", line.strip())
        if len(line) >= 8 and not line.startswith(("#", "//", "/*", "*", "::", "<!--")):
            found.add(hashlib.sha256(line.encode("utf-8", "surrogateescape")).hexdigest()[:10])
    return found


def credited(path: str, notice: str) -> bool:
    """NOTICE.md lists files in backticks, by full path or by name below a folder it has just named."""
    if f"`{path}`" in notice:
        return True
    folder = ""
    for token in re.findall(r"`([^`\n]+)`", notice):
        if token.endswith("/"):
            folder = token
        elif folder and str(PurePosixPath(folder) / token) == path:
            return True
        elif "/" in token and PurePosixPath(token).suffix in SCRIPT_SUFFIXES and not token.startswith("Examples/"):
            folder = token.rsplit("/", 1)[0]
    return False


def check_sources(root: Path, paths: list[str]) -> list[Finding]:
    notice = read(root / NOTICE)
    projects = json.loads((root / SOURCES).read_text(encoding="utf-8"))["projects"]
    known = [(p["name"], p["license"], name, set(marks)) for p in projects for name, marks in p["files"].items()]
    findings = []
    for path in paths:
        if PurePosixPath(path).suffix.lower() not in SCRIPT_SUFFIXES or credited(path, notice):
            continue
        text = read(root / path)
        lines = text.split("\n")
        if any("copied-script" in ALLOW.findall(line) for line in lines[:15]):
            continue
        mine, best = fingerprint(text), None
        for project, license_name, name, marks in known:
            shared = len(mine & marks)
            ratio = shared / len(marks)
            if shared >= MIN_SHARED and ratio >= MIN_RATIO and (best is None or ratio > best[0]):
                best = (ratio, project, license_name, name)
        if best:
            findings.append(Finding(path, 1, "copied-script",
                                    f"It contains {best[0]:.0%} of the lines sampled from {best[3]} in {best[1]} ({best[2]}). "
                                    f"Credit it in {NOTICE} and in the file's first lines."))
            continue
        for index, line in enumerate(lines[:15]):
            if FOREIGN.search(line) and not OWNER.search(line):
                findings.append(Finding(path, index + 1, "copied-script",
                                        f"The header names an outside source or license, but {NOTICE} does not list the file."))
                break
    return findings


def add_source(root: Path, name: str, url: str, license_name: str, folder: Path) -> int:
    target = root / SOURCES
    data = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {
        "about": "Hashes of code lines from projects that scripts here were copied from. No code is stored. "
                 "Add one with: python -B tools/known_mistakes.py --add-source NAME URL LICENSE FOLDER",
        "projects": []}
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file() and ".git" not in path.parts and path.suffix.lower() in SCRIPT_SUFFIXES:
            marks = fingerprint(read(path))
            if len(marks) >= MIN_SHARED:
                files[path.relative_to(folder).as_posix()] = sorted(marks)[:KEEP]
    data["projects"] = [p for p in data["projects"] if p["name"] != name]
    data["projects"].append({"name": name, "url": url, "license": license_name, "files": files})
    data["projects"].sort(key=lambda p: p["name"].lower())
    text = json.dumps(data, ensure_ascii=False, indent=1)
    text = re.sub(r"\[\s+((?:\"[0-9a-f]{10}\",?\s*)+)\]", lambda m: "[" + " ".join(m.group(1).split()) + "]", text)
    target.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"{name}: {len(files)} files recorded in {SOURCES}")
    return 0


def run(root: Path, fix: bool = False) -> list[Finding]:
    rules, commented = load_rules(root)
    paths, findings = tracked(root), []
    for path in paths:
        full = root / path
        if full.suffix.lower() not in SCRIPT_SUFFIXES | {".md"} or full.is_symlink() or not full.is_file():
            continue
        text = read(full)
        found, fixed = check_text(path, text, rules, commented, fix)
        if fix and fixed != text:
            with full.open("w", encoding="utf-8", errors="surrogateescape", newline="") as handle:
                handle.write(fixed)
        findings += found
    return findings + check_sources(root, paths)


def clean(text: str) -> str:
    """Keep a file name or message from being read as a workflow command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fix", action="store_true", help="apply the entries that have one safe answer")
    parser.add_argument("--github", action="store_true", help="also print GitHub annotations")
    parser.add_argument("--add-source", nargs=4, metavar=("NAME", "URL", "LICENSE", "FOLDER"))
    args = parser.parse_args(argv)
    if args.add_source:
        name, url, license_name, folder = args.add_source
        return add_source(ROOT, name, url, license_name, Path(folder))
    findings = run(ROOT, args.fix)
    left = [f for f in findings if not (args.fix and f.fixable)]
    for item in findings:
        done = args.fix and item.fixable
        print(f"{'fixed ' if done else ''}{item.path}:{item.line}: {item.rule}: {item.message}"
              + (f" Source: {item.source}" if item.source else ""))
        if args.github and not done:
            where = clean(item.path).replace(",", "%2C").replace(":", "%3A")
            print(f"::error file={where},line={item.line},title=Known mistake ({item.rule})::{clean(item.message)}")
    print(f"Known mistakes: {len(left)} to look at" + (f", {len(findings) - len(left)} fixed" if args.fix else "")
          + ". Entries, reasons and exceptions: tools/known-mistakes.toml")
    return 1 if left and not args.fix else 0


if __name__ == "__main__":
    sys.exit(main())
