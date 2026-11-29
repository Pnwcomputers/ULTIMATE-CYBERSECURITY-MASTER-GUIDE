#!/usr/bin/env python3
"""Parse fenced Python and shell examples without executing them."""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})([^`]*)$")
SHELL_LANGS = {"bash", "sh", "shell", "zsh"}
PYTHON_LANGS = {"python", "py"}


@dataclass(frozen=True)
class Failure:
    path: str
    line: int
    language: str
    error: str


def inspect(root: Path) -> tuple[Counter[str], list[Failure]]:
    """Return fence-language counts and parser failures below *root*."""
    counts: Counter[str] = Counter()
    failures: list[Failure] = []

    for path in sorted(root.rglob("*.md")):
        if ".git" in path.parts:
            continue
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        marker: str | None = None
        language = ""
        start = 0
        block: list[str] = []

        for number, line in enumerate(lines, 1):
            match = FENCE.match(line)
            if match and marker is None:
                marker = match.group(1)
                info = match.group(2).strip()
                language = info.split()[0].lower() if info else ""
                start = number + 1
                block = []
                continue

            if (
                match
                and marker is not None
                and match.group(1)[0] == marker[0]
                and len(match.group(1)) >= len(marker)
            ):
                source = "\n".join(block) + "\n"
                counts[language or "unlabeled"] += 1
                if language in SHELL_LANGS:
                    result = subprocess.run(
                        ["bash", "-n"],
                        input=source,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    if result.returncode:
                        failures.append(
                            Failure(
                                path.relative_to(root).as_posix(),
                                start,
                                language,
                                result.stderr.strip().replace("\n", " | "),
                            )
                        )
                elif language in PYTHON_LANGS:
                    try:
                        ast.parse(source)
                    except SyntaxError as exc:
                        failures.append(
                            Failure(
                                path.relative_to(root).as_posix(),
                                start + (exc.lineno or 1) - 1,
                                language,
                                str(exc).splitlines()[0],
                            )
                        )
                marker = None
                language = ""
                block = []
                continue

            if marker is not None:
                block.append(line)

        if marker is not None:
            failures.append(
                Failure(
                    path.relative_to(root).as_posix(),
                    start - 1,
                    language or "unlabeled",
                    "unclosed fenced code block",
                )
            )

    return counts, failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    counts, failures = inspect(args.root.resolve())

    print(f"Fenced blocks: {sum(counts.values())}")
    print(f"Shell blocks: {sum(counts[item] for item in SHELL_LANGS)}")
    print(f"Python blocks: {sum(counts[item] for item in PYTHON_LANGS)}")
    print(f"Parser failures: {len(failures)}")
    for failure in failures[: args.limit]:
        print(
            f"{failure.path}:{failure.line}: "
            f"{failure.language}: {failure.error}"
        )
    if len(failures) > args.limit:
        print(f"... {len(failures) - args.limit} more")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
