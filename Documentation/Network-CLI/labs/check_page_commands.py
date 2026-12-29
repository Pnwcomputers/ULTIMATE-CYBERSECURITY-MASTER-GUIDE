#!/usr/bin/env python3
"""Run a platform page's inspection commands against a real implementation.

The platform pages in this library are written from vendor documentation.
For the platforms that are free software (Linux, FRRouting, Open vSwitch) a
disposable machine can run the documented commands and show whether the
installed version accepts them. This script does that, and nothing more: it
proves a command is accepted, not that its output means what the page says.

    python check_page_commands.py --list
    python check_page_commands.py --profile linux --runner sudo
    python check_page_commands.py --profile frrouting \
        --runner 'docker exec nclab-frr-check vtysh -c'

Safety model, in order:

1. Only the first-column code spans of the page's "Inspection Cheat Sheet"
   table are candidates. Commands from "Commands That Change State" tables are
   never read.
2. Every candidate must match a read-only pattern in the profile. A command
   that matches none is reported as a failure and is NOT run, so adding a
   state-changing command to an inspection table breaks the check instead of
   executing it.
3. Commands run without a shell. Nothing is interpolated or expanded.

Run it only on a machine you own and can throw away. The default is --list
behaviour unless --profile is given; there is no "run everything" mode.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROFILES = HERE / "page-command-profiles.json"
SECTION = "inspection cheat sheet"
TIMEOUT_SECONDS = 30
MODES = ("argv", "single-argument")

HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
CODE_SPAN = re.compile(r"`([^`]+)`")


class ProfileError(ValueError):
    """The profile file or the page it points at cannot be used."""


@dataclass(frozen=True)
class Result:
    command: str
    executed: str
    status: str  # "ok", "skipped" or "failed"
    detail: str


def load_profiles(path: Path = PROFILES) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileError(f"cannot read profiles from {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise ProfileError("profiles file must be a non-empty JSON object")
    for name, profile in data.items():
        if not isinstance(profile, dict):
            raise ProfileError(f"profile {name!r} must be an object")
        for key in ("page", "mode", "allow"):
            if key not in profile:
                raise ProfileError(f"profile {name!r} is missing {key!r}")
        if profile["mode"] not in MODES:
            raise ProfileError(f"profile {name!r}: mode must be one of {MODES}")
        if not profile["allow"] or not all(isinstance(p, str) for p in profile["allow"]):
            raise ProfileError(f"profile {name!r}: allow must be a non-empty list of patterns")
        for pattern in profile["allow"]:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ProfileError(f"profile {name!r}: bad pattern {pattern!r}: {exc}") from exc
        for pair in profile.get("substitutions", []):
            if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) for x in pair)):
                raise ProfileError(f"profile {name!r}: each substitution is [old, new]")
    return data


def inspection_commands(markdown: str) -> list[str]:
    """Return the first-column code spans of the inspection table, in order."""
    commands: list[str] = []
    in_section = False
    for line in markdown.splitlines():
        heading = HEADING.match(line)
        if heading:
            # Page headings start with an emoji, which is not part of the name.
            in_section = re.sub(r"^\W+", "", heading.group(2)).lower() == SECTION
            continue
        if not in_section or not line.lstrip().startswith("|"):
            continue
        # Escaped pipes belong to the cell, not the table.
        cells = re.split(r"(?<!\\)\|", line.strip())
        if len(cells) < 3:
            continue
        first = cells[1].replace("\\|", "|")
        span = CODE_SPAN.search(first)
        if span:
            commands.append(span.group(1).strip())
    return commands


def is_allowed(command: str, patterns: list[str]) -> bool:
    return any(re.fullmatch(pattern, command) for pattern in patterns)


def substitute(command: str, substitutions: list[list[str]]) -> str:
    """Replace whole-word placeholders such as an example interface name."""
    for old, new in substitutions:
        command = re.sub(rf"(?<![\w/.-]){re.escape(old)}(?![\w/.-])", new, command)
    return command


def build_argv(executed: str, mode: str, runner: list[str]) -> list[str]:
    if mode == "single-argument":
        return [*runner, executed]
    return [*runner, *shlex.split(executed)]


def check_command(command: str, profile: dict, runner: list[str], run=subprocess.run,
                  which=shutil.which) -> Result:
    if not is_allowed(command, profile["allow"]):
        return Result(command, "", "failed",
                      "not on this profile's read-only allowlist; refused, not run")
    executed = substitute(command, profile.get("substitutions", []))
    if mode_is_argv(profile):
        binary = shlex.split(executed)[0]
        if binary in profile.get("optional_binaries", []) and which(binary) is None:
            return Result(command, executed, "skipped", f"{binary} is not installed here")
    argv = build_argv(executed, profile["mode"], runner)
    try:
        done = run(argv, capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return Result(command, executed, "failed", f"no result within {TIMEOUT_SECONDS} s")
    except OSError as exc:
        return Result(command, executed, "failed", f"could not start: {exc}")
    output = (done.stdout or "") + (done.stderr or "")
    for marker in profile.get("reject_output", []):
        if marker in output:
            return Result(command, executed, "failed", f"output contains {marker!r}")
    if done.returncode != 0:
        first = output.strip().splitlines()[0] if output.strip() else "no output"
        return Result(command, executed, "failed", f"exit status {done.returncode}: {first}")
    lines = [line for line in output.splitlines() if line.strip()]
    first = lines[0].strip() if lines else "(no output)"
    return Result(command, executed, "ok", f"{len(lines)} line(s); first: {first[:90]}")


def mode_is_argv(profile: dict) -> bool:
    return profile["mode"] == "argv"


def run_profile(name: str, profile: dict, runner: list[str], run=subprocess.run,
                which=shutil.which) -> list[Result]:
    page = (HERE / profile["page"]).resolve()
    try:
        markdown = page.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfileError(f"profile {name!r}: cannot read {page}: {exc}") from exc
    commands = inspection_commands(markdown)
    if not commands:
        raise ProfileError(f"profile {name!r}: no inspection commands found in {page.name}")
    return [check_command(command, profile, runner, run=run, which=which) for command in commands]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", help="profile name from page-command-profiles.json")
    parser.add_argument("--runner", default="",
                        help="words placed before each command, for example 'sudo' or "
                             "'docker exec NAME vtysh -c'")
    parser.add_argument("--list", action="store_true",
                        help="print what would run for every profile and exit; runs nothing")
    args = parser.parse_args(argv)

    try:
        profiles = load_profiles()
        if args.list or not args.profile:
            for name, profile in profiles.items():
                page = (HERE / profile["page"]).resolve()
                print(f"{name} ({page.name}, mode {profile['mode']}):")
                for command in inspection_commands(page.read_text(encoding="utf-8")):
                    allowed = is_allowed(command, profile["allow"])
                    shown = substitute(command, profile.get("substitutions", []))
                    print(f"  {'run ' if allowed else 'REFUSE'}  {shown}")
            return 0
        if args.profile not in profiles:
            raise ProfileError(f"unknown profile {args.profile!r}; choose from {sorted(profiles)}")
        results = run_profile(args.profile, profiles[args.profile], shlex.split(args.runner))
    except ProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for result in results:
        print(f"{result.status.upper():8} {result.command}")
        if result.executed and result.executed != result.command:
            print(f"         ran as: {result.executed}")
        print(f"         {result.detail}")
    counts = {status: sum(r.status == status for r in results) for status in ("ok", "skipped", "failed")}
    print(f"\n{args.profile}: {counts['ok']} accepted, {counts['skipped']} skipped, "
          f"{counts['failed']} failed, of {len(results)} inspection commands")
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
