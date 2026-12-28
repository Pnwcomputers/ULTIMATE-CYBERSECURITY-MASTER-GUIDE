#!/usr/bin/env python3
"""Report scheduled workflows that failed, stopped running or were switched off."""
from __future__ import annotations

import argparse
import datetime as dt
import os
from pathlib import Path
import re

import audit_common as ac

CRON = re.compile(r"^\s*-\s*cron:\s*['\"]([^'\"]+)['\"]", re.M)
BAD = {"failure", "timed_out", "startup_failure", "action_required"}


def max_age(crons: list[str]) -> int:
    """Days without a run before a schedule counts as overdue: weekly 10, monthly 40."""
    return min(40 if c.split()[2] != "*" or c.split()[3] != "*" else 10 for c in crons)


def scheduled(root: Path) -> dict[str, list[str]]:
    return {f.name: crons for f in sorted((root / ".github" / "workflows").glob("*.yml"))
            if (crons := CRON.findall(f.read_text(encoding="utf-8")))}


def assess(crons: list[str], state: str, run: dict | None, now: dt.datetime) -> str | None:
    if state and state != "active":
        return f"Switched off ({state}). Turn it back on in the Actions tab"
    if not run:
        return None  # new schedule that has not come round yet
    started = dt.datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    if run.get("conclusion") in BAD:
        return f"Last scheduled run on {started.date()} ended as {run['conclusion']}"
    if (now - started).days > max_age(crons):
        return f"No scheduled run since {started.date()}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ac.ROOT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--count-file", type=Path)
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
    api = f"https://api.github.com/repos/{repo}/actions/workflows"
    rows, problems, unknown = [], 0, 0
    for name, crons in scheduled(args.root).items():
        status, info = ac.fetch_json(f"{api}/{name}", headers)
        run_status, runs = ac.fetch_json(f"{api}/{name}/runs?event=schedule&status=completed&per_page=1", headers)
        if status == 404:
            rows.append((name, "Not on the default branch yet"))
            continue
        if status != 200 or run_status != 200:
            unknown += 1
            rows.append((name, "Could not be checked"))
            continue
        run = next(iter(runs.get("workflow_runs", [])), None)
        issue = assess(crons, info.get("state", ""), run, dt.datetime.now(dt.timezone.utc))
        problems += bool(issue)
        rows.append((name, f"**{issue}**" if issue else "OK" if run else "No scheduled run yet"))
    text = "\n".join(["## Automation Health", "", f"{problems} scheduled workflow(s) need attention.", "",
                      "| Workflow | Status |", "|---|---|", *[f"| `{n}` | {s} |" for n, s in rows], ""])
    ac.write(args.output, text)
    ac.write(args.count_file, f"{problems}\n")
    print(text)
    return 1 if rows and unknown == len(rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
