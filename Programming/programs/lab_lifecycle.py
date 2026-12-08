"""Synthetic local lifecycle demo; no network or external files."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory


def summarize(records):
    counts = {}
    for item in records:
        if not isinstance(item, str) or item not in {"ok", "warning", "error"}:
            raise ValueError("unexpected synthetic status")
        counts[item] = counts.get(item, 0) + 1
    return json.dumps(counts, sort_keys=True) + "\n"


def publish_owned_report(workspace, records):
    """Caller must supply a private, trusted, owned lab workspace."""
    report = workspace / "report.json"
    content = summarize(records)
    if report.exists() and report.read_text(encoding="utf-8") == content:
        return False
    with TemporaryDirectory(prefix="stage-", dir=workspace) as staging:
        candidate = Path(staging) / "report.json"
        candidate.write_text(content, encoding="utf-8")
        json.loads(candidate.read_text(encoding="utf-8"))
        os.replace(candidate, report)
    return True


def main():
    with TemporaryDirectory(prefix="pnwc-lifecycle-") as directory:
        workspace = Path(directory)
        records = ["ok", "warning", "ok"]
        print("First publish:", publish_owned_report(workspace, records))
        print("Repeat publish:", publish_owned_report(workspace, records))
        print((workspace / "report.json").read_text(encoding="utf-8"), end="")
    print("Private scratch workspace closed.")


if __name__ == "__main__":
    main()
