#!/usr/bin/env python3
"""Run every protocol-library display filter against the synthetic capture.

`filter_catalog.py` proves each filter is well formed and the TShark compile
step proves the field names exist. Neither shows that a filter selects the
packets its page says it selects. This script does: it builds the capture from
`synthetic_capture.py`, runs each distinct filter in `wireshark-filters.tsv`
through `tshark -Y`, and compares the frames selected with the reviewed list
in `filter-matches.json`.

    python capture_check.py            compare; exit 1 on any difference
    python capture_check.py --write    rewrite filter-matches.json from TShark
    python capture_check.py --show F   print the frames one filter selects

Exit status: 0 all filters select the recorded frames, 1 a difference or a
filter TShark rejects, 2 TShark is not installed.

Results depend on the TShark release and its default preferences (TCP sequence
analysis, IPv4 reassembly). The recorded list was made with the release named
in filter-matches.json. A different release may legitimately differ; read the
difference before rewriting the file.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import synthetic_capture  # noqa: E402

CATALOG = HERE / "wireshark-filters.tsv"
EXPECTED = HERE / "filter-matches.json"


def catalog_filters(path: Path = CATALOG) -> list[str]:
    with path.open(encoding="utf-8", newline="") as handle:
        return sorted({row["display_filter"] for row in csv.DictReader(handle, delimiter="\t")})


def tshark_version(executable: str) -> str:
    result = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=60, check=False)
    return result.stdout.splitlines()[0].strip() if result.stdout else "unknown"


def select(executable: str, capture: Path, expression: str, home: Path) -> tuple[list[int] | None, str]:
    """Return the frame numbers a filter selects, or None and the error text."""
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"))
    result = subprocess.run(
        [executable, "-n", "-r", str(capture), "-Y", expression, "-T", "fields", "-e", "frame.number"],
        capture_output=True, text=True, timeout=120, check=False, env=env)
    if result.returncode != 0:
        return None, result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "tshark failed"
    return [int(line) for line in result.stdout.split()], ""


def run_all(executable: str, filters: list[str]) -> tuple[dict[str, list[str]], dict[str, str], list[str]]:
    frames = synthetic_capture.build()
    names = [name for name, _, _ in frames]
    selected: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="netcli-capture-") as directory:
        capture = Path(directory) / "synthetic.pcap"
        home = Path(directory) / "home"
        home.mkdir()
        synthetic_capture.write_pcap(capture, frames)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = pool.map(lambda expression: select(executable, capture, expression, home), filters)
            for expression, (numbers, error) in zip(filters, results):
                if numbers is None:
                    errors[expression] = error
                else:
                    selected[expression] = [names[number - 1] for number in numbers]
    return selected, errors, names


def compare(selected: dict[str, list[str]], expected: dict[str, list[str]]) -> list[str]:
    problems = []
    for expression in sorted(set(selected) | set(expected)):
        if expression not in expected:
            problems.append(f"no recorded result for: {expression}")
        elif expression not in selected:
            problems.append(f"recorded but no longer in the catalog: {expression}")
        elif selected[expression] != expected[expression]:
            missing = [name for name in expected[expression] if name not in selected[expression]]
            extra = [name for name in selected[expression] if name not in expected[expression]]
            problems.append(f"{expression}\n    no longer selected: {missing}\n    newly selected: {extra}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite filter-matches.json from TShark's results")
    parser.add_argument("--show", metavar="FILTER", help="print the frames one filter selects and stop")
    parser.add_argument("--tshark", default="tshark", help="TShark executable (default: tshark)")
    args = parser.parse_args(argv)

    executable = shutil.which(args.tshark)
    if not executable:
        print("tshark is not installed; nothing was checked", file=sys.stderr)
        return 2

    filters = [args.show] if args.show else catalog_filters()
    selected, errors, names = run_all(executable, filters)
    for expression, error in sorted(errors.items()):
        print(f"REJECTED {expression}\n    {error}", file=sys.stderr)
    if args.show:
        for name in selected.get(args.show, []):
            print(f"{names.index(name) + 1:3d}  {name}")
        return 1 if errors else 0
    if errors:
        return 1

    matching = sum(1 for frames in selected.values() if frames)
    if args.write:
        document = {
            "tshark": tshark_version(executable),
            "frames": len(names),
            "filters": selected,
        }
        EXPECTED.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {EXPECTED.name}: {len(selected)} filters, {matching} select at least one frame")
        return 0

    document = json.loads(EXPECTED.read_text(encoding="utf-8"))
    problems = compare(selected, document["filters"])
    for problem in problems:
        print(problem, file=sys.stderr)
    empty = sorted(expression for expression, frames in selected.items() if not frames)
    print(f"{len(selected)} distinct filters run against {len(names)} synthetic frames with {tshark_version(executable)}")
    print(f"{matching} select at least one frame; {len(empty)} select none")
    for expression in empty:
        print(f"    selects nothing in this capture: {expression}")
    if problems:
        print(f"{len(problems)} filter(s) differ from {EXPECTED.name} (recorded with {document['tshark']})",
              file=sys.stderr)
        return 1
    print(f"every filter selects exactly the frames recorded in {EXPECTED.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
