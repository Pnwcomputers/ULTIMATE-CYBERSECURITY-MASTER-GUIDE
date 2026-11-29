#!/usr/bin/env python3
"""Validate the identity Sigma rules with pinned sigma-cli and write evidence.

For every case in ``manifest.json`` this runner executes the real ``sigma``
command (``check`` or ``convert``), compares the result with the committed
expectation or golden query, and for the sqlite target also evaluates the
converted query with Python's stdlib ``sqlite3`` against the rule's synthetic
events. It then writes an evidence manifest (tool versions, input SHA-256
hashes, expected vs observed per case, pass/fail). Exit status:

    0  every selected case matched and every input hash matched
    1  at least one mismatch, tool error, hash mismatch, or (with
       --require-complete) a case that was not run
    2  usage error (bad manifest path, evidence file already exists, ...)

Scope: Sigma syntax/validator results, deterministic conversion output and a
sqlite evaluation of synthetic, illustrative events. Nothing here touches a
tenant or account, and none of it shows that a provider emits these events.

``--update-goldens`` rewrites the golden files from real ``sigma convert``
output and refreshes the SHA-256 table; review the diff before committing.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KINDS = ("check", "convert", "sqlite-eval", "negative")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tail(text: str, lines: int = 12) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


# --------------------------------------------------------------------------
# Pure helpers (unit-tested offline in tools/tests/test_identity_detections.py)
# --------------------------------------------------------------------------

def flatten(obj, prefix: str = "") -> dict:
    """Flatten nested JSON objects into dotted keys, as the Sigma field names use.

    Lists are kept as JSON text, booleans become 0/1 and null stays NULL.
    """
    flat: dict = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict) and value:
                flat.update(flatten(value, name))
            elif isinstance(value, dict):
                flat[name] = None
            elif isinstance(value, list):
                flat[name] = json.dumps(value, sort_keys=True)
            elif isinstance(value, bool):
                flat[name] = int(value)
            else:
                flat[name] = value
    return flat


def read_events(path: Path) -> list[dict]:
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        for key in ("fixture_id", "expect", "description", "event"):
            if key not in record:
                raise ValueError(f"{path.name}:{number}: missing {key}")
        if record["expect"] not in ("match", "no-match"):
            raise ValueError(f"{path.name}:{number}: expect must be match or no-match")
        rows.append(record)
    return rows


def sqlite_matches(query: str, events: list[dict], table: str = "logs") -> list[str]:
    """Load flattened events into an in-memory table and run the converted query.

    Returns the fixture ids of the matching rows, in insertion order.
    """
    flats = [flatten(r["event"]) for r in events]
    columns: list[str] = []
    for flat in flats:
        for key in flat:
            if key not in columns:
                columns.append(key)
    id_col = "pnwc_fixture_id"
    if id_col in columns:
        raise ValueError(f"event field collides with {id_col}")
    con = sqlite3.connect(":memory:")
    try:
        quoted = ", ".join('"' + c.replace('"', '""') + '"' for c in [id_col, *columns])
        con.execute(f'CREATE TABLE "{table}" ({quoted})')
        marks = ", ".join("?" for _ in range(len(columns) + 1))
        for record, flat in zip(events, flats):
            con.execute(f'INSERT INTO "{table}" VALUES ({marks})',
                        [record["fixture_id"], *[flat.get(c) for c in columns]])
        cursor = con.execute(query)
        names = [d[0] for d in cursor.description]
        index = names.index(id_col)
        return [row[index] for row in cursor.fetchall()]
    finally:
        con.close()


def compare_check(expect: dict, observed: dict) -> list[str]:
    problems = []
    if observed.get("returncode") != expect["returncode"]:
        problems.append(f"returncode {observed.get('returncode')} != {expect['returncode']}")
    output = observed.get("output", "")
    for needle in expect.get("output_contains", []):
        if needle not in output:
            problems.append(f"output lacks {needle!r}")
    return problems


def compare_convert(golden: str | None, observed: dict) -> list[str]:
    problems = []
    if observed.get("returncode") != 0:
        problems.append(f"returncode {observed.get('returncode')} != 0")
    if golden is None:
        problems.append("golden file missing")
    elif observed.get("stdout", "").strip() != golden.strip():
        problems.append("converted query differs from golden")
    return problems


def compare_eval(expected: list[str], observed: list[str]) -> list[str]:
    if sorted(expected) != sorted(observed):
        return [f"matched {sorted(observed)} != expected {sorted(expected)}"]
    if len(observed) != len(set(observed)):
        return [f"duplicate matches {observed}"]
    return []


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

def run_sigma(sigma: str, args: list[str], inputs: list[str]) -> dict:
    cmd = [sigma, *args, *[str(HERE / i) for i in inputs]]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=HERE)
    except OSError as exc:
        return {"command": [Path(sigma).name, *args, *inputs], "error": repr(exc)}
    return {"command": [Path(sigma).name, *args, *inputs], "returncode": proc.returncode,
            "stdout": proc.stdout.strip(), "output": proc.stdout + proc.stderr,
            "output_tail": tail(proc.stdout + proc.stderr)}


def target_args(manifest: dict, target: str) -> list[str]:
    return list(manifest["targets"][target]["args"])


def golden_path(target: str, rule_path: str) -> Path:
    return HERE / "goldens" / target / (Path(rule_path).stem + ".txt")


def build_cases(manifest: dict) -> list[dict]:
    """Expand the manifest into the ordered list of cases the runner executes."""
    cases = [{"id": "check-rules", "kind": "check", "inputs": [r["path"] for r in manifest["rules"]],
              "args": ["check", "--fail-on-error", "--fail-on-issues"],
              "description": "All identity rules pass sigma check with errors and issues failing",
              "expect": {"returncode": 0, "output_contains": ["No validation issues found."]}}]
    for rule in manifest["rules"]:
        stem = Path(rule["path"]).stem
        for target in manifest["targets"]:
            cases.append({"id": f"convert-{target}-{stem}", "kind": "convert", "rule": rule["path"],
                          "target": target, "inputs": [rule["path"]],
                          "args": ["convert", *target_args(manifest, target)],
                          "description": f"{target} conversion equals the committed golden"})
        cases.append({"id": f"sqlite-eval-{stem}", "kind": "sqlite-eval", "rule": rule["path"],
                      "events": rule["events"], "inputs": [rule["path"]],
                      "description": "Converted sqlite query evaluated on synthetic events"})
    for neg in manifest["negative_cases"]:
        cases.append({**neg, "kind": "negative"})
    return cases


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected,
                     "match": actual == expected})
    return rows


def tracked_inputs(manifest: dict) -> list[str]:
    paths = set(manifest["pipelines"]) | {"requirements-identity-detections.txt"}
    for rule in manifest["rules"]:
        paths |= {rule["path"], rule["events"]}
        for target in manifest["targets"]:
            paths.add(golden_path(target, rule["path"]).relative_to(HERE).as_posix())
    for neg in manifest["negative_cases"]:
        paths |= set(neg["inputs"])
    return sorted(paths)


def package_versions(manifest: dict) -> dict:
    found = {}
    for name in manifest["packages"]:
        try:
            found[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            found[name] = None
    return found


def pip_freeze() -> list[str]:
    dists = sorted({f"{d.metadata['Name']}=={d.version}" for d in importlib.metadata.distributions()
                    if d.metadata["Name"]}, key=str.lower)
    return dists


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        proc = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return None
    return proc.stdout.strip() or None


def update_goldens(manifest_path: Path, manifest: dict, sigma: str) -> int:
    failed = 0
    for rule in manifest["rules"]:
        for target in manifest["targets"]:
            obs = run_sigma(sigma, ["convert", *target_args(manifest, target)], [rule["path"]])
            if obs.get("returncode") != 0:
                print(f"convert failed for {rule['path']} / {target}: {obs.get('output_tail') or obs.get('error')}",
                      file=sys.stderr)
                failed += 1
                continue
            path = golden_path(target, rule["path"])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(obs["stdout"] + "\n", encoding="utf-8")
    manifest["sha256"] = {rel: sha256(HERE / rel) for rel in tracked_inputs(manifest)}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"goldens and hashes refreshed ({failed} conversion failures)")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, help="evidence manifest to write (must not already exist)")
    parser.add_argument("--sigma", default=shutil.which("sigma") or "sigma", help="sigma-cli executable")
    parser.add_argument("--kinds", default=",".join(KINDS), help=f"comma list from {','.join(KINDS)}")
    parser.add_argument("--require-complete", action="store_true", help="fail if any case was not run")
    parser.add_argument("--update-goldens", action="store_true",
                        help="rewrite goldens from real sigma output and refresh hashes, then exit")
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    if args.update_goldens:
        return update_goldens(args.manifest, manifest, args.sigma)
    if args.evidence is None:
        print("--evidence is required", file=sys.stderr)
        return 2
    if args.evidence.exists():
        print(f"evidence output already exists: {args.evidence}", file=sys.stderr)
        return 2
    selected = {k.strip() for k in args.kinds.split(",") if k.strip()}
    if selected - set(KINDS):
        print(f"unknown kinds: {sorted(selected - set(KINDS))}", file=sys.stderr)
        return 2

    hashes = input_hashes(manifest)
    results = []
    sqlite_queries: dict[str, dict] = {}
    for case in build_cases(manifest):
        row = {"id": case["id"], "kind": case["kind"], "description": case["description"],
               "rule": case.get("rule"), "target": case.get("target"), "inputs": case["inputs"]}
        if case["kind"] not in selected:
            results.append({**row, "expected": None, "observed": None, "status": "not-run", "problems": []})
            continue
        if case["kind"] in ("check", "negative"):
            obs = run_sigma(args.sigma, case["args"], case["inputs"])
            problems = [obs["error"]] if "error" in obs else compare_check(case["expect"], obs)
            obs.pop("output", None)
            expected = case["expect"]
        elif case["kind"] == "convert":
            golden_file = golden_path(case["target"], case["rule"])
            golden = golden_file.read_text(encoding="utf-8") if golden_file.is_file() else None
            obs = run_sigma(args.sigma, case["args"], case["inputs"])
            problems = [obs["error"]] if "error" in obs else compare_convert(golden, obs)
            obs.pop("output", None)
            if case["target"] == "sqlite":
                sqlite_queries[case["rule"]] = obs
            expected = {"returncode": 0, "golden": golden_file.relative_to(HERE).as_posix(),
                        "stdout": golden.strip() if golden is not None else None}
        else:  # sqlite-eval: evaluate the query sigma actually produced in this run
            events = read_events(HERE / case["events"])
            expected = {"events": case["events"],
                        "match": [e["fixture_id"] for e in events if e["expect"] == "match"],
                        "no_match": [e["fixture_id"] for e in events if e["expect"] == "no-match"]}
            conv = sqlite_queries.get(case["rule"])
            if conv is None or conv.get("returncode") != 0:
                obs = {"error": "no successful sqlite conversion in this run"}
                problems = [obs["error"]]
            else:
                try:
                    matched = sqlite_matches(conv["stdout"], events)
                    obs = {"engine": "sqlite3", "sqlite_version": sqlite3.sqlite_version,
                           "query": conv["stdout"], "matched": matched}
                    problems = compare_eval(expected["match"], matched)
                except (sqlite3.Error, ValueError) as exc:
                    obs = {"error": repr(exc), "query": conv["stdout"]}
                    problems = [repr(exc)]
        status = "error" if "error" in obs else ("pass" if not problems else "fail")
        results.append({**row, "expected": expected, "observed": obs, "status": status, "problems": problems})

    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok
    if args.require_complete and counts["not-run"]:
        ok = False
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    evidence = {
        "schema_version": 1,
        "lab": manifest["lab"],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "evidence_origin": "ci-observed" if run_url else "local-observed",
        "scope_statement": manifest["scope_statement"],
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform(),
                   "sqlite_version": sqlite3.sqlite_version},
        "tools": {"pinned": manifest["packages"], "installed": package_versions(manifest),
                  "sigma_executable": args.sigma, "pip_freeze": pip_freeze()},
        "kinds_selected": sorted(selected),
        "inputs": hashes,
        "results": results,
        "summary": {**counts, "total": len(results), "input_hashes_match": hash_ok,
                    "complete": counts["not-run"] == 0, "overall": "pass" if ok else "fail"},
    }
    pins_match = evidence["tools"]["installed"] == manifest["packages"]
    evidence["summary"]["package_pins_match"] = pins_match
    if not pins_match and counts["not-run"] < len(results):
        ok = False  # results from unpinned tools are not evidence for these goldens
        evidence["summary"]["overall"] = "fail"
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    for r in results:
        print(f"{r['status']:8} {r['kind']:11} {r['id']}"
              + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    for h in hashes:
        if not h["match"]:
            print(f"hash mismatch: {h['path']}")
    print(f"summary: {evidence['summary']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
