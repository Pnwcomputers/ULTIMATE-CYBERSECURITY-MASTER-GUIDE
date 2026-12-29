#!/usr/bin/env python3
"""Check the central lab matrix against its committed evidence, offline.

Usage: python3 -B tools/validate_lab_matrix.py [--root CHECKOUT] [--format json]
Requires Python 3.10+ and the standard library. Reads repository files only;
never imports lab runners, executes tools, contacts providers or changes state.
A passing result establishes record consistency, not fresh runtime validation.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

MATRIX = "Documentation/LAB-VERIFICATION-MATRIX.md"
REPOSITORY = "Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE"
LINK = re.compile(r"\[[^\]\n]+\]\(([^)\s]+)\)")
CASE_CLAIM = re.compile(r"\b(\d+) of (\d+)\s+(?:synthetic\s+)?(?:cases|fixtures)\s+(?:passed|matched)\b")
STATUSES = {
    "Static fixture only": "static", "Static syntax only": "static",
    "Local execution and fixtures only": "local-fixture",
    "Lab blocked": "blocked-lab", "Source and fixtures only; lab blocked": "blocked-lab",
    "External provider / lab blocked": "blocked-provider", "External provider required": "blocked-provider",
    "Hardware blocked": "blocked-hardware", "Fixtures only; hardware blocked": "blocked-hardware",
    "Source and fixtures only; hardware blocked": "blocked-hardware",
    "Historical; not deployment-verified": "historical",
    "Not run": "not-run", "Not tested": "not-run",
    "Engine-verified in CI (synthetic canaries only); ingestion and delivery lab blocked": "ci-lab",
    "Tool-verified in CI (synthetic fixtures only)": "ci-lab",
    "Cluster-verified in CI (disposable single-node kind cluster, synthetic workloads only)": "ci-lab",
    "Tool-verified in CI (synthetic files only)": "ci-lab",
    "Behaviour-verified in CI (synthetic, illustrative code on loopback only)": "ci-lab",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_text(path):
    require(path.stat().st_size <= 4 * 1024 * 1024, "Input exceeds the 4 MiB record limit")
    return path.read_text(encoding="utf-8")


def local_file(root, parent, href):
    target = urlsplit(href)
    require(not target.scheme and not target.netloc and target.path and "\\" not in target.path,
            "A repository-relative file link is required")
    path = (parent / unquote(target.path)).resolve()
    require(path.is_relative_to(root) and path.is_file(), "Referenced repository file is missing or outside the checkout")
    return path


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON key in evidence or manifest")
            result[key] = value
        return result
    value = json.loads(read_text(path), object_pairs_hook=unique)
    require(isinstance(value, dict), "Evidence and manifest records must be objects")
    require(type(value.get("schema_version")) is int and value["schema_version"] == 1,
            "Unsupported evidence or manifest schema_version")
    return value


def procedure_rows(text):
    heading = "## 🔄 Initial Procedure Inventory\n"
    require(text.count(heading) == 1, "Expected one Initial Procedure Inventory section")
    section = text.split(heading, 1)[1].split("\n## ", 1)[0]
    rows = []
    header = ["Canonical Procedure", "Evidence Available", "Unverified Condition / Acceptance Experiment", "Current Status"]
    for line in section.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        if cells == header or all(re.fullmatch(r":?-+:?", c) for c in cells):
            continue
        require(len(cells) == 4 and all(cells), "Procedure rows require four nonempty cells")
        rows.append(cells)
    require(rows, "Procedure inventory is empty")
    return rows


def check_ci_scope(manifest, record, status):
    """Bind a status to the recorded lab kind, without interpreting prose as proof.

    These are existing manifest/evidence contracts, not new runtime assertions.
    Engine-specific tests continue to validate versions and observed outcomes.
    A new kind of lab must define its scope contract before gaining a CI label.
    """
    scope = manifest.get("scope_statement")
    if scope is not None:
        require(isinstance(scope, str) and scope.strip() and record.get("scope_statement") == scope,
                "Evidence scope differs from the current manifest")
    engines = manifest.get("engines")
    tools = manifest.get("tools")
    tool_versions = manifest.get("tool_versions")
    dependencies = manifest.get("dependencies")
    observed_tools = record.get("tools", {})
    runner = record.get("runner", {})
    if isinstance(engines, dict) and engines:
        selected = record.get("engines_selected")
        observed = record.get("engines")
        require(isinstance(selected, list) and len(selected) == len(engines)
                and set(selected) == set(engines) and isinstance(observed, dict)
                and set(observed) == set(engines)
                and all(isinstance(value, dict) and value for value in observed.values()),
                "Engine-scoped status needs the complete selected engine record")
        expected = "Engine-verified in CI (synthetic canaries only); ingestion and delivery lab blocked"
    elif isinstance(tools, dict) and {"kind", "kubectl"} <= set(tools):
        cluster = record.get("cluster", {})
        nodes = cluster.get("nodes") if isinstance(cluster, dict) else None
        require(isinstance(observed_tools, dict) and isinstance(observed_tools.get("installed"), dict)
                and {"kind", "kubectl"} <= set(observed_tools["installed"])
                and isinstance(cluster, dict) and isinstance(cluster.get("context"), str)
                and cluster["context"].startswith("kind-") and cluster.get("setup_error") is None
                and isinstance(nodes, list) and len(nodes) == 1 and isinstance(nodes[0], dict)
                and isinstance(nodes[0].get("node_info"), dict) and nodes[0]["node_info"],
                "Cluster-scoped status needs a disposable single-node kind record")
        expected = "Cluster-verified in CI (disposable single-node kind cluster, synthetic workloads only)"
    elif isinstance(dependencies, dict) and dependencies:
        observed_dependencies = record.get("dependencies", {})
        require(isinstance(observed_dependencies, dict)
                and observed_dependencies.get("installed") == dependencies
                and isinstance(runner, dict) and runner.get("isolation") == "unshare -rn"
                and runner.get("bound_hosts") == ["127.0.0.1"],
                "Loopback behaviour status needs dependency and isolation records")
        expected = "Behaviour-verified in CI (synthetic, illustrative code on loopback only)"
    elif isinstance(tool_versions, dict) and tool_versions:
        require(isinstance(observed_tools, dict) and observed_tools.get("installed") == tool_versions
                and isinstance(runner, dict) and runner.get("isolation") == "unshare -rn",
                "Tool-scoped status needs matching tools and isolation records")
        if "dataset" in manifest or "servers" in manifest:
            require(isinstance(manifest.get("dataset"), dict) and isinstance(manifest.get("servers"), dict)
                    and manifest["dataset"] and manifest["servers"] and isinstance(record.get("servers"), dict)
                    and set(record["servers"]) == set(manifest["servers"]),
                    "File recovery status needs its dataset and server records")
            expected = "Tool-verified in CI (synthetic files only)"
        else:
            expected = "Tool-verified in CI (synthetic fixtures only)"
    else:
        raise ValueError("Unsupported manifest/evidence CI scope contract")
    require(status == expected, "Matrix CI status differs from the manifest/evidence scope")


def check_ci_claim(root, matrix, row, guide):
    links = LINK.findall(row[1])
    evidence = [h for h in links if not urlsplit(h).scheme
                and "/evidence/" in h and urlsplit(h).path.endswith(".json")]
    require(len(evidence) == 1, "A CI-verified row needs one committed evidence record")
    path = local_file(root, matrix.parent, evidence[0])
    lab = path.parent.parent
    require(path.parent.name == "evidence" and guide == lab / "README.md",
            "CI evidence must belong to the canonical lab guide")
    manifest = read_json(local_file(root, lab, "manifest.json"))
    record = read_json(path)
    require(record.get("lab") == manifest.get("lab") and isinstance(record.get("lab"), str),
            "Evidence lab identity differs from the manifest")
    require(record.get("evidence_origin") == "ci-observed", "CI claims require ci-observed evidence")
    run = record.get("ci_run_url", "")
    match = re.fullmatch(r"https://github\.com/" + re.escape(REPOSITORY) + r"/actions/runs/(\d+)", run)
    require(match is not None and run in links, "Matrix CI run URL differs from its evidence")
    require(path.name == "ci-run-" + match[1] + ".json", "Evidence filename differs from the CI run")
    commit = record.get("git_commit", "")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "Evidence needs the exact tested commit")
    mentioned = re.findall(r"`([0-9a-f]{7,40})`", row[1])
    require(any(commit.startswith(short) for short in mentioned), "Matrix does not name the evidence's tested commit")
    # A PR checkout may test a merge revision rather than the workflow's branch head.
    generated_at = record.get("generated_at")
    require(isinstance(generated_at, str), "Evidence test date is missing")
    timestamp = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    require(timestamp.tzinfo is not None, "Evidence test date requires a timezone")
    require(isinstance(record.get("scope_statement"), str) and record["scope_statement"].strip(),
            "Evidence scope is missing")
    check_ci_scope(manifest, record, row[3])
    cases = manifest.get("cases", manifest.get("fixtures"))
    require(isinstance(cases, list) and cases, "Manifest case inventory is missing")
    ids = [c.get("id") if isinstance(c, dict) else None for c in cases]
    require(all(isinstance(i, str) and i for i in ids) and len(ids) == len(set(ids)), "Manifest case IDs are invalid or duplicated")
    results = record.get("results")
    require(isinstance(results, list) and all(isinstance(r, dict) for r in results), "Evidence results are missing")
    require([r.get("id") for r in results] == ids, "Evidence cases differ from the manifest")
    require(all(r.get("status") == "pass" for r in results), "A verified matrix row contains unpassed cases")
    summary = record.get("summary", {})
    require(isinstance(summary, dict) and summary.get("overall") == "pass"
            and summary.get("complete") is True and summary.get("input_hashes_match") is True,
            "A verified matrix row needs complete passing evidence")
    for key, expected in (("total", len(ids)), ("pass", len(ids)), ("fail", 0), ("error", 0), ("not-run", 0)):
        require(type(summary.get(key)) is int and summary[key] == expected, "Evidence summary counts contradict its cases")
    claims = CASE_CLAIM.findall(row[1])
    require(claims and all(int(passed) == int(total) == len(ids) for passed, total in claims),
            "Matrix case-count claim differs from the evidence")
    hashes = manifest.get("sha256")
    require(isinstance(hashes, dict) and hashes and all(isinstance(p, str) and isinstance(h, str)
            and re.fullmatch(r"[0-9a-f]{64}", h) for p, h in hashes.items()), "Manifest input hashes are invalid")
    inputs = record.get("inputs")
    require(isinstance(inputs, list) and all(isinstance(i, dict) for i in inputs), "Evidence input hashes are missing")
    require(len(inputs) == len(hashes) and {i.get("path"): i.get("sha256") for i in inputs} == hashes
            and all(i.get("match") is True and i.get("expected_sha256") == hashes.get(i.get("path")) for i in inputs),
            "Evidence input hashes differ from the current manifest")
    return len(ids)


def validate(root):
    root = Path(root).resolve()
    matrix = root / MATRIX
    rows = procedure_rows(read_text(matrix))
    seen, tiers, recorded_cases = set(), Counter(), 0
    for number, row in enumerate(rows, 1):
        try:
            first = LINK.findall(row[0])
            require(len(first) == 1, "Canonical procedure must have one file link")
            guide = local_file(root, matrix.parent, first[0])
            require(guide not in seen, "Canonical procedure is repeated")
            seen.add(guide)
            require(row[3] in STATUSES, "Unknown or unscoped verification status")
            require(row[2].casefold() not in {"none", "n/a", "not applicable", "-"}, "Missing acceptance experiment or limitation")
            tier = STATUSES[row[3]]
            tiers[tier] += 1
            if tier == "ci-lab":
                recorded_cases += check_ci_claim(root, matrix, row, guide)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            raise ValueError(f"Procedure row {number}: {exc}") from exc
    return {"procedures": len(rows), "tiers": dict(sorted(tiers.items())), "recorded_ci_cases": recorded_cases,
            "validation": "committed-record-consistency-only", "runtime_executed": False,
            "hardware_verified": False, "provider_verified": False, "issue_190_ready_to_close": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        report = validate(args.root)
    except (ValueError, TypeError, OSError) as exc:
        print(f"Lab matrix consistency check failed: {exc}")
        return 1
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"Lab matrix record checks passed: {report['procedures']} procedures; "
              f"{report['tiers'].get('ci-lab', 0)} scoped CI rows; {report['recorded_ci_cases']} recorded cases.")
        print("No runtime, hardware or provider verification performed; issue #190 remains open.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
