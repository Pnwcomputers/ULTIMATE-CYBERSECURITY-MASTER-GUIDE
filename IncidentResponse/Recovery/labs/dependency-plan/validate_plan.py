#!/usr/bin/env python3
"""Validate and order a synthetic incident-recovery dependency plan.

This tool does not restore systems, measure an RTO, or connect to a network.
It checks a versioned JSON contract, rejects missing/cyclic dependencies, and
computes deterministic recovery waves plus planning-only completion estimates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
CHECK_TYPES = {"functional", "integrity", "security"}
SOURCE_TYPES = {"backup", "configuration", "manual", "rebuild"}
REQUIRED_SERVICE_FIELDS = {
    "id",
    "name",
    "tier",
    "owner",
    "dependencies",
    "estimated_restore_minutes",
    "target_rto_minutes",
    "restore_source",
    "credentials",
    "acceptance_checks",
    "evidence_required",
}


class DuplicateKeyError(ValueError):
    """Raised when JSON contains an ambiguous duplicate object key."""


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_plan(path: Path) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    plan = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
    if not isinstance(plan, dict):
        raise ValueError("top-level JSON value must be an object")
    return plan, raw


def nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_service(service: Any, index: int) -> list[str]:
    prefix = f"services[{index}]"
    if not isinstance(service, dict):
        return [f"{prefix}: must be an object"]
    errors: list[str] = []
    missing = sorted(REQUIRED_SERVICE_FIELDS - set(service))
    if missing:
        errors.append(f"{prefix}: missing fields: {', '.join(missing)}")
    service_id = service.get("id")
    if not isinstance(service_id, str) or not ID_RE.fullmatch(service_id):
        errors.append(f"{prefix}.id: use 2-64 lowercase letters, digits or hyphens")
        service_id = f"index-{index}"
    label = f"service {service_id}"
    for field in ("name", "owner"):
        if not nonempty(service.get(field)):
            errors.append(f"{label}.{field}: must be a non-empty string")
    tier = service.get("tier")
    if not isinstance(tier, int) or isinstance(tier, bool) or not 0 <= tier <= 9:
        errors.append(f"{label}.tier: must be an integer from 0 through 9")
    for field in ("estimated_restore_minutes", "target_rto_minutes"):
        value = service.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            errors.append(f"{label}.{field}: must be a positive integer")

    dependencies = service.get("dependencies")
    if not isinstance(dependencies, list) or not all(isinstance(item, str) for item in dependencies):
        errors.append(f"{label}.dependencies: must be a list of service IDs")
    elif len(dependencies) != len(set(dependencies)):
        errors.append(f"{label}.dependencies: contains duplicate IDs")
    elif service_id in dependencies:
        errors.append(f"{label}.dependencies: a service cannot depend on itself")

    source = service.get("restore_source")
    if not isinstance(source, dict):
        errors.append(f"{label}.restore_source: must be an object")
    else:
        if source.get("type") not in SOURCE_TYPES:
            errors.append(f"{label}.restore_source.type: must be one of {sorted(SOURCE_TYPES)}")
        for field in ("reference", "integrity_record"):
            if not nonempty(source.get(field)):
                errors.append(f"{label}.restore_source.{field}: must be a non-empty string")

    credentials = service.get("credentials")
    if not isinstance(credentials, dict):
        errors.append(f"{label}.credentials: must be an object")
    else:
        for field in ("mechanism", "location"):
            if not nonempty(credentials.get(field)):
                errors.append(f"{label}.credentials.{field}: must be a non-empty string")

    checks = service.get("acceptance_checks")
    seen_check_ids: set[str] = set()
    seen_types: set[str] = set()
    if not isinstance(checks, list) or not checks:
        errors.append(f"{label}.acceptance_checks: must be a non-empty list")
    else:
        for check_index, check in enumerate(checks):
            check_prefix = f"{label}.acceptance_checks[{check_index}]"
            if not isinstance(check, dict):
                errors.append(f"{check_prefix}: must be an object")
                continue
            check_id = check.get("id")
            if not isinstance(check_id, str) or not ID_RE.fullmatch(check_id):
                errors.append(f"{check_prefix}.id: invalid check ID")
            elif check_id in seen_check_ids:
                errors.append(f"{check_prefix}.id: duplicate check ID {check_id}")
            else:
                seen_check_ids.add(check_id)
            check_type = check.get("type")
            if check_type not in CHECK_TYPES:
                errors.append(f"{check_prefix}.type: must be one of {sorted(CHECK_TYPES)}")
            else:
                seen_types.add(check_type)
            for field in ("procedure", "evidence"):
                if not nonempty(check.get(field)):
                    errors.append(f"{check_prefix}.{field}: must be a non-empty string")
        for required_type in ("functional", "security"):
            if required_type not in seen_types:
                errors.append(f"{label}.acceptance_checks: requires a {required_type} check")

    evidence = service.get("evidence_required")
    if (
        not isinstance(evidence, list)
        or not evidence
        or not all(nonempty(item) for item in evidence)
    ):
        errors.append(f"{label}.evidence_required: must be a non-empty list of strings")
    elif len(evidence) != len(set(evidence)):
        errors.append(f"{label}.evidence_required: contains duplicate entries")
    return errors


def find_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    state = {service_id: 0 for service_id in graph}
    stack: list[str] = []

    def visit(service_id: str) -> list[str] | None:
        state[service_id] = 1
        stack.append(service_id)
        for dependency in sorted(graph[service_id]):
            if dependency not in graph:
                continue
            if state[dependency] == 0:
                found = visit(dependency)
                if found:
                    return found
            elif state[dependency] == 1:
                start = stack.index(dependency)
                return stack[start:] + [dependency]
        stack.pop()
        state[service_id] = 2
        return None

    for service_id in sorted(graph):
        if state[service_id] == 0:
            found = visit(service_id)
            if found:
                return found
    return None


def recovery_waves(graph: dict[str, list[str]]) -> list[list[str]]:
    remaining = set(graph)
    completed: set[str] = set()
    waves: list[list[str]] = []
    while remaining:
        wave = sorted(
            service_id
            for service_id in remaining
            if set(graph[service_id]) <= completed
        )
        if not wave:
            raise ValueError("dependency graph has a cycle")
        waves.append(wave)
        completed.update(wave)
        remaining.difference_update(wave)
    return waves


def estimate_paths(
    services: dict[str, dict[str, Any]], waves: list[list[str]]
) -> tuple[dict[str, dict[str, Any]], list[str], int]:
    rows: dict[str, dict[str, Any]] = {}
    paths: dict[str, list[str]] = {}
    for wave_number, wave in enumerate(waves):
        for service_id in wave:
            service = services[service_id]
            dependencies = service["dependencies"]
            if dependencies:
                predecessor = min(
                    dependencies,
                    key=lambda item: (-rows[item]["earliest_completion_minutes"], item),
                )
                dependency_minutes = rows[predecessor]["earliest_completion_minutes"]
                path = paths[predecessor] + [service_id]
            else:
                dependency_minutes = 0
                path = [service_id]
            completion = dependency_minutes + service["estimated_restore_minutes"]
            rows[service_id] = {
                "wave": wave_number,
                "earliest_completion_minutes": completion,
                "target_rto_minutes": service["target_rto_minutes"],
                "within_target_estimate": completion <= service["target_rto_minutes"],
            }
            paths[service_id] = path
    endpoint = min(
        rows,
        key=lambda item: (-rows[item]["earliest_completion_minutes"], item),
    )
    return rows, paths[endpoint], rows[endpoint]["earliest_completion_minutes"]


def analyze(plan: dict[str, Any], raw: bytes) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    if plan.get("schema_version") != 1:
        errors.append("schema_version: expected 1")
    if not isinstance(plan.get("plan_id"), str) or not ID_RE.fullmatch(plan["plan_id"]):
        errors.append("plan_id: use 2-64 lowercase letters, digits or hyphens")
    if not nonempty(plan.get("scope_statement")):
        errors.append("scope_statement: must be a non-empty string")
    services_value = plan.get("services")
    if not isinstance(services_value, list) or not services_value:
        errors.append("services: must be a non-empty list")
        services_value = []

    for index, service in enumerate(services_value):
        errors.extend(validate_service(service, index))

    services: dict[str, dict[str, Any]] = {}
    for service in services_value:
        if isinstance(service, dict) and isinstance(service.get("id"), str):
            service_id = service["id"]
            if service_id in services:
                errors.append(f"service {service_id}: duplicate service ID")
            else:
                services[service_id] = service

    graph: dict[str, list[str]] = {}
    for service_id, service in services.items():
        dependencies = service.get("dependencies")
        if not isinstance(dependencies, list) or not all(isinstance(item, str) for item in dependencies):
            continue
        graph[service_id] = dependencies
        for dependency in dependencies:
            if dependency not in services:
                errors.append(f"service {service_id}: unknown dependency {dependency}")
            elif isinstance(service.get("tier"), int) and isinstance(services[dependency].get("tier"), int):
                if services[dependency]["tier"] > service["tier"]:
                    errors.append(
                        f"service {service_id}: dependency {dependency} has a later tier "
                        f"({services[dependency]['tier']} > {service['tier']})"
                    )

    cycle = find_cycle(graph)
    if cycle:
        errors.append(f"dependency cycle: {' -> '.join(cycle)}")

    report: dict[str, Any] = {
        "schema_version": 1,
        "plan_id": plan.get("plan_id"),
        "source_plan_sha256": hashlib.sha256(raw).hexdigest(),
        "valid": not errors,
        "errors": sorted(set(errors)),
        "warnings": warnings,
        "service_count": len(services),
    }
    if not errors:
        waves = recovery_waves(graph)
        rows, critical_path, critical_minutes = estimate_paths(services, waves)
        for service_id, row in rows.items():
            if not row["within_target_estimate"]:
                warnings.append(
                    f"service {service_id}: planning estimate {row['earliest_completion_minutes']}m "
                    f"exceeds target RTO {row['target_rto_minutes']}m"
                )
        report.update(
            {
                "waves": waves,
                "services": {key: rows[key] for key in sorted(rows)},
                "critical_path": critical_path,
                "critical_path_estimate_minutes": critical_minutes,
                "warnings": warnings,
                "evidence_boundary": (
                    "Planning-only graph analysis. Estimates are supplied inputs, not measured RTOs; "
                    "acceptance checks and recovery actions were not executed."
                ),
            }
        )
    return report


def markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Recovery Dependency Plan Report",
        "",
        f"- Plan: `{report.get('plan_id')}`",
        f"- Source SHA-256: `{report['source_plan_sha256']}`",
        f"- Valid: **{str(report['valid']).lower()}**",
        f"- Services: {report['service_count']}",
        "",
    ]
    if report["errors"]:
        lines.extend(["## Errors", ""] + [f"- {item}" for item in report["errors"]] + [""])
        return "\n".join(lines)
    lines.extend(["## Recovery Waves", "", "| Wave | Services |", "|---:|---|"])
    for number, wave in enumerate(report["waves"]):
        lines.append(f"| {number} | {', '.join(f'`{item}`' for item in wave)} |")
    lines.extend(
        [
            "",
            "## Planning Estimate",
            "",
            f"Critical path: {' → '.join(f'`{item}`' for item in report['critical_path'])}",
            "",
            f"Cumulative estimate: **{report['critical_path_estimate_minutes']} minutes**",
            "",
            f"> {report['evidence_boundary']}",
            "",
        ]
    )
    if report["warnings"]:
        lines.extend(["## Warnings", ""] + [f"- {item}" for item in report["warnings"]] + [""])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        plan, raw = read_plan(args.plan)
        report = analyze(plan, raw)
        rendered = (
            json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.format == "json"
            else markdown(report)
        )
        if args.output:
            if args.output.exists():
                print(f"refusing to overwrite existing output: {args.output}", file=sys.stderr)
                return 3
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return 0 if report["valid"] else 2
    except (OSError, UnicodeError, json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:
        print(f"unable to analyze plan: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
