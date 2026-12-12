"""Command-line entry point: `python -m netkit <command> ...`.

Exit codes for every command: 0 = nothing to act on, 1 = fail/warn findings,
2 = unknown state or unusable input. Unknown always wins over the others.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, backups, checks, collect, firewall, health, inventory, report, topology
from .snapshots import load_all
from .util import Finding, InputError, exit_code, findings_table, sort_findings, text_table


def _emit(args, payload: dict, text: str, findings: list[Finding]) -> int:
    if args.json:
        payload = dict(payload)
        payload["findings"] = [f.to_dict() for f in sort_findings(findings)]
        payload["exit_code"] = exit_code(findings)
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(text)
        print()
        print(findings_table(findings))
    return exit_code(findings)


def _now(args) -> datetime | None:
    if not getattr(args, "now", None):
        return None
    try:
        parsed = datetime.fromisoformat(args.now.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InputError("--now must be an ISO 8601 timestamp") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _select(snapshots: dict, device: str | None) -> dict:
    if device is None:
        return snapshots
    if device not in snapshots:
        raise InputError(f"no snapshot for device {device!r}")
    return {device: snapshots[device]}


def cmd_inventory(args) -> int:
    devices, findings = inventory.load(args.inventory)
    table = text_table(["DEVICE", "PLATFORM", "MANAGEMENT", "SITE", "ROLE", "COLLECTION"], inventory.rows(devices))
    return _emit(args, {"devices": devices}, table, findings)


def cmd_interfaces(args) -> int:
    snapshots, findings = load_all(args.snapshots)
    selected = _select(snapshots, args.device)
    rows = []
    for _name, snapshot in sorted(selected.items()):
        rows += checks.interface_rows(snapshot)
        findings += checks.review_interfaces(snapshot)
    table = text_table(["DEVICE", "PORT", "STATUS", "VLAN", "DUPLEX", "SPEED", "ERRORS", "DESCRIPTION"], rows)
    return _emit(args, {"interfaces": rows}, table, findings)


def cmd_vlans(args) -> int:
    snapshots, findings = load_all(args.snapshots)
    rows = checks.vlan_rows(snapshots)
    findings += checks.review_vlans(snapshots)
    table = text_table(["DEVICE", "VLAN", "NAME", "STATUS", "PORTS", "MEMBERS"], rows)
    return _emit(args, {"vlans": rows}, table, findings)


def cmd_routes(args) -> int:
    snapshots, findings = load_all(args.snapshots)
    selected = _select(snapshots, args.device)
    payload: dict = {}
    if args.lookup:
        try:
            ipaddress.ip_address(args.lookup)
        except ValueError as exc:
            raise InputError("--lookup needs an IP address") from exc
        rows = []
        for name, snapshot in sorted(selected.items()):
            if snapshot.fact("routes") is None:
                findings.append(Finding("unknown", name, "routes-missing", "no usable route data for lookup"))
                continue
            match = checks.lookup(snapshot, args.lookup)
            if match is None:
                rows.append([name, args.lookup, "no matching route", "-", "-"])
                findings.append(Finding("warn", name, "route-no-match", f"no route covers {args.lookup}"))
            else:
                hops = ", ".join(f"{h.get('via') or 'direct'}@{h.get('interface') or '?'}"
                                 for h in match.get("next_hops") or [])
                rows.append([name, args.lookup, match["prefix"], match.get("protocol", "?"), hops])
        table = text_table(["DEVICE", "DESTINATION", "BEST PREFIX", "PROTOCOL", "NEXT HOPS"], rows)
        payload["lookup"] = rows
    else:
        rows = []
        for _name, snapshot in sorted(selected.items()):
            rows += checks.route_rows(snapshot)
            findings += checks.review_routes(snapshot)
        table = text_table(["DEVICE", "PREFIX", "PROTOCOL", "NEXT HOPS"], rows)
        payload["routes"] = rows
    if args.baseline:
        baseline, baseline_findings = load_all(args.baseline)
        findings += baseline_findings
        for name, snapshot in sorted(selected.items()):
            if name in baseline:
                findings += checks.diff_routes(baseline[name], snapshot)
            else:
                findings.append(Finding("unknown", name, "route-diff-missing", "device absent from the baseline"))
    return _emit(args, payload, table, findings)


def cmd_health(args) -> int:
    devices, findings = inventory.load(args.inventory)
    snapshots, snapshot_findings = load_all(args.snapshots)
    findings += snapshot_findings
    findings += health.review(devices, snapshots, now=_now(args), max_age_hours=args.max_age_hours)
    counts = health.summary(findings)
    table = text_table(["FAIL", "WARN", "UNKNOWN", "INFO"],
                       [[counts["fail"], counts["warn"], counts["unknown"], counts["info"]]])
    return _emit(args, {"summary": counts}, table, findings)


def cmd_topology(args) -> int:
    snapshots, findings = load_all(args.snapshots)
    names = None
    if args.inventory:
        devices, inventory_findings = inventory.load(args.inventory)
        findings += inventory_findings
        names = {d["name"] for d in devices}
    edges, topo_findings = topology.build(snapshots, names)
    findings += topo_findings
    rendered = topology.render(edges, args.format)
    if args.json:
        return _emit(args, {"topology": json.loads(topology.render(edges, "json"))}, "", findings)
    print(rendered)
    print(findings_table(findings), file=sys.stderr)
    return exit_code(findings)


def cmd_firewall(args) -> int:
    device, rules, findings = firewall.review(args.rules)
    rows = firewall.rows(rules)
    table = text_table(["ID", "ACTION", "SOURCE", "DESTINATION", "PROTO", "PORTS", "ENABLED", "LOG"], rows)
    return _emit(args, {"device": device, "rules": rows}, table, findings)


def cmd_backup(args) -> int:
    if args.action == "create":
        snapshots, findings = load_all(args.snapshots)
        findings += backups.create(snapshots, args.store, now=_now(args))
        return _emit(args, {"store": str(args.store)}, f"Backup store: {args.store}", findings)
    if args.action == "verify":
        findings = backups.verify(args.store)
        return _emit(args, {"store": str(args.store)}, f"Verified store: {args.store}", findings)
    if not args.device:
        raise InputError("backup diff needs --device")
    lines = backups.diff(args.store, args.device, args.older, args.newer)
    changed = sum(1 for line in lines if line[:1] in "+-" and line[:3] not in {"+++", "---"})
    findings = [Finding("warn", args.device, "backup-diff", f"{changed} changed lines (redacted view)")] if lines else []
    text = "\n".join(lines) if lines else "No differences."
    return _emit(args, {"diff": lines}, text, findings)


def cmd_report(args) -> int:
    devices, findings = inventory.load(args.inventory)
    snapshots, snapshot_findings = load_all(args.snapshots)
    findings += snapshot_findings
    findings += health.review(devices, snapshots, now=_now(args), max_age_hours=args.max_age_hours)
    markdown, all_findings = report.build(devices, snapshots, findings, args.rules, now=_now(args))
    if args.output:
        args.output.write_text(markdown, encoding="utf-8", newline="\n")
        print(f"Wrote {args.output}")
    else:
        print(markdown)
    return exit_code(all_findings)


def cmd_collect(args) -> int:
    devices, findings = inventory.load(args.inventory)
    by_name = {d["name"]: d for d in devices}
    if args.device not in by_name:
        raise InputError(f"device {args.device!r} is not a usable inventory entry")
    if args.live and not args.out:
        raise InputError("--live needs --out DIRECTORY for the new snapshot")
    result = collect.run(by_name[args.device], args.out or Path("."), live=args.live,
                         include_config=args.include_config, user=args.user, now=_now(args))
    if not args.live:
        findings.append(Finding("info", args.device, "collect-dry-run",
                                "plan only; nothing was sent. Re-run with --live after authorization"))
    for command in result["failed"]:
        findings.append(Finding("unknown", args.device, "collect-command-failed",
                                f"{command!r} returned no usable output; snapshot marked incomplete"))
    text = "\n".join(["Read-only command plan:"] + [f"  {c}" for c in result["commands"]])
    return _emit(args, result, text, findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netkit", description="Offline-first network review toolkit.")
    parser.add_argument("--version", action="version", version=f"netkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, handler, help_text: str) -> argparse.ArgumentParser:
        child = sub.add_parser(name, help=help_text, description=help_text)
        child.add_argument("--json", action="store_true", help="emit machine-readable JSON")
        child.set_defaults(handler=handler)
        return child

    def snapshots_arg(child) -> None:
        child.add_argument("--snapshots", type=Path, required=True, help="directory of device snapshots")

    def clock_args(child) -> None:
        child.add_argument("--now", help="ISO 8601 time to treat as now (reproducible runs)")
        child.add_argument("--max-age-hours", type=float, default=168.0, help="snapshot staleness limit")

    child = add("inventory", cmd_inventory, "Validate and list the device inventory.")
    child.add_argument("--inventory", type=Path, required=True)

    child = add("interfaces", cmd_interfaces, "Summarize and review saved interface state.")
    snapshots_arg(child)
    child.add_argument("--device")

    child = add("vlans", cmd_vlans, "Summarize and cross-check saved VLAN tables.")
    snapshots_arg(child)

    child = add("routes", cmd_routes, "Summarize, look up or compare saved routing tables.")
    snapshots_arg(child)
    child.add_argument("--device")
    child.add_argument("--lookup", metavar="IP", help="longest-prefix match for one destination")
    child.add_argument("--baseline", type=Path, help="earlier snapshot directory to compare against")

    child = add("health", cmd_health, "Review every inventoried device from saved evidence.")
    snapshots_arg(child)
    child.add_argument("--inventory", type=Path, required=True)
    clock_args(child)

    child = add("topology", cmd_topology, "Build a neighbor graph from saved LLDP output.")
    snapshots_arg(child)
    child.add_argument("--inventory", type=Path)
    child.add_argument("--format", choices=("json", "dot", "mermaid"), default="mermaid")

    child = add("firewall-review", cmd_firewall, "Review a normalized first-match rule export.")
    child.add_argument("--rules", type=Path, required=True)

    child = add("backup", cmd_backup, "Create, verify or diff local configuration backups.")
    child.add_argument("action", choices=("create", "verify", "diff"))
    child.add_argument("--store", type=Path, required=True)
    child.add_argument("--snapshots", type=Path)
    child.add_argument("--device")
    child.add_argument("--older")
    child.add_argument("--newer")
    child.add_argument("--now", help="ISO 8601 time to stamp new backups with")

    child = add("report", cmd_report, "Write a Markdown review report.")
    snapshots_arg(child)
    child.add_argument("--inventory", type=Path, required=True)
    child.add_argument("--rules", type=Path)
    child.add_argument("--output", type=Path)
    clock_args(child)

    child = add("collect", cmd_collect, "Print (default) or run the read-only collection plan.")
    child.add_argument("--inventory", type=Path, required=True)
    child.add_argument("--device", required=True)
    child.add_argument("--live", action="store_true", help="actually connect; requires authorization")
    child.add_argument("--out", type=Path, help="directory for the new snapshot")
    child.add_argument("--include-config", action="store_true", help="also collect configuration text (sensitive)")
    child.add_argument("--user", help="SSH user name")
    child.add_argument("--now", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "backup" and args.action == "create" and not args.snapshots:
        print("error: backup create needs --snapshots", file=sys.stderr)
        return 2
    try:
        return args.handler(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
