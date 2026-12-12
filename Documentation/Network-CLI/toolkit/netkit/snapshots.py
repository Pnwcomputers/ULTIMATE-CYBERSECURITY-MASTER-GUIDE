"""Load device snapshots from disk and turn them into normalized facts.

A snapshot is a directory holding `manifest.json` plus saved command output.
Loading never contacts a device. A fact that could not be established is
recorded as None ("unknown"), which is different from an empty list.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import parse_ios, parse_linux
from .parse_ios import ParseError
from .platforms import NORMALIZED_FACTS, PLATFORMS, commands_for
from .util import SAFE_NAME, Finding, InputError, load_json, read_text

FACTS = ("version", "interfaces", "vlans", "routes", "neighbors")


@dataclass
class Snapshot:
    device: str
    platform: str
    collected_at: str | None
    complete: bool
    root: Path
    outputs: dict[str, str]
    facts: dict[str, object] = field(default_factory=dict)
    problems: list[Finding] = field(default_factory=list)

    def output_path(self, key: str) -> Path | None:
        name = self.outputs.get(key)
        return self.root / name if name else None

    def fact(self, name: str):
        return self.facts.get(name)


def _safe_member(root: Path, name: object) -> Path:
    """Resolve a manifest file name, refusing anything outside the snapshot."""
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in {".", ".."}:
        raise InputError("manifest file names must be plain names inside the snapshot directory")
    path = (root / name).resolve()
    if path.parent != root.resolve():
        raise InputError("manifest file escapes the snapshot directory")
    return path


def load_snapshot(root: Path) -> Snapshot:
    manifest = load_json(root / "manifest.json")
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise InputError(f"{root.name}: manifest schema must be 1")
    device, platform = manifest.get("device"), manifest.get("platform")
    if not isinstance(device, str) or not SAFE_NAME.match(device):
        raise InputError(f"{root.name}: manifest device name is missing or unsafe")
    if not isinstance(platform, str) or not platform:
        raise InputError(f"{root.name}: manifest platform is missing")
    outputs = manifest.get("outputs")
    if not isinstance(outputs, dict):
        raise InputError(f"{root.name}: manifest outputs must be an object")
    for key, name in outputs.items():
        _safe_member(root, name)
        if not isinstance(key, str):
            raise InputError(f"{root.name}: manifest output keys must be strings")
    collected = manifest.get("collected_at")
    snapshot = Snapshot(device=device, platform=platform,
                        collected_at=collected if isinstance(collected, str) else None,
                        complete=manifest.get("complete") is True, root=root, outputs=dict(outputs))
    _gather(snapshot)
    return snapshot


def load_all(directory: Path) -> tuple[dict[str, Snapshot], list[Finding]]:
    """Load every snapshot under *directory*; unreadable ones become findings."""
    if not directory.is_dir():
        raise InputError(f"snapshot directory not found: {directory.name}")
    snapshots: dict[str, Snapshot] = {}
    findings: list[Finding] = []
    for child in sorted(p for p in directory.iterdir() if p.is_dir()):
        try:
            snapshot = load_snapshot(child)
        except InputError as exc:
            findings.append(Finding("unknown", child.name, "snapshot-unreadable", str(exc)))
            continue
        if snapshot.device in snapshots:
            findings.append(Finding("unknown", snapshot.device, "snapshot-duplicate",
                                    f"second snapshot for the same device in {child.name}"))
            continue
        snapshots[snapshot.device] = snapshot
        findings.extend(snapshot.problems)
    if not snapshots:
        findings.append(Finding("unknown", "-", "snapshot-none", "no readable snapshots were found"))
    return snapshots, findings


def _text(snapshot: Snapshot, command_text: str) -> str | None:
    """Return saved output for a command, or None when it was not collected."""
    path = snapshot.output_path(command_text)
    if path is None:
        return None
    text = read_text(path)
    if not text.strip():
        raise ParseError("saved output is empty")
    return text


def _try(snapshot: Snapshot, fact: str, loader) -> None:
    try:
        snapshot.facts[fact] = loader()
    except (ParseError, InputError) as exc:
        snapshot.facts[fact] = None
        snapshot.problems.append(Finding("unknown", snapshot.device, f"parse-{fact}", str(exc)))


def _gather(snapshot: Snapshot) -> None:
    snapshot.facts = {name: None for name in FACTS}
    if snapshot.platform == "cisco_ios":
        _gather_ios(snapshot)
    elif snapshot.platform == "linux":
        _gather_linux(snapshot)
    elif snapshot.platform == "normalized":
        _gather_normalized(snapshot)
    else:
        snapshot.problems.append(Finding(
            "unknown", snapshot.device, "platform-unsupported",
            f"no adapter for {snapshot.platform!r}; known: {', '.join(sorted(PLATFORMS))}"))


def _gather_ios(snapshot: Snapshot) -> None:
    def from_command(command: str, parser):
        def run():
            text = _text(snapshot, command)
            return None if text is None else parser(text)
        return run

    _try(snapshot, "version", from_command("show version", parse_ios.version))
    _try(snapshot, "interfaces", from_command("show interfaces status", parse_ios.interfaces_status))
    _try(snapshot, "vlans", from_command("show vlan brief", parse_ios.vlan_brief))
    _try(snapshot, "routes", from_command("show ip route", parse_ios.ip_route))
    _try(snapshot, "neighbors", from_command("show lldp neighbors detail", parse_ios.lldp_neighbors_detail))

    # Counters are optional: a bad counter file must not discard interface state.
    try:
        text = _text(snapshot, "show interfaces counters errors")
        if text is not None and snapshot.facts.get("interfaces") is not None:
            counters = parse_ios.interface_errors(text)
            for interface in snapshot.facts["interfaces"]:
                interface["errors"] = counters.get(interface["name"])
    except (ParseError, InputError) as exc:
        snapshot.problems.append(Finding("unknown", snapshot.device, "parse-interface_errors", str(exc)))


def _gather_linux(snapshot: Snapshot) -> None:
    def run_version():
        text = _text(snapshot, "uname -sr")
        return None if text is None else parse_linux.version(text)

    def run_links():
        text = _text(snapshot, "ip -json -details -statistics link show")
        if text is None:
            return None
        found = parse_linux.links(text)
        address_text = _text(snapshot, "ip -json address show")
        if address_text is not None:
            by_name = parse_linux.addresses(address_text)
            for interface in found:
                interface["addresses"] = by_name.get(interface["name"], [])
        return found

    def run_routes():
        v4 = _text(snapshot, "ip -json route show")
        v6 = _text(snapshot, "ip -json -6 route show")
        if v4 is None and v6 is None:
            return None
        found = parse_linux.routes(v4, 4) if v4 is not None else []
        if v6 is not None:
            found += parse_linux.routes(v6, 6)
        return found

    def run_vlans():
        text = _text(snapshot, "bridge -json vlan show")
        return None if text is None else parse_linux.bridge_vlans(text)

    _try(snapshot, "version", run_version)
    _try(snapshot, "interfaces", run_links)
    _try(snapshot, "routes", run_routes)
    _try(snapshot, "vlans", run_vlans)


def _gather_normalized(snapshot: Snapshot) -> None:
    shapes = {"version": dict, "interfaces": list, "vlans": list, "routes": list, "neighbors": list}
    for fact in NORMALIZED_FACTS:
        if fact == "config" or fact not in snapshot.outputs:
            continue

        def run(fact=fact):
            path = snapshot.output_path(fact)
            try:
                data = json.loads(read_text(path))
            except json.JSONDecodeError as exc:
                raise ParseError("invalid JSON") from exc
            if not isinstance(data, shapes[fact]):
                raise ParseError(f"expected a JSON {shapes[fact].__name__}")
            if isinstance(data, list) and not all(isinstance(item, dict) for item in data):
                raise ParseError("every list entry must be an object")
            return data

        _try(snapshot, fact, run)


def config_path(snapshot: Snapshot) -> Path | None:
    """Location of the saved configuration text, if the snapshot has one."""
    for command in commands_for(snapshot.platform):
        if command.fact == "config" and command.text in snapshot.outputs:
            return snapshot.output_path(command.text)
    return snapshot.output_path("config")
