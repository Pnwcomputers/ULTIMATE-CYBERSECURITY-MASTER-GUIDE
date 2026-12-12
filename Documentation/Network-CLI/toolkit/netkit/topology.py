"""Build a neighbor graph from saved LLDP data and render it as text formats."""
from __future__ import annotations

import json
import re

from .snapshots import Snapshot
from .util import Finding

_LABEL = re.compile(r"[^A-Za-z0-9 ._:/-]")


def _label(value: object) -> str:
    """Reduce a label to characters that are inert in DOT and Mermaid."""
    return _LABEL.sub("_", str(value))[:64]


def build(snapshots: dict[str, Snapshot], inventory_names: set[str] | None = None) -> tuple[list[dict], list[Finding]]:
    edges: list[dict] = []
    findings: list[Finding] = []
    heard: dict[str, set[str]] = {}
    for device, snapshot in sorted(snapshots.items()):
        neighbors = snapshot.fact("neighbors")
        if neighbors is None:
            findings.append(Finding("unknown", device, "neighbors-missing",
                                    "no usable neighbor data; links from this device are unknown"))
            continue
        heard[device] = set()
        for item in neighbors:
            remote = item.get("remote_device")
            if not remote:
                findings.append(Finding("info", device, "neighbor-unnamed",
                                        f"{item.get('local_interface')} hears a neighbor without a system name"))
                continue
            heard[device].add(str(remote))
            edges.append({"a": device, "a_port": item.get("local_interface"),
                          "b": str(remote), "b_port": item.get("remote_interface")})
            if inventory_names is not None and remote not in inventory_names:
                findings.append(Finding("warn", device, "neighbor-not-in-inventory",
                                        f"{item.get('local_interface')} hears {_label(remote)}, which is not in the inventory"))
    for device, remotes in sorted(heard.items()):
        for remote in sorted(remotes):
            # Only conclusive when the far end also supplied neighbor data.
            if remote in heard and device not in heard[remote]:
                findings.append(Finding("warn", device, "neighbor-one-way",
                                        f"{device} hears {remote} but {remote} does not report {device}"))
    return edges, findings


def _undirected(edges: list[dict]) -> list[dict]:
    """Collapse A->B and B->A reports of one link into a single edge."""
    merged: dict[tuple, dict] = {}
    for edge in edges:
        ends = sorted([(edge["a"], str(edge["a_port"])), (edge["b"], str(edge["b_port"]))])
        merged.setdefault(tuple(ends), {"a": ends[0][0], "a_port": ends[0][1], "b": ends[1][0], "b_port": ends[1][1]})
    return [merged[key] for key in sorted(merged)]


def render(edges: list[dict], fmt: str) -> str:
    links = _undirected(edges)
    if fmt == "json":
        return json.dumps({"links": links}, indent=2, sort_keys=True)
    nodes = sorted({edge["a"] for edge in links} | {edge["b"] for edge in links})
    if fmt == "dot":
        lines = ["graph network {", "  node [shape=box];"]
        lines += [f'  "{_label(node)}";' for node in nodes]
        lines += [f'  "{_label(e["a"])}" -- "{_label(e["b"])}" [taillabel="{_label(e["a_port"])}", '
                  f'headlabel="{_label(e["b_port"])}"];' for e in links]
        return "\n".join(lines + ["}"])
    if fmt == "mermaid":
        ids = {node: f"n{index}" for index, node in enumerate(nodes)}
        lines = ["graph LR"]
        lines += [f'  {ids[node]}["{_label(node)}"]' for node in nodes]
        lines += [f'  {ids[e["a"]]} ---|"{_label(e["a_port"])} - {_label(e["b_port"])}"| {ids[e["b"]]}'
                  for e in links]
        return "\n".join(lines)
    raise ValueError(f"unknown topology format: {fmt}")
