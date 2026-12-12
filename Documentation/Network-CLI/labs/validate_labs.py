#!/usr/bin/env python3
"""Static safety and consistency checks for the practice labs.

The labs must stay isolated and reproducible: documentation-range addresses
only, no attachment to host interfaces or outside networks, pinned images,
and files that reference each other correctly. This script reads the lab
files and reports problems. It never starts a lab, runs a container, or
changes network state.

    python validate_labs.py            check every lab next to this script
    python validate_labs.py --json     machine-readable result

Standard library only. Exit 0 when clean, 1 when a problem is found.
"""
from __future__ import annotations

import argparse
import ast
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# RFC 5737 and RFC 3849 documentation ranges, plus loopback for daemon options.
ALLOWED_V4 = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
ALLOWED_V6 = [ipaddress.ip_network("2001:db8::/32")]
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
IPV6 = re.compile(r"(?<![\w:])([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w:])")


class Problems(list):
    def add(self, lab: str, message: str) -> None:
        self.append(f"{lab}: {message}")


# ---------------------------------------------------------------- addresses

def check_addresses(lab: str, path: Path, text: str, problems: Problems) -> None:
    for match in IPV4.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if not any(address in network for network in ALLOWED_V4):
            problems.add(lab, f"{path.name}: {address} is outside the documentation ranges")
    for match in IPV6.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if address.version == 6 and not any(address in n for n in ALLOWED_V6):
            problems.add(lab, f"{path.name}: {address} is outside 2001:db8::/32")


# ------------------------------------------------------- minimal YAML subset

class YamlSubsetError(ValueError):
    pass


def _scalar(text: str):
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_scalar(part) for part in inner.split(",")] if inner else []
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _strip_comment(line: str) -> str:
    quote = None
    for index, char in enumerate(line):
        if char in "\"'":
            quote = None if quote == char else (quote or char)
        elif char == "#" and quote is None and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def parse_yaml_subset(text: str):
    """Parse the small YAML subset the lab topologies use.

    Supports nested block mappings, block sequences of scalars or
    single-level mappings, flow sequences and quoted scalars. Anything else
    (anchors, multi-line strings, tabs) is rejected, which keeps the lab
    files simple enough to review by eye.
    """
    rows = []
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise YamlSubsetError(f"line {number}: tab character")
        line = _strip_comment(raw).rstrip()
        if line.strip():
            rows.append((len(line) - len(line.lstrip()), line.strip(), number))

    def block(index: int, indent: int):
        if index >= len(rows) or rows[index][0] < indent:
            return None, index
        indent = rows[index][0]
        if rows[index][1].startswith("- "):
            items = []
            while index < len(rows) and rows[index][0] == indent and rows[index][1].startswith("- "):
                body, number = rows[index][1][2:].strip(), rows[index][2]
                key = re.match(r"^([\w.-]+):(?:\s+(.*))?$", body)
                if key and not body.startswith(("\"", "'")):
                    item = {key.group(1): _scalar(key.group(2))} if key.group(2) else {}
                    index += 1
                    if not key.group(2):
                        value, index = block(index, indent + 1)
                        item[key.group(1)] = value
                    while index < len(rows) and rows[index][0] > indent:
                        extra, index = block(index, rows[index][0])
                        if not isinstance(extra, dict):
                            raise YamlSubsetError(f"line {number}: unsupported sequence item")
                        item.update(extra)
                    items.append(item)
                else:
                    items.append(_scalar(body))
                    index += 1
            return items, index
        mapping = {}
        while index < len(rows) and rows[index][0] == indent:
            content, number = rows[index][1], rows[index][2]
            key = re.match(r"^([\w.-]+):(?:\s+(.*))?$", content)
            if not key:
                raise YamlSubsetError(f"line {number}: expected 'key: value'")
            if key.group(1) in mapping:
                raise YamlSubsetError(f"line {number}: duplicate key {key.group(1)!r}")
            index += 1
            if key.group(2) is not None and key.group(2) != "":
                mapping[key.group(1)] = _scalar(key.group(2))
            else:
                value, index = block(index, indent + 1)
                mapping[key.group(1)] = value
        if index < len(rows) and rows[index][0] > indent:
            raise YamlSubsetError(f"line {rows[index][2]}: unexpected indentation")
        return mapping, index

    document, end = block(0, 0)
    if end != len(rows):
        raise YamlSubsetError(f"line {rows[end][2]}: could not parse")
    return document


# ------------------------------------------------------------- containerlab

FORBIDDEN_ENDPOINT_PREFIXES = ("host", "mgmt-net", "macvlan", "vxlan", "vxlan-stitch")
FORBIDDEN_NODE_KEYS = ("ports", "publish", "network-mode")


def check_containerlab(directory: Path, problems: Problems) -> None:
    lab = directory.name
    files = sorted(directory.glob("*.clab.yml"))
    if len(files) != 1:
        problems.add(lab, "expected exactly one *.clab.yml file")
        return
    path = files[0]
    text = path.read_text(encoding="utf-8")
    try:
        topology_file = parse_yaml_subset(text)
    except YamlSubsetError as error:
        problems.add(lab, f"{path.name}: {error}")
        return
    if not isinstance(topology_file, dict):
        problems.add(lab, f"{path.name}: top level is not a mapping")
        return
    name = topology_file.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_]+", name):
        problems.add(lab, "lab name must use lowercase letters, digits and underscores")
    if "mgmt" in topology_file:
        problems.add(lab, "a mgmt section is not allowed; the lab runs without a management network")
    topology = topology_file.get("topology") or {}
    defaults = topology.get("defaults") or {}
    if defaults.get("network-mode") != "none":
        problems.add(lab, "topology.defaults.network-mode must be 'none'")
    nodes = topology.get("nodes") or {}
    if not isinstance(nodes, dict) or not nodes:
        problems.add(lab, "no nodes defined")
        return
    for node, config in nodes.items():
        config = config or {}
        for key in FORBIDDEN_NODE_KEYS:
            if key in config:
                problems.add(lab, f"node {node}: '{key}' is not allowed")
        image = str(config.get("image", ""))
        if ":" not in image or image.endswith(":latest"):
            problems.add(lab, f"node {node}: image must carry a fixed tag, not 'latest'")
        for bind in config.get("binds") or []:
            source = str(bind).split(":", 1)[0]
            if source.startswith(("/", "~")) or ".." in Path(source).parts:
                problems.add(lab, f"node {node}: bind source {source!r} must stay inside the lab directory")
            elif not (directory / source).is_file():
                problems.add(lab, f"node {node}: bind source {source!r} does not exist")
    used: set[str] = set()
    for link in topology.get("links") or []:
        endpoints = link.get("endpoints") if isinstance(link, dict) else None
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            problems.add(lab, f"link {link!r}: expected two endpoints")
            continue
        for endpoint in endpoints:
            node, _, interface = str(endpoint).partition(":")
            if node in FORBIDDEN_ENDPOINT_PREFIXES:
                problems.add(lab, f"endpoint {endpoint!r} attaches the lab to the host or another network")
            elif node not in nodes:
                problems.add(lab, f"endpoint {endpoint!r} names an undefined node")
            elif not interface:
                problems.add(lab, f"endpoint {endpoint!r} has no interface")
            elif endpoint in used:
                problems.add(lab, f"endpoint {endpoint!r} is used twice")
            used.add(str(endpoint))
    for file in sorted(directory.rglob("*")):
        if file.is_file():
            check_addresses(lab, file, file.read_text(encoding="utf-8"), problems)


# ------------------------------------------------------------------ kathara

LAB_CONF_LINE = re.compile(r'^([A-Za-z0-9_]+)\[([A-Za-z0-9_]+)\]="?([^"]*)"?$')
META_LINE = re.compile(r'^LAB_[A-Z]+=')
FORBIDDEN_KATHARA_OPTIONS = ("bridged", "port", "ports", "privileged", "hosthome")


def check_kathara(directory: Path, problems: Problems) -> None:
    lab = directory.name
    conf = directory / "lab.conf"
    if not conf.is_file():
        problems.add(lab, "lab.conf is missing")
        return
    for forbidden in ("lab.ext", "lab.links"):
        if (directory / forbidden).exists():
            problems.add(lab, f"{forbidden} connects the lab to host interfaces and is not allowed")
    devices: dict[str, dict[str, str]] = {}
    domains: dict[str, set[str]] = {}
    for number, raw in enumerate(conf.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or META_LINE.match(line):
            continue
        match = LAB_CONF_LINE.match(line)
        if not match:
            problems.add(lab, f"lab.conf line {number}: unreadable")
            continue
        device, option, value = match.groups()
        if not re.fullmatch(r"[a-z0-9_]{1,30}", device):
            problems.add(lab, f"lab.conf line {number}: device name {device!r} is not valid for Kathara")
        if option in FORBIDDEN_KATHARA_OPTIONS:
            problems.add(lab, f"lab.conf line {number}: option '{option}' is not allowed in an isolated lab")
        devices.setdefault(device, {})[option] = value
        if option.isdigit():
            domains.setdefault(value.split("/")[0], set()).add(device)
    if not devices:
        problems.add(lab, "lab.conf defines no devices")
    for device, options in devices.items():
        image = options.get("image", "")
        if not image.startswith("kathara/"):
            problems.add(lab, f"device {device}: image must be an official kathara/* image")
        if not (directory / f"{device}.startup").is_file():
            problems.add(lab, f"device {device}: {device}.startup is missing")
    for domain, members in domains.items():
        if len(members) < 2:
            problems.add(lab, f"collision domain {domain} has only one device")
    for file in sorted(directory.iterdir()):
        if file.is_file():
            check_addresses(lab, file, file.read_text(encoding="utf-8"), problems)


# ------------------------------------------------------------------ mininet

FORBIDDEN_MININET_NAMES = {"NAT", "Intf", "addNAT", "RemoteController", "Controller"}


def check_mininet(directory: Path, problems: Problems) -> None:
    lab = directory.name
    path = directory / "topo.py"
    if not path.is_file():
        problems.add(lab, "topo.py is missing")
        return
    text = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        problems.add(lab, f"topo.py: {error}")
        return
    controller_none = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_MININET_NAMES:
            problems.add(lab, f"topo.py: '{node.id}' would attach a controller or an outside network")
        if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_MININET_NAMES:
            problems.add(lab, f"topo.py: '{node.attr}' would attach a controller or an outside network")
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in FORBIDDEN_MININET_NAMES:
                    problems.add(lab, f"topo.py: importing '{alias.name}' is not allowed")
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Mininet":
            for keyword in node.keywords:
                if keyword.arg == "controller" and isinstance(keyword.value, ast.Constant) \
                        and keyword.value.value is None:
                    controller_none = True
    if not controller_none:
        problems.add(lab, "topo.py: Mininet(...) must be created with controller=None")
    check_addresses(lab, path, text, problems)


# -------------------------------------------------------------------- netns

MUTATING_IP = re.compile(r"\bip\b.*\s(add|del|delete|set|replace|change|flush)\b")
NAMESPACED = re.compile(r"\bip\s+(-n\s|netns\s)")


def check_netns(directory: Path, problems: Problems, run_bash: bool = True) -> None:
    lab = directory.name
    path = directory / "lab.sh"
    if not path.is_file():
        problems.add(lab, "lab.sh is missing")
        return
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or lines[0] != "#!/usr/bin/env bash":
        problems.add(lab, "lab.sh: first line must be '#!/usr/bin/env bash'")
    if "set -euo pipefail" not in lines:
        problems.add(lab, "lab.sh: 'set -euo pipefail' is required")
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"\bip\s+-all\b", line):
            problems.add(lab, f"lab.sh line {number}: 'ip -all' would touch namespaces the lab does not own")
        if MUTATING_IP.search(line) and not NAMESPACED.search(line):
            problems.add(lab, f"lab.sh line {number}: an 'ip' command changes state outside a lab namespace")
        if re.search(r"\b(sysctl)\b", line) and "ip netns exec" not in line:
            problems.add(lab, f"lab.sh line {number}: sysctl must run inside a lab namespace")
        if re.search(r"\b(iptables|ip6tables|nft|ufw|firewall-cmd)\b", line):
            problems.add(lab, f"lab.sh line {number}: the lab must not touch firewall rules")
    check_addresses(lab, path, text, problems)
    bash = shutil.which("bash") if run_bash else None
    if bash:
        result = subprocess.run([bash, "-n", str(path)], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            problems.add(lab, f"lab.sh: bash -n failed: {result.stderr.strip()[:200]}")


# --------------------------------------------------------------------- main

LABS = (
    ("netns-routed", check_netns),
    ("kathara-routed", check_kathara),
    ("mininet-routed", check_mininet),
    ("containerlab-ospf", check_containerlab),
)


def validate(root: Path = HERE) -> Problems:
    problems = Problems()
    for name, checker in LABS:
        directory = root / name
        if not directory.is_dir():
            problems.add(name, "lab directory is missing")
            continue
        checker(directory, problems)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print a JSON result")
    args = parser.parse_args()
    problems = validate()
    if args.json:
        print(json.dumps({"labs": [name for name, _ in LABS], "problems": list(problems)}, indent=2))
    else:
        for problem in problems:
            print(f"PROBLEM  {problem}")
        print(f"{len(LABS)} labs checked, {len(problems)} problem(s). Static checks only: no lab was started.")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
