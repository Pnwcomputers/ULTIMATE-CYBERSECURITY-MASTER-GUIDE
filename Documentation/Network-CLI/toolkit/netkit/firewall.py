"""Review a vendor-neutral, first-match firewall rule export.

Input is a JSON document you prepare from a device export:

    {"schema": 1, "device": "lab-fw1", "default_action": "deny", "rules": [
      {"id": "10", "action": "permit", "src": "10.10.10.0/24", "dst": "any",
       "protocol": "tcp", "dst_ports": "443", "enabled": true, "log": true}]}

The model is an ordered list evaluated top-down with the first match winning.
Zones, NAT, application/user identity, schedules and implicit vendor rules are
not modelled, so a clean result here is not evidence that the policy is safe.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

from .util import Finding, InputError, load_json

ACTIONS = {"permit", "deny"}
MANAGEMENT_PORTS = {("tcp", 22): "SSH", ("tcp", 23): "Telnet", ("udp", 161): "SNMP",
                    ("tcp", 3389): "RDP", ("tcp", 5900): "VNC"}


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    src: tuple          # tuple of ip_network; () means any
    dst: tuple
    protocol: str       # "any" or lower-case name
    ports: tuple        # tuple of (low, high); () means any
    enabled: bool
    log: bool


def _networks(value: object, field: str) -> tuple:
    items = value if isinstance(value, list) else [value]
    networks = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field} must be 'any' or CIDR text")
        if item.strip().lower() == "any":
            return ()
        networks.append(ipaddress.ip_network(item.strip(), strict=False))
    if not networks:
        raise ValueError(f"{field} is empty")
    return tuple(networks)


def _ports(value: object) -> tuple:
    if value is None:
        return ()
    items = value if isinstance(value, list) else str(value).split(",")
    ranges = []
    for item in items:
        text = str(item).strip().lower()
        if text == "any":
            return ()
        low, _, high = text.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise ValueError(f"bad port {text[:20]!r}")
        start, end = int(low), int(high or low)
        if not 0 <= start <= end <= 65535:
            raise ValueError(f"port out of range {text[:20]!r}")
        ranges.append((start, end))
    if not ranges:
        raise ValueError("dst_ports is empty")
    return tuple(ranges)


def parse_rule(raw: object, position: int) -> Rule:
    if not isinstance(raw, dict):
        raise ValueError("rule is not an object")
    action = str(raw.get("action", "")).lower()
    if action not in ACTIONS:
        raise ValueError("action must be permit or deny")
    protocol = str(raw.get("protocol", "any")).lower()
    ports = _ports(raw.get("dst_ports"))
    if ports and protocol not in {"tcp", "udp", "sctp"}:
        raise ValueError("dst_ports only apply to tcp, udp or sctp")
    for flag in ("enabled", "log"):
        if flag in raw and not isinstance(raw[flag], bool):
            raise ValueError(f"{flag} must be true or false")
    return Rule(id=str(raw.get("id", position)), action=action,
                src=_networks(raw.get("src", "any"), "src"), dst=_networks(raw.get("dst", "any"), "dst"),
                protocol=protocol, ports=ports, enabled=raw.get("enabled", True), log=raw.get("log", False))


def _net_subset(inner: tuple, outer: tuple) -> bool:
    if not outer:
        return True
    if not inner:
        return False
    return all(any(a.version == b.version and a.subnet_of(b) for b in outer) for a in inner)


def _port_subset(inner: tuple, outer: tuple) -> bool:
    if not outer:
        return True
    if not inner:
        return False
    return all(any(lo >= olo and hi <= ohi for olo, ohi in outer) for lo, hi in inner)


def covers(earlier: Rule, later: Rule) -> bool:
    """True when every packet matching *later* already matches *earlier*."""
    protocol_ok = earlier.protocol == "any" or earlier.protocol == later.protocol
    return (protocol_ok and _net_subset(later.src, earlier.src) and _net_subset(later.dst, earlier.dst)
            and _port_subset(later.ports, earlier.ports))


def _includes_port(rule: Rule, protocol: str, port: int) -> bool:
    if rule.protocol not in {"any", protocol}:
        return False
    return not rule.ports or any(lo <= port <= hi for lo, hi in rule.ports)


def review(path: Path) -> tuple[str, list[Rule], list[Finding]]:
    data = load_json(path)
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("rules"), list):
        raise InputError('rule file must be {"schema": 1, "device": ..., "rules": [...]}')
    device = str(data.get("device", "-"))[:63]
    findings: list[Finding] = []
    rules: list[Rule] = []
    for position, raw in enumerate(data["rules"], 1):
        try:
            rules.append(parse_rule(raw, position))
        except ValueError as exc:
            findings.append(Finding("unknown", device, "rule-unreadable",
                                    f"rule at position {position}: {exc}; later results are incomplete"))

    default = str(data.get("default_action", "")).lower()
    if default not in ACTIONS:
        findings.append(Finding("unknown", device, "default-action-unstated",
                                "default_action is not recorded; confirm what happens to unmatched traffic"))
    elif default == "permit":
        findings.append(Finding("fail", device, "default-permit", "unmatched traffic is permitted"))
    if not data["rules"]:
        findings.append(Finding("unknown", device, "rules-empty", "no rules supplied; an empty export is not a clean policy"))

    active: list[Rule] = []
    for rule in rules:
        if not rule.enabled:
            findings.append(Finding("info", device, "rule-disabled", f"rule {rule.id} is disabled; remove it if obsolete"))
            continue
        if rule.action == "permit":
            if not rule.src and not rule.dst and rule.protocol == "any" and not rule.ports:
                findings.append(Finding("fail", device, "permit-any-any", f"rule {rule.id} permits all traffic"))
            elif not rule.src:
                exposed = [name for (proto, port), name in MANAGEMENT_PORTS.items()
                           if _includes_port(rule, proto, port)]
                if exposed:
                    findings.append(Finding("warn", device, "management-from-any",
                                            f"rule {rule.id} permits {', '.join(exposed)} from any source"))
            if rule.src and rule.ports and _includes_port(rule, "tcp", 23):
                findings.append(Finding("warn", device, "telnet-permitted", f"rule {rule.id} permits Telnet (tcp/23)"))
            if not rule.log:
                findings.append(Finding("info", device, "permit-without-log", f"rule {rule.id} permits without logging"))
        for earlier in active:
            if covers(earlier, rule):
                if (earlier.action, earlier.src, earlier.dst, earlier.protocol, earlier.ports) == \
                        (rule.action, rule.src, rule.dst, rule.protocol, rule.ports):
                    findings.append(Finding("warn", device, "rule-duplicate",
                                            f"rule {rule.id} repeats rule {earlier.id}"))
                elif earlier.action == rule.action:
                    findings.append(Finding("warn", device, "rule-shadowed",
                                            f"rule {rule.id} can never match; rule {earlier.id} already covers it"))
                else:
                    findings.append(Finding("fail", device, "rule-shadowed-conflict",
                                            f"rule {rule.id} ({rule.action}) can never match; "
                                            f"rule {earlier.id} ({earlier.action}) decides first"))
                break
        active.append(rule)
    return device, rules, findings


def rows(rules: list[Rule]) -> list[list[object]]:
    def nets(value: tuple) -> str:
        return ", ".join(str(n) for n in value) or "any"

    def ports(value: tuple) -> str:
        return ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in value) or "any"

    return [[r.id, r.action, nets(r.src), nets(r.dst), r.protocol, ports(r.ports),
             "yes" if r.enabled else "no", "yes" if r.log else "no"] for r in rules]
