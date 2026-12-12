"""Parsers for saved Cisco IOS / IOS XE style `show` output.

These are deliberately small text parsers for the common Catalyst layouts.
They are exercised against synthetic fixtures only; output layout varies by
platform and release, so an unrecognised layout yields ParseError (reported as
unknown) rather than a silently partial result.
"""
from __future__ import annotations

import re


class ParseError(Exception):
    """The text does not look like the expected command output."""


def version(text: str) -> dict:
    match = re.search(r"\bVersion\s+([^\s,]+)", text)
    if not match:
        raise ParseError("no Version field")
    host = re.search(r"^(\S+)\s+uptime is\b", text, re.M)
    return {"os_version": match.group(1), "hostname": host.group(1) if host else None}


def interfaces_status(text: str) -> list[dict]:
    lines = text.splitlines()
    header_at = next((i for i, line in enumerate(lines)
                      if line.startswith("Port") and "Status" in line and "Vlan" in line), None)
    if header_at is None:
        raise ParseError("no Port/Status/Vlan header")
    header = lines[header_at]
    name_at, status_at, vlan_at = header.index("Name"), header.index("Status"), header.index("Vlan")
    result = []
    for line in lines[header_at + 1:]:
        if not line.strip() or line.startswith("Port"):
            continue
        port = line[:name_at].strip()
        status = line[status_at:vlan_at].strip()
        rest = line[vlan_at:].split()
        if not port or " " in port or not status or len(rest) < 3:
            raise ParseError(f"unexpected interface row: {line.strip()[:40]!r}")
        vlan, duplex, speed = rest[0], rest[1], rest[2]
        result.append({
            "name": port,
            "description": line[name_at:status_at].strip(),
            "status": status,
            "admin_up": status != "disabled",
            "oper_up": status == "connected",
            "vlan": vlan,
            "duplex": duplex,
            "speed": speed,
            "media": " ".join(rest[3:]),
        })
    return result


def interface_errors(text: str) -> dict[str, dict[str, int]]:
    """Map port -> counter name -> value from `show interfaces counters errors`."""
    result: dict[str, dict[str, int]] = {}
    columns: list[str] = []
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "Port":
            columns = fields[1:]
            continue
        if not columns:
            continue
        if len(fields) != len(columns) + 1 or not all(v.isdigit() for v in fields[1:]):
            raise ParseError(f"unexpected counter row: {line.strip()[:40]!r}")
        result.setdefault(fields[0], {}).update(dict(zip(columns, (int(v) for v in fields[1:]))))
    if not columns:
        raise ParseError("no Port counter header")
    return result


def vlan_brief(text: str) -> list[dict]:
    result: list[dict] = []
    seen_header = False
    for line in text.splitlines():
        if line.startswith("VLAN") and "Name" in line:
            seen_header = True
            continue
        if not seen_header or not line.strip() or set(line.strip()) <= {"-", " "}:
            continue
        match = re.match(r"^(\d{1,4})\s+(\S+)\s+(\S+)\s*(.*)$", line)
        if match:
            ports = [p.strip() for p in match.group(4).split(",") if p.strip()]
            result.append({"id": int(match.group(1)), "name": match.group(2),
                           "status": match.group(3), "ports": ports})
        elif line[:1].isspace() and result:
            result[-1]["ports"].extend(p.strip() for p in line.split(",") if p.strip())
        else:
            raise ParseError(f"unexpected VLAN row: {line.strip()[:40]!r}")
    if not seen_header:
        raise ParseError("no VLAN header")
    return result


_CODES = {
    "C": "connected", "L": "local", "S": "static", "O": "ospf", "B": "bgp", "D": "eigrp",
    "R": "rip", "i": "isis", "M": "mobile", "H": "nhrp", "o": "odr",
}
_ROUTE = re.compile(
    r"^(?P<code>[A-Za-z][A-Za-z0-9* +%]{0,7}?)\s+(?P<prefix>\d{1,3}(?:\.\d{1,3}){3})(?:/(?P<len>\d{1,2}))?"
    r"\s+(?P<rest>(?:\[\d+/\d+\]\s+via\s+|is directly connected).*)$")
_SUBNETTED = re.compile(r"^\s+\d{1,3}(?:\.\d{1,3}){3}/(\d{1,2}) is subnetted")
_VIA = re.compile(r"\[(\d+)/(\d+)\]\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})(.*)$")
_IFNAME = re.compile(r"^[A-Za-z][\w/.:-]*$")
_CONNECTED = re.compile(r"is directly connected,\s+(\S+)")


def _next_hop(rest: str) -> tuple[dict, int | None, int | None]:
    via = _VIA.search(rest)
    if via:
        # Trailing fields are an optional age ("00:10:11", "2d03h") then an interface.
        tail = [part.strip() for part in via.group(4).split(",") if part.strip()]
        interface = tail[-1] if tail and _IFNAME.match(tail[-1]) else None
        return ({"via": via.group(3), "interface": interface}, int(via.group(1)), int(via.group(2)))
    connected = _CONNECTED.search(rest)
    if connected:
        return ({"via": None, "interface": connected.group(1)}, 0, 0)
    raise ParseError(f"unexpected route detail: {rest.strip()[:40]!r}")


def ip_route(text: str) -> list[dict]:
    routes: list[dict] = []
    inherited_len: str | None = None
    saw_table = False
    for line in text.splitlines():
        if "Gateway of last resort" in line:
            saw_table = True
            continue
        subnetted = _SUBNETTED.match(line)
        if subnetted:
            inherited_len = subnetted.group(1)
            continue
        if "variably subnetted" in line:
            inherited_len = None
            continue
        match = _ROUTE.match(line)
        if match:
            saw_table = True
            length = match.group("len") or inherited_len
            if length is None:
                raise ParseError(f"route without prefix length: {line.strip()[:40]!r}")
            hop, distance, metric = _next_hop(match.group("rest"))
            letter = match.group("code").strip()[0]
            routes.append({
                "prefix": f"{match.group('prefix')}/{length}",
                "protocol": _CODES.get(letter, "other"),
                "distance": distance,
                "metric": metric,
                "next_hops": [hop],
            })
        elif line.strip().startswith("[") and routes:
            hop, _distance, _metric = _next_hop(line)
            routes[-1]["next_hops"].append(hop)
    if not saw_table:
        raise ParseError("no routing table found")
    return routes


def lldp_neighbors_detail(text: str) -> list[dict]:
    if "Local Intf:" not in text and "Total entries displayed" not in text:
        raise ParseError("no LLDP neighbor detail")
    neighbors = []
    for block in re.split(r"^-{10,}\s*$", text, flags=re.M):
        local = re.search(r"^Local Intf:\s*(\S+)", block, re.M)
        if not local:
            continue
        name = re.search(r"^System Name:\s*(\S+)", block, re.M)
        port = re.search(r"^Port id:\s*(\S+)", block, re.M)
        mgmt = re.search(r"^\s+IP:\s*(\S+)", block, re.M)
        neighbors.append({
            "local_interface": local.group(1),
            "remote_device": name.group(1) if name else None,
            "remote_interface": port.group(1) if port else None,
            "remote_mgmt": mgmt.group(1) if mgmt else None,
        })
    return neighbors
