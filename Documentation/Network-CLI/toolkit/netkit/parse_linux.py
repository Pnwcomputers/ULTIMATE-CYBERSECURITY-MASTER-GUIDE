"""Parsers for saved iproute2 JSON output (`ip -json ...`, `bridge -json ...`)."""
from __future__ import annotations

import ipaddress
import json

from .parse_ios import ParseError


def _load(text: str, what: str) -> list:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{what}: invalid JSON") from exc
    if not isinstance(data, list):
        raise ParseError(f"{what}: expected a JSON list")
    return data


def version(text: str) -> dict:
    value = " ".join(text.split())
    if not value:
        raise ParseError("empty uname output")
    return {"os_version": value[:80], "hostname": None}


def links(text: str) -> list[dict]:
    result = []
    for item in _load(text, "ip link"):
        if not isinstance(item, dict) or not isinstance(item.get("ifname"), str):
            raise ParseError("ip link: entry without ifname")
        flags = item.get("flags") or []
        state = str(item.get("operstate", "UNKNOWN")).upper()
        stats = item.get("stats64") or {}
        rx, tx = stats.get("rx") or {}, stats.get("tx") or {}
        result.append({
            "name": item["ifname"],
            "description": item.get("ifalias", "") or "",
            "status": state.lower(),
            "admin_up": "UP" in flags,
            # Loopback and some virtual links legitimately report UNKNOWN.
            "oper_up": True if state == "UP" else (None if state == "UNKNOWN" else False),
            "vlan": "-",
            "duplex": "-",
            "speed": "-",
            "mtu": item.get("mtu"),
            "loopback": "LOOPBACK" in flags,
            "errors": {
                "rx_errors": int(rx.get("errors", 0) or 0),
                "tx_errors": int(tx.get("errors", 0) or 0),
                "rx_dropped": int(rx.get("dropped", 0) or 0),
                "tx_dropped": int(tx.get("dropped", 0) or 0),
            } if stats else None,
        })
    return result


def addresses(text: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for item in _load(text, "ip address"):
        if not isinstance(item, dict) or not isinstance(item.get("ifname"), str):
            raise ParseError("ip address: entry without ifname")
        found = []
        for info in item.get("addr_info") or []:
            if isinstance(info, dict) and "local" in info and "prefixlen" in info:
                found.append(f"{info['local']}/{info['prefixlen']}")
        result[item["ifname"]] = found
    return result


def routes(text: str, family: int = 4) -> list[dict]:
    result = []
    for item in _load(text, "ip route"):
        if not isinstance(item, dict) or "dst" not in item:
            raise ParseError("ip route: entry without dst")
        dst = str(item["dst"])
        if dst == "default":
            dst = "0.0.0.0/0" if family == 4 else "::/0"
        try:
            prefix = str(ipaddress.ip_network(dst, strict=False))
        except ValueError as exc:
            raise ParseError(f"ip route: bad destination {dst[:40]!r}") from exc
        hops = []
        if isinstance(item.get("nexthops"), list):
            for hop in item["nexthops"]:
                hops.append({"via": hop.get("gateway"), "interface": hop.get("dev")})
        else:
            hops.append({"via": item.get("gateway"), "interface": item.get("dev")})
        result.append({
            "prefix": prefix,
            "protocol": str(item.get("protocol", "unspec")),
            "distance": None,
            "metric": item.get("metric"),
            "next_hops": hops,
        })
    return result


def bridge_vlans(text: str) -> list[dict]:
    """Invert the per-port `bridge vlan show` listing into per-VLAN membership."""
    members: dict[int, list[str]] = {}
    for item in _load(text, "bridge vlan"):
        if not isinstance(item, dict) or not isinstance(item.get("ifname"), str):
            raise ParseError("bridge vlan: entry without ifname")
        for entry in item.get("vlans") or []:
            start = entry.get("vlan")
            end = entry.get("vlanEnd", start)
            if not isinstance(start, int) or not isinstance(end, int) or not 1 <= start <= end <= 4094:
                raise ParseError("bridge vlan: bad VLAN range")
            for vlan_id in range(start, end + 1):
                members.setdefault(vlan_id, []).append(item["ifname"])
    return [{"id": vlan_id, "name": "-", "status": "active", "ports": sorted(set(ports))}
            for vlan_id, ports in sorted(members.items())]
