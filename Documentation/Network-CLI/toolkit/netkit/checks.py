"""Interface, VLAN and route reviews over normalized snapshot facts."""
from __future__ import annotations

import ipaddress

from .snapshots import Snapshot
from .util import Finding

VLAN_KEYWORDS = {"trunk", "routed", "-", "unassigned"}


def _missing(snapshot: Snapshot, fact: str) -> Finding:
    return Finding("unknown", snapshot.device, f"{fact}-missing",
                   f"no usable {fact} data in the snapshot; state is unknown, not healthy")


# ---------------------------------------------------------------- interfaces
def interface_rows(snapshot: Snapshot) -> list[list[object]]:
    rows = []
    for item in snapshot.fact("interfaces") or []:
        errors = item.get("errors")
        total = sum(v for v in errors.values() if isinstance(v, int)) if isinstance(errors, dict) else "-"
        rows.append([snapshot.device, item.get("name", "?"), item.get("status", "?"), item.get("vlan", "-"),
                     item.get("duplex", "-"), item.get("speed", "-"), total, item.get("description", "")])
    return rows


def review_interfaces(snapshot: Snapshot) -> list[Finding]:
    interfaces = snapshot.fact("interfaces")
    if interfaces is None:
        return [_missing(snapshot, "interfaces")]
    findings = []
    for item in interfaces:
        name, status = str(item.get("name", "?")), str(item.get("status", "")).lower()
        if "err-disabled" in status or "errdisable" in status:
            findings.append(Finding("fail", snapshot.device, "interface-err-disabled",
                                    f"{name} is err-disabled; find the cause before re-enabling"))
        elif item.get("admin_up") and item.get("oper_up") is False and item.get("description"):
            findings.append(Finding("warn", snapshot.device, "interface-down",
                                    f"{name} ({item['description']}) is enabled and described but not up"))
        if "half" in str(item.get("duplex", "")).lower():
            findings.append(Finding("warn", snapshot.device, "interface-half-duplex",
                                    f"{name} negotiated half duplex; check the far end for a mismatch"))
        errors = item.get("errors")
        if isinstance(errors, dict):
            nonzero = {k: v for k, v in errors.items() if isinstance(v, int) and v > 0}
            if nonzero:
                detail = ", ".join(f"{k}={v}" for k, v in sorted(nonzero.items()))
                findings.append(Finding("warn", snapshot.device, "interface-errors",
                                        f"{name} has non-zero counters ({detail}); totals since last clear, "
                                        "compare two collections before concluding it is active"))
    return findings


# --------------------------------------------------------------------- vlans
def vlan_rows(snapshots: dict[str, Snapshot]) -> list[list[object]]:
    rows = []
    for device, snapshot in sorted(snapshots.items()):
        for vlan in snapshot.fact("vlans") or []:
            ports = vlan.get("ports") or []
            rows.append([device, vlan.get("id", "?"), vlan.get("name", "-"), vlan.get("status", "-"),
                         len(ports), ", ".join(ports[:6]) + (" ..." if len(ports) > 6 else "")])
    return rows


def review_vlans(snapshots: dict[str, Snapshot]) -> list[Finding]:
    findings: list[Finding] = []
    names: dict[int, dict[str, list[str]]] = {}
    for device, snapshot in sorted(snapshots.items()):
        vlans = snapshot.fact("vlans")
        if vlans is None:
            findings.append(_missing(snapshot, "vlans"))
            continue
        known = set()
        for vlan in vlans:
            vlan_id = vlan.get("id")
            if not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094:
                findings.append(Finding("unknown", device, "vlan-invalid", f"unusable VLAN id {vlan_id!r}"))
                continue
            known.add(vlan_id)
            name = str(vlan.get("name", "-"))
            if name not in {"-", ""}:
                names.setdefault(vlan_id, {}).setdefault(name, []).append(device)
            if str(vlan.get("status", "active")).lower() not in {"active", "act/unsup"}:
                findings.append(Finding("warn", device, "vlan-not-active",
                                        f"VLAN {vlan_id} status is {vlan.get('status')}"))
        for item in snapshot.fact("interfaces") or []:
            value = str(item.get("vlan", "-"))
            if value.isdigit() and int(value) not in known:
                findings.append(Finding("fail", device, "vlan-undefined-on-port",
                                        f"{item.get('name')} is assigned VLAN {value}, which is not in the VLAN table"))
    for vlan_id, by_name in sorted(names.items()):
        if len(by_name) > 1:
            detail = "; ".join(f"{name!r} on {', '.join(sorted(devs))}" for name, devs in sorted(by_name.items()))
            findings.append(Finding("warn", "-", "vlan-name-mismatch", f"VLAN {vlan_id} is named {detail}"))
    return findings


# -------------------------------------------------------------------- routes
def _network(prefix: object):
    try:
        return ipaddress.ip_network(str(prefix), strict=False)
    except ValueError:
        return None


def route_rows(snapshot: Snapshot) -> list[list[object]]:
    rows = []
    for route in snapshot.fact("routes") or []:
        hops = route.get("next_hops") or []
        text = ", ".join(f"{h.get('via') or 'direct'}@{h.get('interface') or '?'}" for h in hops) or "-"
        rows.append([snapshot.device, route.get("prefix", "?"), route.get("protocol", "?"), text])
    return rows


def review_routes(snapshot: Snapshot) -> list[Finding]:
    routes = snapshot.fact("routes")
    if routes is None:
        return [_missing(snapshot, "routes")]
    findings = []
    seen: dict[str, int] = {}
    has_default = False
    for route in routes:
        network = _network(route.get("prefix"))
        if network is None:
            findings.append(Finding("unknown", snapshot.device, "route-invalid",
                                    f"unusable prefix {str(route.get('prefix'))[:40]!r}"))
            continue
        has_default = has_default or network.prefixlen == 0
        seen[str(network)] = seen.get(str(network), 0) + 1
    for prefix, count in sorted(seen.items()):
        if count > 1:
            findings.append(Finding("info", snapshot.device, "route-duplicate-prefix",
                                    f"{prefix} appears {count} times; confirm this is intended"))
    if not routes:
        findings.append(Finding("warn", snapshot.device, "route-table-empty", "routing table has no entries"))
    elif not has_default:
        findings.append(Finding("info", snapshot.device, "route-no-default",
                                "no default route; expected only on devices that should not reach other networks"))
    return findings


def lookup(snapshot: Snapshot, destination: str) -> dict | None:
    """Longest-prefix match of *destination* against the saved routing table.

    This reads the saved table only. Policy routing, VRFs, ECMP hashing and
    anything a firewall does to the flow are outside what it can tell you.
    """
    address = ipaddress.ip_address(destination)
    best, best_net = None, None
    for route in snapshot.fact("routes") or []:
        network = _network(route.get("prefix"))
        if network is None or network.version != address.version or address not in network:
            continue
        if best_net is None or network.prefixlen > best_net.prefixlen:
            best, best_net = route, network
    return best


def diff_routes(before: Snapshot, after: Snapshot) -> list[Finding]:
    """Compare two saved routing tables for the same device."""
    if before.fact("routes") is None or after.fact("routes") is None:
        return [Finding("unknown", after.device, "route-diff-missing", "one side has no usable route data")]

    def index(snapshot: Snapshot) -> dict[str, set[str]]:
        table: dict[str, set[str]] = {}
        for route in snapshot.fact("routes"):
            hops = {f"{h.get('via') or 'direct'}@{h.get('interface') or '?'}" for h in route.get("next_hops") or []}
            table.setdefault(str(route.get("prefix")), set()).update(hops)
        return table

    old, new = index(before), index(after)
    findings = []
    for prefix in sorted(old.keys() - new.keys()):
        findings.append(Finding("warn", after.device, "route-removed", f"{prefix} is no longer present"))
    for prefix in sorted(new.keys() - old.keys()):
        findings.append(Finding("warn", after.device, "route-added", f"{prefix} is new"))
    for prefix in sorted(old.keys() & new.keys()):
        if old[prefix] != new[prefix]:
            findings.append(Finding("warn", after.device, "route-next-hop-changed",
                                    f"{prefix}: {', '.join(sorted(old[prefix]))} -> {', '.join(sorted(new[prefix]))}"))
    return findings
