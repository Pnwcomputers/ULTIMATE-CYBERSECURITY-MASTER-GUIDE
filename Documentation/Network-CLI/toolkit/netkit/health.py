"""Combine inventory and snapshot checks into one health review."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import checks
from .snapshots import Snapshot
from .util import Finding


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def review(devices: list[dict], snapshots: dict[str, Snapshot], now: datetime | None = None,
           max_age_hours: float = 168.0) -> list[Finding]:
    """Review every inventoried device. Missing evidence is unknown, never ok."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    for device in sorted(devices, key=lambda item: item["name"]):
        name = device["name"]
        snapshot = snapshots.get(name)
        if snapshot is None:
            findings.append(Finding("unknown", name, "snapshot-missing",
                                    "no snapshot for this inventoried device; its state is unknown"))
            continue
        if not snapshot.complete:
            findings.append(Finding("unknown", name, "snapshot-incomplete",
                                    "collection was not marked complete; absent data may be a collection failure"))
        if snapshot.platform != device["platform"]:
            findings.append(Finding("warn", name, "platform-mismatch",
                                    f"inventory says {device['platform']}, snapshot says {snapshot.platform}"))
        collected = _parse_time(snapshot.collected_at)
        if collected is None:
            findings.append(Finding("unknown", name, "snapshot-undated", "collected_at is missing or unparseable"))
        elif collected - now > timedelta(minutes=5):
            findings.append(Finding("unknown", name, "snapshot-future-dated",
                                    "collected_at is in the future; check the collector clock"))
        elif now - collected > timedelta(hours=max_age_hours):
            age = (now - collected).total_seconds() / 3600
            findings.append(Finding("warn", name, "snapshot-stale",
                                    f"collected {age:.0f} hours ago; older than the {max_age_hours:.0f} hour limit"))
        findings.extend(checks.review_interfaces(snapshot))
        findings.extend(checks.review_routes(snapshot))
    inventoried = {device["name"] for device in devices}
    for name in sorted(set(snapshots) - inventoried):
        findings.append(Finding("warn", name, "snapshot-not-in-inventory",
                                "snapshot exists for a device that is not in the inventory"))
    findings.extend(checks.review_vlans({n: s for n, s in snapshots.items() if n in inventoried}))
    return findings


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = {"fail": 0, "warn": 0, "unknown": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts
