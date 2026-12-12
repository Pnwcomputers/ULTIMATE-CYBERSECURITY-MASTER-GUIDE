"""Render a Markdown review report. Configuration text is never included."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import checks, firewall, health, inventory, topology
from .snapshots import Snapshot
from .util import Finding, md_table, sort_findings


def build(devices: list[dict], snapshots: dict[str, Snapshot], findings: list[Finding],
          rules_path: Path | None = None, now: datetime | None = None) -> tuple[str, list[Finding]]:
    """Return (markdown, all findings including topology and firewall ones)."""
    now = now or datetime.now(timezone.utc)
    all_findings = list(findings)
    edges, topo_findings = topology.build(snapshots, {d["name"] for d in devices})
    all_findings += topo_findings

    rule_rows, rule_device = [], None
    if rules_path is not None:
        rule_device, rules, fw_findings = firewall.review(rules_path)
        rule_rows = firewall.rows(rules)
        all_findings += fw_findings

    counts = health.summary(all_findings)
    out = [
        "# Network Review Report", "",
        f"Generated {now.strftime('%Y-%m-%d %H:%M UTC')} from saved snapshots. No device was contacted "
        "to produce this report, and nothing here shows that traffic is actually forwarded or blocked.", "",
        "## Summary", "",
        md_table(["Fail", "Warn", "Unknown", "Info", "Devices", "Snapshots"],
                 [[counts["fail"], counts["warn"], counts["unknown"], counts["info"], len(devices), len(snapshots)]]),
        "",
        "Unknown means the evidence was missing, incomplete or unreadable. Treat it as unverified, not as healthy.",
        "", "## Inventory", "",
        md_table(["Device", "Platform", "Management", "Site", "Role", "Collection"], inventory.rows(devices))
        if devices else "No usable inventory entries.",
        "", "## Findings", "",
    ]
    if all_findings:
        out.append(md_table(["Severity", "Device", "Check", "Detail"],
                            [[f.severity, f.device, f.check, f.detail] for f in sort_findings(all_findings)]))
    else:
        out.append("No findings.")

    interface_rows = [row for _name, snap in sorted(snapshots.items()) for row in checks.interface_rows(snap)]
    out += ["", "## Interfaces", ""]
    out.append(md_table(["Device", "Port", "Status", "VLAN", "Duplex", "Speed", "Errors", "Description"],
                        interface_rows) if interface_rows else "No interface data.")

    vlan_rows = checks.vlan_rows(snapshots)
    out += ["", "## VLANs", ""]
    out.append(md_table(["Device", "VLAN", "Name", "Status", "Ports", "Members"], vlan_rows)
               if vlan_rows else "No VLAN data.")

    route_rows = [row for _name, snap in sorted(snapshots.items()) for row in checks.route_rows(snap)]
    out += ["", "## Routes", ""]
    out.append(md_table(["Device", "Prefix", "Protocol", "Next Hops"], route_rows) if route_rows else "No route data.")

    out += ["", "## Topology", ""]
    if edges:
        out += ["Built from LLDP neighbor reports only; links without LLDP are not shown.", "",
                "```mermaid", topology.render(edges, "mermaid"), "```"]
    else:
        out.append("No neighbor data.")

    if rules_path is not None:
        out += ["", f"## Firewall Rules ({rule_device})", "",
                "First-match review of a normalized export. Zones, NAT and identity are not modelled.", ""]
        out.append(md_table(["ID", "Action", "Source", "Destination", "Protocol", "Ports", "Enabled", "Log"],
                            rule_rows) if rule_rows else "No readable rules.")

    out += ["", "## Limits", "",
            "- Results describe the saved files, not the current device state.",
            "- Parsers are validated against synthetic fixtures; unusual output layouts are reported as unknown.",
            "- Counters are cumulative since the last clear and may not reflect hardware-offloaded paths.",
            "- This report may reveal addressing and topology. Share it only with authorized readers.", ""]
    return "\n".join(out), all_findings
