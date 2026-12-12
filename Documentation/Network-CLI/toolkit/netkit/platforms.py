"""Platform registry: the fixed read-only command set each adapter understands.

A command appears here only if it is a display/inspection command. The
collector refuses anything that is not an exact member of these tuples, so no
user-supplied text is ever placed on a device command line.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Command:
    text: str        # exact command sent to the device
    filename: str    # file name used inside a snapshot directory
    fact: str        # which normalized fact the output feeds
    sensitive: bool = False  # output may contain secrets; collected only on request


CISCO_IOS = (
    Command("show version", "show_version.txt", "version"),
    Command("show interfaces status", "show_interfaces_status.txt", "interfaces"),
    Command("show interfaces counters errors", "show_interfaces_counters_errors.txt", "interface_errors"),
    Command("show vlan brief", "show_vlan_brief.txt", "vlans"),
    Command("show ip route", "show_ip_route.txt", "routes"),
    Command("show lldp neighbors detail", "show_lldp_neighbors_detail.txt", "neighbors"),
    Command("show running-config", "show_running-config.txt", "config", sensitive=True),
)

LINUX = (
    Command("uname -sr", "uname.txt", "version"),
    Command("ip -json -details -statistics link show", "ip_link.json", "interfaces"),
    Command("ip -json address show", "ip_address.json", "addresses"),
    Command("ip -json route show", "ip_route.json", "routes"),
    Command("ip -json -6 route show", "ip_route6.json", "routes6"),
    Command("bridge -json vlan show", "bridge_vlan.json", "vlans"),
)

# "normalized" snapshots hold already-normalized JSON written by another tool
# (for example a NAPALM getter or a hand-prepared export). Nothing is collected.
NORMALIZED_FACTS = ("version", "interfaces", "vlans", "routes", "neighbors", "config")

PLATFORMS: dict[str, tuple[Command, ...]] = {
    "cisco_ios": CISCO_IOS,
    "linux": LINUX,
    "normalized": (),
}


def commands_for(platform: str) -> tuple[Command, ...]:
    return PLATFORMS.get(platform, ())


def command_by_fact(platform: str, fact: str) -> Command | None:
    for command in commands_for(platform):
        if command.fact == fact:
            return command
    return None
