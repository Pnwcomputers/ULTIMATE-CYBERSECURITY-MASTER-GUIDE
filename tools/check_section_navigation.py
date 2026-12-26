#!/usr/bin/env python3
"""Check consistent section navigation and explicit Networking return routes."""
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
from urllib.parse import unquote

HUB = "Networking/README.md"
CORE = ("README.md", "START_HERE.md", "DOCUMENTATION_INDEX.md", "LEGAL.md")
NETWORK_PREFIXES = ("Documentation/Network-CLI/", "Documentation/Network-Architecture/")
RELATED = frozenset({
    "Algorithms/README.md", "Cabling/README.md", "CaseStudies/README.md",
    "CaseStudies/Stealing-the-Network/README.md", "Cloud/README.md",
    "ContainerSecurity/README.md", "Cyberdeck/README.md", "Data-Engineering/README.md",
    "Documentation/README.md", "Hardening/README.md", "HardwareHacking/README.md",
    "Homelab/README.md", "IncidentResponse/README.md", "IncidentResponse/IDS&IPS/readme.md",
    "IncidentResponse/DetectionEngineering/README.md",
    "IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md",
    "IncidentResponse/Digital-Forensics/README.md", "IncidentResponse/SIEM/README.md",
    "PlayBooks/README.md", "Programming/README.md", "SDR/README.md",
    "Templates/README.md", "Wardriving/README.md",
})
# Explicitly reviewed topic list, not a search for incidental keywords.
STANDALONE = frozenset({
    "Documentation/WiFiMarauder_Guide.md", "Documentation/WifiMarauder_CheatSheet.md",
    "Documentation/bluetooth-passive-scanning-sniffing.md",
    "Documentation/bluetooth-radio-adapter-guide.md",
    "Documentation/counter-surveillance-wireless-threats.md",
    "Documentation/dns-hijacking-secure-dns.md", "Documentation/fern-wifi-cracker-guide.md",
    "Documentation/localhost-127-0-0-1-vs-0-0-0-0.md",
    "Documentation/microcontroller_wifi_testing.md", "Documentation/mitm-detection-prevention.md",
    "Documentation/network-device-discovery-comparison.md",
    "Documentation/network-segmentation-dmz-acl-vlan.md",
    "Documentation/network-taps-and-packet-visibility.md",
    "Documentation/redundant-network-architecture.md", "Documentation/wifi-adapter-selection-guide.md",
    "Documentation/wifi-deauthentication-detection.md", "Documentation/wifite-guide.md",
    "Documentation/wireless-toolkit-reference.md", "Documentation/wireshark-cheatsheet.md",
    "Documentation/wireshark-defensive-investigations.md", "Documentation/wireshark-master-filters.md",
    "Documentation/wireshark.md", "Algorithms/graphs-and-routing.md",
    "Cabling/copper-network-cabling.md", "Cabling/fiber-optics-and-transceivers.md",
    "Cabling/rf-antenna-and-coax.md", "Documentation/netalertx-device-discovery-monitoring.md",
    "Documentation/nmap-guide.md", "IncidentResponse/Firewalls/openbsd_pf.md",
    "IncidentResponse/IDS&IPS/unified-network-visibility-architecture.md",
    "PlayBooks/NetworkAuditPlayBook.md", "PlayBooks/purple-team-detection-validation.md",
    "CaseStudies/Stealing-the-Network/packet-detection-lab.md",
    "CaseStudies/Stealing-the-Network/expanded-evidence-labs.md",
    "CaseStudies/Stealing-the-Network/native-evidence-validation.md",
})
LINK = re.compile(r"(?<!!)\[([^\]\n]+)\]\(([^)\n]+)\)")


def is_landing(page):
    return "/" in page and PurePosixPath(page).name.lower() == "readme.md"


def in_network_library(page):
    return page.startswith(NETWORK_PREFIXES)


def parent_section(page, landings):
    parent = PurePosixPath(page).parent
    if is_landing(page):
        parent = parent.parent
    lookup = {p.lower(): p for p in landings}
    while parent != PurePosixPath("."):
        candidate = (parent / "readme.md").as_posix()
        if candidate.lower() in lookup:
            return lookup[candidate.lower()]
        parent = parent.parent
    return None


def resolve(page, href):
    href = unquote(href.split("#", 1)[0])
    if not href or href.startswith("/") or ":" in href:
        return None
    return posixpath.normpath(posixpath.join(posixpath.dirname(page), href))


def links(page, text):
    return [(label, resolve(page, href)) for label, href in LINK.findall(text)]


def expected(page, landings, section):
    result = []
    if not section or page in RELATED or in_network_library(page):
        result.append(("Networking Hub", HUB))
    parent = parent_section(page, landings)
    if parent:
        result.append(("Parent Section", parent))
    if section:
        result.extend(zip(("Master Index", "Start Here", "Documentation Index", "Legal Notice"), CORE))
    return result


def check_block(page, text, marker, wanted, tracked):
    pattern = rf"^<!-- {marker} -->\n([^\n]+)\n<!-- /{marker} -->$"
    blocks = re.findall(pattern, text, re.M)
    if len(blocks) != 1 or text.count(f"<!-- {marker} -->") != 1:
        return [f"{page}: expected exactly one {marker} block"]
    actual = links(page, blocks[0])
    errors = []
    if actual != wanted:
        errors.append(f"{page}: {marker} destinations differ: {actual!r} != {wanted!r}")
    for _, target in actual:
        if target not in tracked:
            errors.append(f"{page}: {marker} target missing or wrong case: {target!r}")
    return errors


def audit(documents):
    tracked = set(documents)
    landings = sorted(p for p in tracked if is_landing(p))
    network_guides = sorted(p for p in tracked if not is_landing(p)
                            and (in_network_library(p) or p in STANDALONE))
    errors = []
    for target in sorted(set(CORE) | {HUB, "assets/README.md"} | RELATED | STANDALONE):
        if target not in tracked:
            errors.append(f"Required navigation document missing: {target}")
    for page in landings:
        for marker in ("section-navigation", "section-footer"):
            errors.extend(check_block(page, documents[page], marker,
                                      expected(page, landings, True), tracked))
    for page in network_guides:
        errors.extend(check_block(page, documents[page], "networking-navigation",
                                  expected(page, landings, False), tracked))
    for page in ("README.md", "START_HERE.md", "DOCUMENTATION_INDEX.md", "Documentation/README.md",
                 "assets/README.md"):
        if HUB not in {target for _, target in links(page, documents.get(page, ""))}:
            errors.append(f"{page}: missing direct Networking Hub route")
    outbound = {target for _, target in links(HUB, documents.get(HUB, ""))}
    for page in sorted(RELATED | {p for p in landings if in_network_library(p)}):
        if page not in outbound:
            errors.append(f"{HUB}: missing reciprocal route to {page}")
    return errors, len(landings), len(network_guides)


def main():
    root = Path(__file__).resolve().parents[1]
    raw = subprocess.check_output(["git", "ls-files", "-z", "--", "*.md"], cwd=root)
    paths = [p.decode("utf-8") for p in raw.split(b"\0") if p]
    documents = {p: (root / p).read_text(encoding="utf-8") for p in paths}
    errors, landings, guides = audit(documents)
    for error in errors:
        print(error)
    print(f"Section navigation: {landings} landing pages; {guides} networking guides; {len(errors)} errors")
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
