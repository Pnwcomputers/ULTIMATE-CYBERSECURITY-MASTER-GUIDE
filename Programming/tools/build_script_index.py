#!/usr/bin/env python3
"""Generate Programming/script-index.md: every script and program in the repository,
grouped by purpose, with language and status.

Classification is rule-based (path and filename), so it is deterministic and
reviewable. Status comes from the file itself: a file that says it is retired /
inert is listed as retired; files in the historical Scripts/GO archive or marked
HISTORICAL are listed as historical. Nothing is executed.

Usage:
    python3 Programming/tools/build_script_index.py          # rewrite the index
    python3 Programming/tools/build_script_index.py --check  # CI: fail if stale
"""
from __future__ import annotations

import argparse
import difflib
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "Programming" / "script-index.md"
SKIP_PARTS = {".git", "node_modules", "__pycache__", "target", "fixtures", "testdata", "goldens", "tests"}
LANG_BY_EXT = {
    ".py": "Python", ".sh": "Bash", ".ps1": "PowerShell", ".go": "Go", ".rs": "Rust",
    ".c": "C", ".mjs": "JavaScript", ".js": "JavaScript", ".rb": "Ruby",
}

# (purpose, regex on the repo-relative POSIX path). First match wins, so order matters.
RULES: list[tuple[str, str]] = [
    ("Repository Maintenance & QA", r"^(tools/|generate_changelog\.py$|Programming/tools/)"),
    ("Programming Section: Programs & Templates", r"^(Programming/(?!Rust/)|Data-Engineering/CLI-Programming/)"),
    ("Hardware Testing & Benchmarking", r"^HardwareTesting/"),
    ("Setup, Installers & Device Builds",
     r"(^installer\.sh$|install|setup|^uConsole/|safe_install|uconsole-repair)"),
    ("Learning Examples (Language Basics)",
     r"(^Scripts/Bash/Examples/|exit_codes\.sh|exercise_solution|ping_with_arguments|"
     r"^Scripts/C/(get_?user|system_?sleep)\.c|^Algorithms/)"),
    ("HID & Implant Payloads (Mostly Retired)", r"^Scripts/(Ducky|Bash/BashBunny)/"),
    ("Detection, Monitoring & Incident Response",
     r"(^IncidentResponse/|^Cloud/Identity/|spoof_detect|find_ddos|arp-spoofing-detect|port_watchdog|"
     r"network_port_watch|host_notify|network-monitor|webshell_check|ids_foil)"),
    ("Forensics & Evidence Handling",
     r"(^Cyberdeck/tools/|dump_recyclebin|skype_parse|firefox_parse|iphone_|exif_fetch|pdf_read|"
     r"metadata_stripper|collect_evidence|screenshot_archive|case_state|case_report|print_cookies)"),
    ("Wireless, Bluetooth & RF",
     r"(^SDR/|bt_find|bt_scan|rfcomm|sdp_scan|blue_bug|sniff_probe|sniff_hidden|uav_sniff|/dup\.py$|"
     r"start-mon|start-wlan|start-capture|get-wifi-pass|discover_networks|/attack\.sh$|ninja_print)"),
    ("Packet Capture & Traffic Analysis",
     r"(sniff|pcap|print_direction|fire_catcher)"),
    ("Passwords, Credentials & Cryptography",
     r"(^Cryptography/|/passwords/|/bruteforce/|brute|crack|cred_|adlogin|smblogin|gnupg|"
     r"get_ssh_keys|fake_sudo|hack-gmail|keylogger)"),
    ("Local Privilege & Configuration Audit",
     r"(check_root_user|home_DIR_accesschk|gtfobins|bad_service|system_enum\.ps1)"),
    ("Privacy, Proxies & Browser Automation",
     r"(/anon\.sh$|anon_browser|proxy_test|useragent_test|kitten_test)"),
    ("Housekeeping & Backup", r"(recursive_search_backup)"),
    ("Exploitation & Post-Exploitation (Mostly Retired)",
     r"(/exploit/|/shells/|bindshell|shellcode|dll_Inject|conficker|mitnick|ssh_botnet|rev_shell|"
     r"port_hopper|profile_hook|binary_name_rotate|web_shell_http_client|ssh_command|ssh_pxssh|"
     r"os_command_inj|send_spam|fakemail)"),
    ("Web Application Testing",
     r"(^WebAppSecurity/|/webapp/|nuclei|wpscan|xss|directory_indexing|server_site_DIR|robot|"
     r"http_status|curl_|admin-panel|/app\.py$|web_shell_inj|vuln_scanner|simple_file_fuzzer)"),
    ("OSINT & Public-Data Collection",
     r"(^OSINT/|geo_ip|geo_print|google_|twitter_|anon_google|gravatar|shodan|certquery|censys|"
     r"view_page|link_parser|image_mirror|send_mail|virus_check|/osint/|/cloud/|/database/)"),
    ("Network Discovery & Scanning (Authorized Scope)",
     r"(scan|nmap|port|ping|netdiscover|banner|os_detect|resolve|dnsbrute|smtp_enum|usernames|"
     r"masscan|gnmap|ip_check|lhf|exploitable|plugin\.py|sweet32|/enumeration/|transforms|"
     r"recursive_search_backup|texttable)"),
    ("Labs, Simulators & Teaching Code",
     r"(^ContainerSecurity/|^Programming/Rust/|run_lab|gen_|simulate_|validate_plan|lab/)"),
]
RETIRED = re.compile(
    r"(retired and inert|retained as an inert notice|is an inert notice|this file is inert|"
    r"retired unsafe|deliberately inert sentinel|has been retired|has been disabled|"
    r"this stub (?:intentionally )?performs no|^[\s#\"'/*]*retired\b)", re.I | re.M)
COPYRIGHT = re.compile(r"(copyright|all rights reserved|license|spdx|^[-=#*/ ]*$)", re.I)


def language(path: Path) -> str:
    return LANG_BY_EXT.get(path.suffix.lower(), "Payload text" if path.suffix == ".txt" else path.suffix)


def candidates() -> list[Path]:
    files = []
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT)
        if not p.is_file() or SKIP_PARTS.intersection(rel.parts) or rel.parts[0].startswith("."):
            continue
        if rel.name.startswith("test_") or rel.name.endswith("_test.go") or rel.name == "__init__.py":
            continue
        if p.suffix.lower() in LANG_BY_EXT or (p.suffix == ".txt" and re.search(r"Scripts/(Ducky|Bash/BashBunny)/", rel.as_posix())):
            if rel.parts[0] == "CAD":
                continue      # OpenSCAD has its own index in CAD/README.md
            files.append(p)
    return sorted(files, key=lambda x: x.relative_to(ROOT).as_posix().lower())


def purpose(rel: str) -> str:
    for name, pattern in RULES:
        if re.search(pattern, rel, re.I):
            return name
    return "Other Utilities"


def head(path: Path, lines: int = 40) -> list[str]:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return [next(fh, "") for _ in range(lines)]
    except OSError:
        return []


def status(rel: str, text: str) -> str:
    low = text.lower()
    if RETIRED.search(text) and not rel.startswith(("tools/", "Programming/tools/")):
        return "Retired (inert)"
    if rel.startswith("Scripts/GO/") or "historical" in low[:400]:
        return "Historical"
    if re.search(r"(labs?/|lab_|run_lab|Rust/labs)", rel):
        return "Lab"
    return "Example / tool"


def summary(lines: list[str]) -> str:
    """First meaningful comment or docstring sentence, never a licence line."""
    in_doc = False
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#!") or line.startswith("<#") or line.startswith("#>"):
            continue
        if line.startswith(('"""', "'''")):
            text = line.strip("\"' ")
            in_doc = True
            if text:
                return clean(text)
            continue
        if in_doc:
            return clean(line)
        if line.startswith((".SYNOPSIS",)):
            in_doc = True
            continue
        for marker in ("#", "//", "REM "):
            if line.startswith(marker):
                text = line[len(marker):].strip(" #/=-")
                if text and not COPYRIGHT.search(text) and not text.lower().startswith(("shellcheck", "noqa", "-*-")):
                    return clean(text)
                break
        else:
            if not line.startswith(("import", "from", "package", "set ", "use ", "#include", "param", "[")):
                continue
    return ""


def clean(text: str) -> str:
    text = re.sub(r"https?://\S+", "(external source)", text)   # no live URLs in the index
    text = re.sub(r"\s+", " ", text).replace("|", "/").strip()
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text[:110] + ("…" if len(text) > 110 else "")


def render() -> str:
    rows = []
    for path in candidates():
        rel = path.relative_to(ROOT).as_posix()
        lines = head(path)
        rows.append((purpose(rel), rel, language(path), status(rel, "".join(lines)), summary(lines)))

    by_purpose: dict[str, list[tuple]] = defaultdict(list)
    for row in rows:
        by_purpose[row[0]].append(row)
    order = [name for name, _ in RULES] + ["Other Utilities"]
    languages = sorted({r[2] for r in rows})
    statuses = Counter(r[3] for r in rows)

    def anchor(name: str) -> str:
        return re.sub(r"[^a-z0-9 -]", "", name.lower()).replace(" ", "-")

    out = [
        "# Script & Program Index",
        "",
        "_Generated by [`Programming/tools/build_script_index.py`](./tools/build_script_index.py). "
        "Do not edit by hand; run the generator after adding or retiring code._",
        "",
        "[Programming Hub](./README.md) · [Scripts Collection](../Scripts/README.md) · "
        "[Tool Pinning Policy](../Scripts/PINNING.md) · [Legal Notice](../LEGAL.md)",
        "",
        "> [!CAUTION]",
        "> **A listing is not an endorsement.** Many legacy files are historical or retired in place "
        "(their former code is gone). Read the source, dependencies and scope before running anything, "
        "and only test systems you are authorized to test. See [LEGAL.md](../LEGAL.md).",
        "",
        f"**{len(rows)} files** across {len(languages)} languages. Status counts: "
        + ", ".join(f"{k} {v}" for k, v in sorted(statuses.items())) + ".",
        "",
        "| Status | Meaning |",
        "|---|---|",
        "| Example / tool | Current code; still review before use |",
        "| Lab | Part of a self-contained lab with fixtures and its own README |",
        "| Historical | From an older collection; may need Python 2→3 or API updates |",
        "| Retired (inert) | Kept as a notice only; it performs no action |",
        "",
        "## Purpose × Language",
        "",
        "| Purpose | " + " | ".join(languages) + " | Total |",
        "|---|" + "---:|" * (len(languages) + 1),
    ]
    for name in order:
        items = by_purpose.get(name)
        if not items:
            continue
        counts = Counter(r[2] for r in items)
        cells = [str(counts.get(lang, "—")) for lang in languages]
        out.append(f"| [{name}](#{anchor(name)}) | " + " | ".join(cells) + f" | {len(items)} |")
    for name in order:
        items = by_purpose.get(name)
        if not items:
            continue
        out += ["", f"## {name}", "", "| File | Language | Status | What It Says It Does |", "|---|---|---|---|"]
        for _, rel, lang, stat, summ in sorted(items, key=lambda r: (r[2], r[1].lower())):
            link = "../" + quote(rel, safe="/")
            label = rel.replace("__", r"\_\_")  # keep __main__.py from rendering as bold
            out.append(f"| [{label}]({link}) | {lang} | {stat} | {summ or '—'} |")
    out += ["", "---", "[⬅️ Programming Hub](./README.md) | [Back to Master Index](../README.md) | "
            "[🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)", ""]
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the index is out of date")
    args = parser.parse_args()
    text = render()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            sys.stdout.writelines(difflib.unified_diff(
                current.splitlines(True), text.splitlines(True), "current", "expected", n=1))
            print("\nscript-index.md is stale: run python3 Programming/tools/build_script_index.py",
                  file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
