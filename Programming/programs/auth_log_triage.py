#!/usr/bin/env python3
"""Summarize SSH authentication events from Linux auth logs you are allowed to review.

Defensive, read-only triage. The program reads saved log text (files or stdin),
recognizes common OpenSSH ``sshd`` messages, and reports per-source counts of
failed passwords, invalid usernames and successful logins. It flags a source
that crossed a failure threshold, and separately flags a *success after
failures* from the same address, which deserves a human look.

It does not block anything, contact any host, or decide whether an event was an
attack. Counts depend on the log format and retention you supplied.

Examples:
    python3 auth_log_triage.py fixtures/auth.log
    python3 auth_log_triage.py --format json --threshold 3 fixtures/auth.log
    journalctl -u ssh --since today -o short-iso | python3 auth_log_triage.py -

Exit status: 0 = ran (no flags or --fail-on-flag not set), 1 = input error,
2 = usage error, 3 = flagged sources found and --fail-on-flag was given.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Iterator, TextIO

SCHEMA_VERSION = 1
MAX_LINE_CHARS = 4096          # longer lines are skipped, not truncated and parsed
MAX_LINES = 5_000_000          # hard stop so a runaway pipe cannot exhaust memory

# Two common prefixes: classic syslog ("Dec  6 10:15:01 host sshd[123]: ...")
# and RFC 3339 / ISO 8601 ("2026-12-06T10:15:01.123456-08:00 host sshd[123]: ...").
SYSLOG_PREFIX = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s(?P<msg>.*)$"
)
ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s(?P<msg>.*)$"
)

# Message bodies. Order matters: the "invalid user" failure must match before
# the generic failure so the username is not reported as "invalid".
MESSAGES: list[tuple[str, re.Pattern[str]]] = [
    ("failed_invalid", re.compile(
        r"^Failed (?:password|publickey|keyboard-interactive/pam) for invalid user (?P<user>\S*) "
        r"from (?P<ip>\S+) port \d+")),
    ("failed", re.compile(
        r"^Failed (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
        r"from (?P<ip>\S+) port \d+")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port \d+)?")),
    ("accepted", re.compile(
        r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
        r"from (?P<ip>\S+) port \d+")),
]
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass(frozen=True)
class Event:
    """One recognized sshd message."""
    kind: str
    ip: str
    user: str
    when: datetime | None
    method: str = ""
    zone_assumed: bool = False


@dataclass
class SourceSummary:
    """Running totals for one source address."""
    failed: int = 0
    invalid_user: int = 0
    accepted: int = 0
    users_tried: set[str] = field(default_factory=set)
    accepted_users: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # (timestamp or None, input position) of the earliest failure and of every success.
    first_failure: tuple[datetime | None, int] | None = None
    successes: list[tuple[datetime | None, int]] = field(default_factory=list)

    @property
    def accepted_after_failure(self) -> bool:
        """True when any success happened after the earliest failure.

        Timestamps decide when both events have one; otherwise input order does.
        Merged files from several hosts can be out of order, so prefer timestamps.
        """
        if self.first_failure is None:
            return False
        f_when, f_pos = self.first_failure
        for a_when, a_pos in self.successes:
            if f_when is not None and a_when is not None:
                if a_when >= f_when:
                    return True
            elif a_pos > f_pos:
                return True
        return False


def parse_timestamp(match: re.Match[str], year: int) -> datetime | None:
    """Return an aware UTC datetime when the prefix carries enough information."""
    groups = match.groupdict()
    if "ts" in groups and groups["ts"]:
        text = groups["ts"].replace("Z", "+00:00")
        # Python's fromisoformat accepts "+HH:MM"; normalize "+HHMM".
        if re.search(r"[+-]\d{4}$", text):
            text = text[:-2] + ":" + text[-2:]
        try:
            return datetime.fromisoformat(text).astimezone(timezone.utc)
        except ValueError:
            return None
    try:
        hh, mm, ss = (int(x) for x in groups["time"].split(":"))
        # Classic syslog has no year or zone. Treat it as UTC only for ordering,
        # and say so in the report rather than inventing precision.
        return datetime(year, MONTHS[groups["mon"]], int(groups["day"]), hh, mm, ss, tzinfo=timezone.utc)
    except (KeyError, ValueError):
        return None


def normalize_ip(raw: str) -> str | None:
    """Validate an address so log-injection text never becomes a dictionary key."""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def parse_line(line: str, year: int) -> Event | None:
    """Turn one log line into an Event, or None when it is not a recognized sshd message."""
    if len(line) > MAX_LINE_CHARS:
        return None
    line = line.rstrip("\r\n")
    prefix = ISO_PREFIX.match(line) or SYSLOG_PREFIX.match(line)
    if not prefix:
        return None
    message = prefix.group("msg")
    for kind, pattern in MESSAGES:
        found = pattern.match(message)
        if not found:
            continue
        ip = normalize_ip(found.group("ip"))
        if ip is None:
            return None
        return Event(
            kind=kind,
            ip=ip,
            user=found.groupdict().get("user") or "",
            when=parse_timestamp(prefix, year),
            method=found.groupdict().get("method") or "",
            zone_assumed=prefix.re is SYSLOG_PREFIX,
        )
    return None


def iter_events(streams: Iterable[TextIO], year: int) -> Iterator[Event]:
    """Yield events from every stream, enforcing the global line cap."""
    seen = 0
    for stream in streams:
        for line in stream:
            seen += 1
            if seen > MAX_LINES:
                raise ValueError(f"input exceeds {MAX_LINES} lines; split it or filter first")
            event = parse_line(line, year)
            if event:
                yield event


def summarize(events: Iterable[Event]) -> dict[str, SourceSummary]:
    """Aggregate events per source address, preserving the order-dependent success flag."""
    sources: dict[str, SourceSummary] = defaultdict(SourceSummary)
    for position, ev in enumerate(events):
        s = sources[ev.ip]
        if ev.when:
            s.first_seen = ev.when if s.first_seen is None else min(s.first_seen, ev.when)
            s.last_seen = ev.when if s.last_seen is None else max(s.last_seen, ev.when)
        if ev.kind in ("failed", "failed_invalid"):
            s.failed += 1
            s.users_tried.add(ev.user)
            here = (ev.when, position)
            if s.first_failure is None or (
                    ev.when and s.first_failure[0] and ev.when < s.first_failure[0]):
                s.first_failure = here
        elif ev.kind == "invalid_user":
            # OpenSSH usually logs "Invalid user X" and then "Failed ... for invalid
            # user X" for one attempt; count the username once, the failure once.
            s.invalid_user += 1
            s.users_tried.add(ev.user)
        if ev.kind == "accepted":
            s.accepted += 1
            s.accepted_users.add(ev.user)
            s.successes.append((ev.when, position))
    return dict(sources)


def build_report(sources: dict[str, SourceSummary], threshold: int, classic_syslog: bool) -> dict:
    """Convert summaries to plain, sorted, JSON-safe records plus flags."""
    rows = []
    for ip, s in sources.items():
        flags = []
        if s.failed >= threshold:
            flags.append("failure_threshold")
        if s.accepted_after_failure:
            flags.append("success_after_failures")
        rows.append({
            "source_ip": ip,
            "is_global": ipaddress.ip_address(ip).is_global,
            "failed": s.failed,
            "invalid_user": s.invalid_user,
            "accepted": s.accepted,
            "distinct_users_tried": len(s.users_tried),
            "accepted_users": sorted(s.accepted_users),
            "first_seen_utc": s.first_seen.isoformat() if s.first_seen else None,
            "last_seen_utc": s.last_seen.isoformat() if s.last_seen else None,
            "flags": flags,
        })
    rows.sort(key=lambda r: (-r["failed"], r["source_ip"]))
    return {
        "schema_version": SCHEMA_VERSION,
        "threshold": threshold,
        "time_note": ("classic syslog lines carry no year or zone; times were assumed UTC "
                      "for ordering only") if classic_syslog else None,
        "sources": rows,
        "flagged": sum(1 for r in rows if r["flags"]),
    }


def render_table(report: dict, out: TextIO) -> None:
    """Human-readable view of the same report."""
    header = f"{'SOURCE':<40} {'FAIL':>5} {'INVALID':>7} {'OK':>4}  FLAGS"
    print(header, file=out)
    print("-" * len(header), file=out)
    for r in report["sources"]:
        print(f"{r['source_ip']:<40} {r['failed']:>5} {r['invalid_user']:>7} {r['accepted']:>4}  "
              f"{','.join(r['flags']) or '-'}", file=out)
    print(f"\n{report['flagged']} flagged source(s); threshold={report['threshold']}", file=out)
    if report["time_note"]:
        print(f"note: {report['time_note']}", file=out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("paths", nargs="+", help="log file(s) to read, or - for stdin")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures from one source before it is flagged (default 5)")
    parser.add_argument("--year", type=int, default=datetime.now(timezone.utc).year,
                        help="year to assume for classic syslog timestamps")
    parser.add_argument("--fail-on-flag", action="store_true",
                        help="exit 3 when any source is flagged (useful in cron/CI)")
    args = parser.parse_args(argv)
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    streams: list[TextIO] = []
    try:
        for path in args.paths:
            streams.append(sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace"))
        events = list(iter_events(streams, args.year))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        for s in streams:
            if s is not sys.stdin:
                s.close()

    classic = any(e.zone_assumed for e in events)
    report = build_report(summarize(events), args.threshold, classic_syslog=classic)
    if args.format == "json":
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_table(report, sys.stdout)
    return 3 if (args.fail_on_flag and report["flagged"]) else 0


if __name__ == "__main__":
    sys.exit(main())
