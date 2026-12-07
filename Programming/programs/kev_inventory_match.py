#!/usr/bin/env python3
"""Match a software inventory against CISA's Known Exploited Vulnerabilities (KEV) catalog.

A small, honest "data collection + assessment" example. It downloads one public
JSON feed (or reads a saved copy), validates its shape, joins it to your
inventory CSV on vendor and product, and writes a review queue sorted by
CISA's due date.

Limits worth stating up front:
  * KEV entries name a vendor and product, not exact affected versions. A match
    means "this product has at least one known-exploited CVE; check the
    advisory against your version", not "this host is vulnerable".
  * Vendor/product names in your inventory rarely match CISA's spelling
    exactly. Use --alias to map your names to theirs and review misses.

Inventory CSV columns (header required): host, vendor, product, version

Examples:
    python3 kev_inventory_match.py fixtures/inventory.csv --feed-file fixtures/kev-sample.json
    python3 kev_inventory_match.py inventory.csv --save-feed kev.json      # live download
    python3 kev_inventory_match.py inventory.csv --feed-file kev.json --format csv > queue.csv

Exit status: 0 = no matches, 1 = input/feed error, 2 = usage error, 3 = matches found.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_FEED_BYTES = 50 * 1024 * 1024   # the feed is a few MB; refuse anything absurd
TIMEOUT_S = 30
USER_AGENT = "pnwc-kev-inventory-match/1.0 (+defensive inventory review)"
REQUIRED_ITEM_KEYS = {"cveID", "vendorProject", "product", "dateAdded", "dueDate", "requiredAction"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class Asset:
    host: str
    vendor: str
    product: str
    version: str


def norm(text: str) -> str:
    """Case-fold and collapse punctuation so 'Microsoft  Corp.' ~ 'microsoft corp'."""
    return re.sub(r"[^a-z0-9]+", " ", text.casefold()).strip()


def fetch_feed(url: str) -> bytes:
    """Download the feed with a timeout, an identifying User-Agent and a size cap."""
    if not url.startswith("https://"):
        raise ValueError("refusing a non-HTTPS feed URL")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT_S) as resp:   # noqa: S310 (HTTPS enforced)
        body = resp.read(MAX_FEED_BYTES + 1)
    if len(body) > MAX_FEED_BYTES:
        raise ValueError("feed larger than the configured cap")
    return body


def load_feed(raw: bytes) -> tuple[dict, list[dict]]:
    """Parse and validate the catalog; return (metadata, vulnerabilities)."""
    data = json.loads(raw.decode("utf-8"))
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise ValueError("feed has no 'vulnerabilities' list")
    clean = []
    for item in vulns:
        # New optional fields appear over time; require only what we use.
        if not isinstance(item, dict) or not REQUIRED_ITEM_KEYS <= item.keys():
            raise ValueError("feed item missing required keys; the format may have changed")
        if not CVE_RE.match(str(item["cveID"])):
            raise ValueError(f"unexpected CVE identifier {item['cveID']!r}")
        clean.append(item)
    meta = {k: data.get(k) for k in ("title", "catalogVersion", "dateReleased", "count")}
    return meta, clean


def load_inventory(path: Path) -> list[Asset]:
    """Read and validate the inventory CSV (real CSV parser, exact header)."""
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        expected = ["host", "vendor", "product", "version"]
        if reader.fieldnames is None or [f.strip() for f in reader.fieldnames] != expected:
            raise ValueError(f"inventory header must be exactly: {','.join(expected)}")
        assets = []
        for line_no, row in enumerate(reader, start=2):
            if not row["vendor"] or not row["product"]:
                raise ValueError(f"line {line_no}: vendor and product are required")
            assets.append(Asset(row["host"].strip(), row["vendor"].strip(),
                                row["product"].strip(), row["version"].strip()))
    if not assets:
        raise ValueError("inventory has no rows")
    return assets


def parse_aliases(pairs: list[str]) -> dict[str, str]:
    """--alias 'ours=theirs' maps a normalized inventory name to CISA's name."""
    out = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"alias {pair!r} must look like ours=theirs")
        ours, theirs = pair.split("=", 1)
        out[norm(ours)] = norm(theirs)
    return out


def match(assets: list[Asset], vulns: list[dict], aliases: dict[str, str]) -> list[dict]:
    """Join on (vendor, product) after normalization and aliasing."""
    index: dict[tuple[str, str], list[dict]] = {}
    for v in vulns:
        index.setdefault((norm(v["vendorProject"]), norm(v["product"])), []).append(v)
    rows = []
    for a in assets:
        key = (aliases.get(norm(a.vendor), norm(a.vendor)), aliases.get(norm(a.product), norm(a.product)))
        for v in index.get(key, []):
            rows.append({
                "host": a.host, "vendor": a.vendor, "product": a.product, "version": a.version,
                "cve": v["cveID"], "date_added": v["dateAdded"], "due_date": v["dueDate"],
                "ransomware_use": v.get("knownRansomwareCampaignUse", "Unknown"),
                "required_action": v["requiredAction"],
                "review": "confirm whether this version is affected",
            })
    rows.sort(key=lambda r: (r["due_date"], r["host"], r["cve"]))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("inventory", type=Path)
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--feed-file", type=Path, help="use a saved KEV JSON file (offline)")
    src.add_argument("--feed-url", default=FEED_URL, help="download from this HTTPS URL")
    parser.add_argument("--save-feed", type=Path, help="keep the downloaded feed for provenance")
    parser.add_argument("--alias", action="append", default=[], metavar="OURS=THEIRS")
    parser.add_argument("--format", choices=("table", "json", "csv"), default="table")
    args = parser.parse_args(argv)

    try:
        raw = args.feed_file.read_bytes() if args.feed_file else fetch_feed(args.feed_url)
        if args.save_feed and not args.feed_file:
            args.save_feed.write_bytes(raw)
        meta, vulns = load_feed(raw)
        assets = load_inventory(args.inventory)
        rows = match(assets, vulns, parse_aliases(args.alias))
    except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"catalog {meta.get('catalogVersion')} released {meta.get('dateReleased')}: "
          f"{len(vulns)} entries; {len(assets)} assets; {len(rows)} matches", file=sys.stderr)
    if args.format == "json":
        json.dump({"schema_version": 1, "catalog": meta, "matches": rows}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(rows[0]) if rows else ["host"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        sys.stdout.write(buf.getvalue())
    else:
        for r in rows:
            print(f"{r['due_date']}  {r['host']:<14} {r['cve']:<16} {r['vendor']} {r['product']} "
                  f"{r['version']}  ransomware={r['ransomware_use']}")
    return 3 if rows else 0


if __name__ == "__main__":
    sys.exit(main())
