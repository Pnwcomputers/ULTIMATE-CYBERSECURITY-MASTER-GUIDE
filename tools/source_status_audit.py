#!/usr/bin/env python3
"""Find cited sources and products that have changed status: CVEs, RFCs, GitHub repos, EOL and dead links."""
from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import datetime as dt
import json
import os
from pathlib import Path
import re
import threading
import urllib.parse

import audit_common as ac

URL = re.compile(r"https?://[^\s<>\"'`\]|]+")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
RFC = re.compile(r"\bRFC[ -]?(\d{3,5})\b")
REPO = re.compile(r"https?://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)(/?)", re.I)
NOT_OWNERS = {"about", "advisories", "apps", "collections", "customer-stories", "enterprise", "features", "login",
              "marketplace", "orgs", "search", "security", "settings", "site", "sponsors", "topics", "user-attachments"}
# Text as written in the guides -> endoflife.date product name.
PRODUCTS = {"Ubuntu": "ubuntu", "Debian": "debian", "Python": "python", "PostgreSQL": "postgresql",
            "Node.js": "nodejs", "PHP": "php", "Windows Server": "windows-server", "Kubernetes": "kubernetes",
            "FreeBSD": "freebsd", "Fedora": "fedora"}
PRODUCT = re.compile(r"\b(" + "|".join(map(re.escape, PRODUCTS)) + r") (\d+(?:\.\d+)?)\b(?!\.\d)"
                     r"(?!\s*(?:\+|or (?:later|newer|above|higher)|and (?:later|newer|above|up)))")  # a minimum is not advice to use it
# A line that already says something is old is history, not an outdated recommendation.
HISTORY = re.compile(r"(?i)\b(?:eol|end[- ]of[- ](?:life|support)|legacy|histor\w*|obsolet\w*|deprecat\w*|unsupported|"
                     r"no longer|replaced|supersed\w*|retired|archived|formerly|older|outdated|upgrade|vulnerable)\b")
ORDER = {"cve": 0, "dead-link": 1, "repo-missing": 2, "rfc": 3, "eol": 4, "repo-archived": 5, "repo-moved": 6}
TITLES = {
    "cve": "CVE records that are rejected or not found",
    "dead-link": "Links that return 404 or 410",
    "repo-missing": "GitHub repositories that are gone or private",
    "rfc": "RFCs replaced by a newer one",
    "eol": "Product versions past end of life",
    "repo-archived": "GitHub repositories that are archived",
    "repo-moved": "GitHub repositories that were renamed or moved",
}


@dataclass
class Finding:
    kind: str
    ref: str
    detail: str
    places: list[str]


def clean_url(url: str) -> str:
    url = url.rstrip(".,;:!*")
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1].rstrip(".,;:")
    return url.split("#", 1)[0]


def collect(root: Path) -> dict[str, dict[str, list[str]]]:
    refs: dict[str, dict[str, list[str]]] = {k: defaultdict(list) for k in ("cve", "rfc", "repo", "eol", "url")}
    for rel in ac.pages(root):
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        case_study = rel.startswith("CaseStudies/")
        for number, line in ac.prose_lines(text):
            place = f"{rel}:{number}"
            for cve in set(CVE.findall(line)):
                refs["cve"][cve].append(place)
            seen_repos = set()
            for url in sorted({clean_url(u) for u in URL.findall(line)}):
                match = REPO.match(url)
                if match and match.group(1).lower() not in NOT_OWNERS:
                    name = re.sub(r"\.git$", "", match.group(2)).rstrip(".")
                    if (repo := f"{match.group(1)}/{name}") not in seen_repos:
                        refs["repo"][repo].append(place)
                        seen_repos.add(repo)
                    if url.rstrip("/").count("/") <= 4:
                        continue  # the repository check already covers this address
                refs["url"][url].append(place)
            if case_study or HISTORY.search(line):
                continue
            for rfc in set(RFC.findall(line)):
                refs["rfc"][rfc].append(place)
            for name, version in set(PRODUCT.findall(line)):
                refs["eol"][f"{name} {version}"].append(place)
    return refs


def check_cve(ref: str, places: list[str], get) -> Finding | None | bool:
    status, data = get(f"https://cveawg.mitre.org/api/cve/{ref}")
    if status == 404:
        return Finding("cve", ref, "No record found; check the number", places)
    state = data.get("cveMetadata", {}).get("state")
    if status != 200 or not state:
        return False
    return Finding("cve", ref, f"Record state is {state}", places) if state != "PUBLISHED" else None


def check_rfc(ref: str, places: list[str], get) -> Finding | None | bool:
    status, data = get(f"https://www.rfc-editor.org/rfc/rfc{int(ref)}.json")
    if status != 200 or "obsoleted_by" not in data:
        return False
    newer = [str(x).strip() for x in data.get("obsoleted_by") or [] if str(x).strip()]
    return Finding("rfc", f"RFC {ref}", "Replaced by " + ", ".join(newer), places) if newer else None


def check_repo(ref: str, places: list[str], get) -> Finding | None | bool:
    status, data = get(f"https://api.github.com/repos/{ref}")
    if status == 404:
        return Finding("repo-missing", ref, "Returns 404: deleted, renamed without a redirect, or private", places)
    if status != 200 or "full_name" not in data:
        return False
    if data["full_name"].lower() != ref.lower():
        note = " (and archived)" if data.get("archived") else ""
        return Finding("repo-moved", ref, f"Now {data['full_name']}{note}", places)
    if data.get("archived"):
        return Finding("repo-archived", ref, "Read-only; last push " + str(data.get("pushed_at", "unknown"))[:10], places)
    return None


def check_eol(ref: str, places: list[str], get) -> Finding | None | bool:
    name, version = ref.rsplit(" ", 1)
    status, data = get(f"https://endoflife.date/api/v1/products/{PRODUCTS[name]}")
    releases = data.get("result", {}).get("releases", []) if status == 200 else []
    if not releases:
        return False
    for release in releases:
        if str(release.get("name")) == version:
            if release.get("isEol") is True:
                return Finding("eol", ref, f"End of life {release.get('eolFrom') or 'date not listed'}", places)
            return None
    return None  # not a tracked release line, such as "Python 3"


def check_links(urls: dict[str, list[str]], ignore: list[re.Pattern], workers: int) -> tuple[list[Finding], int]:
    """Report only definite 404/410 answers, confirmed with GET; anything else is not a verdict."""
    gates: dict[str, threading.Semaphore] = defaultdict(lambda: threading.Semaphore(2))
    guard = threading.Lock()

    def probe(item):
        url, places = item
        with guard:
            gate = gates[urllib.parse.urlsplit(url).netloc]
        with gate:
            status, _, _ = ac.fetch(url, method="HEAD", timeout=15)
            if status in {404, 410}:
                status, _, _ = ac.fetch(url, timeout=20)
        if status in {404, 410}:
            return Finding("dead-link", url, f"HTTP {status}", places)
        return None if 200 <= status < 400 else False

    todo = [(u, p) for u, p in urls.items() if not any(rx.search(u) for rx in ignore)]
    with ThreadPoolExecutor(workers) as pool:
        results = list(pool.map(probe, todo))
    return [r for r in results if r], sum(r is False for r in results)


def load_reviewed(path: Path) -> dict[str, str]:
    return json.loads(path.read_text(encoding="utf-8"))["reviewed"] if path.exists() else {}


def load_ignore(root: Path) -> list[re.Pattern]:
    path = root / ".lycheeignore"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [re.compile(x.strip()) for x in lines if x.strip() and not x.startswith("#")]


def key(item: Finding) -> str:
    return f"{item.kind}:{item.ref}".lower()


def report(findings: list[Finding], counts: dict[str, int], unchecked: dict[str, int], skipped: int,
           today: dt.date, limit: int) -> str:
    out = ["## Source & Relevance Review Queue", "",
           f"Checked {today.isoformat()}. These are **review candidates**, not proven errors: an old version or an "
           "archived project may be mentioned on purpose.", "",
           "| Checked | References | No answer |", "|---|---:|---:|"]
    out += [f"| {name} | {counts[name]} | {unchecked.get(name, 0)} |" for name in counts]
    if skipped:
        out += ["", f"{skipped} finding(s) already reviewed and left out."]
    for kind in sorted(TITLES, key=ORDER.get):
        group = sorted((f for f in findings if f.kind == kind), key=lambda f: (-len(f.places), f.ref.lower()))
        if not group:
            continue
        out += ["", f"### {TITLES[kind]} ({len(group)})", "", "| Reference | Status | Where |", "|---|---|---|"]
        for item in group[:limit]:
            where = ", ".join(f"`{p}`" for p in item.places[:3])
            more = f" +{len(item.places) - 3} more" if len(item.places) > 3 else ""
            out.append(f"| {ac.safe_md(item.ref, 160)} | {ac.safe_md(item.detail)} | {where}{more} |")
        if len(group) > limit:
            out += ["", f"{len(group) - limit} more in the JSON artifact."]
    if not findings:
        out += ["", "Nothing to review."]
    out += ["", "To keep something as it is, add it to `metadata/source-status-reviewed.json` with a reason.", ""]
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ac.ROOT)
    parser.add_argument("--links", action="store_true", help="also probe every external link (slow)")
    parser.add_argument("--max-items", type=int, default=25)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--count-file", type=Path, help="write the number of findings here")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "")
    cache: dict[str, tuple[int, dict]] = {}

    def get(url: str) -> tuple[int, dict]:
        if url not in cache:
            github = url.startswith("https://api.github.com/")
            headers = {"Accept": "application/json"}
            if github and token:
                headers["Authorization"] = f"Bearer {token}"
            cache[url] = ac.fetch_json(url, headers)
        return cache[url]

    refs = collect(args.root)
    findings: list[Finding] = []
    unchecked: dict[str, int] = {}
    counts = {"CVE records": len(refs["cve"]), "RFCs": len(refs["rfc"]), "GitHub repositories": len(refs["repo"]),
              "Product versions": len(refs["eol"])}
    checks = {"CVE records": ("cve", check_cve), "RFCs": ("rfc", check_rfc),
              "GitHub repositories": ("repo", check_repo), "Product versions": ("eol", check_eol)}
    for label, (kind, check) in checks.items():
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda item, c=check: c(item[0], item[1], get), refs[kind].items()))
        findings += [r for r in results if r]
        unchecked[label] = sum(r is False for r in results)
    if args.links:
        counts["External links"] = len(refs["url"])
        dead, unchecked["External links"] = check_links(refs["url"], load_ignore(args.root), 16)
        findings += dead

    reviewed = {k.lower() for k in load_reviewed(args.root / "metadata" / "source-status-reviewed.json")}
    open_items = [f for f in findings if key(f) not in reviewed]
    text = report(open_items, counts, unchecked, len(findings) - len(open_items), dt.date.today(), args.max_items)
    ac.write(args.output, text)
    ac.write(args.json_output, json.dumps([asdict(f) for f in open_items], indent=2) + "\n")
    ac.write(args.count_file, f"{len(open_items)}\n")
    print(text if not args.output else f"{len(open_items)} finding(s); no answer: {unchecked}")
    # A run where a whole service gave no answers is a broken check, not a clean result.
    dead_checks = [n for n in unchecked if counts[n] and unchecked[n] == counts[n]]
    if dead_checks:
        print("::error::No answers at all for: " + ", ".join(dead_checks))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
