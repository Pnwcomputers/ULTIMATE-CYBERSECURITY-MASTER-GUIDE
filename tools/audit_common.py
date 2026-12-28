#!/usr/bin/env python3
"""Shared helpers for the networked audit tools: page listing, polite HTTP and safe Markdown."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from content_freshness_audit import GENERATED, SKIP_DIRS, markdown_inventory

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "ucmg-docs-audit (+https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)"
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
MAX_BYTES = 2_000_000


def pages(root: Path) -> list[str]:
    """Tracked Markdown that people maintain; dated reports and generated files are excluded."""
    return [p for p in markdown_inventory(root)
            if p not in GENERATED and not p.startswith(("Repo-Reports/", "metadata/"))
            and not SKIP_DIRS & set(Path(p).parts)]


def prose_lines(text: str):
    """Yield (line number, line) outside fenced code blocks."""
    fence = ""
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if match:
            mark = match.group(1)
            if not fence:
                fence = mark
                continue
            if mark[0] == fence[0] and len(mark) >= len(fence):
                fence = ""
                continue
        if not fence:
            yield number, line


def is_public_url(url: str) -> bool:
    """Allow only http(s) hosts that resolve entirely to public addresses."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return False
    try:
        found = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError, ValueError):
        return False
    return bool(found) and all(ipaddress.ip_address(item[4][0].split("%")[0]).is_global for item in found)


class PublicRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leads to a private or local address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_public_url(newurl):
            raise urllib.error.URLError("redirect to a non-public address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(PublicRedirects)


def fetch(url: str, *, method: str = "GET", headers: dict | None = None,
          timeout: float = 20) -> tuple[int, bytes, str]:
    """Return (status, body, content type). Status 0 means no usable answer."""
    if not is_public_url(url):
        return 0, b"", ""
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with OPENER.open(request, timeout=timeout) as reply:
            return reply.status, reply.read(MAX_BYTES), reply.headers.get("Content-Type", "")
    except urllib.error.HTTPError as error:
        return error.code, b"", ""
    except (OSError, ValueError, urllib.error.URLError):
        return 0, b"", ""


def fetch_json(url: str, headers: dict | None = None) -> tuple[int, dict]:
    status, body, _ = fetch(url, headers=headers)
    try:
        data = json.loads(body) if body else {}
    except ValueError:
        return 0, {}
    return status, data if isinstance(data, dict) else {}


def safe_md(text: str, limit: int = 300) -> str:
    """Make outside text safe for an issue body: one line, no mentions, links, HTML or table breaks."""
    text = " ".join(str(text).split())
    text = text[:limit - 1] + "…" if len(text) > limit else text
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]|#])", r"\\\1", text)
    return text.replace("@", "@\u200b").replace("://", ":\u200b//")


def write(path: Path | None, text: str) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
