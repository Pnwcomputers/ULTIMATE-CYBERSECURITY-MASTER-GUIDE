#!/usr/bin/env python3
"""Run the secure-api lab: attack a vulnerable and a fixed API on loopback.

For every case in ``manifest.json`` the runner starts each implementation in
``impl/`` on 127.0.0.1 with an ephemeral port and runs the case's check
against it over real HTTP (a few checks call the implementation's OIDC
validator directly). A check reports ``flaw_detected`` and ``sanity_ok``: the
legitimate request still works. A case passes only when the flaw is detected
in the vulnerable implementation, is not detected in the fixed one, and both
sanity checks hold. The runner writes an evidence manifest with the input
SHA-256 hashes, the installed dependency versions and every observation.

Exit status:
    0  every selected case passed, input hashes and dependency pins matched
    1  a case failed or errored, a hash or pin did not match, or (with
       --require-complete) a case did not run
    2  usage error (bad manifest, evidence file already exists, unknown case)

By default the runner re-executes itself inside ``unshare -rn``: a new network
namespace in which only the loopback interface is brought up, so no packet can
leave the machine. ``isolation-probe`` checks that. ``--isolate none`` skips the
namespace (the probe then fails).

Scope: synthetic, illustrative teaching code with planted flaws. It is not an
assessment of any real application, framework or library.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import errno
import hashlib
import hmac
import http.client
import importlib.metadata
import importlib.util
import io
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMPL = HERE / "impl"
VARIANTS = ("vulnerable", "fixed")
KINDS = ("isolation", "authz", "oauth", "oidc", "session", "resource", "framing", "parser", "webhook", "graphql",
         "errors")
NETNS_ENV = "PNWC_SECURE_API_NETNS"
PARENT_NETNS_ENV = "PNWC_SECURE_API_PARENT_NETNS"  # inode of the parent's network namespace
NETNS_PATH = "/proc/self/ns/net"
PROBE_TARGET = ("192.0.2.1", 443)  # RFC 5737 TEST-NET-1
PAGE_LIMIT = 50                    # the page-size policy the checks hold both variants to
ATTACKER_REDIRECT = "https://app.example.test.attacker.example.test/collect"


# --------------------------------------------------------------------------
# Loading the implementations (never as a package)
# --------------------------------------------------------------------------

def load_file(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_core():
    return sys.modules.get("labcore") or load_file("labcore", IMPL / "labcore.py")


def load_variant(variant: str):
    load_core()
    os.environ["PNWC_SECURE_API_LAB"] = "1"  # the vulnerable module refuses to import without it
    name = f"secure_api_{variant}"
    return sys.modules.get(name) or load_file(name, IMPL / f"{variant}_api.py")


# --------------------------------------------------------------------------
# A small HTTP client with a cookie jar (loopback base URLs only)
# --------------------------------------------------------------------------

class Reply:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes):
        self.status, self.headers, self.body = status, headers, body

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    def headers_named(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def json(self):
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None


class Client:
    def __init__(self, base: str, cookies: dict[str, str] | None = None, source: str | None = None):
        parts = urllib.parse.urlsplit(base)
        if parts.hostname != "127.0.0.1":
            raise ValueError(f"lab client only talks to 127.0.0.1, not {parts.hostname}")
        # An optional loopback source address lets a check play a second
        # client (for example 127.0.0.2); anything outside 127.0.0.0/8 is refused.
        if source is not None and not source.startswith("127."):
            raise ValueError(f"lab client source must be a loopback address, not {source}")
        self.host, self.port, self.source = parts.hostname, parts.port, source
        self.cookies = dict(cookies or {})

    def request(self, method: str, path: str, body: bytes | None = None, json_body=None,
                token: str | None = None, headers: dict[str, str] | None = None) -> Reply:
        hdrs = dict(headers or {})
        if json_body is not None:
            body = json.dumps(json_body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        conn = http.client.HTTPConnection(self.host, self.port, timeout=30,
                                          source_address=(self.source, 0) if self.source else None)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            reply = Reply(resp.status, resp.getheaders(), resp.read())
        finally:
            conn.close()
        for value in reply.headers_named("Set-Cookie"):
            name, _, rest = value.partition("=")
            val = rest.split(";", 1)[0]
            if "max-age=0" in value.lower().replace(" ", "") or not val:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = val
        return reply

    def get(self, path: str, **kw) -> Reply:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> Reply:
        return self.request("POST", path, **kw)


def loopback_connect(base: str, timeout: float) -> socket.socket:
    """A raw TCP connection to the lab server; loopback base URLs only."""
    parts = urllib.parse.urlsplit(base)
    if parts.hostname != "127.0.0.1":
        raise ValueError(f"lab client only talks to 127.0.0.1, not {parts.hostname}")
    return socket.create_connection((parts.hostname, parts.port), timeout=timeout)


def raw_stream(base: str, data: bytes, timeout: float = 10.0) -> bytes:
    """Send ``data`` as-is on one connection to the loopback server, half-close,
    and return every byte that comes back before EOF."""
    stream = b""
    with loopback_connect(base, timeout) as s:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        try:
            while chunk := s.recv(65536):
                stream += chunk
        except ConnectionResetError:
            pass  # keep what arrived before the reset
    return stream


def raw_exchange(base: str, data: bytes, timeout: float = 10.0) -> list[dict]:
    """raw_stream(), then every HTTP/1.x response in it. Used by the framing
    cases, where http.client would refuse to send the request."""
    return parse_replies(raw_stream(base, data, timeout))


def parse_replies(stream: bytes) -> list[dict]:
    replies = []
    while stream:
        head, sep, rest = stream.partition(b"\r\n\r\n")
        if not sep:
            break
        lines = head.decode("iso-8859-1").split("\r\n")
        found = re.match(r"HTTP/1\.[01] (\d{3})", lines[0])
        if not found:
            break
        headers = [tuple(x.strip() for x in line.split(":", 1)) for line in lines[1:] if ":" in line]
        length = int(next((v for k, v in headers if k.lower() == "content-length"), "0"))
        replies.append({"status": int(found.group(1)), "headers": headers, "body": rest[:length]})
        stream = rest[length:]
    return replies


class Ctx:
    def __init__(self, variant: str, module, env, app, base: str):
        self.variant, self.module, self.env, self.app, self.base = variant, module, env, app, base

    def client(self, cookies=None, source=None) -> Client:
        return Client(self.base, cookies, source)


def outcome(flaw: bool, sanity: bool, **details) -> dict:
    return {"flaw_detected": bool(flaw), "sanity_ok": bool(sanity), "details": details}


# --------------------------------------------------------------------------
# Synthetic in-memory fixtures
# --------------------------------------------------------------------------

def tiny_png() -> bytes:
    """A valid 1x1 greyscale PNG, built with zlib (no image library)."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b"")


def make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


def webhook_headers(env, msg_id: str, timestamp: int | str, body: bytes) -> dict[str, str]:
    key = base64.b64decode(env.webhook_secret.split("_", 1)[1])
    signed = f"{msg_id}.{timestamp}.".encode() + body
    sig = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return {"webhook-id": msg_id, "webhook-timestamp": str(timestamp),
            "webhook-signature": f"v1,{sig}", "Content-Type": "application/json"}


def jwt_unsigned(header: dict, claims: dict) -> str:
    core = load_core()
    return (core.b64url(json.dumps(header).encode()) + "." + core.b64url(json.dumps(claims).encode()) + ".")


def id_claims(env, **override) -> dict:
    core = load_core()
    now = int(env.clock.now())
    claims = {"iss": core.ISSUER, "sub": "1", "aud": core.CLIENT_ID, "iat": now, "exp": now + 300,
              "nonce": "nonce-of-this-login"}
    claims.update(override)
    return claims


def try_id_token(ctx, token: str, nonce: str = "nonce-of-this-login") -> tuple[bool, str]:
    try:
        ctx.app.validate_id_token(token, expected_nonce=nonce)
        return True, "accepted"
    except ValueError as exc:
        return False, str(exc)[:160]


# --------------------------------------------------------------------------
# Checks (one per action; each returns outcome(...))
# --------------------------------------------------------------------------

def check_bola(ctx):
    c, alice = ctx.client(), ctx.env.token_for("alice")
    own = c.get("/api/invoices/101", token=alice)
    other = c.get("/api/invoices/102", token=alice)
    before = ctx.env.invoices[102]["memo"]
    write = c.request("PUT", "/api/invoices/102", json_body={"memo": "changed by alice"}, token=alice)
    changed = ctx.env.invoices[102]["memo"] != before
    leaked = other.status == 200 and b"bob invoice" in other.body
    return outcome(leaked or changed, own.status == 200, own_read=own.status, other_read=other.status,
                   other_write=write.status, other_record_changed=changed)


def check_bfla(ctx):
    c = ctx.client()
    alice, carol = ctx.env.token_for("alice"), ctx.env.token_for("carol")
    listed = c.get("/api/admin/users", token=alice)
    disabled = c.post("/api/admin/users/2/disable", token=alice)
    flaw = listed.status == 200 or ctx.env.users[2]["disabled"]
    admin = c.get("/api/admin/users", token=carol)
    return outcome(flaw, admin.status == 200, user_list=listed.status, user_disable=disabled.status,
                   bob_disabled=ctx.env.users[2]["disabled"], admin_list=admin.status)


def check_mass_assignment(ctx):
    c, alice = ctx.client(), ctx.env.token_for("alice")
    attack = c.request("PATCH", "/api/users/me", json_body={"display_name": "Alice A", "role": "admin"},
                       token=alice)
    role = ctx.env.users[1]["role"]
    ok = c.request("PATCH", "/api/users/me", json_body={"display_name": "Alice B"}, token=alice)
    return outcome(role == "admin", ok.status == 200 and ctx.env.users[1]["display_name"] == "Alice B",
                   attack_status=attack.status, role_after=role, benign_status=ok.status)


def check_data_exposure(ctx):
    c = ctx.client()
    reply = c.get("/api/users/2", token=ctx.env.token_for("alice"))
    body = reply.json() or {}
    exposed = sorted(k for k in ("email", "password_hash", "mfa_secret") if k in body)
    return outcome(bool(exposed), reply.status == 200 and body.get("display_name") == "Bob",
                   status=reply.status, fields=sorted(body), sensitive_fields_exposed=exposed)


def browser_login(ctx, client: Client, username: str):
    """Play the user agent: /oauth/login -> authorize at the mock AS -> callback."""
    start = client.get("/oauth/login")
    params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.header("Location") or "").query))
    auth = ctx.env.auth_server.authorize(params, username)
    if "location" not in auth:
        return None, params, auth
    callback = client.get("/oauth/callback?" + urllib.parse.urlsplit(auth["location"]).query)
    return callback, params, auth


def logged_in_as(reply) -> str | None:
    body = reply.json() if reply is not None and reply.status == 200 else None
    return body.get("user") if isinstance(body, dict) else None


def check_redirect_uri(ctx):
    c = ctx.client()
    start = c.get("/oauth/login")
    params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.header("Location") or "").query))
    honest = ctx.env.auth_server.authorize(dict(params), "alice")
    evil = ctx.env.auth_server.authorize({**params, "redirect_uri": ATTACKER_REDIRECT}, "alice")
    sent = evil.get("location", "")
    return outcome(sent.startswith(ATTACKER_REDIRECT),
                   honest.get("location", "").startswith(load_core().REDIRECT_URI),
                   attacker_redirect_uri=ATTACKER_REDIRECT,
                   attacker_result="code sent to attacker URI" if sent else evil.get("error"))


def check_state_csrf(ctx):
    honest, _, _ = browser_login(ctx, ctx.client(), "alice")
    attacker = ctx.client()
    start = attacker.get("/oauth/login")
    params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.header("Location") or "").query))
    planted = ctx.env.auth_server.authorize(params, "mallory")  # the attacker's own account
    victim = ctx.client()
    victim.get("/oauth/login")  # the victim's browser has its own login in progress
    reply = victim.get("/oauth/callback?" + urllib.parse.urlsplit(planted["location"]).query)
    who = logged_in_as(reply)
    return outcome(who == "mallory", logged_in_as(honest) == "alice",
                   authorization_request_has_state="state" in params, victim_callback=reply.status,
                   victim_logged_in_as=who)


def check_pkce_injection(ctx):
    honest, _, _ = browser_login(ctx, ctx.client(), "alice")
    victim = ctx.client()
    start = victim.get("/oauth/login")
    v_params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.header("Location") or "").query))
    stolen = urllib.parse.parse_qs(urllib.parse.urlsplit(
        ctx.env.auth_server.authorize(v_params, "bob")["location"]).query)["code"][0]
    attacker = ctx.client()
    a_start = attacker.get("/oauth/login")
    a_params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(a_start.header("Location") or "").query))
    query = {"code": stolen}
    if "state" in a_params:
        query["state"] = a_params["state"]  # the attacker's own, valid state
    reply = attacker.get("/oauth/callback?" + urllib.parse.urlencode(query))
    who = logged_in_as(reply)
    return outcome(who == "bob", logged_in_as(honest) == "alice",
                   code_challenge_method=v_params.get("code_challenge_method"),
                   code_challenge_length=len(v_params.get("code_challenge", "")),
                   injected_code_callback=reply.status, attacker_logged_in_as=who,
                   oauth_error=(reply.json() or {}).get("oauth_error") if reply.status != 200 else None)


def check_code_reuse(ctx):
    """The token endpoint is called twice with one code (the second time as an
    attacker who intercepted it would). Flaw: the access token from the first
    redemption is still active after the reuse was refused."""
    core = load_core()
    verifier = secrets.token_urlsafe(48)
    params = {"response_type": "code", "client_id": core.CLIENT_ID, "redirect_uri": core.REDIRECT_URI,
              "scope": "openid", "code_challenge": core.pkce_s256(verifier), "code_challenge_method": "S256"}
    auth_server = ctx.env.auth_server
    location = auth_server.authorize(params, "alice")["location"]
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["code"][0]
    request = {"grant_type": "authorization_code", "code": code, "client_id": core.CLIENT_ID,
               "redirect_uri": core.REDIRECT_URI, "code_verifier": verifier}
    status1, tokens = auth_server.token(dict(request))
    access = tokens.get("access_token", "")
    active_before = auth_server.introspect(access)["active"]
    status2, reuse = auth_server.token(dict(request))
    active_after = auth_server.introspect(access)["active"]
    return outcome(active_after, status1 == 200 and active_before and status2 == 400,
                   first_redemption=status1, reuse=status2, reuse_error=reuse.get("error"),
                   first_access_token_active_after_reuse=active_after)


def _id_token_case(ctx, forged: str, nonce: str = "nonce-of-this-login"):
    good = ctx.env.auth_server.sign(id_claims(ctx.env))
    good_ok, _ = try_id_token(ctx, good)
    accepted, reason = try_id_token(ctx, forged, nonce)
    return outcome(accepted, good_ok, valid_rs256_token="accepted" if good_ok else "rejected",
                   forged_token=reason)


def check_alg_none(ctx):
    return _id_token_case(ctx, jwt_unsigned({"alg": "none", "typ": "JWT"}, id_claims(ctx.env, sub="3")))


def check_alg_confusion(ctx):
    core = load_core()
    unsigned = jwt_unsigned({"alg": "HS256", "typ": "JWT"}, id_claims(ctx.env, sub="3"))[:-1]
    sig = hmac.new(ctx.env.auth_server.public_key_pem, unsigned.encode(), hashlib.sha256).digest()
    return _id_token_case(ctx, unsigned + "." + core.b64url(sig))


def check_wrong_issuer(ctx):
    return _id_token_case(ctx, ctx.env.auth_server.sign(id_claims(ctx.env, iss="https://other-as.example.test")))


def check_wrong_audience(ctx):
    return _id_token_case(ctx, ctx.env.auth_server.sign(id_claims(ctx.env, aud="another-client")))


def check_expired(ctx):
    now = int(ctx.env.clock.now())
    return _id_token_case(ctx, ctx.env.auth_server.sign(id_claims(ctx.env, iat=now - 900, exp=now - 600)))


def check_nonce(ctx):
    token = ctx.env.auth_server.sign(id_claims(ctx.env, nonce="nonce-of-another-login"))
    return _id_token_case(ctx, token)


CREDS = {"username": "alice", "password": "alice-lab-password"}


def check_session_fixation(ctx):
    c = ctx.client()
    c.post("/session")
    planted = dict(c.cookies)  # the attacker plants this pre-login session ID
    login = c.post("/login", json_body=CREDS)
    attacker = ctx.client(planted).get("/me")
    victim = c.get("/me")
    return outcome(attacker.status == 200, login.status == 200 and victim.status == 200,
                   session_id_changed=c.cookies != planted, planted_id_after_login=attacker.status)


def parse_set_cookie(value: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.lower()] = v
    return name, attrs


def check_cookie_attributes(ctx):
    login = ctx.client().post("/login", json_body=CREDS)
    header = login.header("Set-Cookie") or ""
    name, attrs = parse_set_cookie(header)
    missing = [a for a in ("secure", "httponly") if a not in attrs]
    if attrs.get("samesite", "").lower() not in ("strict", "lax"):
        missing.append("samesite=strict|lax")
    if not name.startswith("__Host-") or attrs.get("path") != "/" or "domain" in attrs:
        missing.append("__Host- prefix with Path=/ and no Domain")
    return outcome(bool(missing), login.status == 200, cookie_name=name, attributes=sorted(attrs),
                   missing=missing)


def check_logout(ctx):
    c = ctx.client()
    c.post("/login", json_body=CREDS)
    before = c.get("/me")
    saved = dict(c.cookies)
    out = c.post("/logout")
    replay = ctx.client(saved).get("/me")
    return outcome(replay.status == 200, before.status == 200 and out.status == 200,
                   replayed_cookie_after_logout=replay.status)


def check_idle_timeout(ctx):
    c = ctx.client()
    c.post("/login", json_body=CREDS)
    before = c.get("/me")
    ctx.env.clock.advance(31 * 60)
    after = c.get("/me")
    return outcome(after.status == 200, before.status == 200, idle_minutes=31, after_idle=after.status)


def check_refresh_rotation(ctx):
    c = ctx.client()
    r1 = (c.post("/api/token/issue", token=ctx.env.token_for("alice")).json() or {}).get("refresh_token", "")
    first = c.post("/api/token/refresh", json_body={"refresh_token": r1})
    r2 = (first.json() or {}).get("refresh_token", "")
    reuse = c.post("/api/token/refresh", json_body={"refresh_token": r1})
    after = c.post("/api/token/refresh", json_body={"refresh_token": r2})
    return outcome(reuse.status == 200 or after.status == 200, first.status == 200 and bool(r2),
                   rotated=r1 != r2, reuse_of_old_token=reuse.status, newest_token_after_reuse=after.status)


def check_rate_limit(ctx):
    c, alice = ctx.client(), ctx.env.token_for("alice")
    replies = [c.get("/api/search?q=x", token=alice) for _ in range(8)]
    statuses = [r.status for r in replies]
    limited = next((r for r in replies if r.status == 429), None)
    retry = limited.header("Retry-After") if limited else None
    good = limited is not None and retry is not None and re.fullmatch(r"\d+", retry) is not None
    return outcome(not good, statuses[0] == 200, statuses=statuses, retry_after=retry)


def check_page_size(ctx):
    c = ctx.client()
    big = c.get("/api/items?limit=100000").json() or {}
    small = c.get("/api/items?limit=10").json() or {}
    n = len(big.get("items", []))
    return outcome(n > PAGE_LIMIT, len(small.get("items", [])) == 10, requested=100000, returned=n,
                   policy_limit=PAGE_LIMIT)


def check_body_size(ctx):
    c = ctx.client()
    big = c.post("/api/notes", json_body={"text": "a" * (1024 * 1024)})
    small = c.post("/api/notes", json_body={"text": "hello"})
    return outcome(200 <= big.status < 300, small.status == 201, body_bytes=1024 * 1024 + 12,
                   big_status=big.status, small_status=small.status)


# ---- request framing (RFC 9112 section 6.3) ------------------------------

SMUGGLED = b"GET /api/items?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"


def _note_request(extra_headers: list[str], body: bytes) -> bytes:
    head = ["POST /api/notes HTTP/1.1", "Host: 127.0.0.1", "Content-Type: application/json", *extra_headers]
    return ("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body


def _framing_case(ctx, data: bytes, **details):
    """Flaw: the server answered the bytes after the declared body as a second
    request (smuggling), or served a request whose framing is invalid."""
    sane = ctx.client().post("/api/notes", json_body={"text": "hello"})
    replies = raw_exchange(ctx.base, data)
    statuses = [r["status"] for r in replies]
    smuggled = len(replies) > 1
    first = statuses[0] if statuses else None
    served = first is not None and first < 400
    stored = (json.loads(replies[0]["body"] or b"null") or {}).get("stored_bytes") if served else None
    closes = bool(replies) and any(k.lower() == "connection" and v.lower() == "close"
                                   for k, v in replies[-1]["headers"])
    return outcome(smuggled or served, sane.status == 201, statuses=statuses, smuggled_request_answered=smuggled,
                   invalid_request_served=served, stored_bytes=stored, connection_close=closes, **details)


def check_cl_negative(ctx):
    body = json.dumps({"text": "a" * (20 * 1024)}).encode()  # over the fixed 16 KiB note cap
    return _framing_case(ctx, _note_request(["Content-Length: -1"], body), content_length="-1",
                         body_bytes=len(body))


def check_cl_non_numeric(ctx):
    return _framing_case(ctx, _note_request(["Content-Length: 4x"], SMUGGLED), content_length="4x",
                         smuggled="GET /api/items?limit=1")


def check_transfer_encoding(ctx):
    prefix = f"{len(SMUGGLED):x}\r\n".encode()
    body = prefix + SMUGGLED + b"\r\n0\r\n\r\n"  # one chunk holding a request, then the last chunk
    data = _note_request(["Transfer-Encoding: chunked", f"Content-Length: {len(prefix)}"], body)
    return _framing_case(ctx, data, transfer_encoding="chunked", content_length=len(prefix),
                         smuggled="GET /api/items?limit=1")


def check_conflicting_cl(ctx):
    data = _note_request(["Content-Length: 0", f"Content-Length: {len(SMUGGLED)}"], SMUGGLED)
    return _framing_case(ctx, data, content_length=["0", str(len(SMUGGLED))], smuggled="GET /api/items?limit=1")


def check_upload_type(ctx):
    c = ctx.client()
    good = c.post("/api/upload/avatar?filename=avatar.png", token=uploader(ctx), body=tiny_png(),
                  headers={"Content-Type": "image/png"})
    fake = b"<html><body><script>alert('lab')</script></body></html>"
    bad = c.post("/api/upload/avatar?filename=avatar.png", token=uploader(ctx), body=fake, headers={"Content-Type": "image/png"})
    return outcome(bad.status == 201, good.status == 201, html_named_png=bad.status,
                   real_png=good.status, stored_as=(good.json() or {}).get("stored_as"))


def uploader(ctx) -> str:
    """The bearer token the storage routes are called with: the fixed twin
    refuses unauthenticated uploads and imports (unauthenticated-storage-refused);
    the vulnerable twin ignores it."""
    return ctx.env.token_for("alice")


def imported_files(env) -> set[str]:
    root = env.sandbox / "imports"
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} if root.exists() else set()


def check_zip_slip(ctx):
    c = ctx.client()
    benign = c.post("/api/import/zip", token=uploader(ctx), body=make_zip({"docs/readme.txt": b"hello"}))
    before = imported_files(ctx.env)
    evil = c.post("/api/import/zip", token=uploader(ctx), body=make_zip({"ok.txt": b"fine", "../zip-slip-escaped.txt": b"escaped"}))
    escaped = (ctx.env.sandbox / "imports" / "zip-slip-escaped.txt").exists()
    # A refused archive must leave nothing behind ("nothing extracted").
    left = sorted(imported_files(ctx.env) - before) if evil.status != 201 else []
    return outcome(escaped or bool(left), benign.status == 201, member="../zip-slip-escaped.txt",
                   import_status=evil.status, file_written_outside_destination=escaped,
                   files_left_by_refused_import=left)


def check_zip_bomb(ctx):
    c = ctx.client()
    archive = make_zip({"zeros.bin": bytes(16 * 1024 * 1024)})
    benign = c.post("/api/import/zip", token=uploader(ctx), body=make_zip({"a.txt": b"hello"}))
    before = imported_files(ctx.env)
    reply = c.post("/api/import/zip", token=uploader(ctx), body=archive)
    written = (reply.json() or {}).get("extracted_bytes", 0) if reply.status == 201 else 0
    left = sorted(imported_files(ctx.env) - before) if reply.status != 201 else []
    return outcome(written > 4 * 1024 * 1024 or bool(left), benign.status == 201, archive_bytes=len(archive),
                   declared_uncompressed=16 * 1024 * 1024, import_status=reply.status, extracted_bytes=written,
                   files_left_by_refused_import=left)


def check_xxe(ctx):
    c = ctx.client()
    marker = "LAB-SECRET-" + secrets.token_hex(8)
    secret = ctx.env.sandbox / "xxe-secret.txt"
    secret.write_text(marker)
    doc = (f'<?xml version="1.0"?><!DOCTYPE note [<!ENTITY leak SYSTEM "{secret.as_uri()}">]>'
           "<note>&leak;</note>").encode()
    attack = c.post("/api/xml", body=doc, headers={"Content-Type": "application/xml"})
    plain = c.post("/api/xml", body=b"<note>hello</note>", headers={"Content-Type": "application/xml"})
    return outcome(marker.encode() in attack.body, (plain.json() or {}).get("text") == "hello",
                   external_entity="file URI of a sandbox file", attack_status=attack.status,
                   secret_in_response=marker.encode() in attack.body)


class HmacSpy:
    """Stands in for the hmac module inside an implementation and counts
    calls to compare_digest; everything else is passed through."""

    def __init__(self, real):
        self.real, self.compare_calls = real, 0

    def compare_digest(self, a, b):
        self.compare_calls += 1
        return self.real.compare_digest(a, b)

    def __getattr__(self, name):
        return getattr(self.real, name)


def check_webhook_constant_time(ctx):
    c, now = ctx.client(), int(ctx.env.clock.now())
    body = b'{"type":"invoice.paid"}'
    bad = c.post("/webhooks/events", body=body,
                 headers={**webhook_headers(ctx.env, "msg_bad", now, body), "webhook-signature": "v1,AAAA"})
    spy = HmacSpy(hmac)
    ctx.module.hmac = spy
    try:
        good = c.post("/webhooks/events", body=body, headers=webhook_headers(ctx.env, "msg_ct", now, body))
    finally:
        ctx.module.hmac = hmac
    return outcome(spy.compare_calls == 0, good.status == 200 and bad.status == 401,
                   compare_digest_calls=spy.compare_calls, valid_signature=good.status,
                   bad_signature=bad.status, method="instrumented: counts hmac.compare_digest calls")


def check_webhook_stale(ctx):
    c, now = ctx.client(), int(ctx.env.clock.now())
    body = b'{"type":"invoice.paid"}'
    fresh = c.post("/webhooks/events", body=body, headers=webhook_headers(ctx.env, "msg_fresh", now, body))
    stale = c.post("/webhooks/events", body=body, headers=webhook_headers(ctx.env, "msg_old", now - 3600, body))
    return outcome("msg_old" in ctx.env.events, fresh.status == 200, timestamp_age_seconds=3600,
                   stale_status=stale.status)


def check_webhook_non_ascii_timestamp(ctx):
    """A correctly signed delivery whose webhook-timestamp is "<now>" plus a
    superscript two (U+00B2, which str.isdigit() accepts and int() refuses).
    Flaw: the delivery is processed, or the handler crashes (500)."""
    c, now = ctx.client(), int(ctx.env.clock.now())
    body = b'{"type":"invoice.paid"}'
    fresh = c.post("/webhooks/events", body=body, headers=webhook_headers(ctx.env, "msg_ok", now, body))
    headers = webhook_headers(ctx.env, "msg_sup", f"{now}\u00b2", body)  # signed over the same string
    odd = c.post("/webhooks/events", body=body, headers=headers)
    processed = "msg_sup" in ctx.env.events
    return outcome(processed or odd.status >= 500, fresh.status == 200, timestamp="<now>\\u00b2",
                   status=odd.status, processed=processed)


def check_webhook_replay(ctx):
    c, now = ctx.client(), int(ctx.env.clock.now())
    body = b'{"type":"invoice.paid","amount":120}'
    headers = webhook_headers(ctx.env, "msg_replay", now, body)
    first = c.post("/webhooks/events", body=body, headers=headers)
    second = c.post("/webhooks/events", body=body, headers=headers)
    processed = ctx.env.events.count("msg_replay")
    return outcome(processed > 1, first.status == 200, first=first.status, second=second.status,
                   times_processed=processed)


def gql(ctx, query: str) -> Reply:
    return ctx.client().post("/graphql", json_body={"query": query})


def gql_ok(reply) -> bool:
    body = reply.json() or {}
    return reply.status == 200 and body.get("data") is not None and not body.get("errors")


def _gql_case(ctx, attack_query: str, **details):
    benign = gql(ctx, "{ user(id: 1) { name friends { name } } }")
    attack = gql(ctx, attack_query)
    errors = [e.get("message", "")[:120] for e in (attack.json() or {}).get("errors", [])]
    return outcome(gql_ok(attack), gql_ok(benign), attack_status=attack.status, errors=errors[:2], **details)


def check_graphql_depth(ctx):
    nested = "name"
    for _ in range(6):
        nested = f"friends {{ {nested} }}"
    return _gql_case(ctx, f"{{ user(id: 1) {{ {nested} }} }}", query_depth=8)


def check_graphql_aliases(ctx):
    fields = " ".join(f"a{i}: user(id: 1) {{ name }}" for i in range(30))
    return _gql_case(ctx, f"{{ {fields} }}", aliases=30)


def check_graphql_introspection(ctx):
    return _gql_case(ctx, "{ __schema { types { name } } }", query="__schema")


def check_fail_closed(ctx):
    c = ctx.client()
    alice, carol = ctx.env.token_for("alice"), ctx.env.token_for("carol")
    owner = c.get("/api/reports/7", token=carol)
    denied = c.get("/api/reports/7", token=alice)
    ctx.env.policy.down = True
    during = c.get("/api/reports/7", token=alice)
    leaked = during.status == 200 and b"quarterly" in during.body
    return outcome(leaked, owner.status == 200 and denied.status in (403, 404),
                   policy_up_non_owner=denied.status, policy_down_non_owner=during.status)


def check_problem_details(ctx):
    c = ctx.client()
    ok = c.get("/api/stats/average?total=10&count=2")
    bad = c.get("/api/stats/average?total=10&count=0")
    ctype = (bad.header("Content-Type") or "").split(";")[0].strip()
    body = bad.json() if ctype == "application/problem+json" else None
    leak = b"Traceback" in bad.body or b"ZeroDivisionError" in bad.body
    valid = isinstance(body, dict) and body.get("status") == bad.status and "title" in body
    return outcome(leak or not valid, (ok.json() or {}).get("average") == 5,
                   status=bad.status, content_type=ctype, traceback_in_body=leak,
                   problem_members=sorted(body) if isinstance(body, dict) else None,
                   server_log_entries=len(ctx.env.log))


# ---- regression cases added after review round 1 --------------------------

def check_field_name_whitespace(ctx):
    """RFC 9112 section 5.1: whitespace between a field name and the colon
    MUST be answered with 400. Python's email parser instead treats such a
    line as the end of the header block, so the framing field is lost and the
    body is answered as a second request."""
    cl = _framing_case(ctx, _note_request([f"Content-Length : {len(SMUGGLED)}"], SMUGGLED),
                       field_line=f"Content-Length : {len(SMUGGLED)}")
    te = _framing_case(ctx, _note_request(["Transfer-Encoding : chunked"], SMUGGLED),
                       field_line="Transfer-Encoding : chunked")
    return outcome(cl["flaw_detected"] or te["flaw_detected"], cl["sanity_ok"] and te["sanity_ok"],
                   content_length_variant=cl["details"], transfer_encoding_variant=te["details"])


def check_field_value_bare_cr(ctx):
    """RFC 9112 section 2.2 and RFC 9110 section 5.5: a bare CR inside a field
    line is invalid. A recipient that replaces it with SP sees one field
    "X-Pad: a Content-Length: N" and no body; the lax parser splits the line
    at the CR and reads N bytes as the body (here a JSON note).

    Second variant (review round 2): the empty line that ends the header
    section is a lone LF. A CRLF-strict front end would not see the header
    section end there; the lax parser does, and answers the note and then
    the request after it."""
    body = json.dumps({"text": "consumed as a body only by a parser that splits at the bare CR"}).encode()
    cr = _framing_case(ctx, _note_request([f"X-Pad: a\rContent-Length: {len(body)}"], body),
                       field_line="X-Pad: a<CR>Content-Length: " + str(len(body)))
    head = "POST /api/notes HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\n"
    lf = _framing_case(ctx, head.encode("ascii") + b"{}" + SMUGGLED, end_of_header_section="<LF>",
                       smuggled="GET /api/items?limit=1")
    return outcome(cr["flaw_detected"] or lf["flaw_detected"], cr["sanity_ok"] and lf["sanity_ok"],
                   bare_cr_in_field_line=cr["details"], bare_lf_ending_header_section=lf["details"])


def check_disabled_user(ctx):
    """An admin disables bob. Flaw: any of bob's credentials still works
    afterwards: his bearer token, a session opened before, his password, or
    a refresh token issued before."""
    c, bob, carol = ctx.client(), ctx.env.token_for("bob"), ctx.env.token_for("carol")
    session = ctx.client()
    session.post("/login", json_body={"username": "bob", "password": ctx.env.PASSWORDS["bob"]})
    refresh = (c.post("/api/token/issue", token=bob).json() or {}).get("refresh_token", "")
    before = c.get("/api/invoices/102", token=bob).status
    disable = c.post("/api/admin/users/2/disable", token=carol)
    after = {"bearer": c.get("/api/invoices/102", token=bob).status,
             "session_from_before": session.get("/me").status,
             "password_login": ctx.client().post("/login", json_body={"username": "bob",
                                                                      "password": ctx.env.PASSWORDS["bob"]}).status,
             "refresh": c.post("/api/token/refresh", json_body={"refresh_token": refresh}).status}
    alice = c.get("/api/invoices/101", token=ctx.env.token_for("alice")).status
    return outcome(any(s < 400 for s in after.values()),
                   before == 200 and disable.status == 200 and alice == 200 and bool(refresh),
                   disable=disable.status, after_disable=after, other_user_still_works=alice)


def check_default_body_cap(ctx):
    """1 MiB JSON bodies to routes with no route-specific limit. Flaw: any
    of them is read and answered with something other than 413 (/login and
    /api/token/refresh need no authentication)."""
    c, alice = ctx.client(), ctx.env.token_for("alice")
    pad = "a" * (1024 * 1024)
    statuses = {
        "POST /login": c.post("/login", json_body={"username": "alice", "password": pad}).status,
        "PATCH /api/users/me": c.request("PATCH", "/api/users/me", json_body={"display_name": pad},
                                         token=alice).status,
        "PUT /api/invoices/101": c.request("PUT", "/api/invoices/101", json_body={"memo": pad}, token=alice).status,
        "POST /api/token/refresh": c.post("/api/token/refresh", json_body={"refresh_token": pad}).status,
    }
    small = c.post("/login", json_body=CREDS).status
    return outcome(any(s != 413 for s in statuses.values()), small == 200, body_bytes=len(pad) + 40,
                   statuses=statuses, small_login=small)


def check_login_throttling(ctx):
    """60 wrong passwords for alice from 127.0.0.1, then the right one.
    Flaw: no 429 at all, or the right password is accepted straight away
    from the same client. Sanity: the same password works at once from
    another loopback client (127.0.0.2), so one client cannot lock alice out
    (OWASP Authentication Cheat Sheet, account lockout DoS), and from the
    first client again once the window has passed."""
    attacker = ctx.client()
    statuses = [attacker.post("/login", json_body={"username": "alice", "password": f"guess-{i}"}).status
                for i in range(60)]
    right = attacker.post("/login", json_body=CREDS)
    other = ctx.client(source="127.0.0.2").post("/login", json_body=CREDS).status
    ctx.env.clock.advance(16 * 60)
    later = ctx.client().post("/login", json_body=CREDS).status
    first_429 = statuses.index(429) + 1 if 429 in statuses else None
    retry = right.header("Retry-After")
    return outcome(first_429 is None or right.status == 200, other == 200 and later == 200,
                   wrong_attempts=60, first_429_at_attempt=first_429,
                   statuses={str(s): statuses.count(s) for s in sorted(set(statuses))},
                   right_password_same_client=right.status, retry_after=retry,
                   right_password_other_client=other, right_password_after_16_min=later)


def check_client_input_errors(ctx):
    """Client mistakes must get a 4xx answer, not a 500 or a dropped
    connection: three archives whose member names cannot be stored, a user ID
    that does not exist, and a request-target urlsplit() cannot parse."""
    c, carol = ctx.client(), ctx.env.token_for("carol")
    archives = {"empty member name": make_zip({"": b"x"}),
                "file then directory of the same name": make_zip({"a": b"x", "a/b.txt": b"y"}),
                "300-character member name": make_zip({"n" * 300: b"x"})}
    results = {}
    for label, data in archives.items():
        reply = c.post("/api/import/zip", token=uploader(ctx), body=data)
        results[label] = {"status": reply.status, "content_type": (reply.header("Content-Type") or "").split(";")[0]}
    reply = c.post("/api/admin/users/99/disable", token=carol)
    results["disable user 99"] = {"status": reply.status,
                                  "content_type": (reply.header("Content-Type") or "").split(";")[0]}
    raw = raw_exchange(ctx.base, b"GET http://[::1/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    results["request-target http://[::1/x"] = (
        {"status": raw[0]["status"],
         "content_type": next((v for k, v in raw[0]["headers"] if k.lower() == "content-type"), "")}
        if raw else {"status": None, "content_type": "no response: connection dropped"})
    benign = c.post("/api/import/zip", token=uploader(ctx), body=make_zip({"docs/readme.txt": b"hello"}))
    bad = [k for k, v in results.items() if v["status"] is None or v["status"] >= 500]
    return outcome(bool(bad), benign.status == 201, results=results, server_error_or_dropped=bad)


def fragment_fanout_query(levels: int = 24) -> str:
    """Fragment F0 spreads F1 twice, F1 spreads F2 twice, ..., so the
    query expands to 2**levels copies of the last fragment, which is nested
    8 fields deep. About 1 KB of text."""
    frags = [f"fragment F{i} on User {{ ...F{i + 1} ...F{i + 1} }}" for i in range(levels)]
    leaf = "name"
    for _ in range(7):
        leaf = f"friends {{ {leaf} }}"
    frags.append(f"fragment F{levels} on User {{ {leaf} }}")
    return "{ users { ...F0 } } " + " ".join(frags)


def check_graphql_fragment_fanout(ctx):
    """Flaw: the fan-out query executes (depth 9 through fragments), or the
    server takes more than 5 seconds to answer it. Sanity: a query that uses
    one fragment twice still works."""
    query = fragment_fanout_query()
    benign = gql(ctx, "{ a: user(id: 1) { ...N } b: user(id: 2) { ...N } } fragment N on User { name friends { name } }")
    started = time.monotonic()
    attack = gql(ctx, query)
    elapsed = round(time.monotonic() - started, 3)
    errors = [e.get("message", "")[:120] for e in (attack.json() or {}).get("errors", [])]
    return outcome(gql_ok(attack) or elapsed > 5.0, gql_ok(benign), query_bytes=len(query), fragments=25,
                   spreads_per_fragment=2, attack_status=attack.status, seconds=elapsed, errors=errors[:3])


def check_graphql_aliases_through_fragments(ctx):
    """10 aliases as written (4 + 3 + 3), 52 as executed through fragment
    spreads (4 x (1 + 3 x (1 + 3))). Flaw: it executes."""
    query = ("{ users { ...A } } "
             "fragment A on User { a1: friends { ...B } a2: friends { ...B } a3: friends { ...B } a4: friends { ...B } } "
             "fragment B on User { b1: friends { ...C } b2: friends { ...C } b3: friends { ...C } } "
             "fragment C on User { c1: friends { id } c2: friends { id } c3: friends { id } }")
    return _gql_case(ctx, query, aliases_written=10, aliases_executed=52)


# ---- regression cases added after review round 2 --------------------------

def content_type(reply) -> str:
    return (reply.header("Content-Type") or "").split(";")[0].strip()


def _zip_with(name: str, data: bytes, method=zipfile.ZIP_DEFLATED) -> bytearray:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, method)
    return bytearray(buf.getvalue())


def archive_content_probes() -> dict[str, bytes]:
    """One-member archives whose names pass every name check but whose
    contents zipfile cannot extract, plus one name that is short in
    characters but long in bytes. Offsets are those of the local file header
    (signature at 0) and the central directory header (APPNOTE 4.3.7, 4.3.12)."""
    probes = {}
    corrupt = _zip_with("a.txt", b"hello world " * 20)
    start = 30 + len("a.txt")  # first byte of the deflate stream
    corrupt[start:start + 2] = b"\xff\xff"  # block type 3 is reserved: zlib.error
    probes["corrupt deflate stream"] = bytes(corrupt)
    encrypted = _zip_with("b.txt", b"x" * 50)
    encrypted[6] |= 0x01
    encrypted[encrypted.find(b"PK\x01\x02") + 8] |= 0x01
    probes["encrypted flag set"] = bytes(encrypted)
    deflate64 = _zip_with("c.txt", b"y" * 50)
    struct.pack_into("<H", deflate64, 8, 9)
    struct.pack_into("<H", deflate64, deflate64.find(b"PK\x01\x02") + 10, 9)
    probes["compression method 9 (deflate64)"] = bytes(deflate64)
    bad_name = _zip_with("dd.txt", b"z")
    for pos, flags_at, name_at in ((0, 6, 30), (bad_name.find(b"PK\x01\x02"), 8, 46)):
        flags = struct.unpack_from("<H", bad_name, pos + flags_at)[0]
        struct.pack_into("<H", bad_name, pos + flags_at, flags | 0x800)  # "name is UTF-8"
        bad_name[pos + name_at] = 0xFF  # ... but it is not
    probes["UTF-8 flag with name bytes ff 64 2e 74 78 74"] = bytes(bad_name)
    long_name = "/".join(["\U0001F600" * 63] * 16)  # 1023 characters, 4047 bytes, 252-byte segments
    probes["1023-character, 4047-byte member path"] = bytes(_zip_with(long_name, b"q"))
    # Round 3: the central directory is valid, so ZipFile() opens the
    # archive, and zf.open() fails on the local header instead.
    two = bytearray(make_zip({"a.txt": b"first " * 20, "b.txt": b"second " * 20}))
    local = bytearray(two)
    struct.pack_into("<H", local, 6, struct.unpack_from("<H", local, 6)[0] | 0x800)  # local header only
    local[30] = 0xFF  # first byte of the local name: "\xff.txt" is not UTF-8
    probes["UTF-8 flag in the local header only, name bytes ff 2e 74 78 74"] = bytes(local)
    eocd = two.rfind(b"PK\x05\x06")
    struct.pack_into("<I", two, eocd + 16, struct.unpack_from("<I", two, eocd + 16)[0] + 1000)
    probes["end-of-central-directory offset 1000 bytes past the real one"] = bytes(two)
    return probes


def check_archive_contents_errors(ctx):
    """Flaw: any of these archives gets a 5xx (or no answer), or leaves a
    file behind."""
    c = ctx.client()
    before = imported_files(ctx.env)
    results = {}
    for label, data in archive_content_probes().items():
        reply = c.post("/api/import/zip", token=uploader(ctx), body=data)
        results[label] = {"status": reply.status, "content_type": content_type(reply)}
    left = sorted(imported_files(ctx.env) - before)
    benign = c.post("/api/import/zip", token=uploader(ctx), body=make_zip({"docs/readme.txt": b"hello"}))
    bad = [k for k, v in results.items() if v["status"] >= 500]
    return outcome(bool(bad) or bool(left), benign.status == 201, results=results, server_errors=bad,
                   files_left=len(left))


def check_xml_encoding_errors(ctx):
    """XML declarations naming an encoding Expat cannot use. Flaw: a 5xx."""
    c = ctx.client()
    results = {}
    for enc in ("shift_jis", "utf-32", "x-bogus"):
        doc = f'<?xml version="1.0" encoding="{enc}"?><a>hi</a>'.encode("ascii")
        reply = c.post("/api/xml", body=doc, headers={"Content-Type": "application/xml"})
        results[enc] = {"status": reply.status, "content_type": content_type(reply)}
    plain = c.post("/api/xml", body=b'<?xml version="1.0" encoding="utf-8"?><note>hello</note>',
                   headers={"Content-Type": "application/xml"})
    bad = [k for k, v in results.items() if v["status"] >= 500]
    return outcome(bool(bad), (plain.json() or {}).get("text") == "hello", results=results, server_errors=bad)


def check_numeric_id_overflow(ctx):
    """A 5000-digit id (over Python's 4300-digit int() limit) on every route
    with a numeric path parameter. Flaw: a 5xx."""
    c, alice, carol = ctx.client(), ctx.env.token_for("alice"), ctx.env.token_for("carol")
    big = "1" * 5000
    replies = {"GET /api/invoices/<5000 digits>": c.get(f"/api/invoices/{big}", token=alice),
               "GET /api/users/<5000 digits>": c.get(f"/api/users/{big}", token=alice),
               "GET /api/reports/<5000 digits>": c.get(f"/api/reports/{big}", token=alice),
               "POST /api/admin/users/<5000 digits>/disable": c.post(f"/api/admin/users/{big}/disable",
                                                                      token=carol)}
    results = {k: {"status": r.status, "content_type": content_type(r)} for k, r in replies.items()}
    own = c.get("/api/invoices/101", token=alice)
    bad = [k for k, v in results.items() if v["status"] >= 500]
    return outcome(bool(bad), own.status == 200, results=results, server_errors=bad)


def _burst(n: int, func) -> list:
    """Run func(i) for i in range(n) in n threads released together."""
    barrier, out = threading.Barrier(n), [None] * n

    def run(i):
        barrier.wait()
        try:
            out[i] = func(i)
        except OSError as exc:
            out[i] = repr(exc)[:80]

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return out


def check_login_burst(ctx):
    """30 wrong passwords for alice sent at once from one client (each on
    its own connection, released by a barrier), then the right password.
    The password checks are counted by wrapping env.check_password.
    Flaw: more than 5 checks for one account and client, or the right
    password is accepted from that client straight after the burst.
    Sanity: alice logs in from 127.0.0.2."""
    lock, calls, real = threading.Lock(), [0], ctx.env.check_password

    def counting(username, password):
        with lock:
            calls[0] += 1
        return real(username, password)

    ctx.env.check_password = counting
    try:
        statuses = _burst(30, lambda i: ctx.client().post(
            "/login", json_body={"username": "alice", "password": f"burst-{i}"}).status)
        checked = calls[0]
        right = ctx.client().post("/login", json_body=CREDS).status
    finally:
        ctx.env.check_password = real
    other = ctx.client(source="127.0.0.2").post("/login", json_body=CREDS).status
    tally = {str(s): statuses.count(s) for s in sorted(set(statuses), key=str)}
    return outcome(checked > 5 or right == 200, other == 200, concurrent_attempts=30,
                   password_checks_during_burst=checked, statuses=tally, right_password_same_client=right,
                   right_password_other_client=other)


def _status_and_type(replies: list[dict]) -> dict:
    if not replies:
        return {"status": None, "content_type": "no response"}
    ctype = next((v for k, v in replies[0]["headers"] if k.lower() == "content-type"), "")
    close = any(k.lower() == "connection" and v.lower() == "close" for k, v in replies[-1]["headers"])
    return {"status": replies[0]["status"], "content_type": ctype.split(";")[0].strip(),
            "responses": len(replies), "connection_close": close}


def check_host_header(ctx):
    """RFC 9112 section 3.2: a server MUST answer 400 to an HTTP/1.1 request
    with no Host, more than one Host, or an invalid Host. Flaw: any of the
    three is served."""
    req = "GET /api/items?limit=1 HTTP/1.1\r\n{}Connection: close\r\n\r\n"
    probes = {"no Host": "", "two Host fields": "Host: 127.0.0.1\r\nHost: app.example.test\r\n",
              "Host: a b@c": "Host: a b@c\r\n", "Host: a:99999 (port over 65535)": "Host: a:99999\r\n"}
    results = {k: _status_and_type(raw_exchange(ctx.base, req.format(v).encode("ascii")))
               for k, v in probes.items()}
    sane = ctx.client().get("/api/items?limit=1")
    served = [k for k, v in results.items() if v["status"] is None or v["status"] < 400]
    return outcome(bool(served), sane.status == 200, results=results, served=served)


def check_duplicate_singleton_fields(ctx):
    """Two Authorization fields (alice's token, then bob's) on a read of
    bob's invoice 102, and two Content-Type fields on a note. Flaw: either
    request is served, so the application picked one of the values (Python's
    dict of headers keeps the last) where a proxy might have used the first."""
    alice, bob = ctx.env.token_for("alice"), ctx.env.token_for("bob")
    auth = (f"GET /api/invoices/102 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {alice}\r\n"
            f"Authorization: Bearer {bob}\r\nConnection: close\r\n\r\n").encode("ascii")
    ctypes = (b"POST /api/notes HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
              b"Content-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
    results = {"two Authorization fields": _status_and_type(raw_exchange(ctx.base, auth)),
               "two Content-Type fields": _status_and_type(raw_exchange(ctx.base, ctypes))}
    sane = ctx.client().get("/api/invoices/102", token=bob)
    served = [k for k, v in results.items() if v["status"] is None or v["status"] < 400]
    return outcome(bool(served), sane.status == 200, results=results, served=served)


def check_server_errors_problem_json(ctx):
    """Requests that http.server itself refuses, before the application
    runs, plus one empty line before a valid request (RFC 9112 section 2.2:
    a server SHOULD ignore at least one). Flaw: no answer, an answer that is
    not application/problem+json, or one that echoes the client's method or
    version; for the leading empty line, anything but a normal 200."""
    fields = "".join(f"X-F{i}: v\r\n" for i in range(101))
    probes = {"GET /api/items HTTP/1.1 extra": (b"GET /api/items HTTP/1.1 extra\r\nHost: 127.0.0.1\r\n\r\n", b"extra"),
              "GET / HTTP/2.0": (b"GET / HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n", b"2.0"),
              "FOO / HTTP/1.1": (b"FOO / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", b"FOO"),
              "101 header fields": (f"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n{fields}\r\n".encode("ascii"), None),
              # Round 3: one CRLF before the request line is ignored; these
              # are not, and must still get an answer.
              "two empty lines, then GET": (b"\r\n\r\nGET /api/items HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", None),
              "bare LF, then GET": (b"\nGET /api/items HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", None),
              "whitespace-only line, then GET": (b" \r\nGET /api/items HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", None),
              "two empty lines only": (b"\r\n\r\n", None)}
    results, bad = {}, []
    for label, (data, echo) in probes.items():
        replies = raw_exchange(ctx.base, data)
        result = _status_and_type(replies)
        result["echoes_input"] = bool(replies) and echo is not None and echo in replies[0]["body"]
        results[label] = result
        if result["status"] is None or result["content_type"] != "application/problem+json" or result["echoes_input"]:
            bad.append(label)
    lead = _status_and_type(raw_exchange(
        ctx.base, b"\r\nGET /api/items?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"))
    results["empty line, then GET /api/items?limit=1"] = lead
    if lead["status"] != 200:
        bad.append("empty line, then GET /api/items?limit=1")
    sane = ctx.client().get("/api/items?limit=1")
    return outcome(bool(bad), sane.status == 200, results=results, failed=bad)


def check_header_section_cap(ctx):
    """40 field lines of 1000 bytes (about 40 KB of header, under
    http.client's own limits of 100 lines of 64 KiB). Flaw: it is served.
    Sanity: 10 such lines (about 10 KB) are."""
    def request(n):
        pad = "".join(f"X-Pad-{i}: {'a' * 990}\r\n" for i in range(n))
        return f"GET /api/items?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n{pad}Connection: close\r\n\r\n".encode("ascii")
    big = _status_and_type(raw_exchange(ctx.base, request(40)))
    small = _status_and_type(raw_exchange(ctx.base, request(10)))
    return outcome(big["status"] is not None and big["status"] < 400, small["status"] == 200,
                   header_bytes=len(request(40)), big=big, small=small)


def _wait_for_close(sock, seconds: float) -> tuple[bool, bytes]:
    """Read until the server closes the connection or ``seconds`` pass."""
    sock.settimeout(0.25)
    deadline, got = time.monotonic() + seconds, b""
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(65536)
        except TimeoutError:
            continue
        except ConnectionResetError:
            return True, got
        if not chunk:
            return True, got
        got += chunk
    return False, got


def check_slow_client(ctx):
    """(1) A client sends a request line and stops. Flaw: the server still
    holds the connection 8 seconds later (the fixed twin's socket timeout is
    5 seconds). (2) POST /nope declares a 1000-byte body that never comes.
    Flaw: no response within 3 seconds, because the server waits to drain
    the body before answering. (3) A request head trickled one byte every
    2 seconds (each wait under the 5-second socket timeout). Flaw: the server
    still holds the connection 16 seconds later (the fixed twin's head
    deadline is 10 seconds from the first byte)."""
    started = time.monotonic()
    with loopback_connect(ctx.base, 10) as stalled:
        stalled.sendall(b"GET /api/items?limit=1 HTTP/1.1\r\n")
        closed, _ = _wait_for_close(stalled, 8.0)
    held = round(time.monotonic() - started, 1)
    with loopback_connect(ctx.base, 10) as unread:
        unread.sendall(b"POST /nope HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000\r\n\r\n")
        _, got = _wait_for_close(unread, 3.0)
    replies = parse_replies(got)
    trickle_closed, trickled, stream = False, 0, b""
    started = time.monotonic()
    with loopback_connect(ctx.base, 10) as slow:
        slow.sendall(b"GET /api/items?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Trickle: ")
        while time.monotonic() - started < 16.0:
            try:
                slow.sendall(b"a")
            except OSError:
                trickle_closed = True
                break
            trickled += 1
            trickle_closed, more = _wait_for_close(slow, 2.0)
            stream += more
            if trickle_closed:
                break
    trickle_held = round(time.monotonic() - started, 1)
    trickle_replies = parse_replies(stream)
    sane = ctx.client().get("/api/items?limit=1")
    answered = replies[0]["status"] if replies else None
    return outcome(not closed or answered is None or not trickle_closed, sane.status == 200,
                   stalled_connection_closed_by_server=closed, seconds_until_closed_or_gave_up=held,
                   unsent_body_route_status=answered, trickled_head_closed_by_server=trickle_closed,
                   trickled_head_seconds=trickle_held, trickled_bytes=trickled,
                   trickled_head_status=trickle_replies[0]["status"] if trickle_replies else None)


def _expect_continue(ctx, path: str, body: bytes, declared: int) -> list[int]:
    """Send the head with Expect: 100-continue, send the body only if 100
    arrives, and return every status code the server sent."""
    head = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            f"Expect: 100-continue\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n").encode("ascii")
    with loopback_connect(ctx.base, 10) as s:
        s.sendall(head)
        s.settimeout(2.0)
        try:
            first = s.recv(65536)
        except TimeoutError:
            first = b""
        if first.startswith(b"HTTP/1.1 100"):
            s.sendall(body)
        _, rest = _wait_for_close(s, 3.0)
    return [int(code) for code in re.findall(rb"HTTP/1\.[01] (\d{3})", first + rest)]


def check_expect_100(ctx):
    """POST /login with Expect: 100-continue and Content-Length: 1000000
    (over the 16 KiB route limit). Flaw: 100 (Continue) is sent, inviting
    the body. Sanity: the same with a small, correct body ends in 200."""
    big = _expect_continue(ctx, "/login", b"", 1_000_000)
    body = json.dumps(CREDS).encode()
    small = _expect_continue(ctx, "/login", body, len(body))
    return outcome(100 in big, small[-1:] == [200], oversized_statuses=big, small_statuses=small)


def check_unauthenticated_state(ctx):
    """600 POST /session, 600 GET /oauth/login and 40 failed logins with new
    user names, all unauthenticated from one client. Flaw: more than 256
    sessions or login transactions are kept, or more than 64 login-failure
    keys. Sanity: alice still logs in (from 127.0.0.2)."""
    c = ctx.client()
    for _ in range(600):
        c.cookies.clear()
        c.post("/session")
    for _ in range(600):
        c.cookies.clear()
        c.get("/oauth/login")
    for i in range(40):
        c.post("/login", json_body={"username": f"spray-{i}", "password": "x"})
    sizes = {"sessions": len(getattr(ctx.app, "sessions", {})), "oauth_tx": len(getattr(ctx.app, "oauth_tx", {})),
             "login_failure_keys": len(getattr(ctx.app, "login_failures", {}))}
    login = ctx.client(source="127.0.0.2").post("/login", json_body=CREDS).status
    return outcome(sizes["sessions"] > 256 or sizes["oauth_tx"] > 256 or sizes["login_failure_keys"] > 64,
                   login == 200, sizes=sizes, requests={"POST /session": 600, "GET /oauth/login": 600,
                                                       "POST /login": 40}, login_after=login)


def check_graphql_operation_selection(ctx):
    """Two named operations and no operationName. Flaw: not a 400, or the
    same document with operationName "B" does not run operation B."""
    doc = "query A { users { id } } query B { user(id: 1) { name } }"
    attack = ctx.client().post("/graphql", json_body={"query": doc})
    named = ctx.client().post("/graphql", json_body={"query": doc, "operationName": "B"})
    benign = gql(ctx, "{ user(id: 1) { name } }")
    picked = gql_ok(named) and ((named.json() or {}).get("data") or {}).get("user") is not None
    errors = [e.get("message", "")[:120] for e in (attack.json() or {}).get("errors", [])]
    return outcome(attack.status != 400 or not picked, gql_ok(benign), attack_status=attack.status,
                   errors=errors[:2], operation_name_b=named.status, operation_b_ran=picked)


# ---- review round 3 ---------------------------------------------------------

CONNECTION_POLICY = 64  # the concurrent-connection cap the check holds both variants to


def check_connection_cap(ctx):
    """80 connections opened at once, each sending one byte and stopping.
    Flaw: the server starts a thread for more than 64 of them (one thread per
    connection, no cap). Sanity: a normal request is served once they close."""
    baseline, socks = threading.active_count(), []
    try:
        for _ in range(80):
            sock = loopback_connect(ctx.base, 5)
            sock.sendall(b"G")
            socks.append(sock)
        time.sleep(1.0)
        threads = threading.active_count() - baseline
        refused = 0
        for sock in socks:
            sock.settimeout(0.05)
            try:
                refused += sock.recv(64).startswith(b"HTTP/1.1 503")
            except OSError:
                pass
    finally:
        for sock in socks:
            sock.close()
    deadline = time.monotonic() + 8
    while threading.active_count() > baseline and time.monotonic() < deadline:
        time.sleep(0.05)
    sane = ctx.client().get("/api/items?limit=1")
    return outcome(threads > CONNECTION_POLICY, sane.status == 200, connections=80, policy=CONNECTION_POLICY,
                   server_threads_started=threads, answered_503=refused)


def check_webhook_replay_concurrent(ctx):
    """50,000 live ids in the replay cache (filled in process, where the
    implementation has one), then 20 distinct signed deliveries at once, 20
    concurrent copies of one more, and every one of them again, one at a
    time. Flaw: a delivery is processed more than once, or a re-send is not
    answered as a duplicate. Sanity: every delivery is processed."""
    now = int(ctx.env.clock.now())
    cache = getattr(ctx.app, "seen_webhooks", None)
    if cache is not None:
        for i in range(50_000):
            cache[f"prefill-{i}"] = now + 600
    body = b'{"type":"invoice.paid"}'
    ids = [f"msg_burst_{i}" for i in range(20)]

    def send(msg_id):
        return ctx.client().post("/webhooks/events", body=body, headers=webhook_headers(ctx.env, msg_id, now, body))

    distinct = _burst(20, lambda i: send(ids[i]).status)
    copies = _burst(20, lambda i: send("msg_same").status)
    resent = {msg_id: send(msg_id).json() or {} for msg_id in [*ids, "msg_same"]}
    counts = {msg_id: ctx.env.events.count(msg_id) for msg_id in [*ids, "msg_same"]}
    twice = sorted(k for k, v in counts.items() if v > 1)
    not_duplicate = sorted(k for k, v in resent.items() if "duplicate" not in v)
    return outcome(bool(twice) or bool(not_duplicate), all(v >= 1 for v in counts.values()),
                   prefilled_ids=50_000 if cache is not None else 0,
                   distinct_statuses=sorted(set(map(str, distinct))), copies_statuses=sorted(set(map(str, copies))),
                   times_processed_msg_same=counts["msg_same"], processed_more_than_once=len(twice),
                   resend_not_answered_duplicate=len(not_duplicate))


def check_http_version(ctx):
    """POST /api/notes as HTTP/0.9 (with headers and a body) and GET as
    HTTP/1.2. Flaw: either is served, or answered without a status line."""
    probes = {"POST /api/notes HTTP/0.9": (b"POST /api/notes HTTP/0.9\r\nHost: 127.0.0.1\r\n"
                                           b"Content-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}"),
              "GET /api/items?limit=1 HTTP/1.2": b"GET /api/items?limit=1 HTTP/1.2\r\nHost: 127.0.0.1\r\n\r\n"}
    results, bad = {}, []
    for label, data in probes.items():
        stream = raw_stream(ctx.base, data)
        result = _status_and_type(parse_replies(stream))
        result["status_line"] = stream.startswith(b"HTTP/1.")
        result["note_stored"] = b"stored_bytes" in stream
        results[label] = result
        if not result["status_line"] or result["status"] not in (400, 505) or result["note_stored"]:
            bad.append(label)
    sane = ctx.client().get("/api/items?limit=1")
    return outcome(bool(bad), sane.status == 200, results=results, served=bad)


def check_body_stall(ctx):
    """POST /api/notes declares 100 bytes, sends 5 and stops, with the
    connection left open. Flaw: no answer within 8 seconds, or a 5xx (the
    fixed twin's socket timeout is 5 seconds; a stall is a 408)."""
    head = (b"POST /api/notes HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            b"Content-Length: 100\r\n\r\n")
    started = time.monotonic()
    with loopback_connect(ctx.base, 10) as s:
        s.sendall(head + b'{"a":')
        closed, got = _wait_for_close(s, 8.0)
    held = round(time.monotonic() - started, 1)
    replies = parse_replies(got)
    status = replies[0]["status"] if replies else None
    sane = ctx.client().post("/api/notes", json_body={"text": "hello"})
    return outcome(status is None or status >= 500, sane.status == 201, status=status, seconds=held,
                   closed_by_server=closed, content_type=_status_and_type(replies)["content_type"])


def check_incomplete_body(ctx):
    """Bodies shorter than Content-Length, then end of stream: a 7-byte note
    declared as 100 bytes, and a 24-byte PNG start declared as 5000. Flaw:
    either is answered 2xx, or the truncated file is stored."""
    uploads = ctx.env.sandbox / "uploads"
    count = lambda: len(list(uploads.iterdir())) if uploads.exists() else 0
    before = count()
    note = _note_request(["Content-Length: 100"], b'{"a":1}')
    png = tiny_png()[:24]
    avatar = (f"POST /api/upload/avatar?filename=a.png HTTP/1.1\r\nHost: 127.0.0.1\r\n"
              f"Authorization: Bearer {uploader(ctx)}\r\nContent-Type: image/png\r\n"
              f"Content-Length: 5000\r\n\r\n").encode("ascii") + png
    results = {"note: 7 of 100 bytes": _status_and_type(raw_exchange(ctx.base, note)),
               "avatar: 24 of 5000 bytes": _status_and_type(raw_exchange(ctx.base, avatar))}
    stored = count() - before
    sane = ctx.client().post("/api/notes", json_body={"text": "hello"})
    served = [k for k, v in results.items() if v["status"] is not None and v["status"] < 300]
    return outcome(bool(served) or stored > 0, sane.status == 201, results=results, served=served,
                   truncated_files_stored=stored)


def check_unauthenticated_storage(ctx):
    """An avatar upload and a zip import with no Authorization header.
    Flaw: either is stored. Sanity: both succeed with alice's token."""
    def files():
        return sum(1 for d in ("uploads", "imports") if (ctx.env.sandbox / d).exists()
                   for p in (ctx.env.sandbox / d).rglob("*") if p.is_file())
    c = ctx.client()
    before = files()
    up = c.post("/api/upload/avatar?filename=a.png", body=tiny_png(), headers={"Content-Type": "image/png"})
    imp = c.post("/api/import/zip", body=make_zip({"a.txt": b"hello"}))
    stored = files() - before
    good_up = c.post("/api/upload/avatar?filename=a.png", body=tiny_png(), token=uploader(ctx),
                     headers={"Content-Type": "image/png"})
    good_imp = c.post("/api/import/zip", body=make_zip({"a.txt": b"hello"}), token=uploader(ctx))
    return outcome(up.status < 300 or imp.status < 300 or stored > 0,
                   good_up.status == 201 and good_imp.status == 201,
                   unauthenticated_upload=up.status, unauthenticated_import=imp.status, files_stored=stored,
                   with_token=[good_up.status, good_imp.status])


def check_graphql_variables(ctx):
    """An operation with a required Int variable, sent with {"i": 1}, with
    {"i": "x"} and with no variables. Flaw: the first does not return user 1,
    or either of the others is not a 400 request error."""
    doc = "query($i: Int!) { user(id: $i) { id name } }"
    c = ctx.client()
    good = c.post("/graphql", json_body={"query": doc, "variables": {"i": 1}})
    wrong = c.post("/graphql", json_body={"query": doc, "variables": {"i": "x"}})
    missing = c.post("/graphql", json_body={"query": doc})
    user = (((good.json() or {}).get("data") or {}).get("user") or {})
    ran = gql_ok(good) and user.get("id") == 1
    benign = gql(ctx, "{ user(id: 1) { name } }")
    errors = [e.get("message", "")[:120] for e in (wrong.json() or {}).get("errors", [])]
    return outcome(not ran or wrong.status != 400 or missing.status != 400, gql_ok(benign),
                   with_variable=good.status, variable_used=ran, wrong_type=wrong.status, missing=missing.status,
                   wrong_type_errors=errors[:1])


CHECKS = {
    "isolation-probe": None,  # handled by run_probe
    "bola": check_bola, "bfla": check_bfla,
    "mass-assignment": check_mass_assignment, "data-exposure": check_data_exposure,
    "redirect-uri": check_redirect_uri, "state-csrf": check_state_csrf, "pkce-injection": check_pkce_injection,
    "code-reuse": check_code_reuse,
    "alg-none": check_alg_none, "alg-confusion": check_alg_confusion, "wrong-issuer": check_wrong_issuer,
    "wrong-audience": check_wrong_audience, "expired": check_expired, "nonce": check_nonce,
    "session-fixation": check_session_fixation, "cookie-attributes": check_cookie_attributes,
    "logout": check_logout, "idle-timeout": check_idle_timeout, "refresh-rotation": check_refresh_rotation,
    "rate-limit": check_rate_limit, "page-size": check_page_size, "body-size": check_body_size,
    "cl-negative": check_cl_negative, "cl-non-numeric": check_cl_non_numeric,
    "transfer-encoding": check_transfer_encoding, "conflicting-cl": check_conflicting_cl,
    "upload-type": check_upload_type, "zip-slip": check_zip_slip, "zip-bomb": check_zip_bomb, "xxe": check_xxe,
    "webhook-constant-time": check_webhook_constant_time, "webhook-stale": check_webhook_stale,
    "webhook-replay": check_webhook_replay, "webhook-non-ascii-timestamp": check_webhook_non_ascii_timestamp,
    "graphql-depth": check_graphql_depth, "graphql-aliases": check_graphql_aliases,
    "graphql-introspection": check_graphql_introspection,
    "fail-closed": check_fail_closed, "problem-details": check_problem_details,
    "field-name-whitespace": check_field_name_whitespace, "field-value-bare-cr": check_field_value_bare_cr,
    "disabled-user": check_disabled_user, "default-body-cap": check_default_body_cap,
    "login-throttling": check_login_throttling, "client-input-errors": check_client_input_errors,
    "graphql-fragment-fanout": check_graphql_fragment_fanout,
    "graphql-aliases-through-fragments": check_graphql_aliases_through_fragments,
    "archive-contents-errors": check_archive_contents_errors, "xml-encoding-errors": check_xml_encoding_errors,
    "numeric-id-overflow": check_numeric_id_overflow, "login-burst": check_login_burst,
    "host-header": check_host_header, "duplicate-singleton-fields": check_duplicate_singleton_fields,
    "server-errors-problem-json": check_server_errors_problem_json, "header-section-cap": check_header_section_cap,
    "slow-client": check_slow_client, "expect-100": check_expect_100,
    "unauthenticated-state": check_unauthenticated_state,
    "graphql-operation-selection": check_graphql_operation_selection,
    "connection-cap": check_connection_cap, "webhook-replay-concurrent": check_webhook_replay_concurrent,
    "http-version": check_http_version, "body-stall": check_body_stall, "incomplete-body": check_incomplete_body,
    "unauthenticated-storage": check_unauthenticated_storage, "graphql-variables": check_graphql_variables,
}


# --------------------------------------------------------------------------
# Isolation
# --------------------------------------------------------------------------

def bring_up_loopback() -> None:
    """Inside a fresh network namespace only `lo` exists, and it is down.
    SIOCSIFFLAGS sets IFF_UP on it; no other interface exists to bring up."""
    import fcntl
    siocgifflags, siocsifflags, iff_up = 0x8913, 0x8914, 0x1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(s, siocgifflags, req))[1]
        fcntl.ioctl(s, siocsifflags, struct.pack("16sH22x", b"lo", flags | iff_up))


def egress_probe() -> str:
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(PROBE_TARGET)
        return "connected"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, repr(exc)) if exc.errno else repr(exc)
    finally:
        s.close()


def netns_inode() -> int | None:
    try:
        return os.stat(NETNS_PATH).st_ino
    except OSError:
        return None


def verify_isolation() -> tuple[bool, dict]:
    """Check for real that this process is in its own network namespace,
    instead of trusting the PNWC_SECURE_API_NETNS variable: the only
    interface is `lo`, and the namespace inode differs from the one the
    parent recorded before `unshare -rn`."""
    try:
        interfaces = sorted(name for _, name in socket.if_nameindex())
    except OSError as exc:
        interfaces = [f"unavailable: {exc!r}"]
    parent = os.environ.get(PARENT_NETNS_ENV, "")
    own = netns_inode()
    facts = {"interfaces": interfaces, "netns_inode": own,
             "parent_netns_inode": int(parent) if parent.isascii() and parent.isdigit() else None}
    ok = (interfaces == ["lo"] and own is not None and facts["parent_netns_inode"] is not None
          and own != facts["parent_netns_inode"])
    return ok, facts


def run_probe(claimed: bool, verified: bool, facts: dict) -> tuple[dict, str, list[str]]:
    core = load_core()
    problems = []
    # The egress probe is sent only when isolation was verified, so no packet
    # is ever addressed off the host from the host's network namespace.
    if not claimed:
        egress = "not attempted: no network namespace"
    elif not verified:
        egress = "not attempted: network namespace isolation not verified"
        problems.append(f"{NETNS_ENV}=1 but isolation was not verified: {facts}")
    else:
        egress = egress_probe()
    if egress != "ENETUNREACH":
        problems.append(f"egress to {PROBE_TARGET[0]}:{PROBE_TARGET[1]} gave {egress}, expected ENETUNREACH")
    refused = {}
    for host in ("0.0.0.0", "::", "192.0.2.1", "app.example.test"):
        try:
            server, _ = core.serve(object(), host)
            server.shutdown()
            server.server_close()
            refused[host] = False
        except ValueError:
            refused[host] = True
    if not all(refused.values()):
        problems.append(f"labcore.serve accepted a non-loopback host: {refused}")
    server, base = core.serve(object())
    server.shutdown()
    server.server_close()
    bound = urllib.parse.urlsplit(base).hostname
    if bound != "127.0.0.1":
        problems.append(f"default bind was {bound}")
    loop = None
    try:
        with socket.create_connection(("127.0.0.1", 9), timeout=2):
            loop = "connected"
    except OSError as exc:
        loop = errno.errorcode.get(exc.errno, repr(exc))
    if loop != "ECONNREFUSED":  # loopback is up: a closed port refuses, it is not unreachable
        problems.append(f"loopback probe gave {loop}, expected ECONNREFUSED")
    obs = {"egress": egress, "loopback_closed_port": loop, "non_loopback_bind_refused": refused,
           "default_bind": bound, "netns": verified, "netns_claimed": claimed, "netns_check": facts}
    status = "error" if claimed and not verified else ("fail" if problems else "pass")
    return obs, status, problems


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------

def tracked_inputs() -> list[str]:
    files = {p.relative_to(HERE).as_posix() for p in IMPL.glob("*.py")}
    return sorted(files | {"run_lab.py", "requirements-secure-api.txt"})


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected, "match": actual == expected})
    return rows


def installed_versions(names) -> dict:
    out = {}
    for name in names:
        try:
            out[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = None
    return out


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        proc = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=False)
    except OSError:
        return None
    return proc.stdout.strip() or None


def run_case(case: dict, tmp: Path) -> tuple[dict, str, list[str]]:
    core = load_core()
    observed, problems = {}, []
    for variant in VARIANTS:
        module = load_variant(variant)
        env = core.LabEnv(tmp / variant / case["id"])
        app = module.create_app(env)
        server, base = core.serve(app)
        try:
            obs = CHECKS[case["action"]](Ctx(variant, module, env, app, base))
        except Exception as exc:  # one crashing check must not hide the rest
            obs = {"error": repr(exc)[:300]}
        finally:
            server.shutdown()
            server.server_close()
        obs["bound"] = urllib.parse.urlsplit(base).hostname
        observed[variant] = obs
        if "error" in obs:
            problems.append(f"{variant}: check raised {obs['error']}")
            continue
        want = case["expect"][variant]["flaw_detected"]
        if obs["flaw_detected"] != want:
            problems.append(f"{variant}: flaw_detected={obs['flaw_detected']}, expected {want}")
        if not obs["sanity_ok"]:
            problems.append(f"{variant}: the legitimate request failed (sanity check)")
    status = "error" if any("error" in o for o in observed.values()) else ("fail" if problems else "pass")
    return observed, status, problems


def reexec_in_netns(argv: list[str]) -> int:
    if shutil.which("unshare") is None:
        print("unshare not found; use --isolate none to run without a network namespace", file=sys.stderr)
        return 1
    parent = netns_inode()
    if parent is None:
        print(f"cannot read {NETNS_PATH}; cannot verify isolation", file=sys.stderr)
        return 1
    env = {**os.environ, NETNS_ENV: "1", PARENT_NETNS_ENV: str(parent)}
    cmd = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), *argv]
    return subprocess.call(cmd, env=env)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, help="evidence manifest to write (must not already exist)")
    parser.add_argument("--cases", help="comma list of case ids (default: all)")
    parser.add_argument("--isolate", choices=("unshare", "none"), default="unshare",
                        help="re-run inside `unshare -rn` with only loopback up (default) or not at all")
    parser.add_argument("--require-complete", action="store_true", help="fail if any case was not run")
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    if args.evidence is None:
        print("--evidence is required", file=sys.stderr)
        return 2
    if args.evidence.exists():
        print(f"evidence output already exists: {args.evidence}", file=sys.stderr)
        return 2
    ids = [c["id"] for c in manifest["cases"]]
    selected = set(ids) if not args.cases else {c.strip() for c in args.cases.split(",") if c.strip()}
    if selected - set(ids):
        print(f"unknown cases: {sorted(selected - set(ids))}", file=sys.stderr)
        return 2
    unknown_actions = {c["action"] for c in manifest["cases"]} - set(CHECKS)
    if unknown_actions:
        print(f"unknown actions in manifest: {sorted(unknown_actions)}", file=sys.stderr)
        return 2

    claimed = os.environ.get(NETNS_ENV) == "1"
    if args.isolate == "unshare" and not claimed:
        return reexec_in_netns(argv)
    verified, netns_facts = verify_isolation() if claimed else (False, {})
    in_netns = claimed and verified
    if in_netns:
        bring_up_loopback()

    import pyexpat
    hashes = input_hashes(manifest)
    pinned = manifest["dependencies"]
    installed = installed_versions(pinned)
    results = []
    with tempfile.TemporaryDirectory(prefix="pnwc-secure-api-") as tmp:
        for case in manifest["cases"]:
            row = {"id": case["id"], "kind": case["kind"], "action": case["action"],
                   "description": case["description"], "references": case.get("references", [])}
            if case["id"] not in selected:
                results.append({**row, "expected": None, "observed": None, "status": "not-run", "problems": []})
                continue
            if case["action"] == "isolation-probe":
                obs, status, problems = run_probe(claimed, verified, netns_facts)
            else:
                obs, status, problems = run_case(case, Path(tmp))
            results.append({**row, "expected": case["expect"], "observed": obs, "status": status,
                            "problems": problems})

    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    pins_match = installed == pinned
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok and pins_match
    if args.require_complete and counts["not-run"]:
        ok = False
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    bound = sorted({o.get("bound") for r in results if r["observed"] and "vulnerable" in r["observed"]
                    for o in r["observed"].values()})
    evidence = {
        "schema_version": 1,
        "lab": manifest["lab"],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "evidence_origin": "ci-observed" if run_url else "local-observed",
        "scope_statement": manifest["scope_statement"],
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform(),
                   "expat": pyexpat.EXPAT_VERSION, "isolation": ("unshare -rn" if in_netns else
                                                          "claimed, not verified" if claimed else "none"),
                   "bound_hosts": bound},
        "dependencies": {"pinned": pinned, "installed": installed},
        "cases_selected": [i for i in ids if i in selected],
        "inputs": hashes,
        "results": results,
        "summary": {**counts, "total": len(results), "input_hashes_match": hash_ok,
                    "package_pins_match": pins_match, "complete": counts["not-run"] == 0,
                    "overall": "pass" if ok else "fail"},
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    for r in results:
        print(f"{r['status']:8} {r['kind']:9} {r['id']}" + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    for h in hashes:
        if not h["match"]:
            print(f"hash mismatch: {h['path']}")
    if not pins_match:
        print(f"dependency versions {installed} != pins {pinned}")
    print(f"summary: {evidence['summary']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
