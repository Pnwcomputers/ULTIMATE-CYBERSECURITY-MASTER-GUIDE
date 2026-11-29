"""Shared plumbing for the secure-api teaching lab. LOCAL TEACHING CODE ONLY.

This module is loaded by ``run_lab.py`` from its file path. The folder has no
``__init__.py`` and is not a Python package, so neither implementation can be
installed or imported as a production dependency.

It holds what both implementations share, so that the only difference between
``vulnerable_api.py`` and ``fixed_api.py`` is the security control under test:

* a tiny HTTP layer on ``http.server`` that refuses to bind anything except a
  loopback address (``serve``);
* ``LabEnv``: synthetic users, records and secrets for one run, a fake clock,
  a stub policy service that can be switched off, and a sandbox directory;
* ``MockAuthorizationServer``: an in-process OAuth 2.0 / OpenID Connect
  authorization server that never opens a socket;
* the GraphQL schema used by the GraphQL cases.

Standard library only at import time. PyJWT, cryptography and graphql-core are
imported inside the functions that need them.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOOPBACK = "127.0.0.1"
ISSUER = "https://as.example.test"
CLIENT_ID = "lab-client"
REDIRECT_URI = "https://app.example.test/oauth/callback"
# How much of an unread request body the server discards after answering, so
# that an early 413 does not reset the connection. Discarded, never buffered.
DRAIN_LIMIT = 4 * 1024 * 1024


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pkce_s256(verifier: str) -> str:
    """RFC 7636 section 4.2: BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))."""
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------

class Request:
    def __init__(self, method: str, target: str, headers: dict[str, str], reader, length: int):
        parts = urllib.parse.urlsplit(target)
        self.method = method
        self.path = parts.path
        self.query = urllib.parse.parse_qs(parts.query)
        self.headers = headers  # lower-cased names
        self.content_length = length
        self._reader = reader
        self._body: bytes | None = None
        self.cookies: dict[str, str] = {}
        for item in headers.get("cookie", "").split(";"):
            if "=" in item:
                name, value = item.strip().split("=", 1)
                self.cookies[name] = value

    def arg(self, name: str, default: str | None = None) -> str | None:
        values = self.query.get(name)
        return values[0] if values else default

    @property
    def body_read(self) -> bool:
        return self._body is not None

    def body(self) -> bytes:
        if self._body is None:
            self._body = self._reader.read(self.content_length) if self.content_length else b""
        return self._body

    def json(self):
        return json.loads(self.body() or b"null")

    def bearer(self) -> str | None:
        auth = self.headers.get("authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else None


class Response:
    def __init__(self, status: int, body: bytes = b"", content_type: str = "application/json",
                 headers: list[tuple[str, str]] | None = None):
        self.status = status
        self.body = body
        self.headers = [("Content-Type", content_type), *(headers or [])]


def json_response(status: int, obj, headers: list[tuple[str, str]] | None = None) -> Response:
    return Response(status, json.dumps(obj).encode("utf-8"), "application/json", headers)


def problem(status: int, title: str, detail: str | None = None, headers=None, **extra) -> Response:
    """RFC 9457 problem details. ``type`` is left at its default, about:blank."""
    body = {"type": "about:blank", "title": title, "status": status}
    if detail:
        body["detail"] = detail
    body.update(extra)
    return Response(status, json.dumps(body).encode("utf-8"), "application/problem+json", headers)


class Router:
    """Method + regular-expression routing; named groups become arguments."""

    def __init__(self):
        self.routes: list[tuple[str, re.Pattern, object]] = []

    def add(self, method: str, pattern: str, func) -> None:
        self.routes.append((method, re.compile(pattern + r"\Z"), func))

    def match(self, req: Request):
        for method, regex, func in self.routes:
            found = regex.match(req.path)
            if found and method == req.method:
                return func, found.groupdict()
        return None, {}


def parse_json_object(req: Request) -> dict | None:
    try:
        data = req.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _handler_for(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _dispatch(self):
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                length = int(headers.get("content-length", "0") or 0)
            except ValueError:
                length = 0
            req = Request(self.command, self.path, headers, self.rfile, length)
            resp = app.handle(req)
            if not req.body_read and length:
                remaining = min(length, DRAIN_LIMIT)
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                if length > DRAIN_LIMIT:
                    self.close_connection = True
            self.send_response(resp.status)
            for name, value in resp.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            self.wfile.write(resp.body)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _dispatch

        def log_message(self, *args):  # keep CI output to the case table
            pass

    return Handler


def serve(app, host: str = LOOPBACK):
    """Start ``app`` on an ephemeral port of a loopback address only.

    Returns (server, base_url). Any non-loopback host, including 0.0.0.0 and
    ::, raises ValueError before a socket is created.
    """
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"refusing to bind {host!r}: give a literal loopback address") from None
    if not addr.is_loopback:
        raise ValueError(f"refusing to bind non-loopback address {host}")
    server = ThreadingHTTPServer((host, 0), _handler_for(app))
    server.daemon_threads = True
    bound = server.server_address[0]
    if not ipaddress.ip_address(bound).is_loopback:  # belt and braces
        server.server_close()
        raise ValueError(f"server bound to non-loopback address {bound}")
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server, f"http://{bound}:{server.server_address[1]}"


# --------------------------------------------------------------------------
# Synthetic environment
# --------------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.offset = 0.0

    def now(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


class PolicyService:
    """Stand-in for an external authorization service (for example an OPA or
    Cedar sidecar). ``down = True`` simulates an outage: every call raises."""

    def __init__(self):
        self.down = False
        self.calls = 0

    def is_allowed(self, user: dict, action: str, resource: dict) -> bool:
        self.calls += 1
        if self.down:
            raise ConnectionError("policy service unavailable (simulated outage)")
        return user["role"] == "admin" or resource.get("owner_id") == user["id"]


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


class LabEnv:
    """Synthetic data and secrets for one implementation run. Nothing is real."""

    PASSWORDS = {"alice": "alice-lab-password", "bob": "bob-lab-password",
                 "carol": "carol-lab-password", "mallory": "mallory-lab-password"}

    def __init__(self, sandbox: Path):
        self.sandbox = sandbox
        sandbox.mkdir(parents=True, exist_ok=True)
        self.clock = Clock()
        self.policy = PolicyService()
        self.log: list[str] = []  # server-side error log
        self.salt = secrets.token_bytes(16)
        self.users = {}
        for uid, (name, role) in enumerate((("alice", "user"), ("bob", "user"),
                                             ("carol", "admin"), ("mallory", "user")), start=1):
            self.users[uid] = {
                "id": uid, "username": name, "display_name": name.title(), "role": role,
                "email": f"{name}@example.test", "disabled": False,
                "password_hash": hash_password(self.PASSWORDS[name], self.salt),
                "mfa_secret": b64url(secrets.token_bytes(10)),
            }
        self.tokens = {secrets.token_urlsafe(24): uid for uid in self.users}
        self.invoices = {101: {"id": 101, "owner_id": 1, "amount": 120, "memo": "alice invoice"},
                         102: {"id": 102, "owner_id": 2, "amount": 990, "memo": "bob invoice"}}
        self.reports = {7: {"id": 7, "owner_id": 3, "title": "carol quarterly report"}}
        self.items = [{"id": i, "name": f"item-{i}"} for i in range(1, 501)]
        self.webhook_secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
        self.events: list[str] = []
        self.auth_server_policy = None  # set by the implementation under test
        self._auth_server = None

    def token_for(self, username: str) -> str:
        return next(t for t, uid in self.tokens.items() if self.users[uid]["username"] == username)

    def user_for_token(self, token: str | None) -> dict | None:
        uid = self.tokens.get(token or "")
        return self.users.get(uid) if uid else None

    def check_password(self, username: str, password: str) -> dict | None:
        user = next((u for u in self.users.values() if u["username"] == username), None)
        if user is None:
            return None
        ok = hmac.compare_digest(hash_password(password, self.salt), user["password_hash"])
        return user if ok else None

    @property
    def auth_server(self) -> "MockAuthorizationServer":
        if self._auth_server is None:
            self._auth_server = MockAuthorizationServer(self)
            if self.auth_server_policy is not None:
                self._auth_server.redirect_uri_allowed = self.auth_server_policy
        return self._auth_server


# --------------------------------------------------------------------------
# In-process OAuth 2.0 / OpenID Connect authorization server
# --------------------------------------------------------------------------

class MockAuthorizationServer:
    """An honest authorization server, apart from one pluggable policy.

    * ``redirect_uri_allowed`` is set by each implementation, so the redirect
      URI comparison is the only thing that differs (RFC 9700 section 4.1.3).
    * Authorization codes are single use and live 60 seconds.
    * PKCE (RFC 7636 section 4.6): if the authorization request carried a
      ``code_challenge``, the token request must carry a matching S256
      ``code_verifier``; a ``code_verifier`` with no stored challenge is
      refused (PKCE downgrade, RFC 9700 section 4.8.2).
    * ID tokens are RS256 JWTs signed with a 2048-bit RSA key generated for the
      run (PyJWT with cryptography).
    """

    def __init__(self, env: LabEnv):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.env = env
        self.issuer = ISSUER
        self.clients = {CLIENT_ID: {"redirect_uris": [REDIRECT_URI]}}
        self.redirect_uri_allowed = lambda registered, presented: presented in registered
        self.codes: dict[str, dict] = {}
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.private_key_pem = self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self.public_key_pem = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def authorize(self, params: dict[str, str], username: str) -> dict:
        """The user agent visits /authorize and ``username`` consents."""
        client = self.clients.get(params.get("client_id", ""))
        if client is None:
            return {"error": "invalid_client"}
        redirect_uri = params.get("redirect_uri", "")
        if not self.redirect_uri_allowed(client["redirect_uris"], redirect_uri):
            return {"error": "invalid_request", "error_description": "redirect_uri not registered"}
        if params.get("response_type") != "code":
            return {"error": "unsupported_response_type"}
        method = params.get("code_challenge_method")
        if params.get("code_challenge") and method != "S256":
            return {"error": "invalid_request", "error_description": "only S256 is supported"}
        user = next(u for u in self.env.users.values() if u["username"] == username)
        code = secrets.token_urlsafe(24)
        self.codes[code] = {"client_id": params["client_id"], "redirect_uri": redirect_uri,
                            "user_id": user["id"], "nonce": params.get("nonce"),
                            "code_challenge": params.get("code_challenge"),
                            "expires": self.env.clock.now() + 60, "used": False}
        query = {"code": code}
        if "state" in params:
            query["state"] = params["state"]
        return {"location": redirect_uri + "?" + urllib.parse.urlencode(query)}

    def token(self, params: dict[str, str]) -> tuple[int, dict]:
        record = self.codes.get(params.get("code", ""))
        if (record is None or record["used"] or record["expires"] < self.env.clock.now()
                or params.get("grant_type") != "authorization_code"
                or params.get("client_id") != record["client_id"]
                or params.get("redirect_uri") != record["redirect_uri"]):
            return 400, {"error": "invalid_grant"}
        verifier = params.get("code_verifier")
        if record["code_challenge"]:
            if not verifier or not hmac.compare_digest(pkce_s256(verifier), record["code_challenge"]):
                return 400, {"error": "invalid_grant", "error_description": "PKCE verification failed"}
        elif verifier:
            return 400, {"error": "invalid_grant", "error_description": "code_verifier without code_challenge"}
        record["used"] = True
        user = self.env.users[record["user_id"]]
        now = int(self.env.clock.now())
        claims = {"iss": self.issuer, "sub": str(user["id"]), "aud": record["client_id"],
                  "iat": now, "exp": now + 300, "preferred_username": user["username"]}
        if record["nonce"]:
            claims["nonce"] = record["nonce"]
        return 200, {"access_token": secrets.token_urlsafe(24), "token_type": "Bearer",
                     "expires_in": 300, "id_token": self.sign(claims)}

    def sign(self, claims: dict, headers: dict | None = None) -> str:
        import jwt
        return jwt.encode(claims, self.private_key_pem, algorithm="RS256", headers=headers)


# --------------------------------------------------------------------------
# GraphQL schema shared by both implementations
# --------------------------------------------------------------------------

SDL = """
type User { id: Int!  name: String!  friends: [User!]! }
type Query { user(id: Int!): User  users: [User!]! }
"""


def graphql_schema_and_root(env: LabEnv):
    from graphql import build_schema

    def to_node(uid):
        user = env.users[uid]
        friends = [other for other in env.users if other != uid]
        return {"id": uid, "name": user["display_name"],
                "friends": lambda info: [to_node(f) for f in friends]}

    root = {"user": lambda info, id: to_node(id) if id in env.users else None,
            "users": lambda info: [to_node(uid) for uid in env.users]}
    return build_schema(SDL), root
