"""Fixed teaching API: the same routes as vulnerable_api.py with each control
in place. LOCAL TEACHING CODE ONLY.

Each handler is small on purpose so that it can be read next to its
vulnerable twin. They show one way to implement a control, sized for a lab:
an in-memory store, one process, synthetic users and a fake clock. They are
not a hardened framework, and production code would also need TLS, real
storage, logging and monitoring, and review of its own.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import re
import secrets
import shutil
import stat
import threading
import urllib.parse
import uuid
import zipfile
import zlib
from pathlib import Path

import labcore  # registered by run_lab.py from this folder
from labcore import json_response, parse_json_object, problem

VARIANT = "fixed"

PUBLIC_PROFILE_FIELDS = ("id", "display_name")
WRITABLE_PROFILE_FIELDS = {"display_name"}
SESSION_COOKIE = "__Host-sid"
TX_COOKIE = "__Host-oauth_tx"
COOKIE_ATTRS = "Path=/; Secure; HttpOnly; SameSite=Strict"
IDLE_TIMEOUT = 15 * 60          # OWASP Session Management: 15-30 min for low-risk apps
ABSOLUTE_TIMEOUT = 8 * 60 * 60  # and 4-8 h absolute for a full-day app
RATE_LIMIT, RATE_WINDOW = 5, 60
MAX_PAGE_SIZE = 50
MAX_NOTE_BYTES = 16 * 1024
MAX_UPLOAD_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_FILES = 100
MAX_COMPRESSION_RATIO = 100
MAX_WEBHOOK_BYTES = 64 * 1024
WEBHOOK_TOLERANCE = 5 * 60      # the Stripe libraries' default tolerance is 5 minutes
GRAPHQL_MAX_DEPTH = 5
GRAPHQL_MAX_ALIASES = 10
GRAPHQL_MAX_TOKENS = 1000
GRAPHQL_MAX_FIELDS = 500        # fields after expanding every fragment spread
# default-body-cap-json-routes: every route reads at most this much unless it
# is listed in BODY_LIMITS; the 64 MiB framing cap in labcore is only the
# ceiling for a declared length, not a per-route budget.
DEFAULT_MAX_BODY = 16 * 1024
# unauthenticated-state-bounded: what an unauthenticated client can make the
# server store is capped. Expired sessions and login transactions older than
# OAUTH_TX_TTL are evicted on write, then the oldest anonymous session or
# transaction goes once a cap is reached; empty login-failure windows are
# deleted, not kept.
MAX_ANON_SESSIONS = 256
MAX_OAUTH_TX = 256
OAUTH_TX_TTL = 600
MAX_LOGIN_FAILURE_KEYS = 1024
# archive-contents-errors-not-5xx: only these member compression methods are
# extracted, and a member path is limited in bytes, not only characters.
ZIP_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
MAX_MEMBER_NAME_BYTES = 1024
MAX_TARGET_PATH_BYTES = 4000    # under Linux PATH_MAX (4096) with the sandbox prefix
# login-throttling: failed logins in a sliding window, counted per account and
# client pair, per client, and per account (OWASP Authentication Cheat Sheet,
# "Account Lockout": the counter belongs to the account, and lockout must not
# become a denial of service). The throttle is temporary (429 + Retry-After),
# never a permanent lock, and a throttled attempt is not checked or counted.
LOGIN_WINDOW = 15 * 60
LOGIN_LIMITS = {"account+client": 5, "client": 20, "account": 50}
# login-throttling-concurrent-burst: the window is read and the attempt is
# reserved under one lock, before the password check, so concurrent requests
# cannot all see the same "4 failures so far".
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
REALM = 'realm="secure-api-lab"'
# RFC 9110 section 15.5.2: every 401 carries a WWW-Authenticate challenge.
# Bearer (RFC 6750) protects the token routes. The cookie-session and webhook
# routes have no registered HTTP authentication scheme, so the lab names its
# own ("Session", "Webhook-Signature"); they are not IANA-registered schemes.
SESSION_CHALLENGE = f"Session {REALM}"
WEBHOOK_CHALLENGE = f"Webhook-Signature {REALM}"


def cookie(name: str, value: str) -> tuple[str, str]:
    return ("Set-Cookie", f"{name}={value}; {COOKIE_ATTRS}")


def unauthorized(req, detail: str | None = None, challenge: str | None = None):
    """401 with a WWW-Authenticate challenge (RFC 9110 section 15.5.2).

    For Bearer routes, error="invalid_token" is added only when the request
    carried a bearer token; a request with no authentication information gets
    no error code (RFC 6750 section 3.1)."""
    if challenge is None:
        challenge = f"Bearer {REALM}"
        if req.bearer() is not None:
            challenge += ', error="invalid_token"'
    return problem(401, "Unauthorized", detail, headers=[("WWW-Authenticate", challenge)])


class App:
    def __init__(self, env: labcore.LabEnv):
        self.env = env
        self.sessions: dict[str, dict] = {}
        self.oauth_tx: dict[str, dict] = {}
        self.refresh_tokens: dict[str, dict] = {}
        self.revoked_families: set[str] = set()
        self.rate: dict[str, list[float]] = {}
        self.seen_webhooks: dict[str, float] = {}
        self.login_failures: dict[tuple[str, ...], list[float]] = {}
        self._login_lock = threading.Lock()
        self.body_limits = {self.upload_avatar: MAX_UPLOAD_BYTES, self.import_zip: MAX_ARCHIVE_BYTES,
                            self.webhook: MAX_WEBHOOK_BYTES}
        env.auth_server_policy = self.redirect_uri_allowed
        env.auth_server_revokes_on_code_reuse = True  # oauth-code-reuse-revokes-tokens
        # numeric-path-id-overflow-not-5xx: ids are 1 to 9 ASCII digits, so
        # an oversized id is a 404 from the router, not a ValueError from
        # int() (int_max_str_digits, 4300 digits by default).
        r = self.router = labcore.Router()
        r.add("GET", r"/api/invoices/(?P<iid>[0-9]{1,9})", self.get_invoice)
        r.add("PUT", r"/api/invoices/(?P<iid>[0-9]{1,9})", self.put_invoice)
        r.add("GET", r"/api/admin/users", self.admin_list_users)
        r.add("POST", r"/api/admin/users/(?P<uid>[0-9]{1,9})/disable", self.admin_disable_user)
        r.add("PATCH", r"/api/users/me", self.patch_me)
        r.add("GET", r"/api/users/(?P<uid>[0-9]{1,9})", self.get_user)
        r.add("GET", r"/oauth/login", self.oauth_login)
        r.add("GET", r"/oauth/callback", self.oauth_callback)
        r.add("POST", r"/session", self.session_start)
        r.add("POST", r"/login", self.login)
        r.add("GET", r"/me", self.me)
        r.add("POST", r"/logout", self.logout)
        r.add("POST", r"/api/token/issue", self.token_issue)
        r.add("POST", r"/api/token/refresh", self.token_refresh)
        r.add("GET", r"/api/search", self.search)
        r.add("GET", r"/api/items", self.list_items)
        r.add("POST", r"/api/notes", self.create_note)
        r.add("POST", r"/api/upload/avatar", self.upload_avatar)
        r.add("POST", r"/api/import/zip", self.import_zip)
        r.add("POST", r"/api/xml", self.parse_xml)
        r.add("POST", r"/webhooks/events", self.webhook)
        r.add("POST", r"/graphql", self.graphql)
        r.add("GET", r"/api/reports/(?P<rid>[0-9]{1,9})", self.get_report)
        r.add("GET", r"/api/stats/average", self.stats_average)

    # error-problem-details-no-stacktrace: one last-resort handler. Details go
    # to the server-side log; the client gets a generic RFC 9457 body.
    def handle(self, req):
        func, kwargs = self.router.match(req)
        if func is None:
            return problem(404, "Not Found")
        # default-body-cap-json-routes: checked from Content-Length before the
        # handler runs, so before authentication and before any byte is read.
        limit = self.body_limits.get(func, DEFAULT_MAX_BODY)
        if req.content_length > limit:
            return problem(413, "Content Too Large", f"limit for this route is {limit} bytes")
        try:
            return func(req, **kwargs)
        except Exception as exc:
            self.env.log.append(f"{req.method} {req.path}: {exc!r}")
            return problem(500, "Internal Server Error")

    # expect-100-continue-respects-body-cap: labcore asks before it sends
    # 100 (Continue); an unknown route or a body over the route's limit gets
    # its final status instead.
    def continue_allowed(self, method, path, length):
        func, _ = self.router.lookup(method, path)
        return func is not None and length <= self.body_limits.get(func, DEFAULT_MAX_BODY)

    # disabled-user-loses-access: a disabled account is refused on every
    # authentication path (bearer token, session, password, refresh, OAuth).
    def caller(self, req):
        user = self.env.user_for_token(req.bearer())
        return user if user is not None and not user["disabled"] else None

    # ---- bola-read-other-user-record ------------------------------------
    # Ownership is checked on every object access. A record the caller may
    # not see answers 404, the same as one that does not exist.
    def _owned_invoice(self, req, iid):
        user = self.caller(req)
        if user is None:
            return None, unauthorized(req)
        invoice = self.env.invoices.get(int(iid))
        if invoice is None or (invoice["owner_id"] != user["id"] and user["role"] != "admin"):
            return None, problem(404, "Not Found")
        return invoice, None

    def get_invoice(self, req, iid):
        invoice, error = self._owned_invoice(req, iid)
        return error or json_response(200, invoice)

    def put_invoice(self, req, iid):
        invoice, error = self._owned_invoice(req, iid)
        if error:
            return error
        invoice["memo"] = str((parse_json_object(req) or {}).get("memo", ""))[:200]
        return json_response(200, invoice)

    # ---- bfla-admin-route -------------------------------------------------
    def _require_admin(self, req):
        user = self.caller(req)
        if user is None:
            return unauthorized(req)
        if user["role"] != "admin":
            return problem(403, "Forbidden")
        return None

    def admin_list_users(self, req):
        error = self._require_admin(req)
        return error or json_response(200, [{"id": u["id"], "username": u["username"], "role": u["role"]}
                                            for u in self.env.users.values()])

    def admin_disable_user(self, req, uid):
        error = self._require_admin(req)
        if error:
            return error
        user = self.env.users.get(int(uid))
        if user is None:
            return problem(404, "Not Found")  # client-input-errors-not-5xx
        user["disabled"] = True
        # disabled-user-loses-access: end its sessions and refresh-token
        # families now, not when they would expire.
        for sid in [s for s, rec in self.sessions.items() if rec["user_id"] == user["id"]]:
            del self.sessions[sid]
        self.revoked_families |= {rec["family"] for rec in self.refresh_tokens.values()
                                  if rec["user_id"] == user["id"]}
        return json_response(200, {"disabled": user["id"]})

    # ---- bopla-mass-assignment ------------------------------------------
    # An allowlist of writable properties; anything else is refused.
    def patch_me(self, req):
        user = self.caller(req)
        if user is None:
            return unauthorized(req)
        body = parse_json_object(req)
        if body is None:
            return problem(400, "Bad Request", "body must be a JSON object")
        extra = sorted(set(body) - WRITABLE_PROFILE_FIELDS)
        if extra:
            return problem(400, "Bad Request", "read-only or unknown properties", invalid_fields=extra)
        user["display_name"] = str(body.get("display_name", user["display_name"]))[:64]
        return json_response(200, {"id": user["id"], "display_name": user["display_name"]})

    # ---- bopla-excessive-data-exposure -----------------------------------
    # The response is built from an explicit list of public fields.
    def get_user(self, req, uid):
        if self.caller(req) is None:
            return unauthorized(req)
        user = self.env.users.get(int(uid))
        if user is None:
            return problem(404, "Not Found")
        return json_response(200, {k: user[k] for k in PUBLIC_PROFILE_FIELDS})

    # ---- oauth-redirect-uri-exact-match ----------------------------------
    # RFC 9700 section 4.1.3: exact string comparison with a registered URI.
    @staticmethod
    def redirect_uri_allowed(registered, presented):
        return presented in registered

    # ---- oauth-state-csrf / oauth-pkce-code-injection --------------------
    # state, PKCE S256 and nonce are created per login transaction and bound
    # to the user agent through a __Host- cookie.
    def oauth_login(self, req):
        now = self.env.clock.now()
        for old in [k for k, v in self.oauth_tx.items() if now - v["created"] > OAUTH_TX_TTL]:
            del self.oauth_tx[old]
        while len(self.oauth_tx) >= MAX_OAUTH_TX:  # unauthenticated-state-bounded
            del self.oauth_tx[next(iter(self.oauth_tx))]
        tx_id = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)  # 64 unreserved characters (RFC 7636 4.1: 43-128)
        tx = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24),
              "verifier": verifier, "created": self.env.clock.now()}
        self.oauth_tx[tx_id] = tx
        params = {"response_type": "code", "client_id": labcore.CLIENT_ID,
                  "redirect_uri": labcore.REDIRECT_URI, "scope": "openid", "state": tx["state"],
                  "nonce": tx["nonce"], "code_challenge": labcore.pkce_s256(verifier),
                  "code_challenge_method": "S256"}
        location = labcore.ISSUER + "/authorize?" + urllib.parse.urlencode(params)
        return labcore.Response(302, b"", "text/plain", [("Location", location), cookie(TX_COOKIE, tx_id)])

    def oauth_callback(self, req):
        tx = self.oauth_tx.pop(req.cookies.get(TX_COOKIE, ""), None)  # one-time use
        state = req.arg("state", "")
        if tx is None or not hmac.compare_digest(state.encode(), tx["state"].encode()):
            return problem(400, "Bad Request", "state does not match this browser's login")
        if self.env.clock.now() - tx["created"] > OAUTH_TX_TTL:
            return problem(400, "Bad Request", "login transaction expired")
        status, tokens = self.env.auth_server.token({
            "grant_type": "authorization_code", "code": req.arg("code", ""),
            "client_id": labcore.CLIENT_ID, "redirect_uri": labcore.REDIRECT_URI,
            "code_verifier": tx["verifier"]})
        if status != 200:
            return problem(400, "Bad Request", "token request refused", oauth_error=tokens.get("error"))
        try:
            claims = self.validate_id_token(tokens["id_token"], expected_nonce=tx["nonce"])
        except ValueError as exc:
            return unauthorized(req, str(exc), SESSION_CHALLENGE)
        user = self.env.users[int(claims["sub"])]
        if user["disabled"]:
            return unauthorized(req, "login refused", SESSION_CHALLENGE)
        sid = self._new_session(user["id"])
        return json_response(200, {"user": user["username"]}, [cookie(SESSION_COOKIE, sid)])

    # ---- oidc-id-token-* --------------------------------------------------
    # OIDC Core section 3.1.3.7 and RFC 8725: a fixed algorithm allowlist (RS256 only,
    # so "none" and HS256 are refused before any key is used), exact iss, aud
    # containing our client_id and no other audience, exp, and the nonce of
    # this login transaction.
    def validate_id_token(self, token, expected_nonce):
        import jwt
        try:
            claims = jwt.decode(token, self.env.auth_server.public_key_pem, algorithms=["RS256"],
                                audience=labcore.CLIENT_ID, issuer=labcore.ISSUER,
                                options={"require": ["iss", "sub", "aud", "exp", "iat"]})
        except jwt.PyJWTError as exc:
            raise ValueError(f"{type(exc).__name__}: {exc}") from None
        aud = claims["aud"]
        if isinstance(aud, list) and set(aud) != {labcore.CLIENT_ID}:
            raise ValueError("untrusted additional audience")
        nonce = claims.get("nonce")
        if expected_nonce is None or not isinstance(nonce, str) or not hmac.compare_digest(
                nonce.encode(), expected_nonce.encode()):
            raise ValueError("nonce missing or does not match")
        return claims

    # ---- session-* --------------------------------------------------------
    def _new_session(self, user_id):
        sid = secrets.token_urlsafe(32)  # 256 bits from the CSPRNG
        now = self.env.clock.now()
        # unauthenticated-state-bounded: drop expired sessions, and keep at
        # most MAX_ANON_SESSIONS anonymous ones (the oldest goes first).
        for old in [k for k, v in self.sessions.items() if self._expired(v, now)]:
            del self.sessions[old]
        if user_id is None:
            anonymous = [k for k, v in self.sessions.items() if v["user_id"] is None]
            for old in anonymous[:max(0, len(anonymous) - MAX_ANON_SESSIONS + 1)]:
                del self.sessions[old]
        self.sessions[sid] = {"user_id": user_id, "created": now, "last_seen": now}
        return sid

    @staticmethod
    def _expired(session, now):
        return now - session["last_seen"] > IDLE_TIMEOUT or now - session["created"] > ABSOLUTE_TIMEOUT

    def _session(self, req):
        sid = req.cookies.get(SESSION_COOKIE, "")
        session = self.sessions.get(sid)
        if session is None:
            return None
        now = self.env.clock.now()
        expired = self._expired(session, now)
        disabled = session["user_id"] is not None and self.env.users[session["user_id"]]["disabled"]
        if expired or disabled:
            del self.sessions[sid]
            return None
        session["last_seen"] = now
        return session

    def session_start(self, req):
        sid = self._new_session(None)
        return json_response(200, {"anonymous": True}, [cookie(SESSION_COOKIE, sid)])

    # session-rotation-on-login: a new ID on every login; the old one is gone.
    def login(self, req):
        body = parse_json_object(req) or {}
        username = str(body.get("username", ""))
        account = username.lower()[:64]
        keys = {"account+client": ("account+client", account, req.client), "client": ("client", req.client),
                "account": ("account", account)}
        now = self.env.clock.now()
        retry = 0
        with self._login_lock:  # check and reserve atomically
            if len(self.login_failures) > MAX_LOGIN_FAILURE_KEYS:
                self.login_failures = {k: w for k, w in self.login_failures.items()
                                       if w and now - w[-1] < LOGIN_WINDOW}
            for kind, key in keys.items():
                window = [t for t in self.login_failures.get(key, ()) if now - t < LOGIN_WINDOW]
                if window:
                    self.login_failures[key] = window
                else:
                    self.login_failures.pop(key, None)  # no empty windows are kept
                if len(window) >= LOGIN_LIMITS[kind]:
                    retry = max(retry, int(LOGIN_WINDOW - (now - window[0])) + 1)
            if not retry:
                # Counted as a failure now, before the password check; a
                # successful login takes the reservation back below.
                for key in keys.values():
                    self.login_failures.setdefault(key, []).append(now)
        if retry:  # refused before the password is checked, and not counted
            return problem(429, "Too Many Requests", "too many failed logins; try again later",
                           headers=[("Retry-After", str(retry)), ("Cache-Control", "no-store")])
        user = self.env.check_password(username, str(body.get("password", "")))
        if user is None or user["disabled"]:  # same answer for a disabled account
            return unauthorized(req, "bad credentials", SESSION_CHALLENGE)
        with self._login_lock:
            self.login_failures.pop(keys["account+client"], None)
            for key in (keys["client"], keys["account"]):
                window = self.login_failures.get(key)
                if window and now in window:
                    window.remove(now)
                    if not window:
                        del self.login_failures[key]
        self.sessions.pop(req.cookies.get(SESSION_COOKIE, ""), None)
        sid = self._new_session(user["id"])
        return json_response(200, {"user": user["username"]}, [cookie(SESSION_COOKIE, sid)])

    def me(self, req):
        session = self._session(req)
        if not session or session["user_id"] is None:
            return unauthorized(req, challenge=SESSION_CHALLENGE)
        return json_response(200, {"user": self.env.users[session["user_id"]]["username"]})

    # session-logout-server-side: the server forgets the session.
    def logout(self, req):
        self.sessions.pop(req.cookies.get(SESSION_COOKIE, ""), None)
        return json_response(200, {"logged_out": True},
                             [("Set-Cookie", f"{SESSION_COOKIE}=; {COOKIE_ATTRS}; Max-Age=0")])

    # ---- refresh-token-rotation-reuse ------------------------------------
    # RFC 9700 section 4.14.2: a new refresh token on every use; presenting a
    # used one revokes the whole token family.
    def _issue_refresh(self, user_id, family):
        token = secrets.token_urlsafe(32)
        self.refresh_tokens[token] = {"user_id": user_id, "family": family, "used": False}
        return token

    def token_issue(self, req):
        user = self.caller(req)
        if user is None:
            return unauthorized(req)
        return json_response(200, {"refresh_token": self._issue_refresh(user["id"], secrets.token_hex(8))})

    def token_refresh(self, req):
        token = str((parse_json_object(req) or {}).get("refresh_token", ""))
        record = self.refresh_tokens.get(token)
        if (record is None or record["family"] in self.revoked_families
                or self.env.users[record["user_id"]]["disabled"]):
            return json_response(400, {"error": "invalid_grant"})
        if record["used"]:
            self.revoked_families.add(record["family"])
            return json_response(400, {"error": "invalid_grant", "error_description": "refresh token reuse"})
        record["used"] = True
        return json_response(200, {"access_token": secrets.token_urlsafe(24),
                                   "refresh_token": self._issue_refresh(record["user_id"], record["family"])})

    # ---- rate-limit-429-retry-after --------------------------------------
    # Sliding-window log per access token (the timestamps of the requests in
    # the last RATE_WINDOW seconds); RFC 6585 429 with RFC 9110 Retry-After.
    def search(self, req):
        user = self.caller(req)
        if user is None:
            return unauthorized(req)
        now = self.env.clock.now()
        window = [t for t in self.rate.get(req.bearer(), []) if now - t < RATE_WINDOW]
        if len(window) >= RATE_LIMIT:
            retry = max(1, int(RATE_WINDOW - (now - window[0])) + 1)
            self.rate[req.bearer()] = window
            return problem(429, "Too Many Requests", f"limit is {RATE_LIMIT} per {RATE_WINDOW} s",
                           headers=[("Retry-After", str(retry)), ("Cache-Control", "no-store")])
        window.append(now)
        self.rate[req.bearer()] = window
        return json_response(200, {"results": [], "q": req.arg("q", "")[:100]})

    # ---- max-page-size ----------------------------------------------------
    def list_items(self, req):
        try:
            limit = int(req.arg("limit", "20"))
        except ValueError:
            return problem(400, "Bad Request", "limit must be an integer")
        limit = max(1, min(limit, MAX_PAGE_SIZE))
        return json_response(200, {"limit": limit, "items": self.env.items[:limit]})

    # ---- max-body-size ----------------------------------------------------
    # The declared length is checked before any byte of the body is read.
    def create_note(self, req):
        if req.content_length > MAX_NOTE_BYTES:
            return problem(413, "Content Too Large", f"limit is {MAX_NOTE_BYTES} bytes")
        body = parse_json_object(req)
        if body is None:
            return problem(400, "Bad Request", "body must be a JSON object")
        return json_response(201, {"stored_bytes": len(req.body())})

    # ---- upload-type-by-content ------------------------------------------
    # Size limit, extension allowlist, the PNG signature and IHDR chunk, and
    # a server-generated file name. (A real service would also re-encode the
    # image; see the README.)
    def upload_avatar(self, req):
        if req.content_length > MAX_UPLOAD_BYTES:
            return problem(413, "Content Too Large")
        if Path(req.arg("filename", "")).suffix.lower() != ".png":
            return problem(415, "Unsupported Media Type", "only .png is accepted")
        data = req.body()
        if not (data.startswith(PNG_SIGNATURE) and data[12:16] == b"IHDR"):
            return problem(415, "Unsupported Media Type", "content is not a PNG image")
        target = self.env.sandbox / "uploads" / f"{uuid.uuid4().hex}.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return json_response(201, {"stored_as": target.name})

    # ---- archive-zip-slip / archive-decompression-bomb -------------------
    # Every member is checked BEFORE anything is extracted (ASVS 5.2.3,
    # 5.2.5, 5.3.3): no absolute or escaping paths, no symlinks, a file count
    # and total size limit, a per-member ratio limit, and a byte cap while
    # inflating in case the sizes in the archive lie.
    def import_zip(self, req):
        if req.content_length > MAX_ARCHIVE_BYTES:
            return problem(413, "Content Too Large")
        dest = (self.env.sandbox / "imports" / secrets.token_hex(8)).resolve()
        try:
            zf = zipfile.ZipFile(io.BytesIO(req.body()))
        # archive-contents-errors-not-5xx: ZipFile() itself raises
        # UnicodeDecodeError for a member name flagged UTF-8 that is not.
        except (zipfile.BadZipFile, UnicodeDecodeError, ValueError, OSError, EOFError, NotImplementedError):
            return problem(400, "Bad Request", "not a readable zip archive")
        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_FILES:
                return problem(413, "Content Too Large", "too many files")
            if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
                return problem(413, "Content Too Large", "uncompressed size over the limit")
            reason = _member_names_problem(infos)  # client-input-errors-not-5xx
            if reason:
                return problem(400, "Bad Request", reason)
            for info in infos:
                target = (dest / info.filename).resolve()
                if info.filename.startswith(("/", "\\")) or not target.is_relative_to(dest):
                    return problem(400, "Bad Request", "archive member escapes the destination")
                if stat.S_ISLNK(info.external_attr >> 16):
                    return problem(400, "Bad Request", "symlinks are not accepted")
                if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                    return problem(413, "Content Too Large", "compression ratio over the limit")
                # archive-contents-errors-not-5xx: refused before extracting.
                if info.flag_bits & 0x1:
                    return problem(400, "Bad Request", "encrypted archive members are not accepted")
                if info.compress_type not in ZIP_METHODS:
                    return problem(400, "Bad Request", "archive member compression method is not supported")
                if len(str(target).encode("utf-8")) > MAX_TARGET_PATH_BYTES:
                    return problem(400, "Bad Request", "archive member path is too long to store")
            dest.mkdir(parents=True)
            # All or nothing: on any refusal or error while inflating, every
            # file written for this request is removed again.
            try:
                written = self._extract(zf, infos, dest)
            # archive-contents-errors-not-5xx: a member that cannot be
            # inflated (zlib.error, EOFError), needs a password (RuntimeError),
            # uses a method zipfile lacks (NotImplementedError) or cannot be
            # stored (OSError) is a client error, and nothing is kept.
            except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError):
                shutil.rmtree(dest, ignore_errors=True)
                return problem(400, "Bad Request", "archive member is corrupt, unsupported or cannot be stored")
            except BaseException:
                shutil.rmtree(dest, ignore_errors=True)
                raise
            if written is None:
                shutil.rmtree(dest, ignore_errors=True)
                return problem(413, "Content Too Large", "inflated size over the limit")
        return json_response(201, {"extracted_bytes": written, "files": len(infos)})

    @staticmethod
    def _extract(zf, infos, dest):
        """Inflate every member under ``dest``; None if the byte cap is hit."""
        written = 0
        for info in infos:
            if info.is_dir():
                continue
            target = (dest / info.filename).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                while chunk := src.read(65536):
                    written += len(chunk)
                    if written > MAX_UNCOMPRESSED_BYTES:
                        return None
                    out.write(chunk)
        return written

    # ---- xml-external-entity ---------------------------------------------
    # defusedxml with forbid_dtd=True: no DTD, so no entity of any kind.
    def parse_xml(self, req):
        from defusedxml import DefusedXmlException
        from defusedxml.ElementTree import ParseError, fromstring
        if req.content_length > MAX_NOTE_BYTES:
            return problem(413, "Content Too Large")
        try:
            root = fromstring(req.body(), forbid_dtd=True)
        # xml-encoding-errors-not-5xx: Expat raises ValueError for a
        # multi-byte encoding declaration (shift_jis, utf-32) and LookupError
        # for an unknown one.
        except (DefusedXmlException, ParseError, ValueError, LookupError) as exc:
            return problem(400, "Bad Request", f"XML refused: {type(exc).__name__}")
        return json_response(200, {"root": root.tag, "text": "".join(root.itertext())})

    # ---- webhook-* --------------------------------------------------------
    # Standard Webhooks v1: HMAC-SHA256 over "id.timestamp.body", compared
    # with hmac.compare_digest against every listed signature, a 5-minute
    # timestamp tolerance, and webhook-id remembered to refuse replays.
    def webhook(self, req):
        if req.content_length > MAX_WEBHOOK_BYTES:
            return problem(413, "Content Too Large")
        msg_id = req.headers.get("webhook-id", "")
        timestamp = req.headers.get("webhook-timestamp", "")
        now = self.env.clock.now()
        # ASCII digits only: str.isdigit() is also true for "²" and other
        # Unicode digits, and int() then raises or reads a non-ASCII number.
        if (not msg_id or not re.fullmatch(r"[0-9]{1,12}", timestamp)
                or abs(now - int(timestamp)) > WEBHOOK_TOLERANCE):
            return unauthorized(req, "missing id or timestamp outside tolerance", WEBHOOK_CHALLENGE)
        key = base64.b64decode(self.env.webhook_secret.split("_", 1)[1])
        signed = f"{msg_id}.{timestamp}.".encode() + req.body()
        expected = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
        if not any(hmac.compare_digest(c.encode(), expected.encode())
                   for c in req.headers.get("webhook-signature", "").split(" ") if c):
            return unauthorized(req, "bad signature", WEBHOOK_CHALLENGE)
        self.seen_webhooks = {k: v for k, v in self.seen_webhooks.items() if v > now}
        if msg_id in self.seen_webhooks:
            return json_response(200, {"duplicate": msg_id})  # acknowledged, not processed again
        self.seen_webhooks[msg_id] = now + 2 * WEBHOOK_TOLERANCE
        self.env.events.append(msg_id)
        return json_response(200, {"accepted": msg_id})

    # ---- graphql-* --------------------------------------------------------
    # Token limit at parse time. Then two validation passes: first the
    # depth, alias and expanded-field limits, computed in one memoized walk
    # (each fragment is measured once, however often it is spread), and only
    # if they pass, graphql-core's specified rules and no introspection. No
    # "Did you mean" suggestions.
    def graphql(self, req):
        from graphql import (GraphQLError, NoSchemaIntrospectionCustomRule, execute_sync,
                             get_operation_ast, parse, specified_rules, validate)
        if req.content_length > MAX_NOTE_BYTES:
            return problem(413, "Content Too Large")
        schema, root = labcore.graphql_schema_and_root(self.env)
        body = parse_json_object(req) or {}
        operation_name = body.get("operationName")
        if operation_name is not None and not isinstance(operation_name, str):
            return json_response(400, {"errors": [{"message": "operationName must be a string"}]})
        try:
            document = parse(str(body.get("query", "")), max_tokens=GRAPHQL_MAX_TOKENS)
        except GraphQLError as exc:
            return json_response(400, {"errors": [{"message": exc.message}]})
        errors = validate(schema, document, [_graphql_limits_rule()], hide_suggestions=True)
        if not errors:
            errors = validate(schema, document, [*specified_rules, NoSchemaIntrospectionCustomRule],
                              hide_suggestions=True)
        if errors:
            return json_response(400, {"errors": [{"message": e.message} for e in errors]})
        # graphql-operation-selection: choosing the operation is a request
        # error (400 with its message), not an "internal error" with 200.
        if get_operation_ast(document, operation_name) is None:
            message = ("operationName is required when the document has more than one operation"
                       if operation_name is None else "operationName does not name an operation in the document")
            return json_response(400, {"errors": [{"message": message}]})
        result = execute_sync(schema, document, root_value=root, operation_name=operation_name)
        out = {"data": result.data}
        if result.errors:
            out["errors"] = [{"message": "internal error"} for _ in result.errors]
        return json_response(200, out)

    # ---- fail-closed-authz-exception -------------------------------------
    # If the policy service cannot answer, the request is denied (503).
    def get_report(self, req, rid):
        user = self.caller(req)
        if user is None:
            return unauthorized(req)
        report = self.env.reports.get(int(rid))
        if report is None:
            return problem(404, "Not Found")
        try:
            allowed = self.env.policy.is_allowed(user, "read", report) is True
        except Exception as exc:
            self.env.log.append(f"policy check failed, denying: {exc!r}")
            return problem(503, "Service Unavailable", "authorization is temporarily unavailable",
                           headers=[("Retry-After", "30")])
        return json_response(200, report) if allowed else problem(404, "Not Found")

    # ---- error-problem-details-no-stacktrace -----------------------------
    # Same bug as the vulnerable twin; the global handler above contains it.
    def stats_average(self, req):
        total, count = int(req.arg("total", "0")), int(req.arg("count", "0"))
        return json_response(200, {"average": total / count})


def _member_names_problem(infos):
    """client-input-errors-not-5xx: names that cannot be stored are refused
    with 400 before anything is written, instead of failing with an OSError
    half-way through: an empty name or path segment, ".", "..", a backslash,
    NUL or other control character, a segment over 255 bytes (NAME_MAX on
    Linux), a name over 1024 bytes of UTF-8 (archive-contents-errors-not-5xx:
    a 1023-character name of 4-byte emoji is 4047 bytes), a duplicate, or a name
    used both as a file and as a directory."""
    files, dirs = set(), set()
    for info in infos:
        name = info.filename
        if (not name or len(name.encode("utf-8")) > MAX_MEMBER_NAME_BYTES or "\\" in name
                or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name)):
            return "archive member name is empty, too long or contains a control character or backslash"
        parts = (name[:-1] if info.is_dir() else name).split("/")
        if any(part in ("", ".", "..") for part in parts):
            return "archive member name has an empty, '.' or '..' segment"
        if any(len(part.encode("utf-8")) > 255 for part in parts):
            return "archive member name has a segment over 255 bytes"
        key = "/".join(parts)
        if info.is_dir():
            dirs.add(key)
        elif key in files:
            return "archive has two members with the same name"
        else:
            files.add(key)
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    if files & dirs:
        return "archive uses one name for both a file and a directory"
    return None


def graphql_cost(document):
    """Depth, aliases and fields of the operations in ``document``, counted
    as executed: a fragment spread twice counts twice. Each fragment's own
    totals are computed once and reused (memoized), so the walk is linear in
    the size of the document even when the expanded query is exponential.
    A fragment cycle counts as empty here; NoFragmentCyclesRule refuses it in
    the second validation pass."""
    from graphql.language import (FieldNode, FragmentDefinitionNode, FragmentSpreadNode,
                                  InlineFragmentNode, OperationDefinitionNode)

    fragments = {d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)}
    memo: dict[str, tuple[int, int, int]] = {}
    active: set[str] = set()

    def fragment(name):
        if name in memo:
            return memo[name]
        if name in active or name not in fragments:
            return 0, 0, 0
        active.add(name)
        memo[name] = walk(fragments[name].selection_set)
        active.discard(name)
        return memo[name]

    def walk(selection_set):
        depth = aliases = fields = 0
        for sel in selection_set.selections if selection_set else ():
            if isinstance(sel, FieldNode):
                d, a, f = walk(sel.selection_set)
                depth, aliases, fields = max(depth, d + 1), aliases + a + (sel.alias is not None), fields + f + 1
            elif isinstance(sel, (InlineFragmentNode, FragmentSpreadNode)):
                d, a, f = walk(sel.selection_set) if isinstance(sel, InlineFragmentNode) else fragment(sel.name.value)
                depth, aliases, fields = max(depth, d), aliases + a, fields + f
        return depth, aliases, fields

    totals = [walk(d.selection_set) for d in document.definitions if isinstance(d, OperationDefinitionNode)]
    return (max((t[0] for t in totals), default=0), sum(t[1] for t in totals), sum(t[2] for t in totals))


def _graphql_limits_rule():
    from graphql import GraphQLError, ValidationRule

    class QueryLimitsRule(ValidationRule):
        """graphql-depth-limit, graphql-alias-limit,
        graphql-fragment-fanout and graphql-aliases-through-fragments: the
        limits apply to the query as it would execute, through fragments."""

        def enter_document(self, node, *_args):
            depth, aliases, fields = graphql_cost(node)
            if depth > GRAPHQL_MAX_DEPTH:
                self.report_error(GraphQLError(f"query depth {depth} exceeds the limit of {GRAPHQL_MAX_DEPTH}", node))
            if aliases > GRAPHQL_MAX_ALIASES:
                shown = aliases if aliases < 10**6 else "over a million"
                self.report_error(GraphQLError(f"{shown} aliases exceed the limit of {GRAPHQL_MAX_ALIASES}", node))
            if fields > GRAPHQL_MAX_FIELDS:
                shown = fields if fields < 10**6 else "over a million"
                self.report_error(GraphQLError(
                    f"{shown} fields after expanding fragments exceed the limit of {GRAPHQL_MAX_FIELDS}", node))

    return QueryLimitsRule


def create_app(env):
    return App(env)
