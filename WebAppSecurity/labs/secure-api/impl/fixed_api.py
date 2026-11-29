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
import urllib.parse
import uuid
import zipfile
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
        env.auth_server_policy = self.redirect_uri_allowed
        env.auth_server_revokes_on_code_reuse = True  # oauth-code-reuse-revokes-tokens
        r = self.router = labcore.Router()
        r.add("GET", r"/api/invoices/(?P<iid>\d+)", self.get_invoice)
        r.add("PUT", r"/api/invoices/(?P<iid>\d+)", self.put_invoice)
        r.add("GET", r"/api/admin/users", self.admin_list_users)
        r.add("POST", r"/api/admin/users/(?P<uid>\d+)/disable", self.admin_disable_user)
        r.add("PATCH", r"/api/users/me", self.patch_me)
        r.add("GET", r"/api/users/(?P<uid>\d+)", self.get_user)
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
        r.add("GET", r"/api/reports/(?P<rid>\d+)", self.get_report)
        r.add("GET", r"/api/stats/average", self.stats_average)

    # error-problem-details-no-stacktrace: one last-resort handler. Details go
    # to the server-side log; the client gets a generic RFC 9457 body.
    def handle(self, req):
        func, kwargs = self.router.match(req)
        if func is None:
            return problem(404, "Not Found")
        try:
            return func(req, **kwargs)
        except Exception as exc:
            self.env.log.append(f"{req.method} {req.path}: {exc!r}")
            return problem(500, "Internal Server Error")

    def caller(self, req):
        return self.env.user_for_token(req.bearer())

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
        self.env.users[int(uid)]["disabled"] = True
        return json_response(200, {"disabled": int(uid)})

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
        if self.env.clock.now() - tx["created"] > 600:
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
        self.sessions[sid] = {"user_id": user_id, "created": now, "last_seen": now}
        return sid

    def _session(self, req):
        sid = req.cookies.get(SESSION_COOKIE, "")
        session = self.sessions.get(sid)
        if session is None:
            return None
        now = self.env.clock.now()
        if now - session["last_seen"] > IDLE_TIMEOUT or now - session["created"] > ABSOLUTE_TIMEOUT:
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
        user = self.env.check_password(str(body.get("username", "")), str(body.get("password", "")))
        if user is None:
            return unauthorized(req, "bad credentials", SESSION_CHALLENGE)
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
        if record is None or record["family"] in self.revoked_families:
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
        except zipfile.BadZipFile:
            return problem(400, "Bad Request", "not a zip archive")
        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_FILES:
                return problem(413, "Content Too Large", "too many files")
            if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
                return problem(413, "Content Too Large", "uncompressed size over the limit")
            for info in infos:
                target = (dest / info.filename).resolve()
                if info.filename.startswith(("/", "\\")) or not target.is_relative_to(dest):
                    return problem(400, "Bad Request", "archive member escapes the destination")
                if stat.S_ISLNK(info.external_attr >> 16):
                    return problem(400, "Bad Request", "symlinks are not accepted")
                if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                    return problem(413, "Content Too Large", "compression ratio over the limit")
            dest.mkdir(parents=True)
            # All or nothing: on any refusal or error while inflating, every
            # file written for this request is removed again.
            try:
                written = self._extract(zf, infos, dest)
            except zipfile.BadZipFile:
                shutil.rmtree(dest, ignore_errors=True)
                return problem(400, "Bad Request", "archive member is corrupt")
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
        except (DefusedXmlException, ParseError) as exc:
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
    # Token limit at parse time; depth and alias limits and no introspection
    # at validation time; no "Did you mean" suggestions.
    def graphql(self, req):
        from graphql import (GraphQLError, NoSchemaIntrospectionCustomRule, execute_sync,
                             parse, specified_rules, validate)
        if req.content_length > MAX_NOTE_BYTES:
            return problem(413, "Content Too Large")
        schema, root = labcore.graphql_schema_and_root(self.env)
        body = parse_json_object(req) or {}
        try:
            document = parse(str(body.get("query", "")), max_tokens=GRAPHQL_MAX_TOKENS)
        except GraphQLError as exc:
            return json_response(400, {"errors": [{"message": exc.message}]})
        max_depth_rule, max_aliases_rule = _graphql_rules()
        rules = [*specified_rules, NoSchemaIntrospectionCustomRule, max_depth_rule, max_aliases_rule]
        errors = validate(schema, document, rules, hide_suggestions=True)
        if errors:
            return json_response(400, {"errors": [{"message": e.message} for e in errors]})
        result = execute_sync(schema, document, root_value=root)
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


def _graphql_rules():
    from graphql import GraphQLError, ValidationRule
    from graphql.language import FieldNode, FragmentSpreadNode, InlineFragmentNode

    class MaxDepthRule(ValidationRule):
        """Reject operations nested deeper than GRAPHQL_MAX_DEPTH fields,
        following fragment spreads (each fragment once per path)."""

        def enter_operation_definition(self, node, *_args):
            depth = self._depth(node.selection_set, 0, frozenset())
            if depth > GRAPHQL_MAX_DEPTH:
                self.report_error(GraphQLError(
                    f"query depth {depth} exceeds the limit of {GRAPHQL_MAX_DEPTH}", node))

        def _depth(self, selection_set, level, seen):
            if selection_set is None:
                return level
            deepest = level
            for sel in selection_set.selections:
                if isinstance(sel, FieldNode):
                    deepest = max(deepest, self._depth(sel.selection_set, level + 1, seen))
                elif isinstance(sel, InlineFragmentNode):
                    deepest = max(deepest, self._depth(sel.selection_set, level, seen))
                elif isinstance(sel, FragmentSpreadNode) and sel.name.value not in seen:
                    fragment = self.context.get_fragment(sel.name.value)
                    if fragment is not None:
                        deepest = max(deepest, self._depth(fragment.selection_set, level,
                                                           seen | {sel.name.value}))
            return deepest

    class MaxAliasesRule(ValidationRule):
        """Reject documents with more than GRAPHQL_MAX_ALIASES aliased fields
        (alias batching: many copies of one field in a single request)."""

        def __init__(self, context):
            super().__init__(context)
            self.aliases = 0

        def enter_field(self, node, *_args):
            if node.alias is not None:
                self.aliases += 1

        def leave_document(self, node, *_args):
            if self.aliases > GRAPHQL_MAX_ALIASES:
                self.report_error(GraphQLError(
                    f"{self.aliases} aliases exceed the limit of {GRAPHQL_MAX_ALIASES}", node))

    return MaxDepthRule, MaxAliasesRule


def create_app(env):
    return App(env)
