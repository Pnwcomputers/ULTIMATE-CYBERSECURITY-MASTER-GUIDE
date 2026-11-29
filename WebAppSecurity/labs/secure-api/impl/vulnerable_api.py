"""INTENTIONALLY VULNERABLE teaching API. LOCAL TEACHING CODE ONLY.

!!! Do not copy any handler from this file into real code. !!!

Every route here has one planted flaw, named in its comment by the lab case
that detects it. ``fixed_api.py`` has the same routes with the flaw fixed.
The module refuses to import unless ``run_lab.py`` set PNWC_SECURE_API_LAB=1,
it is not part of any package, and it is only ever served through
``labcore.serve``, which binds loopback addresses only.
"""
from __future__ import annotations

import os

if os.environ.get("PNWC_SECURE_API_LAB") != "1":
    raise ImportError("vulnerable_api.py is intentionally vulnerable teaching code; "
                      "load it only through WebAppSecurity/labs/secure-api/run_lab.py")

import base64  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import secrets  # noqa: E402
import traceback  # noqa: E402
import urllib.parse  # noqa: E402
import xml.sax  # noqa: E402
import xml.sax.handler  # noqa: E402
import zipfile  # noqa: E402

import labcore  # noqa: E402  (registered by run_lab.py from this folder)
from labcore import Response, json_response, parse_json_object  # noqa: E402

VARIANT = "vulnerable"


class App:
    # ---- content-length-negative / content-length-non-numeric /
    # transfer-encoding-rejected / conflicting-content-length /
    # field-name-whitespace-before-colon / field-value-bare-cr ------------
    # labcore frames this app's requests with lax_body_length: Transfer-
    # Encoding is ignored, the first Content-Length wins, "-1" is accepted
    # (so the body is read to EOF past every size cap), and a value int()
    # cannot parse becomes 0, leaving the body to be parsed as a request.
    # The raw field lines are not checked, so "Content-Length : 52" ends the
    # header block and a bare CR splits one field line into two. An
    # unparseable request-target drops the connection with no answer
    # (client-input-errors-not-5xx). Lax framing also means: a lone LF may
    # end the header section (field-value-bare-cr), Host may be missing,
    # repeated or invalid (host-header-required-single), Authorization and
    # other single-value fields may repeat and the last one wins
    # (duplicate-singleton-fields), http.server's own errors are text/html
    # pages and a leading empty line drops the connection
    # (server-errors-are-problem-json), the header section is bounded only by
    # the standard library's 100 lines of 64 KiB (header-section-size-cap), there is
    # no connection timeout and an unread body is drained before the answer
    # (slow-client-and-unread-body), and 100 (Continue) is sent before the
    # route is known (expect-100-continue-respects-body-cap). A request head
    # may trickle in for ever (slow-client-and-unread-body), every
    # connection gets a thread (concurrent-connections-capped), HTTP/0.9 and
    # HTTP/1.2 are served, 0.9 with no status line (http-version-refused), a
    # stalled body holds the connection with no answer (body-stall-is-408),
    # and a body shorter than Content-Length is handled as complete
    # (incomplete-body-refused).
    STRICT_FRAMING = False

    def __init__(self, env: labcore.LabEnv):
        self.env = env
        self.sessions: dict[str, dict] = {}
        self.oauth_tx: dict[str, dict] = {}
        self.refresh_tokens: dict[str, int] = {}
        env.auth_server_policy = self.redirect_uri_allowed
        # ---- oauth-code-reuse-revokes-tokens ------------------------------
        # The authorization server refuses a reused code but leaves the
        # tokens it already issued from that code active.
        env.auth_server_revokes_on_code_reuse = False
        # numeric-path-id-overflow-not-5xx: \d+ has no length bound, so int()
        # raises ValueError past 4300 digits and the handler answers 500.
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

    # error-problem-details-no-stacktrace: unhandled errors return the
    # Python traceback to the client ("debug mode left on").
    # client-input-errors-not-5xx: so do client errors that the handlers
    # never map to a 4xx (an unknown user ID, an archive member name that
    # cannot be stored).
    # default-body-cap-json-routes: there is no per-route body limit; every
    # route reads whatever Content-Length declares.
    def handle(self, req):
        func, kwargs = self.router.match(req)
        if func is None:
            return Response(404, b"not found", "text/plain")
        try:
            return func(req, **kwargs)
        except Exception:
            return Response(500, traceback.format_exc().encode(), "text/plain")

    def caller(self, req):
        return self.env.user_for_token(req.bearer())

    # ---- bola-read-other-user-record ------------------------------------
    # Any authenticated caller may read or change any invoice by ID.
    def get_invoice(self, req, iid):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        invoice = self.env.invoices.get(int(iid))
        return json_response(200, invoice) if invoice else json_response(404, {"error": "not found"})

    def put_invoice(self, req, iid):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        invoice = self.env.invoices.get(int(iid))
        if invoice is None:
            return json_response(404, {"error": "not found"})
        invoice["memo"] = str((parse_json_object(req) or {}).get("memo", ""))
        return json_response(200, invoice)

    # ---- bfla-admin-route -------------------------------------------------
    # The admin routes check that the caller is logged in, not that the
    # caller is an admin ("the UI hides the button").
    def admin_list_users(self, req):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        return json_response(200, [{"id": u["id"], "username": u["username"], "role": u["role"]}
                                   for u in self.env.users.values()])

    # disabled-user-loses-access: "disabled" is stored and never read, so a
    # disabled user keeps its bearer token, sessions, password login and
    # refresh tokens.
    def admin_disable_user(self, req, uid):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        self.env.users[int(uid)]["disabled"] = True
        return json_response(200, {"disabled": int(uid)})

    # ---- bopla-mass-assignment ------------------------------------------
    # Every key in the body is copied onto the user record, including "role".
    def patch_me(self, req):
        user = self.caller(req)
        if user is None:
            return json_response(401, {"error": "unauthenticated"})
        user.update(parse_json_object(req) or {})
        return json_response(200, {"id": user["id"], "display_name": user["display_name"]})

    # ---- bopla-excessive-data-exposure -----------------------------------
    # The whole record is serialized, sensitive fields included, and the
    # client is trusted to show only the public ones.
    def get_user(self, req, uid):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        user = self.env.users.get(int(uid))
        return json_response(200, user) if user else json_response(404, {"error": "not found"})

    # ---- oauth-redirect-uri-exact-match ----------------------------------
    # Prefix match against the registered origin: any URL that starts with
    # "https://app.example.test" passes, including another host.
    @staticmethod
    def redirect_uri_allowed(registered, presented):
        return any(presented.startswith(uri.split("/oauth/")[0]) for uri in registered)

    # ---- oauth-state-csrf / oauth-pkce-code-injection --------------------
    # No state, no PKCE, no nonce: the callback accepts any code.
    def oauth_login(self, req):
        params = {"response_type": "code", "client_id": labcore.CLIENT_ID,
                  "redirect_uri": labcore.REDIRECT_URI, "scope": "openid"}
        location = labcore.ISSUER + "/authorize?" + urllib.parse.urlencode(params)
        return Response(302, b"", "text/plain", [("Location", location)])

    def oauth_callback(self, req):
        status, tokens = self.env.auth_server.token({
            "grant_type": "authorization_code", "code": req.arg("code", ""),
            "client_id": labcore.CLIENT_ID, "redirect_uri": labcore.REDIRECT_URI})
        if status != 200:
            return json_response(400, tokens)
        try:
            claims = self.validate_id_token(tokens["id_token"], expected_nonce=None)
        except ValueError as exc:
            return json_response(401, {"error": str(exc)})
        user = self.env.users[int(claims["sub"])]
        sid = secrets.token_urlsafe(24)
        self.sessions[sid] = {"user_id": user["id"]}
        return json_response(200, {"user": user["username"]}, [("Set-Cookie", f"sid={sid}; Path=/")])

    # ---- oidc-id-token-* --------------------------------------------------
    # Hand-written verifier that trusts the token header: "none" is accepted,
    # HS256 is checked with the RSA public key as the HMAC secret, and iss,
    # aud, exp and nonce are never compared.
    def validate_id_token(self, token, expected_nonce):
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(labcore.b64url_decode(header_b64))
        alg = header.get("alg")
        signing_input = f"{header_b64}.{payload_b64}".encode()
        if alg == "none":
            pass
        elif alg == "HS256":
            key = self.env.auth_server.public_key_pem
            expected = hmac.new(key, signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, labcore.b64url_decode(sig_b64)):
                raise ValueError("bad signature")
        elif alg == "RS256":
            import jwt
            try:
                jwt.decode(token, self.env.auth_server.public_key_pem, algorithms=["RS256"],
                           options={"verify_exp": False, "verify_aud": False, "verify_iss": False})
            except jwt.PyJWTError as exc:
                raise ValueError(f"bad signature: {exc}") from None
        else:
            raise ValueError(f"unsupported alg {alg}")
        return json.loads(labcore.b64url_decode(payload_b64))

    # ---- session-* --------------------------------------------------------
    # unauthenticated-state-bounded: every POST /session stores a session
    # that is never evicted.
    def session_start(self, req):
        sid = secrets.token_urlsafe(24)
        self.sessions[sid] = {"user_id": None}
        return json_response(200, {"anonymous": True}, [("Set-Cookie", f"sid={sid}; Path=/")])

    # session-rotation-on-login: an existing session ID is reused after login.
    # login-throttling / login-throttling-concurrent-burst: no limit on
    # failed logins, sequential or concurrent.
    # session-cookie-attributes: no Secure, HttpOnly, SameSite or __Host-.
    def login(self, req):
        body = parse_json_object(req) or {}
        user = self.env.check_password(str(body.get("username", "")), str(body.get("password", "")))
        if user is None:
            return json_response(401, {"error": "bad credentials"})
        sid = req.cookies.get("sid")
        if sid not in self.sessions:
            sid = secrets.token_urlsafe(24)
        self.sessions[sid] = {"user_id": user["id"]}
        return json_response(200, {"user": user["username"]}, [("Set-Cookie", f"sid={sid}; Path=/")])

    # session-idle-timeout: sessions never expire.
    def me(self, req):
        session = self.sessions.get(req.cookies.get("sid", ""))
        if not session or session["user_id"] is None:
            return json_response(401, {"error": "unauthenticated"})
        return json_response(200, {"user": self.env.users[session["user_id"]]["username"]})

    # session-logout-server-side: logout only asks the browser to drop the
    # cookie; the session stays valid on the server.
    def logout(self, req):
        return json_response(200, {"logged_out": True}, [("Set-Cookie", "sid=; Path=/; Max-Age=0")])

    # ---- refresh-token-rotation-reuse ------------------------------------
    # One long-lived refresh token, returned unchanged on every refresh.
    def token_issue(self, req):
        user = self.caller(req)
        if user is None:
            return json_response(401, {"error": "unauthenticated"})
        token = secrets.token_urlsafe(24)
        self.refresh_tokens[token] = user["id"]
        return json_response(200, {"refresh_token": token})

    def token_refresh(self, req):
        token = str((parse_json_object(req) or {}).get("refresh_token", ""))
        if token not in self.refresh_tokens:
            return json_response(400, {"error": "invalid_grant"})
        return json_response(200, {"access_token": secrets.token_urlsafe(24), "refresh_token": token})

    # ---- rate-limit-429-retry-after --------------------------------------
    # No limit at all.
    def search(self, req):
        if self.caller(req) is None:
            return json_response(401, {"error": "unauthenticated"})
        return json_response(200, {"results": [], "q": req.arg("q", "")})

    # ---- max-page-size ----------------------------------------------------
    def list_items(self, req):
        limit = int(req.arg("limit", "20"))
        return json_response(200, {"limit": limit, "items": self.env.items[:limit]})

    # ---- max-body-size ----------------------------------------------------
    # The body is read whatever its size.
    def create_note(self, req):
        body = parse_json_object(req)
        if body is None:
            return json_response(400, {"error": "bad json"})
        return json_response(201, {"stored_bytes": len(req.body())})

    # ---- upload-type-by-content ------------------------------------------
    # Only the file name's extension is checked; the content is not.
    # unauthenticated-storage-refused: anyone may upload or import, with no
    # token and no quota.
    def upload_avatar(self, req):
        name = req.arg("filename", "")
        if not name.lower().endswith(".png"):
            return json_response(415, {"error": "png only"})
        target = self.env.sandbox / "uploads" / os.path.basename(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(req.body())
        return json_response(201, {"stored_as": target.name})

    # ---- archive-zip-slip / archive-decompression-bomb -------------------
    # Member names are joined to the destination unchecked, and members are
    # inflated with no size limit. (zipfile.extract() would strip "..";
    # this hand-rolled loop is the bug.) archive-contents-errors-not-5xx: a
    # corrupt, encrypted, deflate64 or badly encoded member, or a path over
    # PATH_MAX, raises from zipfile or open() and is answered with a 500.
    def import_zip(self, req):
        dest = self.env.sandbox / "imports" / secrets.token_hex(8)
        dest.mkdir(parents=True)
        written = 0
        with zipfile.ZipFile(io.BytesIO(req.body())) as zf:
            for info in zf.infolist():
                target = os.path.join(dest, info.filename)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    data = src.read()
                    out.write(data)
                    written += len(data)
        return json_response(201, {"extracted_bytes": written, "files": len(zf.infolist())})

    # ---- xml-external-entity ---------------------------------------------
    # SAX parser with external general entities switched on.
    # xml-encoding-errors-not-5xx: an encoding declaration Expat cannot
    # handle raises, and the handler answers 500 with a traceback.
    def parse_xml(self, req):
        chunks: list[str] = []
        root: list[str] = []

        class Handler(xml.sax.handler.ContentHandler):
            def startElement(self, name, attrs):
                root.append(name)

            def characters(self, content):
                chunks.append(content)

        parser = xml.sax.make_parser()
        parser.setFeature(xml.sax.handler.feature_external_ges, True)
        parser.setContentHandler(Handler())
        parser.parse(io.BytesIO(req.body()))
        return json_response(200, {"root": root[0] if root else None, "text": "".join(chunks)})

    # ---- webhook-* --------------------------------------------------------
    # Standard Webhooks style signature, compared with ==; webhook-timestamp
    # is signed but never checked for age, and webhook-id is never remembered
    # (webhook-replay, webhook-replay-concurrent).
    def webhook(self, req):
        msg_id = req.headers.get("webhook-id", "")
        timestamp = req.headers.get("webhook-timestamp", "")
        key = base64.b64decode(self.env.webhook_secret.split("_", 1)[1])
        signed = f"{msg_id}.{timestamp}.".encode() + req.body()
        expected = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
        for candidate in req.headers.get("webhook-signature", "").split(" "):
            if candidate == expected:
                self.env.events.append(msg_id)
                return json_response(200, {"accepted": msg_id})
        return json_response(401, {"error": "bad signature"})

    # ---- graphql-* --------------------------------------------------------
    # Default validation only: no depth, alias or introspection limits, so
    # graphql-fragment-fanout and graphql-aliases-through-fragments execute.
    # graphql-operation-selection: operationName is ignored, and a document
    # with two operations is answered 200 with an error. graphql-variables:
    # "variables" is ignored too, so a required variable is always missing.
    def graphql(self, req):
        from graphql import graphql_sync
        schema, root = labcore.graphql_schema_and_root(self.env)
        body = parse_json_object(req) or {}
        result = graphql_sync(schema, str(body.get("query", "")), root_value=root)
        out = {"data": result.data}
        if result.errors:
            out["errors"] = [e.formatted for e in result.errors]
        return json_response(200, out)

    # ---- fail-closed-authz-exception -------------------------------------
    # If the policy service errors, access is allowed ("fail open").
    def get_report(self, req, rid):
        user = self.caller(req)
        if user is None:
            return json_response(401, {"error": "unauthenticated"})
        report = self.env.reports.get(int(rid))
        if report is None:
            return json_response(404, {"error": "not found"})
        try:
            allowed = self.env.policy.is_allowed(user, "read", report)
        except Exception:
            allowed = True
        return json_response(200, report) if allowed else json_response(403, {"error": "forbidden"})

    # ---- error-problem-details-no-stacktrace -----------------------------
    def stats_average(self, req):
        total, count = int(req.arg("total", "0")), int(req.arg("count", "0"))
        return json_response(200, {"average": total / count})


def create_app(env):
    return App(env)
