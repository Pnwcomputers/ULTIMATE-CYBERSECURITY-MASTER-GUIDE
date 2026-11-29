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
import http.client
import ipaddress
import json
import re
import secrets
import socket
import sys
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
# Request framing (RFC 9112 section 6.3, RFC 9110 section 8.6). Strict framing
# accepts Content-Length only as 1*DIGIT (ASCII) up to this value.
MAX_DECLARED_LENGTH = 64 * 1024 * 1024
CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,20}")
# Strict field-line grammar (RFC 9112 section 5.1, RFC 9110 sections 5.1 and
# 5.5): field-name is a token, followed directly by ":" (no whitespace before
# the colon), then a value of HTAB, SP, VCHAR and obs-text only (no CR, LF, NUL
# or other CTL), ended by CRLF. A line that starts with SP or HTAB is obsolete
# line folding (RFC 9112 section 5.2), which fails the token rule and is refused.
FIELD_LINE_RE = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+:[\t\x20-\x7e\x80-\xff]*\r\n\Z")
REQUEST_LINE_RE = re.compile(rb"[A-Za-z]+ [\x21-\x7e]+ HTTP/[0-9]\.[0-9]\r\n\Z")
# Strict framing also bounds the whole field section (http.client alone allows
# 100 lines of 64 KiB each), times out a client that stops sending, and lets
# the listen queue hold a burst of connections instead of resetting them.
MAX_FIELD_SECTION = 16 * 1024
STRICT_SOCKET_TIMEOUT = 5.0
LISTEN_BACKLOG = 128
# slow-client-and-unread-body: STRICT_SOCKET_TIMEOUT bounds one wait for
# data, so a client that sends one byte every few seconds would never hit it.
# These bound the whole request head (from its first byte) and the whole
# body; past either the server answers 408 and closes. concurrent-connections-
# capped: at most MAX_CONNECTIONS connections are served at once, and one
# more is answered 503 and closed instead of getting a thread.
HEAD_DEADLINE = 10.0
BODY_DEADLINE = 10.0
MAX_CONNECTIONS = 64
# http-version-refused: strict framing serves HTTP/1.0 and HTTP/1.1 only.
SUPPORTED_VERSIONS = ("HTTP/1.0", "HTTP/1.1")
# RFC 9112 section 3.2 and RFC 9110 section 7.2: Host = uri-host [ ":" port ].
# The lab accepts a reg-name, an IPv4 address or a bracketed IPv6 literal.
HOST_RE = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=%-]+|\[[0-9A-Fa-f:.]+\])(?::(?P<port>[0-9]{0,5}))?")
# Fields whose value is a single item: more than one field line for any of
# them is refused, so a proxy that reads the first and an application that
# reads the last cannot disagree about which value applies.
SINGLETON_FIELDS = ("host", "authorization", "content-type", "cookie", "expect",
                    "webhook-id", "webhook-timestamp", "webhook-signature")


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

class RequestAborted(Exception):
    """Raised while reading a request (strict framing only) when the client
    stops sending or ends the body early. labcore answers ``status`` and
    closes; the application's own error handler must let it through, so it
    is never turned into a 500."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


class Request:
    def __init__(self, method: str, target: str, headers: dict[str, str], reader, length: int,
                 client: str = LOOPBACK, strict: bool = True):
        parts = urllib.parse.urlsplit(target)  # ValueError for a target such as "http://[::1/x"
        self.method = method
        self.client = client  # the peer address, used by the login throttle
        self.path = parts.path
        self.query = urllib.parse.parse_qs(parts.query)
        self.headers = headers  # lower-cased names
        self.content_length = length
        self.strict = strict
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
            data = self._reader.read(self.content_length) if self.content_length else b""
            # incomplete-body-refused: RFC 9112 section 8, a message that ends
            # before Content-Length bytes is incomplete and is never handed
            # to the route. (Lax framing, vulnerable_api.py only, uses
            # whatever arrived before EOF.)
            if self.strict and len(data) != self.content_length:
                raise RequestAborted(400, f"request body ended after {len(data)} of "
                                          f"{self.content_length} bytes (RFC 9112 section 8)")
            self._body = data
        return self._body

    def json(self):
        return json.loads(self.body() or b"null")

    def bearer(self) -> str | None:
        """RFC 6750 section 2.1 credentials. The auth-scheme is a
        case-insensitive token (RFC 9110 section 11.1), so "bearer" and
        "BEARER" are the same scheme; the token itself is case-sensitive."""
        scheme, _, token = self.headers.get("authorization", "").partition(" ")
        token = token.strip(" ")
        return token if scheme.lower() == "bearer" and token else None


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
        return self.lookup(req.method, req.path)

    def lookup(self, method: str, path: str):
        for route_method, regex, func in self.routes:
            found = regex.match(path)
            if found and route_method == method:
                return func, found.groupdict()
        return None, {}


def parse_json_object(req: Request) -> dict | None:
    try:
        data = req.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def strict_body_length(message) -> tuple[int | None, int, str]:
    """Message body length of a request under RFC 9112 section 6.3, for a
    server that implements no transfer coding.

    Returns (length, 0, "") or (None, status, reason). Any Transfer-Encoding
    is refused, because this server cannot decode it and a request with both
    Transfer-Encoding and Content-Length "ought to be handled as an error"
    (6.3 item 3). More than one Content-Length field, or a value that is not
    1*DIGIT (RFC 9110 section 8.6), is invalid framing (6.3 item 5). The
    server answers and then closes the connection, so nothing after the bad
    header block is ever parsed as a request.
    """
    if message.get_all("transfer-encoding"):
        return None, 400, "Transfer-Encoding is not supported by this server"
    values = message.get_all("content-length") or []
    if not values:
        return 0, 0, ""
    if len(values) > 1:
        return None, 400, "more than one Content-Length field"
    value = values[0].strip(" \t")
    if not CONTENT_LENGTH_RE.fullmatch(value):
        return None, 400, "Content-Length is not a non-negative decimal integer"
    length = int(value)
    if length > MAX_DECLARED_LENGTH:
        return None, 413, f"Content-Length over {MAX_DECLARED_LENGTH} bytes"
    return length, 0, ""


def lax_body_length(message) -> int:
    """INTENTIONALLY LAX framing, used only by vulnerable_api.py (cases
    content-length-negative, content-length-non-numeric,
    transfer-encoding-rejected, conflicting-content-length,
    field-name-whitespace-before-colon, field-value-bare-cr): Transfer-Encoding
    is ignored, the first Content-Length wins, int() accepts "-1", and a value
    int() cannot parse becomes 0, leaving the body in the stream. The raw
    field lines are not checked either, so whatever ``email`` makes of
    "Content-Length : 5" (the start of the body) or of a bare CR (a line
    break) frames the request."""
    try:
        return int(message.get("content-length", "0") or 0)
    except ValueError:
        return 0


def strict_line_problem(lines: list[bytes]) -> str | None:
    """Check the raw request line and field lines, exactly as received,
    before ``email`` parses them (it would silently treat "Content-Length : 5"
    as the start of the body, and split a field line at a bare CR).

    ``lines`` is the request line, the field lines, then the empty line.
    Returns a reason for a 400, or None.
    """
    if not lines or not REQUEST_LINE_RE.match(lines[0]):
        return "invalid request line (RFC 9112 section 3)"
    for line in lines[1:]:
        if line == b"\r\n":
            break
        if line == b"\n":  # a lone LF ending the header section
            return "bare LF ending the header section (RFC 9112 section 2.2)"
        if FIELD_LINE_RE.match(line):
            continue
        if line[:1] in (b" ", b"\t"):
            return "obsolete line folding is not accepted (RFC 9112 section 5.2)"
        name = line.split(b":", 1)[0]
        if b":" in line and name.rstrip(b" \t") != name:
            return "whitespace between a field name and the colon (RFC 9112 section 5.1)"
        if b"\r" in line[:-2] or not line.endswith(b"\r\n"):
            return "bare CR or LF in a field line (RFC 9112 section 2.2)"
        return "invalid field line: field-name must be a token followed by a value without CTLs (RFC 9110 section 5)"
    return None


def strict_field_problem(message, request_version: str) -> str | None:
    """Field checks that need the parsed header block (strict framing only):
    exactly one valid Host field in an HTTP/1.1 request (RFC 9112 section
    3.2: a server MUST answer 400 otherwise), and at most one field line for
    each name in SINGLETON_FIELDS."""
    for name in SINGLETON_FIELDS:
        if len(message.get_all(name) or []) > 1:
            return f"more than one {name} field"
    hosts = message.get_all("host") or []
    if request_version == "HTTP/1.1":
        if not hosts:
            return "an HTTP/1.1 request must carry a Host field (RFC 9112 section 3.2)"
        found = HOST_RE.fullmatch(hosts[0].strip(" \t"))
        if not found or (found.group("port") and int(found.group("port")) > 65535):
            return "invalid Host field value (RFC 9112 section 3.2)"
    return None


class _LineRecorder:
    """Wraps the handler's rfile and keeps a copy of every line read with
    readline() while ``on`` is set, so the raw request head can be checked.

    With ``limit`` set (strict framing), the field lines after the request
    line may add up to at most ``limit`` bytes; past that, readline raises
    http.client.LineTooLong, which http.server answers with 431. With ``sock``
    set (strict framing too), the head must arrive within HEAD_DEADLINE
    seconds of its first byte and a body within BODY_DEADLINE seconds, however
    the bytes are spaced; otherwise RequestAborted(408) is raised."""

    def __init__(self, raw, limit: int | None = None, sock=None):
        self.raw, self.lines, self.on, self.limit, self.used = raw, [], False, limit, 0
        self.sock, self.deadline = sock, None

    def reset(self):
        self.lines, self.used, self.deadline = [], 0, None

    def _wait(self, deadline: float | None, what: str) -> bytes:
        """At least one byte (b"" at EOF), waiting no longer than the
        socket timeout or, once ``deadline`` is set, the time left before it."""
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RequestAborted(408, f"{what} not received in time")
            self.sock.settimeout(min(STRICT_SOCKET_TIMEOUT, remaining))
        try:
            return self.raw.peek(1)
        except TimeoutError:
            if deadline is None:
                raise  # idle before the first byte: http.server closes quietly
            raise RequestAborted(408, f"{what} not received in time") from None

    def _deadline_readline(self, size: int) -> bytes:
        buf = bytearray()
        while size < 0 or len(buf) < size:
            data = self._wait(self.deadline, "request head")
            if not data:
                break
            if self.deadline is None:
                self.deadline = time.monotonic() + HEAD_DEADLINE  # from the first byte
            want = len(data) if size < 0 else min(len(data), size - len(buf))
            newline = data.find(b"\n", 0, want)
            buf += self.raw.read(newline + 1 if newline >= 0 else want)
            if newline >= 0:
                break
        return bytes(buf)

    def readline(self, size=-1):
        if self.sock is not None and self.on:
            line = self._deadline_readline(size if size is not None else -1)
        else:
            line = self.raw.readline(size)
        if self.on:
            if self.limit is not None and self.lines:
                self.used += len(line)
                if self.used > self.limit:
                    raise http.client.LineTooLong(f"header section over {self.limit} bytes")
            self.lines.append(line)
        return line

    def read(self, size=-1):
        if self.sock is None or size is None or size < 0:
            return self.raw.read(size)
        deadline, out = time.monotonic() + BODY_DEADLINE, bytearray()
        while len(out) < size:
            if not self._wait(deadline, "request body"):
                break  # EOF: Request.body() refuses the short body
            out += self.raw.read1(min(65536, size - len(out)))
        self.sock.settimeout(STRICT_SOCKET_TIMEOUT)
        return bytes(out)

    def __getattr__(self, name):
        return getattr(self.raw, name)


def _handler_for(app):
    strict = getattr(app, "STRICT_FRAMING", True)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # StreamRequestHandler applies this as the socket timeout, so a
        # client that stalls mid-request is dropped (strict framing only).
        timeout = STRICT_SOCKET_TIMEOUT if strict else None
        if strict:
            # Errors that http.server raises itself, before _dispatch runs
            # (bad request line or version, too many or too long field
            # lines, unknown method), use HTTP/1.1 status lines too.
            default_request_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.rfile = _LineRecorder(self.rfile, MAX_FIELD_SECTION if strict else None,
                                       self.connection if strict else None)

        def handle_one_request(self):
            self.rfile.reset()
            self.rfile.on = True
            try:
                super().handle_one_request()
            except RequestAborted as exc:  # strict framing only
                # slow-client-and-unread-body: the head did not arrive in time.
                self.request_version = self.default_request_version
                self.requestline, self.command = "", None
                self._finish_unread(problem(exc.status, self.responses.get(exc.status, ("Error",))[0],
                                            exc.reason))
            finally:
                self.rfile.on = False

        if strict:
            def parse_request(self):
                # server-errors-are-problem-json: send_error() below runs
                # before http.server's own parse_request has set these, and
                # send_response() needs request_version.
                self.request_version = self.default_request_version
                self.requestline, self.command = "", None
                # RFC 9112 section 2.2: a server SHOULD ignore at least one
                # empty line received before the request-line. Exactly one
                # CRLF is ignored; more, a bare LF or a line of whitespace is
                # a 400.
                if self.raw_requestline == b"\r\n" and self.rfile.lines == [b"\r\n"]:
                    self.rfile.reset()
                    self.raw_requestline = self.rfile.readline(65537)
                    if len(self.raw_requestline) > 65536:
                        self.requestline, self.request_version, self.command = "", "HTTP/1.1", None
                        self.send_error(414)
                        return False
                    if not self.raw_requestline:
                        self.close_connection = True
                        return False
                if not self.raw_requestline.strip():
                    self.close_connection = True
                    self.send_error(400)
                    return False
                if not super().parse_request():
                    return False
                if self.request_version not in SUPPORTED_VERSIONS:
                    # http-version-refused: http.server would serve HTTP/0.9
                    # (an answer with no status line or headers) and any
                    # 1.x. Answer as HTTP/1.1 so the status line is sent.
                    self.request_version = self.default_request_version
                    self.send_error(505)
                    return False
                return True

            def send_error(self, code, message=None, explain=None):
                """RFC 9457 problem details for the errors http.server
                produces itself. The title is the standard reason phrase; the
                client's method, target or version is never echoed. Then
                close, discarding what the client still sends."""
                self._finish_unread(problem(code, self.responses.get(code, ("Error",))[0]))

            def handle_expect_100(self):
                """RFC 9110 section 10.1.1: a server may answer with a final
                status instead of 100 (Continue). The route's body limit is
                checked first, so an oversized body is never invited."""
                length, _, _ = strict_body_length(self.headers)
                allowed = getattr(app, "continue_allowed", None)
                try:
                    target = urllib.parse.urlsplit(self.path).path
                except ValueError:
                    target = None
                if (length is None or target is None or strict_line_problem(self.rfile.lines)
                        or strict_field_problem(self.headers, self.request_version)
                        or (allowed is not None and not allowed(self.command, target, length))):
                    return True  # no 100; _dispatch answers (4xx) and closes
                return super().handle_expect_100()

        def _send(self, resp):
            self.send_response(resp.status)
            for name, value in resp.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            self.wfile.write(resp.body)

        def _refuse_framing(self, status: int, reason: str):
            """Answer, then close: half-close our side and discard what the
            client already sent (bounded), so the response is not lost to a
            TCP reset and no byte of it is parsed as another request."""
            self._finish_unread(problem(status, "Bad Request" if status == 400 else "Content Too Large", reason))

        def _dispatch(self):
            self.rfile.on = False
            headers = {k.lower(): v for k, v in self.headers.items()}
            if strict:
                self.connection.settimeout(STRICT_SOCKET_TIMEOUT)
                reason = strict_line_problem(self.rfile.lines) or strict_field_problem(
                    self.headers, self.request_version)
                if reason:
                    self._refuse_framing(400, reason)
                    return
                length, status, reason = strict_body_length(self.headers)
                if length is None:
                    self._refuse_framing(status, reason)
                    return
            else:
                length = lax_body_length(self.headers)
            try:
                req = Request(self.command, self.path, headers, self.rfile, length, self.client_address[0], strict)
            except ValueError:
                if not strict:
                    # INTENTIONALLY LAX (vulnerable_api.py, case
                    # client-input-errors-not-5xx): an unparseable request-
                    # target drops the connection with no response at all.
                    self.close_connection = True
                    return
                self._refuse_framing(400, "request-target cannot be parsed")
                return
            if strict:
                try:
                    resp = app.handle(req)
                except RequestAborted as exc:
                    # body-stall-is-408 / incomplete-body-refused: the client
                    # stopped sending the body or ended it early. That is a
                    # 408 or 400 and the end of the connection, not a 500.
                    self._finish_unread(problem(exc.status, self.responses.get(exc.status, ("Error",))[0],
                                                exc.reason))
                    return
                except Exception:  # never drop the connection without an answer
                    resp = problem(500, "Internal Server Error")
                if not req.body_read and length:
                    # Answer first, then close: a client that never sends the
                    # declared body (or waits for a 100 that was not sent)
                    # still gets its response, and the unread bytes are
                    # discarded, bounded, after the answer.
                    self._finish_unread(resp)
                    return
                self._send(resp)
                return
            resp = app.handle(req)
            # INTENTIONALLY LAX (vulnerable_api.py, case
            # slow-client-and-unread-body): the unread body is drained before
            # the response is sent, with no socket timeout, so a client that
            # declares a body and never sends it holds the thread and gets
            # no answer.
            if not req.body_read and length:
                remaining = min(length, DRAIN_LIMIT)
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                if length > DRAIN_LIMIT:
                    self.close_connection = True
            self._send(resp)

        def _finish_unread(self, resp):
            """Send ``resp`` with Connection: close, half-close our side and
            discard (bounded, with a short timeout) whatever the client
            still sends, so the answer is not lost to a TCP reset."""
            self.close_connection = True
            self.send_response(resp.status)
            for name, value in resp.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp.body)
            try:
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(1.0)
                budget = DRAIN_LIMIT
                while budget > 0:
                    chunk = self.rfile.read1(65536)
                    if not chunk:
                        break
                    budget -= len(chunk)
            except OSError:
                pass

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _dispatch

        def log_message(self, *args):  # keep CI output to the case table
            pass

    return Handler


class _LoopbackHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = LISTEN_BACKLOG  # socketserver's default is 5
    slots = None  # concurrent-connections-capped: a semaphore under strict framing

    def process_request(self, request, client_address):
        if self.slots is not None and not self.slots.acquire(blocking=False):
            self._refuse_busy(request)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            if self.slots is not None:
                self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self.slots is not None:
                self.slots.release()

    @staticmethod
    def _refuse_busy(request):
        """503 problem details on a connection that gets no thread. What the
        client already sent is discarded first (without waiting), so closing
        the socket does not reset the connection before the answer is read."""
        body = problem(503, "Service Unavailable", "too many open connections").body
        head = (f"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/problem+json\r\n"
                f"Content-Length: {len(body)}\r\nRetry-After: 1\r\nConnection: close\r\n\r\n").encode("ascii")
        try:
            request.setblocking(False)
            try:
                while request.recv(65536):
                    pass
            except (BlockingIOError, InterruptedError):
                pass
            request.settimeout(0.5)
            request.sendall(head + body)
        except OSError:
            pass

    def handle_error(self, request, client_address):
        # A client that hangs up mid-exchange (the slow-client cases do on
        # purpose) is not worth a traceback on stderr; anything else is.
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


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
    server = _LoopbackHTTPServer((host, 0), _handler_for(app))
    if getattr(app, "STRICT_FRAMING", True):
        server.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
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
        # Compared against for unknown usernames, so that a login for a name
        # that does not exist costs the same PBKDF2 work as one that does.
        self._dummy_hash = hash_password(secrets.token_urlsafe(16), self.salt)
        self.invoices = {101: {"id": 101, "owner_id": 1, "amount": 120, "memo": "alice invoice"},
                         102: {"id": 102, "owner_id": 2, "amount": 990, "memo": "bob invoice"}}
        self.reports = {7: {"id": 7, "owner_id": 3, "title": "carol quarterly report"}}
        self.items = [{"id": i, "name": f"item-{i}"} for i in range(1, 501)]
        self.webhook_secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
        self.events: list[str] = []
        self.auth_server_policy = None  # set by the implementation under test
        self.auth_server_revokes_on_code_reuse = True  # likewise
        self._auth_server = None

    def token_for(self, username: str) -> str:
        return next(t for t, uid in self.tokens.items() if self.users[uid]["username"] == username)

    def user_for_token(self, token: str | None) -> dict | None:
        uid = self.tokens.get(token or "")
        return self.users.get(uid) if uid else None

    def check_password(self, username: str, password: str) -> dict | None:
        """One PBKDF2 run and one constant-time comparison whether or not the
        user exists (OWASP Authentication Cheat Sheet, "Authentication
        Responses"; ASVS 5.0.0 6.3.8)."""
        user = next((u for u in self.users.values() if u["username"] == username), None)
        stored = user["password_hash"] if user is not None else self._dummy_hash
        ok = hmac.compare_digest(hash_password(password, self.salt), stored)
        return user if ok and user is not None else None

    @property
    def auth_server(self) -> "MockAuthorizationServer":
        if self._auth_server is None:
            self._auth_server = MockAuthorizationServer(self)
            if self.auth_server_policy is not None:
                self._auth_server.redirect_uri_allowed = self.auth_server_policy
            self._auth_server.revoke_on_code_reuse = self.auth_server_revokes_on_code_reuse
        return self._auth_server


# --------------------------------------------------------------------------
# In-process OAuth 2.0 / OpenID Connect authorization server
# --------------------------------------------------------------------------

class MockAuthorizationServer:
    """An honest authorization server, apart from two pluggable policies.

    * ``redirect_uri_allowed`` is set by each implementation, so the redirect
      URI comparison differs (RFC 9700 section 4.1.3).
    * ``revoke_on_code_reuse`` is set by each implementation. Authorization
      codes are always single use and live 60 seconds; when it is true (the
      default, and the fixed twin), presenting a used code also revokes the
      access tokens issued from it (RFC 6749 section 4.1.2 SHOULD, RFC 9700
      section 4.2.4, ASVS 5.0.0 10.4.2). The ID token already issued is a
      signed JWT and cannot be recalled.
    * ``introspect`` answers ``{"active": ...}`` for access tokens it issued,
      in the shape of RFC 7662, in process.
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
        self.revoke_on_code_reuse = True
        self.codes: dict[str, dict] = {}
        self.access_tokens: dict[str, dict] = {}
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
                            "expires": self.env.clock.now() + 60, "used": False, "issued": []}
        query = {"code": code}
        if "state" in params:
            query["state"] = params["state"]
        return {"location": redirect_uri + "?" + urllib.parse.urlencode(query)}

    def token(self, params: dict[str, str]) -> tuple[int, dict]:
        record = self.codes.get(params.get("code", ""))
        if record is not None and record["used"]:
            if self.revoke_on_code_reuse:
                for token in record["issued"]:
                    self.access_tokens[token]["active"] = False
            return 400, {"error": "invalid_grant", "error_description": "authorization code already used"}
        if (record is None or record["expires"] < self.env.clock.now()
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
        access_token = secrets.token_urlsafe(24)
        self.access_tokens[access_token] = {"active": True, "sub": str(user["id"]),
                                            "client_id": record["client_id"]}
        record["issued"].append(access_token)
        return 200, {"access_token": access_token, "token_type": "Bearer",
                     "expires_in": 300, "id_token": self.sign(claims)}

    def introspect(self, token: str) -> dict:
        record = self.access_tokens.get(token)
        return {"active": bool(record and record["active"])}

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
