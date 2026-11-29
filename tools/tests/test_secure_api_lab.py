"""Offline contract tests for WebAppSecurity/labs/secure-api.

Standard library only: PyJWT, cryptography, defusedxml and graphql-core are
not imported. These tests check the manifest and its SHA-256 table, that the
implementations are not a package and bind loopback only, that every value is
a reserved example, the runner's failure handling (with a few stdlib-only
cases run for real on 127.0.0.1), the CI workflow, and that the README never
claims more than the committed evidence shows.
"""
from __future__ import annotations

import contextlib
import hashlib
import struct
import zipfile
import importlib.util
import io
import ipaddress
import json
import os
import re
import tempfile
import unittest
import unittest.mock
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "WebAppSecurity/labs/secure-api"
WORKFLOW = ROOT / ".github/workflows/secure-api-lab.yml"
GUIDE_TESTS = ROOT / ".github/workflows/guide-tests.yml"
PRODUCING = "PNWC_SECURE_API_PRODUCING_EVIDENCE"
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                   "127.0.0.0/8")]
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # v\d+\.\d+\.\d+$")
# Cases whose implementations need only the standard library.
STDLIB_CASES = ("bola-read-other-user-record", "session-rotation-on-login", "content-length-negative",
                "content-length-non-numeric", "transfer-encoding-rejected", "conflicting-content-length",
                "archive-zip-slip", "archive-decompression-bomb", "webhook-timestamp-non-ascii-digits",
                "webhook-replay", "error-problem-details-no-stacktrace", "field-name-whitespace-before-colon",
                "field-value-bare-cr", "disabled-user-loses-access", "default-body-cap-json-routes",
                "login-throttling", "client-input-errors-not-5xx", "archive-contents-errors-not-5xx",
                "numeric-path-id-overflow-not-5xx", "login-throttling-concurrent-burst", "host-header-required-single",
                "duplicate-singleton-fields", "server-errors-are-problem-json", "header-section-size-cap",
                "expect-100-continue-respects-body-cap", "unauthenticated-state-bounded",
                "concurrent-connections-capped", "webhook-replay-concurrent", "http-version-refused",
                "body-stall-is-408", "incomplete-body-refused", "unauthenticated-storage-refused")


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, LAB / "run_lab.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_manifest() -> dict:
    return json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))


def committed_evidence() -> list[Path]:
    return sorted((LAB / "evidence").glob("*.json"))


def lab_text_files() -> list[Path]:
    return [p for p in LAB.rglob("*") if p.is_file() and p.suffix in (".py", ".json", ".md", ".txt")
            and "evidence" not in p.parts]


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.m = read_manifest()
        self.lab = load("secure_api_manifest")

    def test_hashes_cover_and_match_inputs(self):
        self.assertEqual(sorted(self.m["sha256"]), self.lab.tracked_inputs())
        for rel, digest in self.m["sha256"].items():
            self.assertEqual(hashlib.sha256((LAB / rel).read_bytes()).hexdigest(), digest, rel)

    def test_cases_are_well_formed(self):
        ids = [c["id"] for c in self.m["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids[0], "isolation-probe", "the probe must run first")
        for case in self.m["cases"]:
            self.assertRegex(case["id"], r"^[a-z0-9-]+$")
            self.assertIn(case["kind"], self.lab.KINDS, case["id"])
            self.assertIn(case["action"], self.lab.CHECKS, case["id"])
            self.assertTrue(case["description"] and case["references"], case["id"])
            if case["action"] != "isolation-probe":
                self.assertEqual(case["expect"], {"vulnerable": {"flaw_detected": True},
                                                  "fixed": {"flaw_detected": False}}, case["id"])
        for kind in self.lab.KINDS:
            self.assertTrue(any(c["kind"] == kind for c in self.m["cases"]), kind)

    def test_the_ten_requested_areas_are_covered(self):
        ids = " ".join(c["id"] for c in self.m["cases"])
        for needle in ("bola", "bfla", "mass-assignment", "excessive-data-exposure", "pkce", "state",
                       "redirect-uri", "alg-none", "alg-confusion", "issuer", "audience", "expired", "nonce",
                       "rotation-on-login", "cookie-attributes", "logout", "refresh-token-rotation",
                       "rate-limit", "page-size", "body-size", "upload", "zip-slip", "decompression-bomb",
                       "xml-external-entity", "webhook-constant-time", "webhook-stale", "webhook-replay",
                       "graphql-depth", "graphql-alias", "fail-closed", "problem-details"):
            self.assertIn(needle, ids)

    def test_owasp_api_references_use_exact_2023_names(self):
        names = {"API1": "Broken Object Level Authorization", "API2": "Broken Authentication",
                 "API3": "Broken Object Property Level Authorization", "API4": "Unrestricted Resource Consumption",
                 "API5": "Broken Function Level Authorization"}
        for case in self.m["cases"]:
            for ref in case["references"]:
                found = re.match(r"OWASP (API\d+):2023 (.+)$", ref)
                if found:
                    self.assertEqual(found.group(2), names[found.group(1)], ref)
                if ref.startswith("ASVS"):
                    self.assertTrue(ref.startswith("ASVS 5.0.0 "), ref)

    def test_dependency_pins_match_hash_locked_requirements(self):
        reqs = (LAB / "requirements-secure-api.txt").read_text(encoding="utf-8")
        pins = dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+)==(\S+) \\$", reqs))
        normalize = lambda n: n.lower().replace("_", "-")
        self.assertEqual({normalize(k): v for k, v in pins.items()},
                         {normalize(k): v for k, v in self.m["dependencies"].items()})
        for block in re.split(r"(?m)^(?=[A-Za-z])", reqs)[1:]:
            self.assertRegex(block, r"--hash=sha256:[0-9a-f]{64}", block.split("\n", 1)[0])
        self.assertNotRegex(reqs, r"(?m)^[^#\s].*(>=|<=|~=|\*)")

    def test_scope_statement_is_bounded(self):
        scope = self.m["scope_statement"].lower()
        for phrase in ("synthetic", "illustrative", "not an assessment", "127.0.0.1", "example.test"):
            self.assertIn(phrase, scope)


class SafetyTests(unittest.TestCase):
    def test_impl_is_not_a_package(self):
        impl = LAB / "impl"
        self.assertFalse((impl / "__init__.py").exists())
        self.assertFalse((LAB / "__init__.py").exists())
        for name in ("setup.py", "setup.cfg", "pyproject.toml"):
            self.assertFalse((LAB / name).exists(), name)
            self.assertFalse((impl / name).exists(), name)

    def test_vulnerable_module_is_labelled_and_guarded(self):
        text = (LAB / "impl/vulnerable_api.py").read_text(encoding="utf-8")
        self.assertTrue(text.startswith('"""INTENTIONALLY VULNERABLE'))
        self.assertIn('if os.environ.get("PNWC_SECURE_API_LAB") != "1":\n    raise ImportError', text)
        env = {k: v for k, v in os.environ.items() if k != "PNWC_SECURE_API_LAB"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            spec = importlib.util.spec_from_file_location("vuln_guard_probe", LAB / "impl/vulnerable_api.py")
            with self.assertRaises(ImportError):
                spec.loader.exec_module(importlib.util.module_from_spec(spec))

    def test_servers_bind_loopback_only(self):
        spec = importlib.util.spec_from_file_location("labcore_bind", LAB / "impl/labcore.py")
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        for host in ("0.0.0.0", "::", "192.0.2.1", "198.51.100.7", "app.example.test", ""):
            with self.assertRaises(ValueError, msg=host):
                core.serve(object(), host)
        server, base = core.serve(object())
        try:
            self.assertTrue(base.startswith("http://127.0.0.1:"))
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.shutdown()
            server.server_close()

    def test_no_other_socket_or_network_code(self):
        for path in LAB.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\.bind\(", path.name)
            self.assertNotIn("PyJWKClient", text, path.name)  # would fetch keys over the network
            self.assertNotIn("urlopen", text, path.name)
            self.assertNotIn("defuse_stdlib", text, path.name)
        for name in ("vulnerable_api.py", "fixed_api.py"):
            text = (LAB / "impl" / name).read_text(encoding="utf-8")
            for needle in ("0.0.0.0", "socket", "serve(", "HTTPServer", "http.client"):
                self.assertNotIn(needle, text, f"{name}: {needle}")
        core = (LAB / "impl/labcore.py").read_text(encoding="utf-8")
        self.assertEqual(core.count("HTTPServer(("), 1)
        self.assertIn("if not addr.is_loopback:", core)
        runner = (LAB / "run_lab.py").read_text(encoding="utf-8")
        self.assertEqual(runner.count("0.0.0.0"), 1)  # only in the probe's refused-host list
        self.assertIn('if parts.hostname != "127.0.0.1":', runner)

    def test_values_are_reserved_examples(self):
        for path in lab_text_files():
            text = path.read_text(encoding="utf-8")
            if path.name != "requirements-secure-api.txt":
                for ip in re.findall(r"(?<!section )(?<!§)(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text):
                    if ip == "0.0.0.0":
                        continue  # only in the probe's refused-host list (checked above)
                    addr = ipaddress.ip_address(ip)
                    self.assertTrue(any(addr in n for n in RESERVED_NETS), f"{path.name}: {ip}")
            if path.suffix == ".md":
                continue  # the README links to real documentation
            for host in re.findall(r"https?://([A-Za-z0-9.-]+)", text):
                self.assertTrue(host.endswith((".test", ".invalid")) or host in ("127.0.0.1", "github.com"),
                                f"{path.name}: {host}")
            for email in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", text):
                self.assertTrue(email.endswith(".test"), f"{path.name}: {email}")


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("secure_api_runner")

    def quiet_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.lab.main(argv)

    def test_runner_refuses_existing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            out.write_text("{}")
            self.assertEqual(self.quiet_main(["--evidence", str(out), "--isolate", "none"]), 2)
            self.assertEqual(out.read_text(), "{}")

    def test_unknown_case_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            self.assertEqual(self.quiet_main(["--evidence", str(out), "--cases", "bogus", "--isolate", "none"]), 2)
            self.assertFalse(out.exists())

    def test_partial_unisolated_run_is_observed_but_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            cases = ",".join(("isolation-probe", *STDLIB_CASES))
            rc = self.quiet_main(["--evidence", str(out), "--isolate", "none", "--require-complete",
                                  "--cases", cases])
            self.assertEqual(rc, 1)
            ev = json.loads(out.read_text())
            self.assertEqual(ev["evidence_origin"], "ci-observed" if os.environ.get("GITHUB_RUN_ID") else "local-observed")
            self.assertEqual(ev["runner"]["isolation"], "none")
            self.assertEqual(ev["runner"]["bound_hosts"], ["127.0.0.1"])
            self.assertEqual(ev["summary"]["overall"], "fail")
            self.assertFalse(ev["summary"]["complete"])
            status = {r["id"]: r for r in ev["results"]}
            for case in STDLIB_CASES:  # real HTTP on loopback, standard library only
                self.assertEqual(status[case]["status"], "pass", status[case]["problems"])
                self.assertTrue(status[case]["observed"]["vulnerable"]["flaw_detected"], case)
                self.assertFalse(status[case]["observed"]["fixed"]["flaw_detected"], case)
            # Without the namespace no off-host connection is attempted and the probe fails.
            probe = status["isolation-probe"]
            self.assertTrue(all(probe["observed"]["non_loopback_bind_refused"].values()))
            self.assertEqual(probe["observed"]["egress"], "not attempted: no network namespace")
            self.assertEqual(probe["status"], "fail")
            # Framing cases: the lax parser answered the smuggled request or
            # served the invalid one; strict framing gave one 400 and closed.
            for case in ("content-length-negative", "content-length-non-numeric", "transfer-encoding-rejected",
                         "conflicting-content-length"):
                fixed = status[case]["observed"]["fixed"]["details"]
                self.assertEqual(fixed["statuses"], [400], case)
                self.assertTrue(fixed["connection_close"], case)
            bare = status["field-value-bare-cr"]["observed"]
            for variant in ("bare_cr_in_field_line", "bare_lf_ending_header_section"):
                self.assertEqual(bare["fixed"]["details"][variant]["statuses"], [400], variant)
                self.assertTrue(bare["fixed"]["details"][variant]["connection_close"], variant)
                self.assertTrue(bare["vulnerable"]["details"][variant]["invalid_request_served"], variant)
            self.assertTrue(bare["vulnerable"]["details"]["bare_lf_ending_header_section"]["smuggled_request_answered"])
            ws = status["field-name-whitespace-before-colon"]["observed"]
            for variant in ("content_length_variant", "transfer_encoding_variant"):
                self.assertEqual(ws["fixed"]["details"][variant]["statuses"], [400], variant)
                self.assertTrue(ws["fixed"]["details"][variant]["connection_close"], variant)
                self.assertTrue(ws["vulnerable"]["details"][variant]["smuggled_request_answered"], variant)
            for case in ("client-input-errors-not-5xx", "archive-contents-errors-not-5xx",
                         "numeric-path-id-overflow-not-5xx"):
                for label, result in status[case]["observed"]["fixed"]["details"]["results"].items():
                    self.assertIn(result["status"], (400, 404), f"{case}: {label}")
                    self.assertEqual(result["content_type"], "application/problem+json", f"{case}: {label}")
                for label, result in status[case]["observed"]["vulnerable"]["details"]["results"].items():
                    self.assertTrue(result["status"] is None or result["status"] >= 500, f"{case}: {label}")
            burst = status["login-throttling-concurrent-burst"]["observed"]
            self.assertLessEqual(burst["fixed"]["details"]["password_checks_during_burst"], 5)
            self.assertEqual(burst["fixed"]["details"]["right_password_same_client"], 429)
            self.assertEqual(burst["vulnerable"]["details"]["password_checks_during_burst"], 30)
            for case in ("host-header-required-single", "duplicate-singleton-fields"):
                for label, result in status[case]["observed"]["fixed"]["details"]["results"].items():
                    self.assertEqual((result["status"], result["connection_close"]), (400, True), f"{case}: {label}")
            for label, result in status["server-errors-are-problem-json"]["observed"]["fixed"]["details"]["results"].items():
                if label.startswith("empty line"):
                    self.assertEqual(result["status"], 200)
                else:
                    self.assertEqual(result["content_type"], "application/problem+json", label)
                    self.assertFalse(result["echoes_input"], label)
            self.assertEqual(status["header-section-size-cap"]["observed"]["fixed"]["details"]["big"]["status"], 431)
            self.assertEqual(status["expect-100-continue-respects-body-cap"]["observed"]["fixed"]["details"]
                             ["oversized_statuses"], [413])
            sizes = status["unauthenticated-state-bounded"]["observed"]["fixed"]["details"]["sizes"]
            self.assertLessEqual(sizes["sessions"], 8)  # one client address: its own cap
            self.assertLessEqual(sizes["oauth_tx"], 8)
            self.assertLessEqual(sizes["login_failure_keys"], 64)
            # Review round 3.
            for label, result in status["server-errors-are-problem-json"]["observed"]["fixed"]["details"]["results"].items():
                if label.startswith(("two empty", "bare LF", "whitespace-only")):
                    self.assertEqual((result["status"], result["content_type"]), (400, "application/problem+json"), label)
            cap = status["concurrent-connections-capped"]["observed"]
            self.assertLessEqual(cap["fixed"]["details"]["server_threads_started"], 64)
            self.assertGreater(cap["fixed"]["details"]["answered_503"], 0)
            self.assertEqual(cap["vulnerable"]["details"]["server_threads_started"], 80)
            hook = status["webhook-replay-concurrent"]["observed"]["fixed"]["details"]
            self.assertEqual((hook["prefilled_ids"], hook["times_processed_msg_same"], hook["processed_more_than_once"],
                              hook["resend_not_answered_duplicate"]), (50000, 1, 0, 0))
            for result in status["http-version-refused"]["observed"]["fixed"]["details"]["results"].values():
                self.assertEqual((result["status"], result["content_type"], result["note_stored"]),
                                 (505, "application/problem+json", False))
            self.assertFalse(status["http-version-refused"]["observed"]["vulnerable"]["details"]["results"]
                             ["POST /api/notes HTTP/0.9"]["status_line"])
            stall = status["body-stall-is-408"]["observed"]["fixed"]["details"]
            self.assertEqual((stall["status"], stall["content_type"], stall["closed_by_server"]),
                             (408, "application/problem+json", True))
            short = status["incomplete-body-refused"]["observed"]
            for result in short["fixed"]["details"]["results"].values():
                self.assertEqual((result["status"], result["connection_close"]), (400, True))
            self.assertEqual(short["fixed"]["details"]["truncated_files_stored"], 0)
            self.assertEqual(short["vulnerable"]["details"]["truncated_files_stored"], 1)
            storage = status["unauthenticated-storage-refused"]["observed"]["fixed"]["details"]
            self.assertEqual((storage["unauthenticated_upload"], storage["unauthenticated_import"],
                              storage["files_stored"]), (401, 401, 0))
            throttle = status["login-throttling"]["observed"]["fixed"]["details"]
            self.assertEqual(throttle["first_429_at_attempt"], 6)
            self.assertEqual(throttle["right_password_same_client"], 429)
            self.assertRegex(throttle["retry_after"], r"^\d+$")
            vuln = {c: status[c]["observed"]["vulnerable"]["details"] for c in status if c.startswith(("content-", "transfer-", "conflicting-"))}
            self.assertTrue(vuln["content-length-negative"]["invalid_request_served"])
            for case in ("content-length-non-numeric", "transfer-encoding-rejected", "conflicting-content-length"):
                self.assertTrue(vuln[case]["smuggled_request_answered"], case)
            for case in ("archive-zip-slip", "archive-decompression-bomb"):
                self.assertEqual(status[case]["observed"]["fixed"]["details"]["files_left_by_refused_import"], [],
                                 case)
            webhook = status["webhook-timestamp-non-ascii-digits"]["observed"]
            self.assertEqual(webhook["fixed"]["details"]["status"], 401)
            self.assertEqual(webhook["vulnerable"]["details"]["status"], 200)
            self.assertTrue(all(r["status"] == "not-run" for r in ev["results"]
                                if r["id"] not in STDLIB_CASES and r["id"] != "isolation-probe"))

    def test_expectation_mismatch_fails(self):
        manifest = read_manifest()
        case = next(c for c in manifest["cases"] if c["id"] == "bola-read-other-user-record")
        case["expect"] = {"vulnerable": {"flaw_detected": False}, "fixed": {"flaw_detected": False}}
        with tempfile.TemporaryDirectory() as tmp:
            mpath, out = Path(tmp) / "m.json", Path(tmp) / "e.json"
            mpath.write_text(json.dumps(manifest))
            rc = self.quiet_main(["--manifest", str(mpath), "--evidence", str(out), "--isolate", "none",
                                  "--cases", case["id"]])
            self.assertEqual(rc, 1)
            row = next(r for r in json.loads(out.read_text())["results"] if r["id"] == case["id"])
            self.assertEqual(row["status"], "fail")
            self.assertIn("vulnerable: flaw_detected=True, expected False", row["problems"])

    def test_isolation_probe_is_not_sent_unless_isolation_is_verified(self):
        # The variable alone must not unlock the egress probe: here it is set
        # on the host network namespace (same inode as "the parent").
        own = self.lab.netns_inode()
        env = {self.lab.NETNS_ENV: "1", self.lab.PARENT_NETNS_ENV: str(own if own is not None else 0)}
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.dict(os.environ, env), \
                unittest.mock.patch.object(self.lab, "egress_probe", side_effect=AssertionError("probe sent")) as probe, \
                unittest.mock.patch.object(self.lab, "bring_up_loopback", side_effect=AssertionError("lo touched")):
            out = Path(tmp) / "e.json"
            rc = self.quiet_main(["--evidence", str(out), "--cases", "isolation-probe"])
            self.assertEqual(rc, 1)
            probe.assert_not_called()
            ev = json.loads(out.read_text())
            row = ev["results"][0]
            self.assertEqual(row["status"], "error")
            self.assertEqual(row["observed"]["egress"], "not attempted: network namespace isolation not verified")
            self.assertEqual(ev["runner"]["isolation"], "claimed, not verified")

    def test_verify_isolation_needs_only_lo_and_a_new_namespace(self):
        lab = self.lab
        with unittest.mock.patch.dict(os.environ, {lab.PARENT_NETNS_ENV: "111"}), \
                unittest.mock.patch.object(lab, "netns_inode", return_value=222):
            with unittest.mock.patch.object(lab.socket, "if_nameindex", return_value=[(1, "lo")]):
                self.assertTrue(lab.verify_isolation()[0])
            with unittest.mock.patch.object(lab.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
                self.assertFalse(lab.verify_isolation()[0])
        with unittest.mock.patch.dict(os.environ, {lab.PARENT_NETNS_ENV: "222"}), \
                unittest.mock.patch.object(lab, "netns_inode", return_value=222), \
                unittest.mock.patch.object(lab.socket, "if_nameindex", return_value=[(1, "lo")]):
            self.assertFalse(lab.verify_isolation()[0])
        env = {k: v for k, v in os.environ.items() if k != lab.PARENT_NETNS_ENV}
        with unittest.mock.patch.dict(os.environ, env, clear=True), \
                unittest.mock.patch.object(lab, "netns_inode", return_value=222), \
                unittest.mock.patch.object(lab.socket, "if_nameindex", return_value=[(1, "lo")]):
            self.assertFalse(lab.verify_isolation()[0])

    def test_pkce_vector_from_rfc7636_appendix_b(self):
        spec = importlib.util.spec_from_file_location("labcore_pkce", LAB / "impl/labcore.py")
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        self.assertEqual(core.pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")


def lying_zip() -> bytes:
    """a.txt, then b.bin whose headers declare 100 bytes for 1 MiB of data."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"x" * 1000)
        zf.writestr("b.bin", bytes(1 << 20))
    data = bytearray(buf.getvalue())
    for sig, size_at, name_len_at, name_at in ((b"PK\x01\x02", 24, 28, 46), (b"PK\x03\x04", 22, 26, 30)):
        pos = data.find(sig)
        while pos != -1:
            n = struct.unpack("<H", data[pos + name_len_at:pos + name_len_at + 2])[0]
            if data[pos + name_at:pos + name_at + n] == b"b.bin":
                data[pos + size_at:pos + size_at + 4] = struct.pack("<I", 100)
            pos = data.find(sig, pos + 4)
    return bytes(data)


class FixedImplementationTests(unittest.TestCase):
    """Standard-library parts of fixed_api.py and labcore.py, called in process."""

    @classmethod
    def setUpClass(cls):
        cls.lab = load("secure_api_fixed_unit")
        cls.fixed = cls.lab.load_variant("fixed")
        cls.core = cls.lab.load_core()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = self.core.LabEnv(Path(self.tmp.name))
        self.app = self.fixed.create_app(self.env)

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, method, target, headers=None, body=b"", client="127.0.0.1"):
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        return self.app.handle(self.core.Request(method, target, headers, io.BytesIO(body), len(body), client))

    def alice(self):
        return {"Authorization": f"Bearer {self.env.token_for('alice')}"}

    def test_every_401_has_a_www_authenticate_challenge(self):
        src = (LAB / "impl/fixed_api.py").read_text(encoding="utf-8")
        self.assertEqual(src.count("problem(401"), 1, "401s must go through unauthorized()")
        bad = {"Authorization": "Bearer not-a-real-token"}
        requests = [("GET", "/api/invoices/101", {}), ("PUT", "/api/invoices/101", bad),
                    ("GET", "/api/admin/users", {}), ("POST", "/api/admin/users/2/disable", bad),
                    ("PATCH", "/api/users/me", {}), ("GET", "/api/users/2", bad),
                    ("POST", "/api/token/issue", {}), ("GET", "/api/search?q=x", bad),
                    ("GET", "/api/reports/7", {}), ("GET", "/me", {}),
                    ("POST", "/webhooks/events", {"webhook-id": "m", "webhook-timestamp": "1"})]
        for method, path, headers in requests:
            resp = self.call(method, path, headers)
            self.assertEqual(resp.status, 401, path)
            challenge = dict(resp.headers).get("WWW-Authenticate", "")
            self.assertIn('realm="secure-api-lab"', challenge, path)
            if path.startswith("/api/"):
                self.assertTrue(challenge.startswith("Bearer "), path)
                # RFC 6750 section 3.1: no error code without credentials.
                self.assertEqual('error="invalid_token"' in challenge, bool(headers), path)
        login = self.call("POST", "/login", {"Content-Type": "application/json"},
                          json.dumps({"username": "alice", "password": "wrong"}).encode())
        self.assertEqual(login.status, 401)
        self.assertIn("WWW-Authenticate", dict(login.headers))

    def test_bearer_scheme_is_case_insensitive(self):
        token = self.env.token_for("alice")
        for scheme in ("Bearer", "bearer", "BEARER", "bEaReR"):
            resp = self.call("GET", "/api/invoices/101", {"Authorization": f"{scheme} {token}"})
            self.assertEqual(resp.status, 200, scheme)
        for value in (f"Basic {token}", "Bearer", "Bearer ", token):
            self.assertEqual(self.call("GET", "/api/invoices/101", {"Authorization": value}).status, 401, value)

    def test_unknown_user_costs_one_pbkdf2_run_too(self):
        with unittest.mock.patch.object(self.core, "hash_password", wraps=self.core.hash_password) as spy:
            self.assertIsNone(self.env.check_password("nobody", "x"))
            self.assertEqual(spy.call_count, 1)
            self.assertIsNone(self.env.check_password("alice", "x"))
            self.assertEqual(spy.call_count, 2)
            self.assertIsNotNone(self.env.check_password("alice", "alice-lab-password"))

    def test_failed_import_leaves_nothing_extracted(self):
        imports = self.env.sandbox / "imports"
        resp = self.call("POST", "/api/import/zip", self.alice(), body=lying_zip())
        self.assertEqual(resp.status, 400)  # zipfile stops at the declared size, then the CRC fails
        self.assertEqual([p for p in imports.rglob("*") if p.is_file()] if imports.exists() else [], [])
        self.assertEqual(list(imports.iterdir()) if imports.exists() else [], [])
        def hit_the_cap(zf, infos, dest):  # writes a partial file, then reports the inflate cap
            (dest / "partial.bin").write_bytes(b"\0" * 1024)
            return None
        with unittest.mock.patch.object(self.fixed.App, "_extract", side_effect=hit_the_cap) as extract:
            capped = self.call("POST", "/api/import/zip", self.alice(), body=lying_zip())
        extract.assert_called_once()
        self.assertEqual(capped.status, 413)
        self.assertEqual(list(imports.iterdir()) if imports.exists() else [], [])

    def test_webhook_timestamp_must_be_ascii_digits(self):
        for stamp in ("1\u00b2", "\u0661\u0662\u0663", "+1", " 1", "1e3", ""):
            resp = self.call("POST", "/webhooks/events", {"webhook-id": "m", "webhook-timestamp": stamp})
            self.assertEqual(resp.status, 401, repr(stamp))
        self.assertEqual(self.env.log, [])

    def test_strict_framing_rules(self):
        import email.message
        def msg(*pairs):
            m = email.message.Message()
            for k, v in pairs:
                m[k] = v
            return m
        strict = self.core.strict_body_length
        self.assertEqual(strict(msg()), (0, 0, ""))
        self.assertEqual(strict(msg(("Content-Length", "12")))[0], 12)
        for pairs in ((("Content-Length", "-1"),), (("Content-Length", "4x"),), (("Content-Length", "+5"),),
                      (("Content-Length", "1\u00b2"),), (("Content-Length", "5, 5"),),
                      (("Content-Length", "5"), ("Content-Length", "5")),
                      (("Content-Length", "0"), ("Content-Length", "52")),
                      (("Transfer-Encoding", "chunked"),),
                      (("Transfer-Encoding", "chunked"), ("Content-Length", "4"))):
            length, status, reason = strict(msg(*pairs))
            self.assertIsNone(length, pairs)
            self.assertEqual(status, 400, pairs)
            self.assertTrue(reason)
        self.assertEqual(strict(msg(("Content-Length", str(self.core.MAX_DECLARED_LENGTH + 1))))[1], 413)
        self.assertEqual(self.core.lax_body_length(msg(("Content-Length", "-1"))), -1)

    def test_strict_field_line_rules(self):
        check = self.core.strict_line_problem
        start = b"POST /api/notes HTTP/1.1\r\n"
        good = [b"Host: 127.0.0.1\r\n", b"X-Tab:\tvalue\r\n", b"X-Obs: caf\xe9\r\n", b"Empty:\r\n"]
        self.assertIsNone(check([start, *good, b"\r\n"]))
        bad = {b"Content-Length : 5\r\n": "whitespace", b"Transfer-Encoding\t: chunked\r\n": "whitespace",
               b"X-Pad: a\rContent-Length: 5\r\n": "bare CR", b"X-Pad: a\r\r\n": "bare CR",
               b"X-Pad: a\n": "bare CR or LF", b"\n": "bare LF ending the header section",
               b" folded\r\n": "folding", b"\tfolded\r\n": "folding",
               b"X-Nul: a\x00b\r\n": "invalid field line", b"X-Vt: a\x0bb\r\n": "invalid field line",
               b"X-Del: a\x7f\r\n": "invalid field line", b"Bad(Name): x\r\n": "invalid field line",
               b": novalue\r\n": "invalid field line", b"NoColon\r\n": "invalid field line"}
        for line, word in bad.items():
            reason = check([start, b"Host: 127.0.0.1\r\n", line, b"\r\n"])
            self.assertIsNotNone(reason, line)
            self.assertIn(word, reason, line)
        for request_line in (b"GET /x\rHTTP/1.1\r\n", b"GET /x HTTP/1.1\n", b"GET  /x HTTP/1.1\r\n",
                             b"GET /\x00 HTTP/1.1\r\n"):
            self.assertIn("request line", check([request_line, b"\r\n"]), request_line)

    def test_host_and_singleton_field_rules(self):
        import email.message
        def msg(*pairs):
            m = email.message.Message()
            for k, v in pairs:
                m[k] = v
            return m
        check = self.core.strict_field_problem
        for host in ("127.0.0.1:8080", "app.example.test", "[::1]:443", "a", "a:65535", "a:"):
            self.assertIsNone(check(msg(("Host", host)), "HTTP/1.1"), host)
        self.assertIn("Host", check(msg(), "HTTP/1.1"))
        self.assertIsNone(check(msg(), "HTTP/1.0"))
        for host in ("a b@c", "a@b", "", "x/y", "a:65536", "a:99999"):
            self.assertIn("invalid Host", check(msg(("Host", host)), "HTTP/1.1"), host)
        for name in self.core.SINGLETON_FIELDS:
            self.assertIn(f"more than one {name}", check(msg(("Host", "a"), (name, "1"), (name, "2")), "HTTP/1.1")
                          if name != "host" else check(msg(("Host", "a"), ("Host", "b")), "HTTP/1.1"), name)

    def test_concurrent_login_failures_check_the_password_at_most_five_times(self):
        import threading
        calls, lock, real = [0], threading.Lock(), self.env.check_password
        def slow(username, password):
            with lock:
                calls[0] += 1
            return real(username, password)
        self.env.check_password = slow
        barrier, statuses = threading.Barrier(20), []
        def attempt(i):
            barrier.wait()
            body = json.dumps({"username": "bob", "password": f"w{i}"}).encode()
            statuses.append(self.app.handle(self.core.Request("POST", "/login", {}, io.BytesIO(body), len(body))).status)
        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(calls[0], 5)
        self.assertEqual(sorted(statuses), [401] * 5 + [429] * 15)
        self.assertEqual(len(self.app.login_failures[("account+client", "bob", "127.0.0.1")]), 5)

    def test_successful_login_takes_its_reservation_back(self):
        body = json.dumps({"username": "alice", "password": "alice-lab-password"}).encode()
        self.assertEqual(self.call("POST", "/login", body=body).status, 200)
        self.assertEqual(self.app.login_failures, {})

    def test_oversized_numeric_ids_are_404(self):
        alice, carol = self.env.token_for("alice"), self.env.token_for("carol")
        big = "1" * 5000
        for method, path, token in (("GET", f"/api/invoices/{big}", alice), ("PUT", f"/api/invoices/{big}", alice),
                                    ("GET", f"/api/users/{big}", alice), ("GET", f"/api/reports/{big}", alice),
                                    ("POST", f"/api/admin/users/{big}/disable", carol),
                                    ("GET", "/api/invoices/\u0661\u0660\u0661", alice)):
            self.assertEqual(self.call(method, path, {"Authorization": f"Bearer {token}"}).status, 404, path[:30])
        self.assertEqual(self.env.log, [])

    def test_archive_contents_that_cannot_be_extracted_are_400(self):
        imports = self.env.sandbox / "imports"
        for label, data in self.lab.archive_content_probes().items():
            resp = self.call("POST", "/api/import/zip", self.alice(), body=data)
            self.assertEqual(resp.status, 400, label)
            self.assertEqual(dict(resp.headers)["Content-Type"], "application/problem+json", label)
        self.assertEqual([p for p in imports.rglob("*") if p.is_file()] if imports.exists() else [], [])
        self.assertEqual(self.env.log, [])

    def test_anonymous_state_is_bounded(self):
        for _ in range(self.fixed.MAX_ANON_SESSIONS + 50):
            self.call("POST", "/session")
            self.call("GET", "/oauth/login")
        # One client address keeps only its own few, the newest ones.
        self.assertEqual(len(self.app.sessions), self.fixed.MAX_ANON_SESSIONS_PER_CLIENT)
        self.assertEqual(len(self.app.oauth_tx), self.fixed.MAX_OAUTH_TX_PER_CLIENT)
        # Many addresses fill the global caps; then new ones are refused (429),
        # and nothing anyone already holds is evicted.
        clients = [f"127.0.{i // 250 + 5}.{i % 250 + 1}" for i in range(self.fixed.MAX_ANON_SESSIONS + 10)]
        statuses = [self.call("POST", "/session", client=c).status for c in clients]
        self.assertEqual(len(self.app.sessions), self.fixed.MAX_ANON_SESSIONS)
        self.assertEqual(statuses.count(429), len(clients) + self.fixed.MAX_ANON_SESSIONS_PER_CLIENT
                         - self.fixed.MAX_ANON_SESSIONS)
        login = self.call("POST", "/login", body=json.dumps({"username": "alice",
                                                             "password": "alice-lab-password"}).encode())
        self.assertEqual(login.status, 200)  # an authenticated session is added, not refused
        self.assertEqual(len(self.app.sessions), self.fixed.MAX_ANON_SESSIONS + 1)
        self.env.clock.advance(self.fixed.OAUTH_TX_TTL + 1)
        self.call("GET", "/oauth/login")
        self.assertEqual(len(self.app.oauth_tx), 1)

    def test_one_client_cannot_evict_another_clients_login(self):
        victim = self.call("GET", "/oauth/login", client="127.0.0.2")
        tx_id = dict(victim.headers)["Set-Cookie"].split(";")[0].split("=", 1)[1]
        statuses = [self.call("GET", "/oauth/login", client=f"127.0.1.{i % 250 + 1}").status
                    for i in range(self.fixed.MAX_OAUTH_TX + 50)]
        self.assertIn(tx_id, self.app.oauth_tx)
        self.assertIn(429, statuses)
        self.assertLessEqual(len(self.app.oauth_tx), self.fixed.MAX_OAUTH_TX)

    def test_sessions_per_user_are_bounded(self):
        body = json.dumps({"username": "alice", "password": "alice-lab-password"}).encode()
        with unittest.mock.patch.object(self.env, "check_password", return_value=self.env.users[1]):
            for _ in range(self.fixed.MAX_SESSIONS_PER_USER + 5):
                self.assertEqual(self.call("POST", "/login", body=body).status, 200)
        self.assertEqual(len(self.app.sessions), self.fixed.MAX_SESSIONS_PER_USER)

    def test_concurrent_session_writes_with_a_large_store_are_not_5xx(self):
        import threading
        now = self.env.clock.now()
        for i in range(100_000):  # live authenticated sessions, as if from repeated logins
            sid = f"pre-{i}"
            self.app.sessions[sid] = {"user_id": 1, "created": now, "last_seen": now, "client": "127.0.0.1"}
        self.env.clock.advance(self.fixed.SESSION_SWEEP_INTERVAL + 1)  # the first write sweeps
        barrier, statuses = threading.Barrier(30), []
        def start(i):
            barrier.wait()
            statuses.append(self.call("POST", "/session", client=f"127.0.2.{i + 1}").status)
        for _ in range(3):
            threads = [threading.Thread(target=start, args=(i,)) for i in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(sorted(set(statuses)), [200])
        self.assertEqual(self.env.log, [])

    def test_webhook_replay_cache_holds_under_concurrency(self):
        import threading
        now = int(self.env.clock.now())
        for i in range(200_000):
            self.app.seen_webhooks[f"pre-{i}"] = now + 600
        body = b'{"type":"invoice.paid"}'
        headers = self.lab.webhook_headers(self.env, "msg_once", now, body)
        barrier = threading.Barrier(20)
        def send():
            barrier.wait()
            self.call("POST", "/webhooks/events", headers, body)
        threads = [threading.Thread(target=send) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.env.events.count("msg_once"), 1)
        self.assertEqual(len(self.app.seen_webhooks), 200_001)
        self.env.clock.advance(601)
        later = self.lab.webhook_headers(self.env, "msg_later", int(self.env.clock.now()), body)
        self.assertEqual(self.call("POST", "/webhooks/events", later, body).status, 200)
        self.assertEqual(list(self.app.seen_webhooks), ["msg_later"])  # expired ids pruned in place

    def test_storage_needs_a_token_and_fits_a_quota(self):
        png = self.lab.tiny_png()
        self.assertEqual(self.call("POST", "/api/upload/avatar?filename=a.png", body=png).status, 401)
        self.assertEqual(self.call("POST", "/api/import/zip", body=self.lab.make_zip({"a": b"x"})).status, 401)
        self.assertEqual(self.call("POST", "/api/upload/avatar?filename=a.png", self.alice(), png).status, 201)
        self.app.stored_bytes[1] = self.fixed.MAX_STORED_BYTES_PER_USER - 10
        self.assertEqual(self.call("POST", "/api/upload/avatar?filename=a.png", self.alice(), png).status, 413)
        bob = {"Authorization": f"Bearer {self.env.token_for('bob')}"}
        self.assertEqual(self.call("POST", "/api/upload/avatar?filename=a.png", bob, png).status, 201)

    def test_short_body_is_refused_before_the_route_runs(self):
        req = self.core.Request("POST", "/api/notes", {}, io.BytesIO(b'{"a":1}'), 100)
        with self.assertRaises(self.core.RequestAborted) as raised:
            self.app.handle(req)
        self.assertEqual(raised.exception.status, 400)
        lax = self.core.Request("POST", "/api/notes", {}, io.BytesIO(b'{"a":1}'), 100, strict=False)
        self.assertEqual(lax.body(), b'{"a":1}')  # the vulnerable twin's framing
        self.assertEqual(self.env.log, [])

    def test_graphql_variables_are_coerced(self):
        doc = "query($i: Int!) { user(id: $i) { id } }"
        def post(payload):
            resp = self.call("POST", "/graphql", body=json.dumps(payload).encode())
            return resp.status, json.loads(resp.body)
        try:
            import graphql  # noqa: F401
        except ImportError:
            self.skipTest("graphql-core is not installed")
        self.assertEqual(post({"query": doc, "variables": {"i": 1}}), (200, {"data": {"user": {"id": 1}}}))
        for variables in ({"i": "x"}, {}, None, ["i"], "i=1"):
            status, body = post({"query": doc, "variables": variables})
            self.assertEqual(status, 400, variables)
            self.assertTrue(body["errors"], variables)

    def test_continue_is_offered_only_within_the_route_limit(self):
        allowed = self.app.continue_allowed
        self.assertTrue(allowed("POST", "/login", 100))
        self.assertFalse(allowed("POST", "/login", 16 * 1024 + 1))
        self.assertTrue(allowed("POST", "/api/import/zip", 1024 * 1024))
        self.assertFalse(allowed("POST", "/nope", 1))

    def test_unparseable_target_is_a_400_not_a_dropped_connection(self):
        server, base = self.core.serve(self.app)
        try:
            replies = self.lab.raw_exchange(base, b"GET http://[::1/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual([r["status"] for r in replies], [400])

    def test_leading_garbage_lines_and_old_versions_get_an_answer(self):
        server, base = self.core.serve(self.app)
        try:
            for data, status in ((b"\r\n\r\nGET /api/items HTTP/1.1\r\nHost: x\r\n\r\n", 400),
                                 (b"\nGET /api/items HTTP/1.1\r\nHost: x\r\n\r\n", 400),
                                 (b" \r\nGET /api/items HTTP/1.1\r\nHost: x\r\n\r\n", 400), (b"\r\n\r\n", 400),
                                 (b"\r\nGET /api/items HTTP/1.1\r\nHost: x\r\n\r\n", 200),
                                 (b"GET /api/items HTTP/0.9\r\nHost: x\r\n\r\n", 505),
                                 (b"GET /api/items HTTP/1.2\r\nHost: x\r\n\r\n", 505),
                                 (b"GET /api/items HTTP/1.0\r\n\r\n", 200)):
                replies = self.lab.raw_exchange(base, data)
                self.assertEqual([r["status"] for r in replies], [status], data)
        finally:
            server.shutdown()
            server.server_close()

    def test_trickled_head_is_closed_at_the_deadline(self):
        import socket
        import time
        with unittest.mock.patch.object(self.core, "HEAD_DEADLINE", 1.5):
            server, base = self.core.serve(self.app)
            try:
                with self.lab.loopback_connect(base, 10) as s:
                    s.sendall(b"GET /api/items HTTP/1.1\r\nHost: x\r\nX-A: ")
                    started, got = time.monotonic(), b""
                    while time.monotonic() - started < 6:
                        try:
                            s.sendall(b"a")
                        except OSError:
                            break
                        closed, more = self.lab._wait_for_close(s, 0.5)
                        got += more
                        if closed:
                            break
                    self.assertLess(time.monotonic() - started, 4)
                self.assertEqual([r["status"] for r in self.lab.parse_replies(got)], [408])
            finally:
                server.shutdown()
                server.server_close()

    def test_default_body_cap_applies_before_authentication(self):
        big = b"{" + b" " * (16 * 1024) + b"}"
        for method, path in (("POST", "/login"), ("POST", "/api/token/refresh"), ("PATCH", "/api/users/me"),
                             ("PUT", "/api/invoices/101"), ("POST", "/session"), ("POST", "/api/admin/users/2/disable")):
            self.assertEqual(self.call(method, path, body=big).status, 413, path)
        self.assertEqual(self.call("POST", "/login", body=b"{}").status, 401)

    def test_disabling_a_user_ends_every_credential(self):
        carol, bob = self.env.token_for("carol"), self.env.token_for("bob")
        login = self.call("POST", "/login", body=json.dumps({"username": "bob", "password": "bob-lab-password"}).encode())
        sid = dict(login.headers)["Set-Cookie"].split(";")[0]
        refresh = json.loads(self.call("POST", "/api/token/issue", {"Authorization": f"Bearer {bob}"}).body)
        self.assertEqual(self.call("POST", "/api/admin/users/2/disable", {"Authorization": f"Bearer {carol}"}).status, 200)
        self.assertEqual(self.call("GET", "/api/invoices/102", {"Authorization": f"Bearer {bob}"}).status, 401)
        self.assertEqual(self.call("GET", "/me", {"Cookie": sid}).status, 401)
        self.assertNotIn(sid.split("=", 1)[1], self.app.sessions)
        self.assertEqual(self.call("POST", "/api/token/refresh", body=json.dumps(refresh).encode()).status, 400)
        self.assertEqual(self.call("POST", "/login", body=json.dumps(
            {"username": "bob", "password": "bob-lab-password"}).encode()).status, 401)
        self.assertEqual(self.call("POST", "/api/admin/users/99/disable", {"Authorization": f"Bearer {carol}"}).status,
                         404)
        self.assertEqual(self.env.log, [])

    def test_login_throttle_keys_and_window(self):
        def login(password, client="127.0.0.1", user="alice"):
            body = json.dumps({"username": user, "password": password}).encode()
            req = self.core.Request("POST", "/login", {}, io.BytesIO(body), len(body), client)
            return self.app.handle(req)
        with unittest.mock.patch.object(self.core, "hash_password", wraps=self.core.hash_password) as spy:
            self.assertEqual([login("x").status for _ in range(5)], [401] * 5)
            calls = spy.call_count
            throttled = login("alice-lab-password")
            self.assertEqual(spy.call_count, calls, "a throttled attempt must not check the password")
        self.assertEqual(throttled.status, 429)
        self.assertRegex(dict(throttled.headers)["Retry-After"], r"^\d+$")
        self.assertEqual(login("alice-lab-password", client="127.0.0.2").status, 200)
        self.assertEqual(login("bob-lab-password", user="bob").status, 200)  # another account, same client
        for i in range(15):  # per-client limit across accounts (20 failures)
            login("x", user=f"nobody{i}")
        self.assertEqual(login("bob-lab-password", user="bob").status, 429)
        self.env.clock.advance(15 * 60 + 1)
        self.assertEqual(login("alice-lab-password").status, 200)

    def test_archive_names_that_cannot_be_stored_are_400(self):
        def zipped(*names):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for name in names:
                    zf.writestr(zipfile.ZipInfo(name), b"x")
            return buf.getvalue()
        for names in (("",), ("a", "a/b.txt"), ("a/b.txt", "a"), ("n" * 300,), ("d/" + "n" * 256,),
                      ("a//b",), ("./a",), ("a/./b",), ("dup", "dup"), ("x\\y",), ("ctl\x01",),
                      ("dir/", "dir")):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)  # zipfile warns about the duplicate on purpose
                data = zipped(*names)
            resp = self.call("POST", "/api/import/zip", self.alice(), body=data)
            self.assertEqual(resp.status, 400, names)
            self.assertEqual(dict(resp.headers)["Content-Type"], "application/problem+json", names)
        self.assertEqual(self.call("POST", "/api/import/zip", self.alice(), body=zipped("dir/", "dir/a.txt", "n" * 255)).status, 201)
        self.assertEqual(self.env.log, [])


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_permissions_and_triggers(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read$")
        self.assertNotIn("pull_request_target", self.text)
        self.assertNotRegex(self.text, r":\s*write(-all)?\b")
        self.assertEqual(self.text.count("permissions:"), 1)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("id-token", self.text)
        for path in ("'WebAppSecurity/labs/secure-api/**'", "'tools/tests/test_secure_api_lab.py'",
                     "'.github/workflows/secure-api-lab.yml'"):
            self.assertEqual(self.text.count(path), 2, path)
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("runs-on: ubuntu-24.04", self.text)

    def test_actions_are_sha_pinned(self):
        uses = [line for line in self.text.splitlines() if "uses:" in line]
        self.assertTrue(uses)
        for line in uses:
            self.assertRegex(line, SHA_PIN)
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("actions/upload-artifact@", self.text)

    def test_producing_evidence_skip_only_in_lab_workflow(self):
        self.assertIn(f"{PRODUCING}=1", self.text)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            if path != WORKFLOW:
                self.assertNotIn(PRODUCING, path.read_text(encoding="utf-8"), path.name)
        self.assertIn("--require-complete", self.text)
        self.assertIn("--require-hashes", self.text)
        self.assertIn("--only-binary=:all:", self.text)

    def test_guide_tests_watch_the_lab(self):
        self.assertIn("'WebAppSecurity/labs/**'", GUIDE_TESTS.read_text(encoding="utf-8"))


class EvidenceClaimTests(unittest.TestCase):
    """README may only claim what committed evidence shows."""

    def setUp(self):
        self.readme = (LAB / "README.md").read_text(encoding="utf-8")

    def test_docs_never_overclaim(self):
        text = self.readme.lower()
        for phrase in ("production-ready", "production-verified", "verified against live", "verified in production",
                       "fully secure", "guarantees", "unhackable", "certified"):
            self.assertNotIn(phrase, text, phrase)
        for phrase in ("synthetic", "illustrative", "loopback", "intentionally vulnerable"):
            self.assertIn(phrase, text)

    def test_readme_lists_every_case(self):
        for case in read_manifest()["cases"]:
            self.assertIn(f"`{case['id']}`", self.readme, case["id"])

    def test_readme_observed_rows_are_backed_by_evidence(self):
        rows = re.findall(r"^\| `([a-z0-9-]+)` \|.*\| observed (pass|fail) \|$", self.readme, re.M)
        files = committed_evidence()
        if not files:
            self.assertEqual(rows, [], "README claims observations without evidence")
            self.assertNotRegex(self.readme, r"passed in CI run \d+")
            return
        evidence = json.loads(files[-1].read_text(encoding="utf-8"))
        status = {r["id"]: r["status"] for r in evidence["results"]}
        self.assertEqual(sorted(case for case, _ in rows), sorted(status))
        for case_id, claimed in rows:
            self.assertEqual(status.get(case_id), claimed, case_id)
        self.assertIn(evidence["ci_run_url"] or "", self.readme)
        passed = sum(1 for s in status.values() if s == "pass")
        self.assertIn(f"{passed} of {len(status)} cases passed in CI run", self.readme)

    def test_committed_evidence_matches_current_inputs(self):
        # The secure-api-lab workflow sets this so a code change can still
        # produce fresh evidence; guide-tests and `make tests` keep enforcing
        # it, so stale evidence cannot be merged.
        if os.environ.get(PRODUCING) == "1":
            self.skipTest("CI run is producing fresh evidence")
        manifest = read_manifest()
        for path in committed_evidence():
            self.assertRegex(path.name, r"^ci-run-\d+\.json$")
            evidence = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(evidence["evidence_origin"], "ci-observed", path.name)
            self.assertRegex(evidence["ci_run_url"] or "", r"^https://github\.com/.+/actions/runs/\d+$")
            self.assertIn(path.stem.split("-")[-1], evidence["ci_run_url"])
            recorded = {row["path"]: row["sha256"] for row in evidence["inputs"]}
            self.assertEqual(recorded, manifest["sha256"], f"{path.name} is stale: input hashes changed")
            self.assertEqual([r["id"] for r in evidence["results"]], [c["id"] for c in manifest["cases"]])
            self.assertEqual(evidence["dependencies"]["installed"], manifest["dependencies"])
            self.assertEqual(evidence["runner"]["isolation"], "unshare -rn")
            self.assertEqual(evidence["runner"]["bound_hosts"], ["127.0.0.1"])
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])
            for row in evidence["results"]:
                self.assertEqual(row["status"], "pass", row["id"])
                if row["kind"] != "isolation":
                    self.assertTrue(row["observed"]["vulnerable"]["flaw_detected"], row["id"])
                    self.assertFalse(row["observed"]["fixed"]["flaw_detected"], row["id"])


if __name__ == "__main__":
    unittest.main()
