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
import importlib.util
import io
import ipaddress
import json
import os
import re
import tempfile
import unittest
import unittest.mock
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
STDLIB_CASES = ("bola-read-other-user-record", "session-rotation-on-login", "webhook-replay",
                "archive-zip-slip", "error-problem-details-no-stacktrace")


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

    def test_pkce_vector_from_rfc7636_appendix_b(self):
        spec = importlib.util.spec_from_file_location("labcore_pkce", LAB / "impl/labcore.py")
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        self.assertEqual(core.pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")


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
