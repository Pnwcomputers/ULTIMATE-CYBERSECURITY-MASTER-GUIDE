"""Offline contract tests for ContainerSecurity/labs/supply-chain.

No supply-chain tool is executed here (stdlib only). These tests check the
manifest, its SHA-256 table and tool pins, the deterministic OCI fixture, the
runner's pure helpers and failure handling, the sample workflows, the CI
workflow's pins, and that the README never claims more than the committed
evidence shows.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "ContainerSecurity/labs/supply-chain"
WORKFLOW = ROOT / ".github/workflows/supply-chain-lab.yml"
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # v\d+\.\d+\.\d+$")


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, LAB / "run_lab.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_manifest() -> dict:
    return json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))


def committed_evidence() -> list[Path]:
    return sorted((LAB / "evidence").glob("*.json"))


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.m = read_manifest()
        self.lab = load("sc_lab_manifest")

    def test_hashes_cover_and_match_inputs(self):
        self.assertEqual(sorted(self.m["sha256"]), self.lab.tracked_inputs())
        for rel, digest in self.m["sha256"].items():
            self.assertEqual(hashlib.sha256((LAB / rel).read_bytes()).hexdigest(), digest, rel)

    def test_case_ids_unique_and_actions_known(self):
        ids = [c["id"] for c in self.m["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.m["cases"]:
            self.assertIn(case["kind"], self.lab.KINDS, case["id"])
            self.assertIn(case["action"], self.lab.ACTIONS, case["id"])
            self.assertTrue(case["description"], case["id"])
            for rel in case.get("inputs", []):
                self.assertIn(rel, self.m["sha256"], case["id"])
        self.assertEqual(ids[0], "isolation-probe", "the probe must run first")

    def test_every_kind_has_positive_and_negative_controls(self):
        for kind in ("sbom", "vuln", "signing", "attestation", "lint"):
            cases = [c for c in self.m["cases"] if c["kind"] == kind]
            negatives = [c for c in cases if c["id"].startswith("negative-")
                         or c["expect"].get("advisory_reported") is False
                         or c["id"].endswith("good-workflow")]
            self.assertTrue(cases and negatives and len(negatives) < len(cases), kind)

    def test_network_sensitive_cases_are_gated(self):
        for case in self.m["cases"]:
            if case["action"] in ("cosign-sign-default", "cosign-verify-default-tlog"):
                self.assertTrue(case.get("requires_isolation"), case["id"])
        # Every other signing call passes the empty signing config or --insecure-ignore-tlog.
        source = (LAB / "run_lab.py").read_text(encoding="utf-8")
        self.assertNotIn("--tlog-upload", source)
        self.assertEqual(source.count('"--yes"'), 3)
        self.assertEqual(source.count('"--signing-config", self.state["signing_config"]'), 3)

    def test_advisory_matches_fixtures(self):
        adv = self.m["advisory"]
        self.assertEqual(adv["url"], f"https://github.com/advisories/{adv['ghsa']}")
        vuln = (LAB / "fixtures/python-vulnerable/requirements.txt").read_text()
        patched = (LAB / "fixtures/python-patched/requirements.txt").read_text()
        self.assertIn(f"PyYAML=={adv['package_version']}", vuln)
        pins = re.findall(r"(?m)^PyYAML==(\S+)$", patched)
        self.assertEqual(len(pins), 1)
        as_tuple = lambda v: tuple(int(x) for x in v.split("."))
        self.assertLess(as_tuple(adv["package_version"]), as_tuple(adv["first_patched"]))
        self.assertGreaterEqual(as_tuple(pins[0]), as_tuple(adv["first_patched"]))

    def test_tool_pins_are_exact_and_consistent(self):
        self.assertEqual(set(self.m["tool_versions"]), set(self.lab.TOOLS))
        for name, spec in self.m["tools"].items():
            self.assertEqual(spec["version"], self.m["tool_versions"][name], name)
            self.assertRegex(spec["sha256"], r"^[0-9a-f]{64}$", name)
            self.assertTrue(spec["url"].startswith("https://github.com/"), name)
            self.assertIn(f"/download/v{spec['version']}/", spec["url"], name)
        reqs = (LAB / "requirements-supply-chain.txt").read_text()
        self.assertIn(f"zizmor=={self.m['tool_versions']['zizmor']}", reqs)
        self.assertRegex(reqs, r"--hash=sha256:[0-9a-f]{64}")

    def test_scope_statement_is_bounded(self):
        scope = self.m["scope_statement"].lower()
        for phrase in ("synthetic", "illustrative", "not an assessment", "rekor", "database"):
            self.assertIn(phrase, scope)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.m = read_manifest()
        self.lab = load("sc_lab_fixtures")

    def test_oci_fixture_is_deterministic_and_pinned(self):
        data1, digest1 = self.lab.oci_archive(self.m["oci_fixture"])
        data2, digest2 = self.lab.oci_archive(self.m["oci_fixture"])
        self.assertEqual(data1, data2)
        self.assertEqual(digest1, digest2)
        self.assertEqual(digest1, self.m["oci_fixture"]["manifest_digest"])
        self.assertEqual(hashlib.sha256(data1).hexdigest(), self.m["oci_fixture"]["archive_sha256"])

    def test_oci_archive_layout(self):
        data, digest = self.lab.oci_archive(self.m["oci_fixture"])
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            names = tf.getnames()
            self.assertEqual(names[:2], ["oci-layout", "index.json"])
            self.assertFalse(any(n.startswith(("./", "/")) or ".." in n for n in names))
            index = json.load(tf.extractfile("index.json"))
            self.assertEqual(index["manifests"][0]["digest"], digest)
            for name in names:
                if name.startswith("blobs/sha256/"):
                    blob = tf.extractfile(name).read()
                    self.assertEqual("blobs/sha256/" + hashlib.sha256(blob).hexdigest(), name)
        dotted, _ = self.lab.oci_archive(self.m["oci_fixture"], dot_entry=True)
        with tarfile.open(fileobj=io.BytesIO(dotted)) as tf:
            self.assertEqual(tf.getnames()[0], ".")  # tarfile normalizes "./"

    def test_fixtures_use_reserved_values(self):
        for path in (LAB / "fixtures").rglob("*"):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                self.assertTrue(any(ipaddress.ip_address(ip) in n for n in RESERVED_NETS), f"{path}: {ip}")
            for host in re.findall(r"https?://([A-Za-z0-9.-]+)", text):
                self.assertTrue(host.endswith((".test", ".invalid")), f"{path}: {host}")
        self.assertIn("192.0.2.1", self.lab.PROBE)

    def test_predicate_has_slsa_build_l1_required_fields(self):
        pred = json.loads((LAB / self.m["signing"]["predicate"]).read_text())
        self.assertEqual(set(pred), {"buildDefinition", "runDetails"})
        self.assertIn("buildType", pred["buildDefinition"])
        self.assertIn("externalParameters", pred["buildDefinition"])
        self.assertIn("id", pred["runDetails"]["builder"])

    def test_sample_workflows_are_outside_github_workflows(self):
        bad = (LAB / "fixtures/workflows/bad-workflow.yml").read_text()
        good = (LAB / "fixtures/workflows/good-workflow.yml").read_text()
        self.assertIn("pull_request_target", bad)
        self.assertIn("permissions: write-all", bad)
        self.assertIn("uses: actions/checkout@v4", bad)
        self.assertIn("run: echo \"Title ${{ github.event.pull_request.title }}\"", bad)
        self.assertNotIn("pull_request_target", good)
        self.assertIn("persist-credentials: false", good)
        for line in good.splitlines():
            if "uses:" in line:
                self.assertRegex(line, SHA_PIN)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("bad-sample", path.read_text(encoding="utf-8"), path.name)


class HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("sc_lab_helpers")
        cls.m = read_manifest()

    def test_check_output(self):
        self.assertEqual(self.lab.check_output({"returncode": 1, "output_contains": ["x"]},
                                               {"returncode": 1, "output": "..x.."}), [])
        self.assertTrue(self.lab.check_output({"returncode": 0}, {"returncode": 2, "output": ""}))
        self.assertTrue(self.lab.check_output({"output_contains": ["y"]}, {"output": "x"}))

    def test_sbom_checks(self):
        spdx = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
                "creationInfo": {"creators": ["Tool: syft-1.57.2"]},
                "packages": [{"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/a@1"},
                                               {"referenceType": "cpe23Type", "referenceLocator": "cpe:x"}]}]}
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"purl": "pkg:pypi/a@1"}, {"name": "f"}],
               "metadata": {"component": {"type": "file"}}}
        expect = {"spdx": {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "creators_include": ["Tool: syft-1.57.2"]},
                  "cyclonedx": {"bomFormat": "CycloneDX", "specVersion": "1.7"}, "purls": ["pkg:pypi/a@1"]}
        s, c = self.lab.spdx_summary(spdx), self.lab.cyclonedx_summary(cdx)
        self.assertEqual(self.lab.check_sbom(expect, s, c), [])
        self.assertTrue(self.lab.check_sbom({**expect, "purls": ["pkg:pypi/a@2"]}, s, c))
        self.assertTrue(self.lab.check_sbom(expect, None, c))
        self.assertTrue(self.lab.check_sbom({**expect, "cyclonedx": {"bomFormat": "CycloneDX", "specVersion": "1.5"}}, s, c))

    def test_vuln_checks(self):
        adv = self.m["advisory"]
        doc = {"matches": [{"vulnerability": {"id": adv["ghsa"], "severity": "Critical", "fix": {"versions": ["5.4"]}},
                            "relatedVulnerabilities": [{"id": adv["cve"]}],
                            "artifact": {"name": "pyyaml", "version": "5.3.1"}}]}
        rows = self.lab.grype_matches(doc)
        pos = {"returncode": 2, "advisory": adv, "advisory_reported": True}
        neg = {"returncode": 0, "advisory": adv, "advisory_reported": False}
        self.assertEqual(self.lab.check_vuln(pos, {"returncode": 2, "matches": rows}), [])
        self.assertTrue(self.lab.check_vuln(pos, {"returncode": 2, "matches": []}))
        self.assertTrue(self.lab.check_vuln(neg, {"returncode": 0, "matches": rows}))
        self.assertEqual(self.lab.check_vuln(neg, {"returncode": 0, "matches": []}), [])
        # A CVE-keyed match with the GHSA only in related IDs still counts.
        cve_keyed = [{**rows[0], "id": adv["cve"], "related": [adv["ghsa"]]}]
        self.assertTrue(self.lab.advisory_hit(cve_keyed, adv))

    def test_bundle_summary_decodes_statement(self):
        statement = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://slsa.dev/provenance/v1",
                     "subject": [{"name": "a", "digest": {"sha256": "00"}}], "predicate": {}}
        doc = {"mediaType": "m", "verificationMaterial": {"publicKey": {}},
               "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                                "payload": base64.b64encode(json.dumps(statement).encode()).decode()}}
        summary = self.lab.bundle_summary(doc)
        self.assertEqual(summary["statement"]["predicateType"], "https://slsa.dev/provenance/v1")
        self.assertEqual(self.lab.compare_fields({"statement": {"_type": statement["_type"]}}, summary), [])
        self.assertTrue(self.lab.compare_fields({"verificationMaterial": ["publicKey", "tlogEntries"]}, summary))

    def test_parse_versions(self):
        p = self.lab.parse_version
        self.assertEqual(p("syft", "Application:   syft\nVersion:       1.57.2\n"), "1.57.2")
        self.assertEqual(p("grype", "Version:             0.122.1\nSyft Version:        v1.57.2\n"), "0.122.1")
        self.assertEqual(p("cosign", "GitVersion:    v3.1.6\n"), "3.1.6")
        self.assertEqual(p("zizmor", "zizmor 1.33.1\n"), "1.33.1")
        self.assertEqual(p("actionlint", "1.7.12\ninstalled by downloading\n"), "1.7.12")
        self.assertIsNone(p("cosign", ""))

    def test_zizmor_idents_skip_ignored(self):
        doc = [{"ident": "b"}, {"ident": "a"}, {"ident": "a"}, {"ident": "c", "ignored": True}]
        self.assertEqual(self.lab.zizmor_idents(doc), ["a", "b"])


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("sc_lab_runner")

    def quiet_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.lab.main(argv)

    def missing_tools(self, tmp: str) -> list[str]:
        args = ["--isolate", "none"]
        for tool in self.lab.TOOLS:
            args += [f"--{tool}", str(Path(tmp) / f"no-such-{tool}")]
        return args

    def test_runner_refuses_existing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            out.write_text("{}")
            self.assertEqual(self.quiet_main(["--evidence", str(out)]), 2)
            self.assertEqual(out.read_text(), "{}")

    def test_unknown_kind_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.quiet_main(["--evidence", str(Path(tmp) / "e.json"), "--kinds", "bogus"]), 2)

    def test_missing_tools_are_errors_not_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            rc = self.quiet_main(["--evidence", str(out), "--kinds", "signing,lint", "--require-complete",
                                  *self.missing_tools(tmp)])
            self.assertEqual(rc, 1)
            ev = json.loads(out.read_text())
            self.assertEqual(ev["evidence_origin"], "ci-observed" if os.environ.get("GITHUB_RUN_ID") else "local-observed")
            self.assertEqual(ev["summary"]["overall"], "fail")
            self.assertFalse(ev["summary"]["package_pins_match"])
            ran = [r for r in ev["results"] if r["kind"] in ("signing", "lint")]
            self.assertTrue(ran)
            self.assertFalse(any(r["status"] == "pass" for r in ran))
            self.assertTrue(all(r["status"] == "not-run" for r in ev["results"] if r["kind"] in ("sbom", "vuln")))
            # --isolate none means the probe fails and the gated cases never run.
            probe = next(r for r in ev["results"] if r["id"] == "isolation-probe")
            self.assertEqual(probe["status"], "fail")
            for r in ev["results"]:
                if r["id"].startswith("documented-"):
                    self.assertEqual(r["status"], "not-run", r["id"])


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
        for path in ("'ContainerSecurity/labs/supply-chain/**'", "'tools/tests/test_supply_chain_lab.py'",
                     "'.github/workflows/supply-chain-lab.yml'"):
            self.assertEqual(self.text.count(path), 2, path)
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("runs-on: ubuntu-24.04", self.text)

    def test_actions_are_sha_pinned_with_repo_pins(self):
        uses = [l for l in self.text.splitlines() if "uses:" in l]
        self.assertTrue(uses)
        for line in uses:
            self.assertRegex(line, SHA_PIN)
        self.assertIn("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", self.text)
        self.assertIn("persist-credentials: false", self.text)

    def test_producing_evidence_skip_only_in_lab_workflow(self):
        self.assertIn("PNWC_SUPPLY_CHAIN_PRODUCING_EVIDENCE=1", self.text)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            if path != WORKFLOW:
                self.assertNotIn("PNWC_SUPPLY_CHAIN_PRODUCING_EVIDENCE", path.read_text(encoding="utf-8"), path.name)
        self.assertIn("--require-complete", self.text)
        self.assertIn("--require-hashes", self.text)


class EvidenceClaimTests(unittest.TestCase):
    """README may only claim what committed evidence shows."""

    def setUp(self):
        self.readme = (LAB / "README.md").read_text(encoding="utf-8")

    def test_docs_never_overclaim(self):
        text = self.readme.lower()
        for phrase in ("production-verified", "verified against live", "verified in production",
                       "slsa level 3", "slsa build l3", "fully secure", "guarantees"):
            self.assertNotIn(phrase, text, phrase)
        self.assertIn("synthetic", text)
        self.assertIn("illustrative", text)

    def test_readme_lists_every_case(self):
        for case in read_manifest()["cases"]:
            self.assertIn(f"`{case['id']}`", self.readme, case["id"])

    def test_readme_observed_rows_are_backed_by_evidence(self):
        rows = re.findall(r"^\| `([a-z0-9.-]+)` \|.*\| observed (pass|fail) \|", self.readme, re.M)
        files = committed_evidence()
        if not files:
            self.assertEqual(rows, [], "README claims observations without evidence")
            return
        evidence = json.loads(files[-1].read_text(encoding="utf-8"))
        status = {r["id"]: r["status"] for r in evidence["results"]}
        self.assertTrue(rows, "evidence committed but README shows no observed rows")
        for case_id, claimed in rows:
            self.assertEqual(status.get(case_id), claimed, case_id)
        self.assertIn(evidence["ci_run_url"] or "", self.readme)

    def test_committed_evidence_matches_current_inputs(self):
        # The supply-chain-lab workflow sets this so a fixture change can still
        # produce fresh evidence; guide-tests and `make tests` keep enforcing
        # it, so stale evidence cannot be merged.
        if os.environ.get("PNWC_SUPPLY_CHAIN_PRODUCING_EVIDENCE") == "1":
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
            self.assertEqual(evidence["tools"]["installed"], manifest["tool_versions"])
            self.assertEqual(evidence["runner"]["isolation"], "unshare -rn")
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])
            self.assertTrue(all(r["status"] == "pass" for r in evidence["results"]))


if __name__ == "__main__":
    unittest.main()
