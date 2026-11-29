"""Offline contract tests for ContainerSecurity/labs/k8s-admission.

Stdlib only; no kubectl, kind or cluster is used. These tests check the
manifest, its SHA-256 table, image and tool pins (including that the workflow
uses the same pins), reserved example values, the runner's pure helpers and
safety guards, and that the README never claims more than the committed
evidence shows.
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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "ContainerSecurity/labs/k8s-admission"
WORKFLOW = ROOT / ".github/workflows/k8s-admission-lab.yml"
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DIGEST_REF = re.compile(r"^[a-z0-9./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$")


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, LAB / "run_lab.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_manifest() -> dict:
    return json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))


def committed_evidence() -> list[Path]:
    return sorted((LAB / "evidence").glob("*.json"))


def yaml_files() -> list[Path]:
    return sorted((LAB / "manifests").rglob("*.yaml")) + [LAB / "kind-config.yaml"]


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()
        self.lab = load("k8s_admission_manifest")

    def test_hashes_cover_and_match_inputs(self):
        self.assertEqual(sorted(self.manifest["sha256"]), self.lab.tracked_inputs(self.manifest))
        for rel, digest in self.manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((LAB / rel).read_bytes()).hexdigest(), digest, rel)

    def test_every_manifest_file_is_used(self):
        on_disk = {p.relative_to(LAB).as_posix() for p in yaml_files()}
        self.assertEqual(on_disk, set(self.manifest["sha256"]))

    def test_case_ids_kinds_and_types(self):
        ids = [c["id"] for c in self.manifest["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.manifest["cases"]:
            self.assertIn(case["kind"], self.lab.KINDS, case["id"])
            self.assertIn(case["type"], self.lab.TYPES, case["id"])
            self.assertTrue(case["id"].startswith(case["kind"] + "-"), case["id"])
            self.assertRegex(case["id"], r"^[a-z0-9-]+$")
            self.assertTrue(case["description"].strip(), case["id"])
        per_kind = {k: [c for c in self.manifest["cases"] if c["kind"] == k] for k in self.lab.KINDS}
        self.assertTrue(all(per_kind.values()), "every kind needs cases")

    def test_each_kind_has_paired_controls(self):
        cases = self.manifest["cases"]
        for kind in ("psa", "vap"):
            rcs = {c["expect"].get("returncode") for c in cases if c["kind"] == kind and c["type"] == "create"}
            self.assertEqual(rcs, {0, 1}, f"{kind} needs an admitted and a rejected case")
        rbac = {c["expect"]["returncode"] for c in cases if c["kind"] == "rbac"}
        self.assertEqual(rbac, {0, 1})
        states = {c["expect"]["state"] for c in cases if c["kind"] == "netpol"}
        self.assertEqual(states, {"reachable", "blocked"})

    def test_netpol_order_baseline_deny_allow(self):
        net = [c for c in self.manifest["cases"] if c["kind"] == "netpol"]
        applied = [a for c in net for a in c.get("apply", [])]
        self.assertEqual(applied, ["manifests/netpol/default-deny-ingress.yaml",
                                   "manifests/netpol/allow-web-from-access.yaml"])
        self.assertEqual(net[0]["expect"]["state"], "reachable", "baseline positive control first")
        # Cases that must never see the other state are strict.
        for case in net:
            if case["client"] == "client-denied" and case["expect"]["state"] == "blocked":
                self.assertTrue(case["expect"].get("strict"), case["id"])

    def test_referenced_files_exist(self):
        for rel in self.lab.tracked_inputs(self.manifest):
            self.assertTrue((LAB / rel).is_file(), rel)

    def test_namespaces_declared_and_waited_for(self):
        text = (LAB / "manifests/namespaces.yaml").read_text(encoding="utf-8")
        declared = re.findall(r"(?m)^  name: (\S+)$", text)
        self.assertEqual(sorted(declared), sorted(self.manifest["setup"]["namespaces"]))
        for path in yaml_files():
            for ns in re.findall(r"(?m)^\s+namespace: (\S+)$", path.read_text(encoding="utf-8")):
                self.assertIn(ns, declared, path.name)
        self.assertNotIn("enforce-version: latest", text)
        self.assertIn("pod-security.kubernetes.io/enforce-version: v1.37", text)


class PinTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()
        self.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_workload_images_are_pinned_or_reserved(self):
        workload = self.manifest["images"]["workload"]
        self.assertRegex(workload, DIGEST_REF)
        for path in yaml_files():
            for image in re.findall(r"(?m)^\s+image: (\S+)$", path.read_text(encoding="utf-8")):
                if image == workload:
                    continue
                # Only images the admission policy must reject may differ, and
                # those use a reserved registry name or the tag-only negative case.
                self.assertTrue(image.startswith("registry.example.test/") or
                                image == workload.split("@")[0], f"{path.name}: {image}")

    def test_pod_specs_disable_token_automount(self):
        for path in (LAB / "manifests").rglob("*.yaml"):
            text = path.read_text(encoding="utf-8")
            if "containers:" in text:
                self.assertIn("automountServiceAccountToken: false", text, path.name)

    def test_workflow_uses_manifest_pins(self):
        tools = self.manifest["tools"]
        self.assertIn(f"KIND_VERSION: {tools['kind']['version']}", self.workflow)
        self.assertIn(f"KIND_SHA256: {tools['kind']['sha256']}", self.workflow)
        self.assertIn(f"KUBECTL_VERSION: {tools['kubectl']['version']}", self.workflow)
        self.assertIn(f"KUBECTL_SHA256: {tools['kubectl']['sha256']}", self.workflow)
        self.assertIn(f"NODE_IMAGE: {self.manifest['images']['node']}", self.workflow)
        self.assertRegex(self.manifest["images"]["node"], DIGEST_REF)
        self.assertTrue(self.manifest["images"]["node"].startswith(
            "kindest/node:" + tools["kubernetes_server"]["version"] + "@"))
        for name in ("kind", "kubectl"):
            self.assertRegex(tools[name]["sha256"], r"^[0-9a-f]{64}$")
            self.assertIn(tools[name]["version"], tools[name]["url"])
        self.assertIn('sha256sum -c -', self.workflow)

    def test_workflow_hardening(self):
        wf = self.workflow
        self.assertRegex(wf, r"(?m)^permissions:\n  contents: read$")
        self.assertNotIn("pull_request_target", wf)
        self.assertNotIn("secrets.", wf)
        self.assertNotIn("write", re.sub(r"(?m)^\s*#.*$", "", wf).split("jobs:")[0])
        for uses in re.findall(r"uses: (\S+)", wf):
            self.assertRegex(uses, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", uses)
        self.assertIn("persist-credentials: false", wf)
        self.assertIn("PNWC_K8S_ADMISSION_PRODUCING_EVIDENCE=1", wf)
        self.assertIn("runs-on: ubuntu-24.04", wf)

    def test_kind_config_has_no_host_port_mappings(self):
        text = (LAB / "kind-config.yaml").read_text(encoding="utf-8")
        self.assertIn('apiServerAddress: "127.0.0.1"', text)
        self.assertNotIn("extraPortMappings", text)
        self.assertNotIn("disableDefaultCNI", text)


class ReservedValueTests(unittest.TestCase):
    def test_reserved_values_only(self):
        for path in [*yaml_files(), LAB / "manifest.json", LAB / "README.md"]:
            text = path.read_text(encoding="utf-8")
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                addr = ipaddress.ip_address(ip)
                self.assertTrue(addr.is_loopback or any(addr in n for n in RESERVED_NETS), f"{path.name}: {ip}")
            for domain in re.findall(r"\b[a-z0-9-]+\.example\.([a-z]+)\b", text):
                self.assertEqual(domain, "test", path.name)


class RunnerLogicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("k8s_admission_logic")

    def quiet_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.lab.main(argv)

    def test_version_parsers(self):
        self.assertEqual(self.lab.parse_kind_version("kind v0.33.0 go1.25.1 linux/amd64"), "v0.33.0")
        self.assertIsNone(self.lab.parse_kind_version("nope"))
        text = json.dumps({"clientVersion": {"gitVersion": "v1.37.3"}, "serverVersion": {"gitVersion": "v1.37.0"}})
        self.assertEqual(self.lab.parse_kubectl_versions(text), ("v1.37.3", "v1.37.0"))
        self.assertEqual(self.lab.parse_kubectl_versions("garbage"), (None, None))

    def test_compare_output(self):
        cmp = self.lab.compare_output
        self.assertEqual(cmp({"returncode": 1, "output_contains": ["x"]}, {"returncode": 1, "output": "..x.."}), [])
        self.assertTrue(cmp({"returncode": 1}, {"returncode": 0, "output": ""}))
        self.assertTrue(cmp({"returncode": 0, "output_lacks": ["Warning"]}, {"returncode": 0, "output": "Warning: x"}))

    def test_reach_state(self):
        rs = self.lab.reach_state
        self.assertEqual(rs({"returncode": 0, "output": "k8s-admission-lab-ok\n"}, "k8s-admission-lab-ok"), "reachable")
        self.assertEqual(rs({"returncode": 1, "output": "wget: download timed out"}, "k8s-admission-lab-ok"), "blocked")
        self.assertEqual(rs({"returncode": 0, "output": "other"}, "k8s-admission-lab-ok"), "unexpected")
        self.assertEqual(rs({"error": "boom"}, "k8s-admission-lab-ok"), "error")

    def test_judge_reach(self):
        jr = self.lab.judge_reach
        self.assertEqual(jr(["reachable", "blocked", "blocked", "blocked"], "blocked", 3), [])
        self.assertTrue(jr(["blocked", "blocked"], "blocked", 3), "not enough confirmations")
        self.assertTrue(jr(["blocked", "reachable", "blocked"], "blocked", 1), "flapping")
        self.assertTrue(jr(["reachable", "reachable"], "blocked", 1), "never blocked")
        self.assertTrue(jr(["blocked", "error"], "blocked", 1))
        self.assertTrue(jr(["reachable", "blocked", "blocked", "blocked"], "blocked", 3, strict=True))
        self.assertEqual(jr(["blocked"] * 3, "blocked", 3, strict=True), [])
        self.assertTrue(jr(["x"], "maybe", 1))

    def test_runner_refuses_existing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            out.write_text("{}")
            self.assertEqual(self.quiet_main(["--evidence", str(out), "--context", "kind-x"]), 2)
            self.assertEqual(out.read_text(), "{}")

    def test_runner_refuses_non_kind_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            self.assertEqual(self.quiet_main(["--evidence", str(out), "--context", "prod-cluster"]), 2)
            self.assertEqual(self.quiet_main(["--evidence", str(out)]), 2)
            self.assertFalse(out.exists())

    def test_nothing_selected_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            rc = self.quiet_main(["--evidence", str(out), "--kinds", "", "--require-complete",
                                  "--kind", str(Path(tmp) / "no-kind"), "--kubectl", str(Path(tmp) / "no-kubectl")])
            self.assertEqual(rc, 1)
            evidence = json.loads(out.read_text())
            self.assertTrue(all(r["status"] == "not-run" for r in evidence["results"]))
            self.assertFalse(evidence["summary"]["complete"])
            self.assertTrue(evidence["summary"]["input_hashes_match"])
            self.assertEqual(evidence["evidence_origin"],
                             "ci-observed" if os.environ.get("GITHUB_RUN_ID") else "local-observed")

    def test_missing_kubectl_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            rc = self.quiet_main(["--evidence", str(out), "--kinds", "rbac", "--context", "kind-absent",
                                  "--kind", str(Path(tmp) / "no-kind"), "--kubectl", str(Path(tmp) / "no-kubectl")])
            self.assertEqual(rc, 1)
            evidence = json.loads(out.read_text())
            ran = [r for r in evidence["results"] if r["kind"] == "rbac"]
            self.assertTrue(ran and all(r["status"] == "error" for r in ran))
            self.assertEqual(evidence["summary"]["overall"], "fail")
            self.assertTrue(evidence["cluster"]["setup_error"])


class EvidenceClaimTests(unittest.TestCase):
    """README may only claim what committed evidence shows."""

    def setUp(self):
        self.readme = (LAB / "README.md").read_text(encoding="utf-8")

    def test_docs_never_overclaim(self):
        text = self.readme.lower()
        for phrase in ("production-verified", "verified against live", "verified in production",
                       "cluster-verified", "guarantees", "eks-verified", "gke-verified", "aks-verified"):
            self.assertNotIn(phrase, text, phrase)
        self.assertIn("synthetic", text)
        self.assertIn("illustrative", text)
        self.assertIn("kind", text)

    def test_readme_lists_every_case(self):
        for case in read_manifest()["cases"]:
            self.assertIn(f"`{case['id']}`", self.readme)

    def test_readme_observed_rows_are_backed_by_evidence(self):
        rows = re.findall(r"^\| `([a-z0-9-]+)` \|.*\| observed (pass|fail) \|", self.readme, re.M)
        files = committed_evidence()
        if not files:
            self.assertEqual(rows, [], "README claims observations without evidence")
            return
        evidence = json.loads(files[-1].read_text(encoding="utf-8"))
        status = {r["id"]: r["status"] for r in evidence["results"]}
        self.assertTrue(rows, "evidence committed but README shows no observed rows")
        self.assertEqual({r for r, _ in rows}, set(status))
        for case_id, claimed in rows:
            self.assertEqual(status.get(case_id), claimed, case_id)
        self.assertIn(evidence["ci_run_url"] or "", self.readme)

    def test_committed_evidence_matches_current_inputs(self):
        # The k8s-admission-lab workflow sets this so a manifest change can still
        # produce fresh evidence; guide-tests and `make tests` keep enforcing it,
        # so stale evidence cannot be merged.
        if os.environ.get("PNWC_K8S_ADMISSION_PRODUCING_EVIDENCE") == "1":
            self.skipTest("CI run is producing fresh evidence")
        manifest = read_manifest()
        pins = {k: v["version"] for k, v in manifest["tools"].items()}
        for path in committed_evidence():
            self.assertRegex(path.name, r"^ci-run-\d+\.json$")
            evidence = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(evidence["evidence_origin"], "ci-observed", path.name)
            self.assertRegex(evidence["ci_run_url"] or "", r"^https://github\.com/.+/actions/runs/\d+$")
            self.assertIn(path.stem.split("-")[-1], evidence["ci_run_url"])
            recorded = {row["path"]: row["sha256"] for row in evidence["inputs"]}
            self.assertEqual(recorded, manifest["sha256"], f"{path.name} is stale: input hashes changed")
            self.assertEqual({r["id"] for r in evidence["results"]}, {c["id"] for c in manifest["cases"]})
            self.assertEqual(evidence["tools"]["installed"], pins)
            self.assertEqual(evidence["tools"]["node_image"], manifest["images"]["node"])
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])
            self.assertNotRegex(json.dumps(evidence), r"eyJ[A-Za-z0-9_-]{20,}\.", "a JWT leaked into evidence")


if __name__ == "__main__":
    unittest.main()
