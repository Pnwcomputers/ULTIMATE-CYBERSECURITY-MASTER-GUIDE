"""Offline contract tests for IncidentResponse/Recovery/labs/backup-restore.

No restic or rest-server binary is executed here (stdlib only). These tests
check the manifest, its SHA-256 table and tool pins, the deterministic
generated file, the runner's pure helpers and failure handling, the benign
destructive-event simulator's guard rails (run against throwaway temporary
directories), the CI workflow's pins, and that the README never claims more
than the committed evidence shows.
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
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "IncidentResponse/Recovery/labs/backup-restore"
WORKFLOW = ROOT / ".github/workflows/recovery-lab.yml"
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # v\d+\.\d+\.\d+$")


def load(name: str, file: str = "run_lab.py"):
    spec = importlib.util.spec_from_file_location(name, LAB / file)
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
        self.lab = load("rr_lab_manifest")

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
            if "server" in case:
                self.assertIn(case["server"], self.m["servers"], case["id"])
        self.assertEqual(ids[:2], ["isolation-probe", "servers-start"], "probe and servers run first")

    def test_required_scenario_is_covered(self):
        actions = [c["action"] for c in self.m["cases"]]
        for action in ("backup-baseline", "destructive-event", "forget-refused", "http-delete-refused",
                       "restore-baseline", "restic-check", "corrupt-pack", "measure", "forget-allowed"):
            self.assertIn(action, actions)
        order = {c["id"]: i for i, c in enumerate(self.m["cases"])}
        self.assertLess(order["backup-baseline"], order["simulated-destructive-event"])
        self.assertLess(order["simulated-destructive-event"], order["append-only-forget-refused"])
        self.assertLess(order["restore-pre-event-snapshot"], order["contrast-forget-allowed-without-append-only"])
        self.assertLess(order["negative-corrupted-pack-detected"], order["documented-check-without-read-data"])

    def test_negative_controls_exist(self):
        negatives = [c["id"] for c in self.m["cases"] if c["id"].startswith(("negative-", "contrast-"))]
        self.assertGreaterEqual(len(negatives), 4)
        corrupt = next(c for c in self.m["cases"] if c["action"] == "corrupt-pack")
        self.assertNotEqual(corrupt["expect"]["returncode"], 0)
        self.assertFalse(self.m["servers"][corrupt["server"]]["args"].count("--append-only"))

    def test_servers_are_loopback_only(self):
        ao, rw = self.m["servers"]["append_only"], self.m["servers"]["read_write"]
        self.assertIn("--append-only", ao["args"])
        self.assertNotIn("--append-only", rw["args"])
        for spec in (ao, rw):
            host, port = spec["listen"].rsplit(":", 1)
            self.assertEqual(host, "127.0.0.1")
            self.assertTrue(1024 < int(port) < 65536)
            self.assertNotIn("/", spec["path"])
        self.assertNotEqual(ao["listen"], rw["listen"])

    def test_tool_pins_are_exact_and_consistent(self):
        self.assertEqual(set(self.m["tool_versions"]), set(self.lab.TOOLS))
        for name, spec in self.m["tools"].items():
            self.assertEqual(spec["version"], self.m["tool_versions"][name], name)
            self.assertRegex(spec["sha256"], r"^[0-9a-f]{64}$", name)
            self.assertTrue(spec["url"].startswith("https://github.com/restic/"), name)
            self.assertIn(f"/download/v{spec['version']}/", spec["url"], name)
        self.assertEqual(self.m["tools"]["restic"]["packaging"], "bz2")
        self.assertTrue(self.m["tools"]["restic"]["url"].endswith("_linux_amd64.bz2"))
        rs = self.m["tools"]["rest-server"]
        self.assertEqual(rs["packaging"], "tar.gz")
        self.assertEqual(rs["member"], f"rest-server_{rs['version']}_linux_amd64/rest-server")

    def test_generated_file_is_deterministic_and_pinned(self):
        spec = self.m["dataset"]["generated"]
        data = self.lab.generated_bytes(spec)
        self.assertEqual(len(data), spec["size"])
        self.assertEqual(data, self.lab.generated_bytes(spec))
        self.assertEqual(hashlib.sha256(data).hexdigest(), spec["sha256"])

    def test_expected_dataset(self):
        expected = self.lab.expected_dataset(self.m)
        self.assertEqual(len(expected), 10)
        self.assertIn(self.m["dataset"]["generated"]["path"], expected)
        self.assertNotIn(self.m["dataset"]["late_file"]["path"], expected)
        backup = next(c for c in self.m["cases"] if c["id"] == "backup-baseline")
        self.assertEqual(backup["expect"]["fields"]["files_new"], len(expected))

    def test_scope_statement_is_bounded(self):
        scope = self.m["scope_statement"].lower()
        for phrase in ("synthetic", "illustrative", "not ransomware", "lab-only", "not an assessment", "loopback"):
            self.assertIn(phrase, scope)


class FixtureTests(unittest.TestCase):
    def test_fixtures_use_reserved_values(self):
        for path in (LAB / "fixtures").rglob("*"):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                self.assertTrue(any(ipaddress.ip_address(ip) in n for n in RESERVED_NETS), f"{path}: {ip}")
            for host in re.findall(r"(?:https?://|@|rest:https?://)([A-Za-z0-9.-]+)", text):
                self.assertTrue(host.rstrip(".").endswith((".test", ".invalid")), f"{path}: {host}")
            self.assertTrue("synthetic" in text.lower() or path.suffix == ".csv", path)
        self.assertEqual(self.lab_probe(), ("192.0.2.1", 443))

    def lab_probe(self):
        return load("rr_lab_fixtures").PROBE_TARGET

    def test_no_markdown_in_fixtures(self):
        # Documentation tooling indexes every .md file; fixtures must not add any.
        self.assertEqual(list((LAB / "fixtures").rglob("*.md")), [])


class HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("rr_lab_helpers")
        cls.m = read_manifest()

    def test_check_output_and_fields(self):
        self.assertEqual(self.lab.check_output({"returncode": 3, "output_contains": ["x"]},
                                               {"returncode": 3, "output": "..x.."}), [])
        self.assertTrue(self.lab.check_output({"returncode": 0}, {"returncode": 3, "output": ""}))
        self.assertTrue(self.lab.check_output({"output_contains": ["y"]}, {"output": "x"}))
        self.assertEqual(self.lab.compare_fields({"a": {"b": 1}}, {"a": {"b": 1, "c": 2}}), [])
        self.assertTrue(self.lab.compare_fields({"a": {"b": 1}}, {"a": {"b": 2}}))

    def test_verify_tree(self):
        expected = {"a.txt": "1", "b/c.txt": "2"}
        self.assertEqual(self.lab.verify_tree(expected, dict(expected)),
                         {"verified": 2, "expected": 2, "mismatched": [], "missing": [], "extra": []})
        got = self.lab.verify_tree(expected, {"a.txt": "9", "z.txt": "3"})
        self.assertEqual(got["verified"], 0)
        self.assertEqual(got["mismatched"], ["a.txt"])
        self.assertEqual(got["missing"], ["b/c.txt"])
        self.assertEqual(got["extra"], ["z.txt"])
        self.assertEqual(self.lab.original_hashes_remaining(expected, {"x": "2", "y": "8"}), 1)

    def test_restic_json_parsers(self):
        stdout = ('{"message_type":"status","percent_done":0.5}\n'
                  'not json\n'
                  '{"message_type":"summary","files_new":10,"snapshot_id":"abc123"}\n')
        self.assertEqual(self.lab.backup_summary(stdout)["snapshot_id"], "abc123")
        self.assertIsNone(self.lab.backup_summary('{"message_type":"status"}\n'))
        snaps = '[{"id":"abc","time":"2026-11-28T10:00:00.123456789Z","tags":["baseline-pre-event"]}]'
        self.assertEqual(self.lab.snapshot_rows(snaps), [{"id": "abc", "time": "2026-11-28T10:00:00.123456789Z",
                                                          "tags": ["baseline-pre-event"]}])
        self.assertEqual(self.lab.snapshot_rows("oops"), [])
        self.assertEqual(self.lab.listing_names(b'["b","a"]'), ["a", "b"])
        self.assertEqual(self.lab.listing_names(b'[{"name":"a","size":1}]'), ["a"])

    def test_parse_time_handles_nanoseconds(self):
        t = self.lab.parse_time("2026-11-28T10:00:00.123456789Z")
        self.assertEqual((t.microsecond, t.utcoffset().total_seconds()), (123456, 0))
        t2 = self.lab.parse_time("2026-11-28T10:00:01.5+00:00")
        self.assertAlmostEqual((t2 - t).total_seconds(), 1.376544, places=5)

    def test_parse_versions(self):
        p = self.lab.parse_version
        self.assertEqual(p("restic", "restic 0.20.0 compiled with go1.26.0 on linux/amd64\n"), "0.20.0")
        self.assertEqual(p("rest-server", "rest-server version rest-server 0.15.0 compiled with go1.26 on linux/amd64\n"),
                         "0.15.0")
        self.assertEqual(p("rest-server", "rest-server 0.15.0 compiled with go1.26 on linux/amd64\n"), "0.15.0")
        self.assertIsNone(p("restic", ""))


class SimulatorTests(unittest.TestCase):
    """The simulator is benign; run it only against throwaway temporary directories."""

    @classmethod
    def setUpClass(cls):
        cls.sim = load("rr_sim", "simulate_destructive_event.py")

    def make_sandbox(self, tmp: str) -> tuple[Path, Path]:
        sandbox = Path(tmp) / "sandbox"
        data = sandbox / "data"
        (data / "sub").mkdir(parents=True)
        (sandbox / self.sim.MARKER).write_text("x")
        (data / "a.txt").write_text("alpha")
        (data / "sub" / "b.txt").write_text("")
        return sandbox, data

    def quiet(self, argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = self.sim.main(argv)
        return rc, json.loads(out.getvalue())

    def test_damages_only_inside_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            sandbox, data = self.make_sandbox(tmp)
            rc, report = self.quiet(["--sandbox", str(sandbox), "--data", str(data)])
            self.assertEqual(rc, 0)
            self.assertEqual(sorted(r["from"] for r in report["damaged"]), ["a.txt", "sub/b.txt"])
            self.assertEqual(sorted(p.name for p in data.rglob("*") if p.is_file()),
                             ["README-SIMULATED-EVENT.txt", "a.txt.pnwc-damaged", "b.txt.pnwc-damaged"])
            self.assertNotEqual((data / "a.txt.pnwc-damaged").read_bytes(), b"alpha")
            self.assertGreater((data / "sub" / "b.txt.pnwc-damaged").stat().st_size, 0)
            # A second run refuses: the data already shows the event.
            rc, report = self.quiet(["--sandbox", str(sandbox), "--data", str(data)])
            self.assertEqual(rc, 2)

    def test_refusals_change_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            sandbox, data = self.make_sandbox(tmp)
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "keep.txt").write_text("keep")
            no_marker = Path(tmp) / "nomarker"
            (no_marker / "d").mkdir(parents=True)
            (no_marker / "d" / "keep.txt").write_text("keep")
            link_box, link_data = Path(tmp) / "linkbox", Path(tmp) / "linkbox" / "data"
            link_data.mkdir(parents=True)
            (link_box / self.sim.MARKER).write_text("x")
            (link_data / "ln").symlink_to(outside / "keep.txt")
            cases = [
                (["--sandbox", str(sandbox), "--data", str(outside)], "is not inside the sandbox"),
                (["--sandbox", str(sandbox), "--data", str(sandbox)], "is not inside the sandbox"),
                (["--sandbox", str(sandbox), "--data", str(data / ".." / ".." / "outside")], "is not inside"),
                (["--sandbox", str(no_marker), "--data", str(no_marker / "d")], "is not a lab sandbox"),
                (["--sandbox", str(link_box), "--data", str(link_data)], "refusing symlink"),
                (["--sandbox", str(sandbox), "--data", str(data), "--max-files", "1"], "exceeds --max-files"),
            ]
            for argv, needle in cases:
                rc, report = self.quiet(argv)
                self.assertEqual(rc, 2, argv)
                self.assertIn(needle, report["refused"], argv)
            self.assertEqual((outside / "keep.txt").read_text(), "keep")
            self.assertEqual((no_marker / "d" / "keep.txt").read_text(), "keep")
            self.assertEqual((data / "a.txt").read_text(), "alpha")

    def test_simulator_has_no_network_or_crypto(self):
        source = (LAB / "simulate_destructive_event.py").read_text(encoding="utf-8")
        for banned in ("import socket", "urllib", "http.client", "subprocess", "Crypto", "cryptography",
                       "hashlib", "ransom note", "bitcoin"):
            self.assertNotIn(banned, source, banned)
        self.assertIn("NOT ransomware", source)


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = load("rr_lab_runner")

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
            rc = self.quiet_main(["--evidence", str(out), "--require-complete", *self.missing_tools(tmp)])
            self.assertEqual(rc, 1)
            ev = json.loads(out.read_text())
            self.assertEqual(ev["evidence_origin"], "ci-observed" if os.environ.get("GITHUB_RUN_ID") else "local-observed")
            self.assertEqual(ev["summary"]["overall"], "fail")
            self.assertFalse(ev["summary"]["package_pins_match"])
            self.assertEqual(ev["runner"]["isolation"], "none")
            probe = next(r for r in ev["results"] if r["id"] == "isolation-probe")
            self.assertEqual(probe["status"], "fail")
            tool_cases = [r for r in ev["results"] if r["kind"] in ("setup", "backup", "append-only", "restore",
                                                                    "integrity", "measure")]
            self.assertTrue(tool_cases)
            self.assertFalse(any(r["status"] == "pass" for r in tool_cases))
            self.assertIsNone(ev["measurements"])

    def test_kinds_filter_marks_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            self.quiet_main(["--evidence", str(out), "--kinds", "event", *self.missing_tools(tmp)])
            ev = json.loads(out.read_text())
            status = {r["id"]: r["status"] for r in ev["results"]}
            self.assertEqual(status["check-read-data"], "not-run")
            self.assertEqual(status["negative-simulator-refuses-outside-sandbox"], "pass")
            self.assertFalse(ev["summary"]["complete"])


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
        for path in ("'IncidentResponse/Recovery/labs/backup-restore/**'", "'tools/tests/test_recovery_lab.py'",
                     "'.github/workflows/recovery-lab.yml'"):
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
        self.assertIn("PNWC_RECOVERY_PRODUCING_EVIDENCE=1", self.text)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            if path != WORKFLOW:
                self.assertNotIn("PNWC_RECOVERY_PRODUCING_EVIDENCE", path.read_text(encoding="utf-8"), path.name)
        self.assertIn("--require-complete", self.text)
        self.assertIn("install_tools.py", self.text)

    def test_guide_tests_watch_recovery_paths(self):
        guide = (ROOT / ".github/workflows/guide-tests.yml").read_text(encoding="utf-8")
        self.assertIn("'IncidentResponse/Recovery/**'", guide)


class EvidenceClaimTests(unittest.TestCase):
    """README may only claim what committed evidence shows."""

    def setUp(self):
        self.readme = (LAB / "README.md").read_text(encoding="utf-8")

    def test_docs_never_overclaim(self):
        text = self.readme.lower()
        for phrase in ("production-verified", "verified against live", "verified in production",
                       "ransomware-proof", "immune to ransomware", "fully secure", "guarantees"):
            self.assertNotIn(phrase, text, phrase)
        for phrase in ("synthetic", "illustrative", "not ransomware", "lab-only"):
            self.assertIn(phrase, text, phrase)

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
        # The recovery-lab workflow sets this so an input change can still
        # produce fresh evidence; guide-tests and `make tests` keep enforcing
        # it, so stale evidence cannot be merged.
        if os.environ.get("PNWC_RECOVERY_PRODUCING_EVIDENCE") == "1":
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
            self.assertIn("lab-only", evidence["measurements"]["label"])


if __name__ == "__main__":
    unittest.main()
