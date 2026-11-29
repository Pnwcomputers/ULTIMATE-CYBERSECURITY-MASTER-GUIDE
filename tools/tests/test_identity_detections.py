"""Offline contract tests for Cloud/Identity/detections.

No Sigma tool is executed here (stdlib only). These tests check rule structure,
the manifest and its SHA-256 table, goldens, synthetic events, the runner's
pure helpers, a stdlib sqlite3 evaluation of the committed sqlite goldens, and
that the README never claims more than the committed evidence shows.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import importlib.util
import ipaddress
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "Cloud/Identity/detections"
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
REQUIRED = ("title", "id", "status", "description", "references", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level")
# ATT&CK Enterprise v20.1 (attack-stix-data, modified 2026-11-05): technique -> name.
ATTACK_TECHNIQUES = {
    "t1528": "Steal Application Access Token",
    "t1098.001": "Additional Cloud Credentials",
    "t1098.003": "Additional Cloud Roles",
    "t1078.004": "Cloud Accounts",
}
ATTACK_TACTICS = {"credential-access", "persistence", "privilege-escalation", "initial-access", "stealth"}
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_manifest() -> dict:
    return json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))


def committed_evidence() -> list[Path]:
    return sorted((LAB / "evidence").glob("*.json"))


def top_level(text: str) -> dict[str, list[str]]:
    """Split a Sigma YAML file into top-level keys and their raw lines (no PyYAML)."""
    blocks: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if match and not line.startswith(" "):
            current = match.group(1)
            if current in blocks:
                raise AssertionError(f"duplicate key {current}")
            blocks[current] = [match.group(2)] if match.group(2) else []
        elif current is not None:
            blocks[current].append(line)
    return blocks


def list_items(lines: list[str]) -> list[str]:
    return [re.sub(r"^\s*-\s+", "", l).strip() for l in lines if re.match(r"^\s*-\s+", l)]


class RuleStructureTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()
        self.rules = {r["path"]: (LAB / r["path"]).read_text(encoding="utf-8")
                      for r in self.manifest["rules"]}

    def test_manifest_lists_every_rule_file(self):
        on_disk = {p.relative_to(LAB).as_posix() for p in (LAB / "rules").rglob("*.yml")}
        self.assertEqual(on_disk, set(self.rules))
        self.assertGreaterEqual(len(on_disk), 6)
        self.assertLessEqual(len(on_disk), 10)

    def test_required_keys_and_values(self):
        ids = set()
        for path, text in self.rules.items():
            blocks = top_level(text)
            for key in REQUIRED:
                self.assertIn(key, blocks, f"{path}: {key}")
            rule_id = blocks["id"][0]
            self.assertRegex(rule_id, UUID4, path)
            self.assertNotIn(rule_id, ids, path)
            ids.add(rule_id)
            self.assertEqual(blocks["status"], ["experimental"], path)
            self.assertIn(blocks["level"][0], {"low", "medium", "high", "critical"}, path)
            self.assertRegex(blocks["date"][0], r"^\d{4}-\d{2}-\d{2}$", path)
            self.assertTrue(list_items(blocks["falsepositives"]), path)
            self.assertTrue(any(re.match(r"^\s+condition:\s+\S", l) for l in blocks["detection"]), path)

    def test_logsource_in_allowlist(self):
        allowed = {(l["product"], l["service"]) for l in self.manifest["logsources"]}
        for path, text in self.rules.items():
            src = dict(re.findall(r"^\s+(product|service):\s*(\S+)\s*$", "\n".join(top_level(text)["logsource"]), re.M))
            self.assertEqual(set(src), {"product", "service"}, path)
            self.assertIn((src["product"], src["service"]), allowed, path)
            # The directory and filename prefix follow the product.
            self.assertTrue(path.startswith(f"rules/{src['product']}/{src['product']}_"), path)

    def test_references_are_primary_https_sources(self):
        for path, text in self.rules.items():
            refs = list_items(top_level(text)["references"])
            self.assertTrue(refs, path)
            self.assertEqual(len(refs), len(set(refs)), path)
            for ref in refs:
                self.assertRegex(ref, r"^https://(learn\.microsoft\.com|docs\.aws\.amazon\.com|docs\.cloud\.google\.com"
                                      r"|docs\.github\.com|attack\.mitre\.org|github\.com/SigmaHQ)/", path)

    def test_tags_format_and_known_attack_ids(self):
        for path, text in self.rules.items():
            tags = list_items(top_level(text)["tags"])
            refs = list_items(top_level(text)["references"])
            techniques = [t[len("attack."):] for t in tags if re.match(r"^attack\.t\d{4}", t)]
            self.assertTrue(techniques, path)
            for tag in tags:
                self.assertRegex(tag, r"^attack\.(t\d{4}(\.\d{3})?|[a-z-]+)$", path)
                name = tag[len("attack."):]
                if name.startswith("t") and name[1:2].isdigit():
                    self.assertIn(name, ATTACK_TECHNIQUES, path)
                else:
                    self.assertIn(name, ATTACK_TACTICS, path)
            for technique in techniques:
                url = "https://attack.mitre.org/techniques/" + technique.upper().replace(".", "/") + "/"
                self.assertIn(url, refs, f"{path}: cite {url}")

    def test_placeholders_are_defined_in_example_pipeline(self):
        pipeline = (LAB / "pipelines/identity_placeholders_example.yml").read_text(encoding="utf-8")
        for path, text in self.rules.items():
            for name in re.findall(r"%([a-z_]+)%", text):
                self.assertRegex(pipeline, rf"(?m)^  {name}:$", path)
                self.assertRegex(pipeline, rf"(?m)^      - {name}$", path)


class ManifestAndGoldenTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()
        self.det = load("identity_run_detections", LAB / "run_detections.py")

    def test_hashes_cover_and_match_inputs(self):
        self.assertEqual(sorted(self.manifest["sha256"]), self.det.tracked_inputs(self.manifest))
        for rel, digest in self.manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((LAB / rel).read_bytes()).hexdigest(), digest, rel)

    def test_goldens_present_for_every_rule_and_target(self):
        self.assertEqual(set(self.manifest["targets"]), {"splunk", "sqlite", "loki"})
        for rule in self.manifest["rules"]:
            for target in self.manifest["targets"]:
                golden = self.det.golden_path(target, rule["path"])
                text = golden.read_text(encoding="utf-8")
                self.assertTrue(text.strip(), golden.name)
                self.assertTrue(text.endswith("\n"))
                if target == "sqlite":
                    self.assertTrue(text.startswith("SELECT * FROM logs WHERE "), golden.name)
                if target == "splunk":
                    self.assertTrue(text.startswith('index="example_'), golden.name)
                self.assertNotIn("%", text.replace("LIKE '%", "").replace("%'", ""),
                                 f"{golden.name}: unexpanded placeholder")

    def test_no_orphan_goldens(self):
        expected = {self.det.golden_path(t, r["path"]) for r in self.manifest["rules"]
                    for t in self.manifest["targets"]}
        self.assertEqual(set((LAB / "goldens").rglob("*.txt")), expected)

    def test_pins_match_requirements_file(self):
        pins = dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+)==(\S+)$",
                               (LAB / "requirements-identity-detections.txt").read_text()))
        self.assertEqual(pins, self.manifest["packages"])

    def test_negative_cases_are_paired_and_expect_failure(self):
        kinds = {"check": 0, "convert": 0}
        for neg in self.manifest["negative_cases"]:
            kinds[neg["args"][0]] += 1
            for rel in neg["inputs"]:
                self.assertTrue((LAB / rel).is_file(), rel)
            if neg["id"].startswith("negative-"):
                self.assertNotEqual(neg["expect"]["returncode"], 0, neg["id"])
            self.assertTrue(neg["expect"]["output_contains"], neg["id"])
        self.assertGreaterEqual(kinds["check"], 2)
        self.assertGreaterEqual(kinds["convert"], 2)
        malformed = {p.relative_to(LAB).as_posix() for p in (LAB / "fixtures/malformed").glob("*.yml")}
        used = {i for n in self.manifest["negative_cases"] for i in n["inputs"]}
        self.assertTrue(malformed <= used, "every malformed fixture needs a negative case")

    def test_case_expansion(self):
        cases = self.det.build_cases(self.manifest)
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)))
        n_rules, n_targets = len(self.manifest["rules"]), len(self.manifest["targets"])
        self.assertEqual(len(cases), 1 + n_rules * (n_targets + 1) + len(self.manifest["negative_cases"]))


class EventFixtureTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()
        self.det = load("identity_run_detections_events", LAB / "run_detections.py")

    def test_events_parse_and_have_paired_controls(self):
        seen = set()
        for rule in self.manifest["rules"]:
            events = self.det.read_events(LAB / rule["events"])
            expects = [e["expect"] for e in events]
            self.assertIn("match", expects, rule["events"])
            self.assertIn("no-match", expects, rule["events"])
            for e in events:
                self.assertNotIn(e["fixture_id"], seen)
                seen.add(e["fixture_id"])
                self.assertIsInstance(e["event"], dict)

    def test_events_use_reserved_values(self):
        for path in (LAB / "events").glob("*.jsonl"):
            text = path.read_text(encoding="utf-8")
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                self.assertTrue(any(ipaddress.ip_address(ip) in n for n in RESERVED_NETS), f"{path.name}: {ip}")
            for domain in re.findall(r"[\w.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", text):
                self.assertTrue(domain.endswith((".test", ".invalid", ".gserviceaccount.com")), f"{path.name}: {domain}")
            for account in re.findall(r"arn:aws:[a-z]+::(\d{12})", text):
                self.assertEqual(account, "111122223333", path.name)

    def test_committed_sqlite_goldens_select_expected_events(self):
        # Stdlib sqlite3 run of the committed golden queries; CI repeats this with
        # the queries sigma produces in that run.
        for rule in self.manifest["rules"]:
            query = self.det.golden_path("sqlite", rule["path"]).read_text(encoding="utf-8").strip()
            events = self.det.read_events(LAB / rule["events"])
            want = [e["fixture_id"] for e in events if e["expect"] == "match"]
            self.assertEqual(self.det.compare_eval(want, self.det.sqlite_matches(query, events)), [], rule["path"])

    def test_sqlite_evaluation_detects_a_wrong_query(self):
        rule = self.manifest["rules"][0]
        events = self.det.read_events(LAB / rule["events"])
        everything = self.det.sqlite_matches("SELECT * FROM logs", events)
        want = [e["fixture_id"] for e in events if e["expect"] == "match"]
        self.assertTrue(self.det.compare_eval(want, everything))
        with self.assertRaises(Exception):
            self.det.sqlite_matches("SELECT * FROM logs WHERE no_such_field='x'", events)


class RunnerLogicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = load("identity_run_detections_logic", LAB / "run_detections.py")

    def quiet_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.det.main(argv)

    def test_flatten(self):
        flat = self.det.flatten({"a": {"b": {"c": 1}, "d": []}, "e": None, "f": True, "g": {}})
        self.assertEqual(flat, {"a.b.c": 1, "a.d": "[]", "e": None, "f": 1, "g": None})

    def test_compare_helpers(self):
        self.assertEqual(self.det.compare_check({"returncode": 1, "output_contains": ["x"]},
                                                {"returncode": 1, "output": "..x.."}), [])
        self.assertTrue(self.det.compare_check({"returncode": 1}, {"returncode": 0, "output": ""}))
        self.assertEqual(self.det.compare_convert("q\n", {"returncode": 0, "stdout": "q"}), [])
        self.assertTrue(self.det.compare_convert("q", {"returncode": 0, "stdout": "r"}))
        self.assertTrue(self.det.compare_convert(None, {"returncode": 0, "stdout": "q"}))
        self.assertTrue(self.det.compare_eval(["a"], ["a", "a"]))

    def test_runner_refuses_existing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            out.write_text("{}")
            self.assertEqual(self.quiet_main(["--evidence", str(out)]), 2)
            self.assertEqual(out.read_text(), "{}")

    def test_nothing_selected_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            self.assertEqual(self.quiet_main(["--evidence", str(out), "--kinds", "", "--require-complete"]), 1)
            evidence = json.loads(out.read_text())
            self.assertTrue(all(r["status"] == "not-run" for r in evidence["results"]))
            self.assertFalse(evidence["summary"]["complete"])
            self.assertTrue(evidence["summary"]["input_hashes_match"])

    def test_missing_sigma_binary_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            rc = self.quiet_main(["--evidence", str(out), "--kinds", "negative",
                                "--sigma", str(Path(tmp) / "no-such-sigma")])
            self.assertEqual(rc, 1)
            evidence = json.loads(out.read_text())
            ran = [r for r in evidence["results"] if r["kind"] == "negative"]
            self.assertTrue(ran and all(r["status"] == "error" for r in ran))


class EvidenceClaimTests(unittest.TestCase):
    """README and docs may only claim what committed evidence shows."""

    def setUp(self):
        self.readme = (LAB / "README.md").read_text(encoding="utf-8")

    def test_docs_never_overclaim(self):
        for page in [LAB / "README.md"]:
            text = page.read_text(encoding="utf-8").lower()
            for phrase in ("event-verified", "tenant-verified", "production-verified",
                           "verified against live", "verified in production"):
                self.assertNotIn(phrase, text, f"{page.name}: {phrase}")
        self.assertIn("synthetic", self.readme.lower())
        self.assertIn("illustrative", self.readme.lower())

    def test_readme_lists_every_rule(self):
        for rule in read_manifest()["rules"]:
            self.assertIn(rule["path"], self.readme)

    def test_readme_observed_rows_are_backed_by_evidence(self):
        rows = re.findall(r"^\| `([a-z0-9-]+)` \|.*\| observed (pass|fail) \|", self.readme, re.M)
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
        # The identity-detections workflow sets this so a rule or golden change
        # can still produce fresh evidence; guide-tests and `make tests` keep
        # enforcing it, so stale evidence cannot be merged.
        if os.environ.get("PNWC_IDENTITY_PRODUCING_EVIDENCE") == "1":
            self.skipTest("CI run is producing fresh evidence")
        manifest = read_manifest()
        det = load("identity_run_detections_evidence", LAB / "run_detections.py")
        for path in committed_evidence():
            self.assertRegex(path.name, r"^ci-run-\d+\.json$")
            evidence = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(evidence["evidence_origin"], "ci-observed", path.name)
            self.assertRegex(evidence["ci_run_url"] or "", r"^https://github\.com/.+/actions/runs/\d+$")
            self.assertIn(path.stem.split("-")[-1], evidence["ci_run_url"])
            recorded = {row["path"]: row["sha256"] for row in evidence["inputs"]}
            self.assertEqual(recorded, manifest["sha256"], f"{path.name} is stale: input hashes changed")
            self.assertEqual({r["id"] for r in evidence["results"]},
                             {c["id"] for c in det.build_cases(manifest)})
            self.assertEqual(evidence["tools"]["installed"], manifest["packages"])
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])


if __name__ == "__main__":
    unittest.main()
