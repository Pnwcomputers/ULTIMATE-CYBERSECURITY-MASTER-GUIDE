"""Offline contract tests for the Wazuh/Suricata detection lab.

No engine is executed here. These tests check the expectation manifest,
fixture hashes, PCAP generator output (PCAPs are git-ignored and generated), rule-file structure, the
runner's comparison logic, and that the lab README never claims an observed
result that the committed evidence manifest does not contain.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "IncidentResponse/DetectionEngineering/labs/wazuh-suricata"
KINDS = {"positive", "negative", "malformed", "duplicate"}
ENGINES = {"suricata", "wazuh", "sigma", "yara_x"}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_manifest() -> dict:
    return json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))


def committed_evidence() -> list[Path]:
    return sorted((LAB / "evidence").glob("*.json"))


class ManifestSchemaTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()

    def test_top_level_fields(self):
        for key in ("schema_version", "lab", "engines", "rule_files", "lab_rule_ids",
                    "fixtures", "sha256"):
            self.assertIn(key, self.manifest)
        self.assertEqual(set(self.manifest["engines"]), ENGINES)
        self.assertEqual(set(self.manifest["rule_files"]), ENGINES)
        digest = self.manifest["engines"]["wazuh"]["index_digest"]
        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")

    def test_fixture_records(self):
        ids = [f["id"] for f in self.manifest["fixtures"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate fixture ids")
        for fixture in self.manifest["fixtures"]:
            for key in ("id", "engine", "kind", "input", "description", "expect"):
                self.assertIn(key, fixture, fixture.get("id"))
            self.assertIn(fixture["engine"], ENGINES)
            self.assertIn(fixture["kind"], KINDS)
            if fixture["input"].startswith("suricata-eve:"):
                self.assertIn(fixture["input"].split(":", 1)[1], ids)
            elif not fixture["input"].endswith(".pcap"):  # PCAPs are generated, not committed
                self.assertTrue((LAB / fixture["input"]).is_file(), fixture["input"])

    def test_each_engine_has_paired_controls(self):
        kinds = {}
        for fixture in self.manifest["fixtures"]:
            kinds.setdefault(fixture["engine"], set()).add(fixture["kind"])
        for engine in ("suricata", "wazuh", "yara_x"):
            self.assertEqual(kinds[engine], KINDS, engine)
        self.assertTrue({"positive", "negative", "malformed"} <= kinds["sigma"])

    def test_expected_ids_belong_to_lab_rules(self):
        sids = set(self.manifest["lab_rule_ids"]["suricata_sids"])
        lab_ids = {str(i) for i in self.manifest["lab_rule_ids"]["wazuh_rule_ids"]}
        for fixture in self.manifest["fixtures"]:
            if fixture["engine"] == "suricata":
                self.assertTrue(set(fixture["expect"]["alert_sids"]) <= sids)
            if fixture["engine"] == "wazuh":
                for event in fixture["expect"]["events"]:
                    if "rule_id" in event and event["rule_id"] != "86601":
                        self.assertIn(event["rule_id"], lab_ids)

    def test_hashes_cover_and_match_inputs(self):
        hashed = self.manifest["sha256"]
        for rel in self.manifest["rule_files"].values():
            self.assertIn(rel, hashed)
        for fixture in self.manifest["fixtures"]:
            if not fixture["input"].startswith("suricata-eve:"):
                self.assertIn(fixture["input"], hashed)
        import hashlib
        for rel, digest in hashed.items():
            if rel.endswith(".pcap"):
                continue  # covered by PcapFixtureTests against generator output
            self.assertEqual(hashlib.sha256((LAB / rel).read_bytes()).hexdigest(), digest, rel)


def generated_pcaps() -> dict[str, bytes]:
    """PCAPs are git-ignored repo-wide (*.pcap), so tests use generator output."""
    return load("detection_lab_gen_pcaps", LAB / "tools/gen_pcaps.py").build()


class PcapFixtureTests(unittest.TestCase):
    def test_generator_output_matches_manifest_hashes(self):
        import hashlib
        manifest = read_manifest()
        built = generated_pcaps()
        pcap_inputs = {f["input"] for f in manifest["fixtures"] if f["input"].endswith(".pcap")}
        self.assertEqual({f"fixtures/pcap/{n}" for n in built}, pcap_inputs)
        for name, data in built.items():
            self.assertEqual(hashlib.sha256(data).hexdigest(),
                             manifest["sha256"][f"fixtures/pcap/{name}"], name)
        self.assertEqual(built, generated_pcaps(), "generator is not deterministic")

    def test_generator_writes_and_checks_directory(self):
        gen = load("detection_lab_gen_pcaps_cli", LAB / "tools/gen_pcaps.py")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(gen.main(["--check", "--out", tmp]), 1)
            self.assertEqual(gen.main(["--out", tmp]), 0)
            self.assertEqual(gen.main(["--check", "--out", tmp]), 0)

    def test_pcap_structure_and_reserved_addresses(self):
        allowed = {bytes(int(x) for x in a.split(".")) for a in
                   ("192.0.2.10", "198.51.100.20", "203.0.113.53")}
        for name, data in generated_pcaps().items():
            magic, major, minor, _, _, snaplen, linktype = struct.unpack("<IHHiIII", data[:24])
            self.assertEqual((magic, major, minor, snaplen, linktype),
                             (0xA1B2C3D4, 2, 4, 65535, 1), name)
            offset, count = 24, 0
            while offset < len(data):
                _, _, incl, orig = struct.unpack("<IIII", data[offset:offset + 16])
                self.assertEqual(incl, orig)
                frame = data[offset + 16:offset + 16 + incl]
                self.assertEqual(len(frame), incl, f"truncated record in {name}")
                self.assertEqual(frame[12:14], b"\x08\x00")
                self.assertIn(frame[26:30], allowed)
                self.assertIn(frame[30:34], allowed)
                offset += 16 + incl
                count += 1
            self.assertGreater(count, 0)

    def test_only_malformed_pcap_has_bad_tcp_checksum(self):
        gen = load("detection_lab_gen_pcaps2", LAB / "tools/gen_pcaps.py")

        def bad_tcp(data):
            offset, bad = 24, 0
            while offset < len(data):
                incl = struct.unpack("<I", data[offset + 8:offset + 12])[0]
                ip = data[offset + 16 + 14:offset + 16 + incl]
                if ip[9] == 6:
                    seg = ip[20:]
                    pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(seg))
                    if gen.checksum(pseudo + seg) != 0:
                        bad += 1
                offset += 16 + incl
            return bad

        for name, data in generated_pcaps().items():
            self.assertEqual(bad_tcp(data), 1 if "malformed" in name else 0, name)


class RuleFileTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read_manifest()

    def test_suricata_rules_use_local_sid_range(self):
        text = (LAB / self.manifest["rule_files"]["suricata"]).read_text(encoding="utf-8")
        rules = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
        sids = [int(re.search(r"\bsid:(\d+);", r).group(1)) for r in rules]
        self.assertEqual(sorted(sids), self.manifest["lab_rule_ids"]["suricata_sids"])
        for rule, sid in zip(rules, sids):
            self.assertTrue(1000000 <= sid <= 1999999, sid)
            self.assertRegex(rule, r"^alert \w+ ")
            self.assertRegex(rule, r"\brev:\d+;\)$")
            self.assertIn("example.test", rule)

    def test_wazuh_rules_structure(self):
        root = ET.parse(LAB / self.manifest["rule_files"]["wazuh"]).getroot()
        self.assertEqual(root.tag, "group")
        self.assertTrue(root.attrib["name"].endswith(","))
        ids = sorted(int(r.attrib["id"]) for r in root.findall("rule"))
        self.assertEqual(ids, self.manifest["lab_rule_ids"]["wazuh_rule_ids"])
        for rule in root.findall("rule"):
            self.assertTrue(rule.findtext("description"))
            parent = rule.findtext("if_sid") or rule.findtext("if_matched_sid")
            self.assertIn(parent, {"86601", "100601"})

    def test_sigma_rule_minimum_fields(self):
        text = (LAB / self.manifest["rule_files"]["sigma"]).read_text(encoding="utf-8")
        for key in ("title:", "id:", "logsource:", "category: process_creation",
                    "product: windows", "detection:", "condition: selection", "level:"):
            self.assertIn(key, text)

    def test_wazuh_fixture_lines(self):
        for fixture in self.manifest["fixtures"]:
            if fixture["engine"] != "wazuh" or fixture["input"].startswith("suricata-eve:"):
                continue
            lines = [l for l in (LAB / fixture["input"]).read_text().splitlines() if l.strip()]
            self.assertEqual(len(lines), len(fixture["expect"]["events"]), fixture["id"])
            for line in lines:
                self.assertTrue(line.startswith('{"'))
                if fixture["kind"] == "malformed":
                    with self.assertRaises(ValueError):
                        json.loads(line)
                else:
                    event = json.loads(line)
                    self.assertEqual(event["event_type"], "alert")
                    self.assertIn("timestamp", event)


class RunnerLogicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.run_lab = load("detection_lab_run_lab", LAB / "run_lab.py")

    def test_suricata_compare(self):
        cmp = self.run_lab.compare_suricata
        self.assertEqual(cmp({"alert_sids": [1007001]}, {"returncode": 0, "alert_sids": [1007001]}), [])
        self.assertTrue(cmp({"alert_sids": [1007001]}, {"returncode": 0, "alert_sids": [1007001, 1007001]}))
        self.assertTrue(cmp({"alert_sids": []}, {"returncode": 1, "alert_sids": []}))

    def test_wazuh_view_and_compare(self):
        reply = {"error": 0, "data": {"codemsg": 0, "alert": True, "token": "abcd1234",
                 "output": {"rule": {"id": "100601", "level": 10, "firedtimes": 1},
                            "decoder": {"name": "json"}}}}
        view = self.run_lab.wazuh_event_view(reply)
        self.assertEqual(view["rule_id"], "100601")
        ok = {"events": [{"rule_id": "100601", "level": 10, "alert": True, "decoder": "json"}]}
        self.assertEqual(self.run_lab.compare_wazuh(ok, [view]), [])
        numeric = dict(reply, data=dict(reply["data"], output={"rule": {"id": 100601, "level": 10}}))
        self.assertEqual(self.run_lab.wazuh_event_view(numeric)["rule_id"], "100601")
        self.assertTrue(self.run_lab.compare_wazuh(ok, []))
        forbidden = {"events": [{"alert": False, "rule_id_not_in": ["100601"]}]}
        self.assertTrue(self.run_lab.compare_wazuh(forbidden, [view]))
        failed = {"error": 0, "data": {"codemsg": -1, "alert": False, "output": {}}}
        self.assertTrue(self.run_lab.compare_wazuh(forbidden, [self.run_lab.wazuh_event_view(failed)]))

    def test_sigma_and_yara_compare(self):
        self.assertEqual(self.run_lab.compare_sigma({"returncode": 0, "stdout": "q"},
                                                    {"returncode": 0, "stdout": "q\n"}), [])
        self.assertTrue(self.run_lab.compare_sigma({"returncode": 1}, {"returncode": 0}))
        yes = {"matching_rules": ["R"], "pattern_match_counts": {"$m": 2}}
        self.assertEqual(self.run_lab.compare_yara(yes, yes), [])
        self.assertTrue(self.run_lab.compare_yara(yes, {"matching_rules": ["R"],
                                                        "pattern_match_counts": {"$m": 1}}))
        err = {"compile_error": True, "error_code": "E025"}
        self.assertEqual(self.run_lab.compare_yara(err, {"compile_error": "error[E025]: x"}), [])
        self.assertTrue(self.run_lab.compare_yara(err, yes))

    def test_runner_refuses_existing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            out.write_text("{}")
            self.assertEqual(self.run_lab.main(["--evidence", str(out), "--engines", "sigma"]), 2)
            self.assertEqual(out.read_text(), "{}")

    def test_unselected_engines_are_not_run_and_incomplete_fails_when_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            # Selecting no real engine: every fixture must be recorded as not-run.
            rc = self.run_lab.main(["--evidence", str(out), "--engines", "", "--require-complete"])
            self.assertEqual(rc, 1)
            evidence = json.loads(out.read_text())
            self.assertTrue(all(r["status"] == "not-run" for r in evidence["results"]))
            self.assertFalse(evidence["summary"]["complete"])
            pcaps_present = all((LAB / p).is_file() for p in read_manifest()["sha256"]
                                if p.endswith(".pcap"))
            self.assertEqual(evidence["summary"]["input_hashes_match"], pcaps_present)


class EvidenceClaimTests(unittest.TestCase):
    """README may only state observed results that committed evidence holds."""

    def test_readme_observed_rows_are_backed_by_evidence(self):
        readme = (LAB / "README.md").read_text(encoding="utf-8")
        manifest = read_manifest()
        fixture_ids = {f["id"] for f in manifest["fixtures"]}
        observed_rows = re.findall(r"^\| `([a-z0-9-]+)` \|.*\| observed (pass|fail) \|", readme, re.M)
        evidence_files = committed_evidence()
        if not evidence_files:
            self.assertEqual(observed_rows, [], "README claims observations without evidence")
            self.assertNotRegex(readme, r"(?i)all fixtures (passed|matched)")
            return
        evidence = json.loads(evidence_files[-1].read_text(encoding="utf-8"))
        status = {r["id"]: r["status"] for r in evidence["results"]}
        self.assertTrue(observed_rows, "evidence committed but README shows no observed rows")
        for fixture_id, claimed in observed_rows:
            self.assertIn(fixture_id, fixture_ids)
            self.assertEqual(status.get(fixture_id), claimed, fixture_id)
        self.assertIn(evidence["ci_run_url"] or "", readme)

    def test_committed_evidence_matches_current_inputs(self):
        # The engine workflow sets this so that a rule/fixture change can still
        # reach the engines and produce fresh evidence; guide-tests CI and
        # `make tests` keep enforcing it, so stale evidence cannot be merged.
        if os.environ.get("PNWC_LAB_PRODUCING_EVIDENCE") == "1":
            self.skipTest("engine run is producing fresh evidence")
        manifest = read_manifest()
        for path in committed_evidence():
            evidence = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(evidence["evidence_origin"], "ci-observed", path.name)
            self.assertRegex(evidence["ci_run_url"] or "", r"^https://github\.com/.+/actions/runs/\d+$")
            recorded = {row["path"]: row["sha256"] for row in evidence["inputs"]}
            self.assertEqual(recorded, manifest["sha256"],
                             f"{path.name} is stale: fixture or rule hashes changed")
            self.assertEqual({r["id"] for r in evidence["results"]},
                             {f["id"] for f in manifest["fixtures"]})
            self.assertEqual(evidence["summary"]["overall"], "pass")
            self.assertTrue(evidence["summary"]["complete"])


if __name__ == "__main__":
    unittest.main()
