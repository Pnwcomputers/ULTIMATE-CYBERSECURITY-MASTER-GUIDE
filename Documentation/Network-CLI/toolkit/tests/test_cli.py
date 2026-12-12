"""End-to-end runs of `python -m netkit` in-process, checking exit codes and output."""
import contextlib
import io
import json

from netkit.cli import main

from .helpers import FIXTURES, INVENTORY, SNAPSHOTS, TempCase

NOW = "2026-12-02T00:00:00Z"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main([str(a) for a in argv])
        except SystemExit as exc:  # argparse usage errors
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliTests(TempCase):
    def test_exit_codes_follow_the_documented_contract(self):
        self.assertEqual(run("inventory", "--inventory", INVENTORY)[0], 0)
        self.assertEqual(run("vlans", "--snapshots", SNAPSHOTS)[0], 1)
        self.assertEqual(run("health", "--inventory", INVENTORY, "--snapshots", SNAPSHOTS, "--now", NOW)[0], 2)
        self.assertEqual(run("firewall-review", "--rules", FIXTURES / "firewall" / "clean-rules.json")[0], 0)
        self.assertEqual(run("firewall-review", "--rules", FIXTURES / "firewall" / "lab-fw1-rules.json")[0], 1)

    def test_unusable_input_exits_two_with_a_short_error(self):
        code, out, err = run("inventory", "--inventory", self.tmp / "missing.json")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: "))
        self.assertEqual(run("interfaces", "--snapshots", SNAPSHOTS, "--device", "nope")[0], 2)
        self.assertEqual(run("routes", "--snapshots", SNAPSHOTS, "--lookup", "not-an-ip")[0], 2)
        self.assertEqual(run("health", "--inventory", INVENTORY, "--snapshots", SNAPSHOTS, "--now", "soon")[0], 2)
        self.assertEqual(run("backup", "create", "--store", self.tmp / "s")[0], 2)
        self.assertEqual(run("backup", "diff", "--store", self.tmp / "s")[0], 2)
        self.assertEqual(run("no-such-command")[0], 2)

    def test_json_output_is_machine_readable(self):
        code, out, _ = run("health", "--json", "--inventory", INVENTORY, "--snapshots", SNAPSHOTS, "--now", NOW)
        data = json.loads(out)
        self.assertEqual(data["exit_code"], code)
        self.assertEqual(data["summary"], {"fail": 2, "warn": 4, "unknown": 1, "info": 0})
        self.assertEqual({f["severity"] for f in data["findings"]}, {"fail", "warn", "unknown"})

    def test_route_lookup_and_baseline_diff(self):
        code, out, _ = run("routes", "--snapshots", SNAPSHOTS, "--device", "lab-sw1", "--lookup", "10.20.0.9")
        self.assertEqual(code, 0)
        self.assertIn("10.20.0.0/24", out)
        code, out, _ = run("routes", "--snapshots", SNAPSHOTS, "--device", "lab-rtr1", "--lookup", "2001:db8:ffff::1", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["lookup"][0][2], "::/0")
        self.assertEqual(run("routes", "--snapshots", SNAPSHOTS, "--baseline", SNAPSHOTS)[0], 0)
        later = self.normalized("lab-sw1", routes=[{"prefix": "0.0.0.0/0", "next_hops": [{"via": "192.0.2.9", "interface": None}]}])
        code, out, _ = run("routes", "--snapshots", later, "--baseline", SNAPSHOTS)
        self.assertEqual(code, 1)
        self.assertIn("route-next-hop-changed", out)
        self.assertIn("route-removed", out)

    def test_topology_writes_graph_to_stdout_and_findings_to_stderr(self):
        code, out, err = run("topology", "--snapshots", SNAPSHOTS, "--format", "dot")
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("graph network {"))
        self.assertIn("neighbors-missing", err)
        self.assertNotIn("neighbors-missing", out)
        code, out, _ = run("topology", "--snapshots", SNAPSHOTS, "--inventory", INVENTORY, "--json")
        self.assertEqual(len(json.loads(out)["topology"]["links"]), 3)

    def test_backup_round_trip(self):
        store = self.tmp / "store"
        code, _, _ = run("backup", "create", "--snapshots", SNAPSHOTS, "--store", store, "--now", NOW)
        self.assertEqual(code, 2)  # two devices carry no configuration text, which is unknown rather than clean
        self.assertEqual(run("backup", "verify", "--store", store)[0], 0)
        self.assertEqual(run("backup", "diff", "--store", store, "--device", "lab-sw1")[0], 2)

    def test_report_contains_every_section_and_no_configuration_text(self):
        target = self.tmp / "report.md"
        code, out, _ = run("report", "--inventory", INVENTORY, "--snapshots", SNAPSHOTS, "--now", NOW,
                           "--rules", FIXTURES / "firewall" / "lab-fw1-rules.json", "--output", target)
        self.assertEqual(code, 2)
        text = target.read_text(encoding="utf-8")
        for heading in ("# Network Review Report", "## Summary", "## Inventory", "## Findings", "## Interfaces", "## VLANs",
                        "## Routes", "## Topology", "## Firewall Rules (lab-fw1)", "## Limits"):
            self.assertIn(heading, text)
        self.assertIn("```mermaid", text)
        self.assertIn("Generated 2026-12-02 00:00 UTC", text)
        for secret in ("PLACEHOLDER", "enable secret", "snmp-server"):
            self.assertNotIn(secret, text)
        for line in text.splitlines():
            if line.startswith("|"):
                self.assertTrue(line.endswith("|"), line)
        again = run("report", "--inventory", INVENTORY, "--snapshots", SNAPSHOTS, "--now", NOW,
                    "--rules", FIXTURES / "firewall" / "lab-fw1-rules.json")[1]
        self.assertEqual(again.rstrip("\n"), text.rstrip("\n"))  # deterministic for a fixed --now

    def test_collect_defaults_to_a_plan_and_guards_live_mode(self):
        code, out, _ = run("collect", "--inventory", INVENTORY, "--device", "lab-sw1")
        self.assertEqual(code, 0)
        self.assertIn("show vlan brief", out)
        self.assertNotIn("show running-config", out)
        self.assertIn("nothing was sent", out)
        self.assertEqual(run("collect", "--inventory", INVENTORY, "--device", "lab-sw1", "--live")[0], 2)
        # The fixture inventory is offline-only, so even --live with --out refuses before any connection.
        code, _, err = run("collect", "--inventory", INVENTORY, "--device", "lab-sw1", "--live", "--out", self.tmp / "o")
        self.assertEqual(code, 2)
        self.assertIn('"collection": "ssh"', err)
        self.assertFalse((self.tmp / "o").exists())
        self.assertEqual(run("collect", "--inventory", INVENTORY, "--device", "lab-fw1")[0], 2)
