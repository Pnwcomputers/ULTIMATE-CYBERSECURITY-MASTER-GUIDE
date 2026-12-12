"""Topology graph building/rendering and first-match firewall review."""
import json
import re

from netkit import firewall, topology
from netkit.snapshots import load_all
from netkit.util import InputError, exit_code

from .helpers import FIXTURES, SNAPSHOTS, TempCase, checks_of


class TopologyTests(TempCase):
    def test_fixture_topology(self):
        snapshots, _ = load_all(SNAPSHOTS)
        edges, findings = topology.build(snapshots, {"lab-sw1", "lab-sw2", "lab-rtr1", "lab-fw1"})
        self.assertEqual(checks_of(findings, "warn"), ["neighbor-not-in-inventory"])
        self.assertEqual([f.device for f in findings if f.check == "neighbors-missing"], ["lab-rtr1"])
        links = json.loads(topology.render(edges, "json"))["links"]
        self.assertEqual(len(links), 3)  # sw1-sw2 reported from both ends collapses to one link
        self.assertIn({"a": "lab-sw1", "a_port": "Gi1/0/24", "b": "lab-sw2", "b_port": "Gi1/0/24"}, links)

    def test_one_way_adjacency_needs_both_sides_data(self):
        directory = self.normalized("a", neighbors=[{"local_interface": "p1", "remote_device": "b", "remote_interface": "p9"},
                                                     {"local_interface": "p2", "remote_device": "c", "remote_interface": "p9"},
                                                     {"local_interface": "p3"}])
        self.normalized("b", neighbors=[])
        snapshots, _ = load_all(directory)
        _edges, findings = topology.build(snapshots)
        self.assertEqual([(f.check, f.detail) for f in findings if f.severity == "warn"],
                         [("neighbor-one-way", "a hears b but b does not report a")])
        self.assertEqual(checks_of(findings, "info"), ["neighbor-unnamed"])

    def test_renderers_neutralise_hostile_labels(self):
        edges = [{"a": 'sw"1]; evil -> x', "a_port": "p|1", "b": "</script>", "b_port": "`id`"}]
        for fmt in ("dot", "mermaid"):
            text = topology.render(edges, fmt)
            for bad in ("evil ->", "<", ">", "`", "p|1"):
                self.assertNotIn(bad, text, fmt)
            # Every quoted label holds only inert characters, so none can close its quotes early.
            self.assertEqual(text.count('"') % 2, 0, fmt)
            for label in re.findall(r'"([^"]*)"', text):
                self.assertRegex(label, r"^[A-Za-z0-9 ._:/-]*$", fmt)
        with self.assertRaises(ValueError):
            topology.render(edges, "svg")


class FirewallTests(TempCase):
    def review(self, rules, default="deny"):
        document = {"schema": 1, "device": "fw", "rules": rules}
        if default is not None:
            document["default_action"] = default
        return firewall.review(self.write_json("rules.json", document))

    def test_fixture_rule_review(self):
        device, rules, findings = firewall.review(FIXTURES / "firewall" / "lab-fw1-rules.json")
        self.assertEqual((device, len(rules)), ("lab-fw1", 6))
        self.assertEqual(checks_of(findings, "fail"), ["rule-shadowed-conflict"])
        self.assertEqual(checks_of(findings, "warn"), ["management-from-any", "rule-shadowed"])
        self.assertEqual(checks_of(findings, "info"), ["permit-without-log", "rule-disabled"])
        _d, _r, clean = firewall.review(FIXTURES / "firewall" / "clean-rules.json")
        self.assertEqual(clean, [])

    def test_permit_any_any_and_default_permit_fail(self):
        _d, _r, findings = self.review([{"action": "permit", "log": True}], default="permit")
        self.assertEqual(checks_of(findings, "fail"), ["default-permit", "permit-any-any"])

    def test_management_exposure_is_protocol_aware(self):
        _d, _r, findings = self.review([
            {"id": "a", "action": "permit", "src": "any", "dst": "192.0.2.1/32", "protocol": "tcp", "log": True},
            {"id": "b", "action": "permit", "src": "any", "dst": "192.0.2.2/32", "protocol": "udp", "dst_ports": "161", "log": True},
            {"id": "c", "action": "permit", "src": "any", "dst": "192.0.2.3/32", "protocol": "tcp", "dst_ports": "161", "log": True},
            {"id": "d", "action": "permit", "src": "any", "dst": "192.0.2.4/32", "protocol": "icmp", "log": True},
            {"id": "e", "action": "permit", "src": "any", "dst": "192.0.2.5/32", "protocol": "tcp", "dst_ports": "443", "log": True}])
        details = sorted(f.detail for f in findings if f.check == "management-from-any")
        self.assertEqual(details, ["rule a permits SSH, Telnet, RDP, VNC from any source", "rule b permits SNMP from any source"])

    def test_telnet_from_internal_source_warns(self):
        _d, _r, findings = self.review([{"id": "t", "action": "permit", "src": "10.0.0.0/8", "dst": "any", "protocol": "tcp",
                                         "dst_ports": "20-25", "log": True}])
        self.assertEqual(checks_of(findings, "warn"), ["telnet-permitted"])

    def test_duplicates_and_disabled_rules_do_not_shadow(self):
        rule = {"action": "permit", "src": "10.0.0.0/24", "dst": "10.1.0.0/24", "protocol": "tcp", "dst_ports": "443", "log": True}
        _d, _r, findings = self.review([dict(rule, id="1"), dict(rule, id="2")])
        self.assertEqual(checks_of(findings, "warn"), ["rule-duplicate"])
        _d, _r, findings = self.review([dict(rule, id="1", enabled=False), dict(rule, id="2")])
        self.assertEqual(checks_of(findings), ["rule-disabled"])

    def test_shadowing_respects_address_family_ports_and_protocol(self):
        wide = {"id": "1", "action": "deny", "src": "10.0.0.0/8", "dst": "any", "protocol": "tcp", "dst_ports": "1-1024", "log": True}
        cases = {
            "v6": {"src": "2001:db8::/32", "dst": "any", "protocol": "tcp", "dst_ports": "443"},
            "port-outside": {"src": "10.1.0.0/16", "dst": "any", "protocol": "tcp", "dst_ports": "8443"},
            "other-protocol": {"src": "10.1.0.0/16", "dst": "any", "protocol": "udp", "dst_ports": "53"},
            "wider-source": {"src": "any", "dst": "198.51.100.7/32", "protocol": "tcp", "dst_ports": "443"},
        }
        for name, later in cases.items():
            with self.subTest(name):
                _d, _r, findings = self.review([wide, dict(later, id="2", action="permit", log=True)])
                self.assertNotIn("rule-shadowed-conflict", checks_of(findings))
        _d, _r, findings = self.review([wide, {"id": "2", "action": "permit", "src": ["10.1.0.0/16", "10.2.0.0/16"],
                                               "dst": "any", "protocol": "tcp", "dst_ports": [22, "443"], "log": True}])
        self.assertEqual(checks_of(findings, "fail"), ["rule-shadowed-conflict"])

    def test_unreadable_rules_and_missing_context_are_unknown(self):
        _d, rules, findings = self.review([{"action": "allow"}, {"action": "permit", "src": "not-a-network"},
                                           {"action": "permit", "protocol": "icmp", "dst_ports": "80"},
                                           {"action": "permit", "protocol": "tcp", "dst_ports": "70000"},
                                           {"action": "deny", "log": "yes"}, "rule"], default=None)
        self.assertEqual(rules, [])
        self.assertEqual(checks_of(findings, "unknown"), ["default-action-unstated"] + ["rule-unreadable"] * 6)
        self.assertEqual(exit_code(findings), 2)
        _d, _r, findings = self.review([])
        self.assertEqual(checks_of(findings, "unknown"), ["rules-empty"])

    def test_malformed_rule_file_raises(self):
        with self.assertRaises(InputError):
            firewall.review(self.write_json("bad.json", {"schema": 1, "rules": "none"}))
