"""Snapshot loading, interface/VLAN/route reviews and the health roll-up."""
import json
from datetime import datetime, timezone

from netkit import checks, health, inventory
from netkit.snapshots import load_all, load_snapshot
from netkit.util import InputError, exit_code

from .helpers import INVENTORY, NOW, SNAPSHOTS, TempCase, checks_of

GOOD_PORT = {"name": "p1", "description": "LAB", "status": "up", "admin_up": True, "oper_up": True,
             "vlan": "-", "duplex": "full", "speed": "1000", "errors": {"rx_errors": 0}}
DEFAULT = {"prefix": "0.0.0.0/0", "protocol": "static", "next_hops": [{"via": "192.0.2.1", "interface": "p1"}]}


class SnapshotLoadingTests(TempCase):
    def test_fixtures_load_without_problems(self):
        snapshots, findings = load_all(SNAPSHOTS)
        self.assertEqual(sorted(snapshots), ["lab-fw1", "lab-rtr1", "lab-sw1", "lab-sw2"])
        self.assertEqual(findings, [])
        self.assertEqual(snapshots["lab-sw1"].fact("version")["os_version"], "17.09.04a")
        self.assertEqual(snapshots["lab-rtr1"].fact("vlans"), [])
        self.assertIsNone(snapshots["lab-rtr1"].fact("neighbors"))

    def test_manifest_cannot_reach_outside_the_snapshot(self):
        root = self.tmp / "snapshots" / "evil"
        root.mkdir(parents=True)
        (self.tmp / "secret.txt").write_text("outside", encoding="utf-8")
        for name in ("../secret.txt", "..", "sub/file.txt", "C:\\secret.txt", ""):
            with self.subTest(name=name):
                manifest = {"schema": 1, "device": "evil", "platform": "cisco_ios", "outputs": {"show version": name}}
                (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(InputError):
                    load_snapshot(root)

    def test_unreadable_snapshots_become_unknown_findings(self):
        (self.tmp / "snapshots" / "broken").mkdir(parents=True)
        (self.tmp / "snapshots" / "broken" / "manifest.json").write_text("{", encoding="utf-8")
        (self.tmp / "snapshots" / "nomanifest").mkdir()
        snapshots, findings = load_all(self.tmp / "snapshots")
        self.assertEqual(snapshots, {})
        self.assertEqual(checks_of(findings, "unknown"), ["snapshot-none", "snapshot-unreadable", "snapshot-unreadable"])
        self.assertEqual(exit_code(findings), 2)
        with self.assertRaises(InputError):
            load_all(self.tmp / "does-not-exist")

    def test_empty_or_unparseable_output_is_unknown_not_empty(self):
        root = self.tmp / "snapshots" / "sw9"
        root.mkdir(parents=True)
        (root / "status.txt").write_text("   \n", encoding="utf-8")
        (root / "vlan.txt").write_text("% Invalid input detected\n", encoding="utf-8")
        manifest = {"schema": 1, "device": "sw9", "platform": "cisco_ios", "complete": True,
                    "outputs": {"show interfaces status": "status.txt", "show vlan brief": "vlan.txt",
                                "show ip route": "missing.txt"}}
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        snapshot = load_snapshot(root)
        self.assertIsNone(snapshot.fact("interfaces"))
        self.assertIsNone(snapshot.fact("vlans"))
        self.assertIsNone(snapshot.fact("routes"))
        self.assertEqual(checks_of(snapshot.problems, "unknown"), ["parse-interfaces", "parse-routes", "parse-vlans"])

    def test_bad_counter_file_keeps_interface_state(self):
        root = self.tmp / "snapshots" / "sw8"
        root.mkdir(parents=True)
        (root / "status.txt").write_text((SNAPSHOTS / "lab-sw2" / "show_interfaces_status.txt").read_text(encoding="utf-8"),
                                         encoding="utf-8")
        (root / "errors.txt").write_text("garbage\n", encoding="utf-8")
        manifest = {"schema": 1, "device": "sw8", "platform": "cisco_ios", "complete": True,
                    "outputs": {"show interfaces status": "status.txt", "show interfaces counters errors": "errors.txt"}}
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        snapshot = load_snapshot(root)
        self.assertEqual(len(snapshot.fact("interfaces")), 4)
        self.assertEqual(checks_of(snapshot.problems), ["parse-interface_errors"])

    def test_unsupported_platform_and_wrong_normalized_shape(self):
        self.normalized("fw9", interfaces={"not": "a list"}, routes=["not-an-object"])
        root = self.tmp / "snapshots" / "odd"
        root.mkdir()
        (root / "manifest.json").write_text(json.dumps({"schema": 1, "device": "odd", "platform": "made_up", "outputs": {}}),
                                            encoding="utf-8")
        snapshots, findings = load_all(self.tmp / "snapshots")
        self.assertEqual(checks_of(findings, "unknown"), ["parse-interfaces", "parse-routes", "platform-unsupported"])
        self.assertIsNone(snapshots["fw9"].fact("interfaces"))


class ReviewTests(TempCase):
    def test_fixture_interface_findings(self):
        snapshots, _ = load_all(SNAPSHOTS)
        findings = checks.review_interfaces(snapshots["lab-sw1"])
        self.assertEqual(checks_of(findings, "fail"), ["interface-err-disabled"])
        self.assertEqual(checks_of(findings, "warn"), ["interface-down", "interface-errors", "interface-half-duplex"])
        self.assertEqual(checks.review_interfaces(snapshots["lab-sw2"]), [])
        self.assertEqual(checks.review_interfaces(snapshots["lab-rtr1"]), [])

    def test_missing_facts_are_unknown(self):
        snapshots, _ = load_all(self.normalized("bare"))
        bare = snapshots["bare"]
        self.assertEqual(exit_code(checks.review_interfaces(bare)), 2)
        self.assertEqual(exit_code(checks.review_routes(bare)), 2)
        self.assertEqual(exit_code(checks.review_vlans(snapshots)), 2)

    def test_vlan_cross_checks(self):
        snapshots, _ = load_all(SNAPSHOTS)
        findings = checks.review_vlans({k: snapshots[k] for k in ("lab-sw1", "lab-sw2")})
        self.assertEqual(checks_of(findings, "fail"), ["vlan-undefined-on-port"])
        self.assertEqual(checks_of(findings, "warn"), ["vlan-name-mismatch"])
        directory = self.normalized("s1", vlans=[{"id": 4095, "name": "x"}, {"id": 5, "name": "x", "status": "suspended"}])
        odd, _ = load_all(directory)
        self.assertEqual(checks_of(checks.review_vlans(odd)), ["vlan-invalid", "vlan-not-active"])

    def test_route_review_and_lookup(self):
        snapshots, _ = load_all(SNAPSHOTS)
        sw1 = snapshots["lab-sw1"]
        self.assertEqual(checks.review_routes(sw1), [])
        self.assertEqual(checks.lookup(sw1, "10.20.0.9")["prefix"], "10.20.0.0/24")
        self.assertEqual(checks.lookup(sw1, "10.10.10.1")["prefix"], "10.10.10.1/32")
        self.assertEqual(checks.lookup(sw1, "203.0.113.9")["prefix"], "0.0.0.0/0")
        self.assertIsNone(checks.lookup(sw1, "2001:db8::1"))
        self.assertEqual(checks.lookup(snapshots["lab-rtr1"], "2001:db8:0:2::5")["prefix"], "2001:db8:0:2::/64")

    def test_route_review_edge_cases(self):
        directory = self.normalized("r1", routes=[])
        self.normalized("r2", routes=[{"prefix": "10.0.0.0/8"}, {"prefix": "10.0.0.0/8"}, {"prefix": "bogus"}])
        snapshots, _ = load_all(directory)
        self.assertEqual(checks_of(checks.review_routes(snapshots["r1"])), ["route-table-empty"])
        self.assertEqual(checks_of(checks.review_routes(snapshots["r2"])),
                         ["route-duplicate-prefix", "route-invalid", "route-no-default"])

    def test_route_diff(self):
        before_dir = self.normalized("r1", routes=[DEFAULT, {"prefix": "10.1.0.0/16", "next_hops": [{"via": "192.0.2.2", "interface": "p1"}]},
                                                    {"prefix": "10.2.0.0/16", "next_hops": [{"via": "192.0.2.2", "interface": "p1"}]}])
        before, _ = load_all(before_dir)
        self.tmp = self.tmp / "later"
        after_dir = self.normalized("r1", routes=[DEFAULT, {"prefix": "10.1.0.0/16", "next_hops": [{"via": "192.0.2.3", "interface": "p1"}]},
                                                   {"prefix": "10.3.0.0/16", "next_hops": [{"via": "192.0.2.2", "interface": "p1"}]}])
        after, _ = load_all(after_dir)
        findings = checks.diff_routes(before["r1"], after["r1"])
        self.assertEqual(checks_of(findings, "warn"), ["route-added", "route-next-hop-changed", "route-removed"])
        self.assertEqual(checks.diff_routes(before["r1"], before["r1"]), [])


class HealthTests(TempCase):
    def test_fixture_health(self):
        devices, _ = inventory.load(INVENTORY)
        snapshots, _ = load_all(SNAPSHOTS)
        findings = health.review(devices, snapshots, now=NOW)
        self.assertEqual(health.summary(findings), {"fail": 2, "warn": 4, "unknown": 1, "info": 0})
        self.assertEqual([f.device for f in findings if f.check == "snapshot-missing"], ["lab-ap1"])
        self.assertEqual(exit_code(findings), 2)

    def healthy(self, **overrides):
        options = {"interfaces": [GOOD_PORT], "routes": [DEFAULT], "vlans": []}
        manifest = {k: overrides.pop(k) for k in ("complete", "collected") if k in overrides}
        options.update(overrides)
        directory = self.normalized("r1", **manifest, **options)
        snapshots, problems = load_all(directory)
        devices = [{"name": "r1", "platform": "normalized", "mgmt_address": "192.0.2.1", "collection": "offline"}]
        return health.review(devices, snapshots, now=NOW) + problems

    def test_clean_device_exits_zero(self):
        findings = self.healthy()
        self.assertEqual(findings, [])
        self.assertEqual(exit_code(findings), 0)

    def test_incomplete_stale_undated_and_future_snapshots(self):
        self.assertEqual(checks_of(self.healthy(complete=False)), ["snapshot-incomplete"])
        self.assertEqual(checks_of(self.healthy(collected="2026-11-01T00:00:00Z")), ["snapshot-stale"])
        self.assertEqual(checks_of(self.healthy(collected="yesterday")), ["snapshot-undated"])
        self.assertEqual(checks_of(self.healthy(collected="2027-01-01T00:00:00Z")), ["snapshot-future-dated"])

    def test_platform_mismatch_and_uninventoried_snapshot(self):
        directory = self.normalized("r1", interfaces=[GOOD_PORT], routes=[DEFAULT], vlans=[])
        self.normalized("stray", interfaces=[GOOD_PORT], routes=[DEFAULT], vlans=[])
        snapshots, _ = load_all(directory)
        devices = [{"name": "r1", "platform": "linux", "mgmt_address": "192.0.2.1", "collection": "offline"}]
        findings = health.review(devices, snapshots, now=datetime(2026, 12, 2, tzinfo=timezone.utc))
        self.assertEqual(checks_of(findings, "warn"), ["platform-mismatch", "snapshot-not-in-inventory"])
