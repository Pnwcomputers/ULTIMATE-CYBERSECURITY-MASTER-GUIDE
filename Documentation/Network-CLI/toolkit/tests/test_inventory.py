"""Inventory validation: structure, addressing and the no-credentials rule."""
from netkit import inventory
from netkit.util import InputError, exit_code

from .helpers import INVENTORY, TempCase, checks_of


class InventoryTests(TempCase):
    def load(self, devices):
        return inventory.load(self.write_json("inventory.json", {"schema": 1, "devices": devices}))

    def test_fixture_inventory_is_clean(self):
        devices, findings = inventory.load(INVENTORY)
        self.assertEqual(len(devices), 5)
        self.assertEqual(findings, [])
        self.assertEqual(exit_code(findings), 0)

    def test_credentials_are_rejected_without_echoing_values(self):
        devices, findings = self.load([{"name": "r1", "platform": "linux", "mgmt_address": "192.0.2.1",
                                        "password": "hunter2-do-not-print", "snmp_community": "x"}])
        self.assertEqual(devices, [])
        self.assertIn("inventory-credentials", checks_of(findings, "fail"))
        self.assertNotIn("hunter2", " ".join(f.detail for f in findings))

    def test_duplicates_and_bad_addresses(self):
        devices, findings = self.load([
            {"name": "r1", "platform": "linux", "mgmt_address": "192.0.2.1"},
            {"name": "r1", "platform": "linux", "mgmt_address": "192.0.2.2"},
            {"name": "r2", "platform": "linux", "mgmt_address": "192.0.2.1"},
            {"name": "r3", "platform": "linux", "mgmt_address": "router.example"},
            {"name": "-oProxyCommand=x", "platform": "linux", "mgmt_address": "192.0.2.9"},
        ])
        self.assertEqual([d["name"] for d in devices], ["r1"])
        self.assertEqual(checks_of(findings, "fail"),
                         ["inventory-address", "inventory-duplicate-address", "inventory-duplicate-name", "inventory-name"])

    def test_unknown_platform_and_keys_warn_but_stay_usable(self):
        devices, findings = self.load([{"name": "sw9", "platform": "made_up_os", "mgmt_address": "2001:db8::9",
                                        "rack": "A1"}])
        self.assertEqual(len(devices), 1)
        self.assertEqual(checks_of(findings, "warn"), ["inventory-platform", "inventory-unknown-key"])
        self.assertNotIn("rack", devices[0])

    def test_empty_inventory_is_unknown_not_clean(self):
        _devices, findings = self.load([])
        self.assertEqual(exit_code(findings), 2)

    def test_bad_collection_mode_and_missing_fields(self):
        devices, findings = self.load([{"name": "r1", "platform": "linux", "mgmt_address": "192.0.2.1", "collection": "telnet"},
                                       {"name": "r2", "platform": "linux"}, "not-an-object"])
        self.assertEqual(devices, [])
        self.assertEqual(checks_of(findings, "fail"), ["inventory-collection", "inventory-required", "inventory-shape"])

    def test_malformed_file_raises(self):
        path = self.tmp / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(InputError):
            inventory.load(path)
        with self.assertRaises(InputError):
            inventory.load(self.write_json("wrong.json", {"schema": 2, "devices": []}))
        with self.assertRaises(InputError):
            inventory.load(self.tmp / "missing.json")
