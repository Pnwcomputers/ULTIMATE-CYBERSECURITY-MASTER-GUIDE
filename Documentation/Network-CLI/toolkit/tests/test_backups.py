"""Local backup store, integrity verification and redacted diffs."""
import json
from datetime import datetime, timezone

from netkit import backups, redact
from netkit.snapshots import load_all
from netkit.util import InputError, exit_code

from .helpers import SNAPSHOTS, TempCase, checks_of

T1 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


class RedactionTests(TempCase):
    def test_common_secret_forms_are_masked(self):
        cases = {
            "enable secret 9 $9$abc.def": "enable secret 9 <redacted>",
            "username admin privilege 15 password 0 Winter2026!": "username admin privilege 15 password 0 <redacted>",
            "snmp-server community s3cr3t RO": "snmp-server community <redacted>",
            "crypto isakmp key MyPsk address 192.0.2.1": "crypto isakmp key <redacted>",
            " pre-shared-key ascii-text abc123": " pre-shared-key <redacted>",
            'set password="two words" now': "set password=<redacted>",
            "api_key: abcdef": "api_key: <redacted>",
        }
        for line, expected in cases.items():
            with self.subTest(line):
                self.assertEqual(redact.redact_line(line), expected)

    def test_non_secret_lines_are_untouched(self):
        for line in ("service password-encryption", "hostname lab-sw1", "interface GigabitEthernet1/0/2",
                     " switchport access vlan 10", "ip route 0.0.0.0 0.0.0.0 192.0.2.1"):
            self.assertEqual(redact.redact_line(line), line)

    def test_pem_blocks_are_dropped(self):
        lines = ["before", "-----BEGIN RSA PRIVATE KEY-----", "MIIEvQIBADANBg", "abc", "-----END RSA PRIVATE KEY-----", "after"]
        self.assertEqual(redact.redact_lines(lines), ["before", "<redacted> (PEM block)", "after"])


class BackupTests(TempCase):
    def setUp(self):
        super().setUp()
        self.store = self.tmp / "store"
        self.snapshots, _ = load_all(SNAPSHOTS)

    def test_create_verify_and_unchanged(self):
        findings = backups.create(self.snapshots, self.store, now=T1)
        created = sorted(f.device for f in findings if f.check == "backup-created")
        self.assertEqual(created, ["lab-sw1", "lab-sw2"])
        self.assertEqual(sorted(f.device for f in findings if f.check == "backup-no-config"), ["lab-fw1", "lab-rtr1"])
        self.assertEqual(backups.verify(self.store), [])
        entry = backups.entries(self.store, "lab-sw1")[0]
        stored = (entry["path"] / "config.txt").read_bytes()
        original = (SNAPSHOTS / "lab-sw1" / "show_running-config.txt").read_bytes()
        self.assertEqual(stored, original)  # backups are byte-for-byte copies, never redacted or re-encoded
        self.assertEqual(entry["meta"]["bytes"], len(original))
        self.assertTrue(entry["id"].startswith("20261201T120000Z-"))
        again = backups.create(self.snapshots, self.store, now=T2)
        self.assertEqual(checks_of(again, "info"), ["backup-unchanged", "backup-unchanged"])
        self.assertEqual(len(backups.entries(self.store, "lab-sw1")), 1)

    def test_tampering_and_missing_files_fail_verification(self):
        backups.create(self.snapshots, self.store, now=T1)
        first = backups.entries(self.store, "lab-sw1")[0]["path"]
        (first / "config.txt").write_text("hostname tampered\n", encoding="utf-8")
        second = backups.entries(self.store, "lab-sw2")[0]["path"]
        (second / "config.txt").unlink()
        self.assertEqual(checks_of(backups.verify(self.store), "fail"), ["backup-hash-mismatch", "backup-missing-file"])
        (first / "meta.json").write_text("{}", encoding="utf-8")
        self.assertIn("backup-missing-meta", checks_of(backups.verify(self.store), "fail"))

    def test_empty_store_and_empty_config_are_unknown(self):
        self.store.mkdir()
        self.assertEqual(exit_code(backups.verify(self.store)), 2)
        with self.assertRaises(InputError):
            backups.verify(self.tmp / "nowhere")
        root = self.tmp / "snapshots" / "sw7"
        root.mkdir(parents=True)
        (root / "cfg.txt").write_text("\n \n", encoding="utf-8")
        (root / "manifest.json").write_text(json.dumps({"schema": 1, "device": "sw7", "platform": "cisco_ios", "complete": True,
                                                        "outputs": {"show running-config": "cfg.txt"}}), encoding="utf-8")
        snapshots, _ = load_all(self.tmp / "snapshots")
        self.assertEqual(checks_of(backups.create(snapshots, self.store, now=T1), "unknown"), ["backup-empty"])
        self.assertEqual(backups.entries(self.store, "sw7"), [])

    def test_diff_is_redacted_and_change_is_flagged(self):
        root = self.tmp / "snapshots" / "sw1"
        root.mkdir(parents=True)
        manifest = {"schema": 1, "device": "sw1", "platform": "cisco_ios", "complete": True, "outputs": {"show running-config": "cfg.txt"}}
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (root / "cfg.txt").write_text("hostname sw1\nenable secret 9 FIRST-PLACEHOLDER\ninterface Gi1/0/1\n description OLD\n", encoding="utf-8")
        backups.create(load_all(self.tmp / "snapshots")[0], self.store, now=T1)
        with self.assertRaises(InputError):
            backups.diff(self.store, "sw1")
        (root / "cfg.txt").write_text("hostname sw1\nenable secret 9 SECOND-PLACEHOLDER\ninterface Gi1/0/1\n description NEW\n", encoding="utf-8")
        findings = backups.create(load_all(self.tmp / "snapshots")[0], self.store, now=T2)
        self.assertEqual(checks_of(findings, "warn"), ["backup-created"])
        text = "\n".join(backups.diff(self.store, "sw1"))
        self.assertIn("- description OLD", text)
        self.assertIn("+ description NEW", text)
        self.assertNotIn("PLACEHOLDER", text)  # both secrets redact to the same text, so no secret line appears
        ids = [e["id"] for e in backups.entries(self.store, "sw1")]
        self.assertEqual(backups.diff(self.store, "sw1", ids[0], ids[0]), [])
        with self.assertRaises(InputError):
            backups.diff(self.store, "sw1", ids[0], "nope")
        with self.assertRaises(InputError):
            backups.entries(self.store, "../escape")
