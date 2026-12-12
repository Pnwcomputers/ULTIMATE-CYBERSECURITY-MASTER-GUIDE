"""Tests for the synthetic capture and the filter comparison. No TShark needed."""
from __future__ import annotations

import ipaddress
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture_check  # noqa: E402
import synthetic_capture  # noqa: E402

ALLOWED_V4 = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # RFC 5737
    "224.0.0.0/24", "0.0.0.0/32", "255.255.255.255/32")]
ALLOWED_V6 = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "fe80::/10", "ff02::/16", "::/128")]


def layer3(frame: bytes) -> tuple[int, bytes]:
    """Skip Ethernet and any VLAN tags; return the EtherType and what follows."""
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8):
        ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
        offset += 4
    return ethertype, frame[offset:]


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = synthetic_capture.build()

    def test_build_is_deterministic(self):
        self.assertEqual(self.frames, synthetic_capture.build())

    def test_frame_names_are_unique(self):
        names = [name for name, _, _ in self.frames]
        self.assertEqual(len(names), len(set(names)))

    def test_timestamps_increase(self):
        stamps = [stamp for _, stamp, _ in self.frames]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(len(stamps), len(set(stamps)))

    def test_ipv4_headers_have_valid_checksums(self):
        checked = 0
        for name, _, frame in self.frames:
            ethertype, packet = layer3(frame)
            if ethertype == 0x0800:
                self.assertEqual(synthetic_capture.checksum(packet[:20]), 0, name)
                checked += 1
        self.assertGreater(checked, 50)

    def test_only_documentation_and_protocol_addresses(self):
        for name, _, frame in self.frames:
            ethertype, packet = layer3(frame)
            if ethertype == 0x0800:
                for raw in (packet[12:16], packet[16:20]):
                    address = ipaddress.ip_address(raw)
                    self.assertTrue(any(address in net for net in ALLOWED_V4), f"{name}: {address}")
            elif ethertype == 0x86DD:
                for raw in (packet[8:24], packet[24:40]):
                    address = ipaddress.ip_address(raw)
                    self.assertTrue(any(address in net for net in ALLOWED_V6), f"{name}: {address}")

    def test_mac_addresses_are_documentation_or_group(self):
        for name, _, frame in self.frames:
            for raw in (frame[0:6], frame[6:12]):
                group = bool(raw[0] & 1)
                documentation = raw[1:5] == bytes.fromhex("005e0053") and raw[0] in (0x00, 0x02)
                self.assertTrue(group or documentation, f"{name}: {raw.hex(':')}")

    def test_notes_name_real_frames(self):
        names = {name for name, _, _ in self.frames}
        self.assertLessEqual(set(synthetic_capture.NOTES), names)

    def test_pcap_file_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "t.pcap"
            synthetic_capture.write_pcap(path, self.frames)
            data = path.read_bytes()
        magic, major, minor, _, _, snaplen, linktype = struct.unpack("<IHHIIII", data[:24])
        self.assertEqual((magic, major, minor, snaplen, linktype), (0xA1B2C3D4, 2, 4, 65535, 1))
        self.assertEqual(len(data), 24 + sum(16 + len(frame) for _, _, frame in self.frames))


class RecordedResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads(capture_check.EXPECTED.read_text(encoding="utf-8"))
        cls.names = [name for name, _, _ in synthetic_capture.build()]

    def test_every_catalog_filter_has_a_recorded_result(self):
        self.assertEqual(sorted(self.document["filters"]), capture_check.catalog_filters())

    def test_recorded_frames_exist_and_are_in_capture_order(self):
        for expression, frames in self.document["filters"].items():
            positions = [self.names.index(name) for name in frames]  # ValueError if a name is unknown
            self.assertEqual(positions, sorted(positions), expression)

    def test_every_filter_selects_something(self):
        empty = [expression for expression, frames in self.document["filters"].items() if not frames]
        self.assertEqual(empty, [])

    def test_frame_count_matches(self):
        self.assertEqual(self.document["frames"], len(self.names))

    def test_no_filter_selects_everything(self):
        for expression, frames in self.document["filters"].items():
            self.assertLess(len(frames), len(self.names), expression)


class CompareTests(unittest.TestCase):
    def test_identical_results_have_no_problems(self):
        self.assertEqual(capture_check.compare({"arp": ["a"]}, {"arp": ["a"]}), [])

    def test_changed_selection_is_reported_with_both_sides(self):
        problems = capture_check.compare({"arp": ["a", "c"]}, {"arp": ["a", "b"]})
        self.assertEqual(len(problems), 1)
        self.assertIn("no longer selected: ['b']", problems[0])
        self.assertIn("newly selected: ['c']", problems[0])

    def test_new_and_removed_filters_are_reported(self):
        problems = capture_check.compare({"new": []}, {"old": []})
        self.assertTrue(any("no recorded result for: new" in p for p in problems))
        self.assertTrue(any("no longer in the catalog: old" in p for p in problems))

    def test_missing_tshark_exits_two(self):
        self.assertEqual(capture_check.main(["--tshark", "tshark-that-does-not-exist"]), 2)


if __name__ == "__main__":
    unittest.main()
