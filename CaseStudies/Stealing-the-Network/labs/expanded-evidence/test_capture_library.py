"""Deterministic fixture regression tests; no packet transmission."""
import struct
import unittest
import capture_library as lab


def records(data):
    magic, major, minor, _, _, snaplen, link = struct.unpack_from("<IHHIIII", data)
    if (magic, major, minor, snaplen) != (0xa1b2c3d4, 2, 4, 65535):
        raise ValueError("bad header")
    result, pos = [], 24
    while pos < len(data):
        _, us, size, original = struct.unpack_from("<IIII", data, pos)
        frame = data[pos+16:pos+16+size]
        if size != original or len(frame) != size or us:
            raise ValueError("bad record")
        result.append(frame)
        pos += 16+size
    return link, result


class CaptureTests(unittest.TestCase):
    def test_repeatability(self):
        self.assertEqual(lab.build(), lab.build())

    def test_catalog(self):
        data, catalog = lab.build()
        self.assertEqual(len(catalog), 9)
        for name, labels in catalog.items():
            link, frames = records(data[name])
            self.assertEqual(link, 127 if name == "wireless.pcap" else 1)
            self.assertEqual(len(frames), len(labels))
            self.assertTrue(frames)

    def test_tls_lengths(self):
        record = lab.tls_hello()
        self.assertEqual(record[:3], b"\x16\x03\x01")
        self.assertEqual(int.from_bytes(record[3:5], "big"), len(record)-5)
        self.assertEqual(record[5], 1)
        self.assertEqual(int.from_bytes(record[6:9], "big"), len(record)-9)
        self.assertIn(b"training.example.test", record)

    def test_wireless_headers(self):
        data, _ = lab.build()
        link, frames = records(data["wireless.pcap"])
        self.assertEqual(link, 127)
        for frame in frames:
            self.assertEqual(frame[:8], b"\x00\x00\x08\x00\x00\x00\x00\x00")
            self.assertEqual(frame[8:10], b"\x80\x00")
        self.assertIn(b"PNWC-LAB-GUEST", frames[1])

    def test_marker_controls(self):
        data, _ = lab.build()
        for kind, marker in (("positive", lab.MARKER), ("negative", lab.NEAR)):
            _, frames = records(data["health-"+kind+".pcap"])
            self.assertEqual(len(marker), 18)
            self.assertEqual(frames[0][42:], marker)
            self.assertIn(marker, data["health-"+kind+".json"])
        self.assertNotIn(lab.MARKER, data["health-negative.pcap"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
