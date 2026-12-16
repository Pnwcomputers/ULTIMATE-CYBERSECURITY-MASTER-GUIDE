"""Verify PCAP structure and pinned hashes without external tools or network I/O."""
import hashlib
import ipaddress
import json
import struct
import unittest
from pathlib import Path

import fixtures

HERE = Path(__file__).resolve().parent


def decode(data):
    if struct.unpack_from("<IHHIIII", data) != (0xa1b2c3d4, 2, 4, 0, 0, 65535, 1):
        raise ValueError("unexpected PCAP header")
    records, offset = [], 24
    while offset < len(data):
        ts, usec, size, original = struct.unpack_from("<IIII", data, offset)
        packet = data[offset + 16:offset + 16 + size]
        if size != original or len(packet) != size or usec != 0:
            raise ValueError("invalid packet record")
        offset += 16 + size
        if packet[12:14] != b"\x08\x00" or packet[14] != 0x45:
            raise ValueError("unexpected link/IP header")
        ip, udp = packet[14:34], packet[34:]
        if ip[9] != 17 or struct.unpack_from("!H", ip, 2)[0] != 20 + len(udp):
            raise ValueError("invalid IPv4/UDP packet")
        src, dst = ip[12:16], ip[16:20]
        if fixtures.checksum(ip) or fixtures.checksum(src + dst + struct.pack("!BBH", 0, 17, len(udp)) + udp):
            raise ValueError("bad checksum")
        sport, dport, length, check = struct.unpack_from("!4H", udp)
        if length != len(udp) or not check:
            raise ValueError("invalid UDP header")
        body = udp[8:]
        txid, flags, qd, an, ns, ar = struct.unpack_from("!6H", body)
        pos, labels = 12, []
        while body[pos]:
            size = body[pos]
            labels.append(body[pos + 1:pos + 1 + size].decode("ascii"))
            pos += size + 1
        response = bool(flags & 0x8000)
        if (qd, an, ns, ar) != (1, int(response), 0, 0):
            raise ValueError("unexpected DNS counts")
        if body[pos + 1:pos + 5] != struct.pack("!HH", 1, 1):
            raise ValueError("unexpected DNS question")
        answer = body[pos + 5:]
        if answer != (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + fixtures.ANSWER if response else b""):
            raise ValueError("unexpected DNS answer")
        records.append((ts, txid, response, ".".join(labels), str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)), sport, dport))
    return records


class FixtureTests(unittest.TestCase):
    def test_pinned_hashes(self):
        actual = {name: hashlib.sha256(data).hexdigest() for name, data in fixtures.evidence().items()}
        self.assertEqual(actual, json.loads((HERE / "expected-hashes.json").read_text(encoding="utf-8")))

    def test_positive(self):
        self.assertEqual(decode(fixtures.pcap([fixtures.NAME])), [
            (fixtures.BASE, 0x4200, False, fixtures.NAME, "192.0.2.10", "198.51.100.53", 53042, 53),
            (fixtures.BASE + 1, 0x4200, True, fixtures.NAME, "198.51.100.53", "192.0.2.10", 53, 53042),
        ])

    def test_negative(self):
        rows = decode(fixtures.evidence()["negative.pcap"])
        self.assertEqual([(row[2], row[3]) for row in rows], [
            (False, fixtures.NEAR), (True, fixtures.NEAR),
            (False, "ordinary.example.test"), (True, "ordinary.example.test"),
        ])
        self.assertFalse(any(row[3] == fixtures.NAME for row in rows))

    def test_corrupt_packet(self):
        data = bytearray(fixtures.evidence()["positive.pcap"])
        data[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "checksum"):
            decode(bytes(data))

    def test_inert_fixture_pair(self):
        data = fixtures.evidence()
        self.assertIn(fixtures.MARKER.encode(), data["positive.txt"])
        self.assertNotIn(fixtures.MARKER.encode(), data["negative.txt"])
        self.assertNotEqual(json.loads(data["positive.json"]), json.loads(data["negative.json"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
