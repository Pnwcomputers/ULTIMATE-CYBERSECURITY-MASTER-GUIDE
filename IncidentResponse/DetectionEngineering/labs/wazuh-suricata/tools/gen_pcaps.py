#!/usr/bin/env python3
"""Deterministically generate the synthetic Suricata lab PCAPs (stdlib only).

No packet is sent anywhere: this only writes classic libpcap files
(magic 0xa1b2c3d4, version 2.4, snaplen 65535, linktype 1/Ethernet).
Addresses are RFC 5737 documentation ranges and names live under the
reserved ``example.test`` / ``.invalid`` domains.

Usage:
    python3 gen_pcaps.py            # (re)write fixtures/pcap/*.pcap
    python3 gen_pcaps.py --check    # exit 1 if committed files differ
    python3 gen_pcaps.py --out DIR  # write into another directory
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE.parent / "fixtures" / "pcap"

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CLIENT_IP = "192.0.2.10"
HTTP_SERVER_IP = "198.51.100.20"
DNS_SERVER_IP = "203.0.113.53"
BASE_TS = 1764000000  # fixed epoch seconds so output is byte-for-byte stable

CANARY_URI = "/lab-canary-7f3a"
NEAR_MISS_URI = "/lab-canary-7f3b"
CANARY_HOST = "example.test"
CANARY_QNAME = "canary-7f3a.example.test"
NEAR_MISS_QNAME = "canary-7f3a.example.test.invalid"


def ip_bytes(addr: str) -> bytes:
    return bytes(int(part) for part in addr.split("."))


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0x4000, 64, proto, 0, ip_bytes(src), ip_bytes(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, proto, length)


TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
        flags: str, payload: bytes = b"", corrupt: bool = False) -> bytes:
    bits = 0
    for flag in flags:
        bits |= TCP_FLAGS[flag]
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, bits,
                         65535, 0, 0)
    segment = header + payload
    csum = checksum(pseudo(src, dst, 6, len(segment)) + segment)
    if corrupt:
        csum ^= 0x5A5A  # deliberately invalid checksum for the malformed case
    segment = segment[:16] + struct.pack("!H", csum) + segment[18:]
    return segment


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    datagram = header + payload
    csum = checksum(pseudo(src, dst, 17, len(datagram)) + datagram) or 0xFFFF
    return datagram[:6] + struct.pack("!H", csum) + datagram[8:]


def ether(src_mac: bytes, dst_mac: bytes, packet: bytes) -> bytes:
    return dst_mac + src_mac + b"\x08\x00" + packet


def dns_query(qname: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)  # A / IN


def http_flow(t0: float, sport: int, uri: str, ident: int,
              corrupt_request: bool = False) -> list[tuple[float, bytes]]:
    """Full 3-way handshake, one GET, a 200 reply and FIN/ACK teardown."""
    c, s, dport = CLIENT_IP, HTTP_SERVER_IP, 80
    req = (f"GET {uri} HTTP/1.1\r\nHost: {CANARY_HOST}\r\n"
           "User-Agent: pnwc-detection-lab\r\nAccept: */*\r\n\r\n").encode("ascii")
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok"
    cseq, sseq = 1000, 5000
    segs = [
        (c, s, sport, dport, cseq, 0, "S", b"", False),
        (s, c, dport, sport, sseq, cseq + 1, "SA", b"", False),
        (c, s, sport, dport, cseq + 1, sseq + 1, "A", b"", False),
        (c, s, sport, dport, cseq + 1, sseq + 1, "PA", req, corrupt_request),
        (s, c, dport, sport, sseq + 1, cseq + 1 + len(req), "A", b"", False),
        (s, c, dport, sport, sseq + 1, cseq + 1 + len(req), "PA", resp, False),
        (c, s, sport, dport, cseq + 1 + len(req), sseq + 1 + len(resp), "A", b"", False),
        (c, s, sport, dport, cseq + 1 + len(req), sseq + 1 + len(resp), "FA", b"", False),
        (s, c, dport, sport, sseq + 1 + len(resp), cseq + 2 + len(req), "FA", b"", False),
        (c, s, sport, dport, cseq + 2 + len(req), sseq + 2 + len(resp), "A", b"", False),
    ]
    frames = []
    for i, (src, dst, sp, dp, seq, ack, flags, payload, bad) in enumerate(segs):
        seg = tcp(src, dst, sp, dp, seq, ack, flags, payload, corrupt=bad)
        smac, dmac = (CLIENT_MAC, SERVER_MAC) if src == c else (SERVER_MAC, CLIENT_MAC)
        frames.append((t0 + i * 0.01, ether(smac, dmac, ipv4(src, dst, 6, seg, ident + i))))
    return frames


def dns_flow(t0: float, qname: str, txid: int, ident: int) -> list[tuple[float, bytes]]:
    pkt = udp(CLIENT_IP, DNS_SERVER_IP, 53000, 53, dns_query(qname, txid))
    return [(t0, ether(CLIENT_MAC, SERVER_MAC, ipv4(CLIENT_IP, DNS_SERVER_IP, 17, pkt, ident)))]


def pcap_bytes(frames: list[tuple[float, bytes]]) -> bytes:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for ts, frame in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        out.append(frame)
    return b"".join(out)


def build() -> dict[str, bytes]:
    t = float(BASE_TS)
    return {
        "suricata_http_positive.pcap": pcap_bytes(http_flow(t, 40000, CANARY_URI, 100)),
        "suricata_http_negative.pcap": pcap_bytes(http_flow(t, 40001, NEAR_MISS_URI, 200)),
        "suricata_dns_positive.pcap": pcap_bytes(dns_flow(t, CANARY_QNAME, 0x1234, 300)),
        "suricata_dns_negative.pcap": pcap_bytes(dns_flow(t, NEAR_MISS_QNAME, 0x1235, 400)),
        "suricata_http_malformed_checksum.pcap": pcap_bytes(
            http_flow(t, 40002, CANARY_URI, 500, corrupt_request=True)),
        "suricata_http_duplicate.pcap": pcap_bytes(
            http_flow(t, 40003, CANARY_URI, 600) + http_flow(t + 1.0, 40004, CANARY_URI, 700)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true",
                        help="compare against files in --out instead of writing")
    args = parser.parse_args(argv)
    files = build()
    if args.check:
        bad = [name for name, data in files.items()
               if not (args.out / name).is_file() or (args.out / name).read_bytes() != data]
        for name in bad:
            print(f"differs or missing: {args.out / name}", file=sys.stderr)
        print("pcap fixtures reproducible" if not bad else "pcap fixtures NOT reproducible")
        return 1 if bad else 0
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (args.out / name).write_bytes(data)
        print(f"wrote {args.out / name} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
