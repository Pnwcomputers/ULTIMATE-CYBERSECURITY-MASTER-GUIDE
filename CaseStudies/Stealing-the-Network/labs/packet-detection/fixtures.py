"""Generate deterministic synthetic DNS PCAPs and inert evidence; never send packets."""
import argparse
import hashlib
import ipaddress
import json
import struct
from pathlib import Path

MARKER = "PNWC-STN-LAB-42"
NAME = "stn-lab-42.example.test"
NEAR = NAME + ".invalid"
BASE = 1767225600
CLIENT = ipaddress.IPv4Address("192.0.2.10").packed
SERVER = ipaddress.IPv4Address("198.51.100.53").packed
ANSWER = ipaddress.IPv4Address("203.0.113.42").packed
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000053")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def dns(name, txid, response):
    question = b"".join(bytes([len(label)]) + label.encode("ascii")
                        for label in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    header = struct.pack("!6H", txid, 0x8180 if response else 0x0100,
                         1, int(response), 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ANSWER if response else b""
    return header + question + answer


def frame(name, txid, response, ident):
    src, dst = (SERVER, CLIENT) if response else (CLIENT, SERVER)
    smac, dmac = (SERVER_MAC, CLIENT_MAC) if response else (CLIENT_MAC, SERVER_MAC)
    sport, dport = (53, 53042) if response else (53042, 53)
    body = dns(name, txid, response)
    udp = struct.pack("!4H", sport, dport, 8 + len(body), 0) + body
    pseudo = src + dst + struct.pack("!BBH", 0, 17, len(udp))
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xffff) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ident, 0, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dmac + smac + b"\x08\x00" + ip + udp


def pcap(names):
    output = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for index, name in enumerate(names):
        for response in (False, True):
            n = 2 * index + int(response)
            data = frame(name, 0x4200 + index, response, n + 1)
            output += struct.pack("<IIII", BASE + n, 0, len(data), len(data)) + data
    return bytes(output)


def evidence():
    def event(marker):
        return {"Image": r"C:\Lab\stn-canary.exe", "CommandLine": "stn-canary.exe " + marker}
    return {
        "positive.pcap": pcap([NAME]),
        "negative.pcap": pcap([NEAR, "ordinary.example.test"]),
        "positive.txt": (MARKER + "\n").encode(),
        "negative.txt": (MARKER[:-1] + "3\n").encode(),
        "positive.json": (json.dumps(event(MARKER), sort_keys=True) + "\n").encode(),
        "negative.json": (json.dumps(event(MARKER[:-1] + "3"), sort_keys=True) + "\n").encode(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new output directory; must not exist")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    hashes = {}
    for name, data in evidence().items():
        (args.output / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    (args.output / "sha256.json").write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(hashes, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
