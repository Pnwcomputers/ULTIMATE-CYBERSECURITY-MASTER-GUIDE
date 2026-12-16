"""Generate offline protocol study PCAPs; no sockets or device access."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "Documentation/Network-CLI/protocols"))
import synthetic_capture as net

BASE = 1767225600
MARKER = b"PNWC-STN-HEALTH-01"
NEAR = b"PNWC-STN-HEALTH-02"
GROUPS = {
    "arp": ("arp_",),
    "dhcp": ("dhcp_", "dhcpv6_"),
    "tcp": ("tcp_",),
    "ipv6": ("nd_", "udp6_", "icmpv6_", "ipv6_"),
    "routing": ("ospf_", "bgp_"),
}


def pcap(frames, linktype=1):
    output = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
    for index, frame in enumerate(frames):
        output += struct.pack("<IIII", BASE + index, 0, len(frame), len(frame)) + frame
    return bytes(output)


def tls_hello():
    hostname = b"training.example.test"
    entry = b"\x00" + struct.pack("!H", len(hostname)) + hostname
    sni = struct.pack("!H", len(entry)) + entry
    extensions = [(0, sni), (10, b"\x00\x02\x00\x17"), (11, b"\x01\x00"),
                  (13, b"\x00\x02\x04\x01")]
    ext = b"".join(struct.pack("!HH", kind, len(data)) + data for kind, data in extensions)
    body = b"\x03\x03" + bytes(range(32)) + b"\x00\x00\x02\xc0\x2f\x01\x00"
    body += struct.pack("!H", len(ext)) + ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_frames():
    client, server = "192.0.2.10", "198.51.100.20"
    frames = []
    for i, (reverse, seq, ack, flags, payload) in enumerate([
        (False, 1000, 0, "S", b""), (True, 5000, 1001, "SA", b""),
        (False, 1001, 5001, "A", b""), (False, 1001, 5001, "PA", tls_hello()),
        (True, 5001, 1001 + len(tls_hello()), "A", b""),
    ]):
        src, dst = (server, client) if reverse else (client, server)
        smac, dmac = (net.R1, net.HOST) if reverse else (net.HOST, net.R1)
        sport, dport = (443, 49152) if reverse else (49152, 443)
        segment = net.tcp(src, dst, sport, dport, seq, ack, flags, payload=payload)
        frames.append(net.eth(dmac, smac, 0x0800, net.ipv4(src, dst, 6, segment, ident=0x7000+i)))
    return frames


def beacon(ssid, sequence):
    # Radiotap with no optional fields; 802.11 beacon without FCS.
    radio = struct.pack("<BBHI", 0, 0, 8, 0)
    mac = bytes.fromhex("020000000042")
    header = struct.pack("<HH", 0x0080, 0) + b"\xff"*6 + mac + mac + struct.pack("<H", sequence << 4)
    fixed = struct.pack("<QHH", 0, 100, 0x0001)
    tags = b"\x00" + bytes([len(ssid)]) + ssid + b"\x01\x04\x82\x84\x8b\x96\x03\x01\x06"
    return radio + header + fixed + tags


def marker_frame(payload):
    src, dst = "192.0.2.10", "198.51.100.20"
    segment = net.udp(src, dst, 53042, 40420, payload)
    return net.eth(net.R1, net.HOST, 0x0800, net.ipv4(src, dst, 17, segment, ident=0x7100))


def build():
    source = net.build()
    files, catalog = {}, {}
    for name, prefixes in GROUPS.items():
        selected = [(label, raw) for label, _, raw in source if label.startswith(prefixes)]
        if not selected:
            raise RuntimeError("canonical capture group is empty: " + name)
        files[name + ".pcap"] = pcap([raw for _, raw in selected])
        catalog[name + ".pcap"] = [label for label, _ in selected]
    files["tls.pcap"] = pcap(tls_frames())
    catalog["tls.pcap"] = ["syn", "synack", "ack", "client_hello", "ack"]
    files["wireless.pcap"] = pcap([beacon(b"PNWC-LAB", 1), beacon(b"PNWC-LAB-GUEST", 2)], 127)
    catalog["wireless.pcap"] = ["beacon", "guest_beacon"]
    for name, payload in (("health-positive", MARKER), ("health-negative", NEAR)):
        files[name + ".pcap"] = pcap([marker_frame(payload)])
        catalog[name + ".pcap"] = [name]
        files[name + ".txt"] = payload + b"\n"
        files[name + ".json"] = (json.dumps({"Image": r"C:\Lab\health.exe",
            "CommandLine": "health.exe " + payload.decode()}, sort_keys=True) + "\n").encode()
    return files, catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    files, catalog = build()
    args.output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        (args.output / name).write_bytes(data)
    manifest = {"sha256": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())},
                "frames": catalog}
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
