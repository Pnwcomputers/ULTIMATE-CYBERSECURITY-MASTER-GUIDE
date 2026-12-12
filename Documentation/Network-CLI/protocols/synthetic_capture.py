#!/usr/bin/env python3
"""Build a small synthetic capture that exercises the protocol-library filters.

Standard library only. Nothing is sent or received: the script writes a classic
libpcap file (Ethernet link type) whose frames are assembled byte by byte from
the protocol layouts described on the pages in this directory. Every address is
from a documentation range (RFC 5737, RFC 3849, RFC 7042 MAC block) or is a
protocol-defined multicast or broadcast address. Payloads are fixed filler.

The capture is a test fixture, not a recording. A few frames are deliberately
unrealistic so that a filter has something to select; each is marked in NOTES.

Usage:
    python synthetic_capture.py --out FILE     write the capture
    python synthetic_capture.py --list         list frame numbers and names
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
import sys
from pathlib import Path

BASE_TS = 1_796_000_000.0  # fixed, so the file is identical on every run

HOST = "00:00:5e:00:53:10"
R1 = "02:00:5e:00:53:01"
R2 = "02:00:5e:00:53:02"
SRV = "02:00:5e:00:53:20"
DNS_MAC = "02:00:5e:00:53:53"
ROGUE = "02:00:5e:00:53:66"
INNER_A = "02:00:5e:00:53:a1"
INNER_B = "02:00:5e:00:53:a2"
BROADCAST = "ff:ff:ff:ff:ff:ff"

NOTES = {
    "ike_auth_resp_notify": "A cleartext Notify in IKE_AUTH. Real IKE_AUTH payloads are encrypted, "
                            "so this filter matches a real capture only after decryption.",
    "tcp_dns_query": "A single mid-stream segment, with no handshake around it.",
    "bgp_notify_hold": "A single mid-stream segment, with no handshake around it.",
    "arp_conflict": "A second MAC address claiming 192.0.2.1, to trigger duplicate-address detection.",
}


def mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def ip4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def ip6(text: str) -> bytes:
    return ipaddress.IPv6Address(text).packed


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def filler(length: int) -> bytes:
    return bytes((0x41 + (i % 23)) for i in range(length))


# ------------------------------------------------------------------ layer 2
def eth(dst: str, src: str, ethertype: int, payload: bytes) -> bytes:
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def dot1q(vlan: int, priority: int, ethertype: int, payload: bytes) -> bytes:
    return struct.pack("!HH", (priority << 13) | vlan, ethertype) + payload


def llc_frame(dst: str, src: str, llc: bytes, payload: bytes) -> bytes:
    body = llc + payload
    return mac(dst) + mac(src) + struct.pack("!H", len(body)) + body


def arp(op: int, sha: str, spa: str, tha: str, tpa: str) -> bytes:
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(sha) + ip4(spa) + mac(tha) + ip4(tpa)


# ------------------------------------------------------------------ layer 3
def ipv4(src: str, dst: str, proto: int, payload: bytes, *, ident: int, ttl: int = 64, dscp: int = 0,
         df: bool = True, mf: bool = False, offset: int = 0) -> bytes:
    flags = (0x4000 if df else 0) | (0x2000 if mf else 0) | offset
    header = struct.pack("!BBHHHBBH4s4s", 0x45, dscp << 2, 20 + len(payload), ident, flags, ttl, proto, 0,
                         ip4(src), ip4(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes, *, hlim: int = 64) -> bytes:
    return struct.pack("!IHBB", 0x60000000, len(payload), next_header, hlim) + ip6(src) + ip6(dst) + payload


def pseudo4(src: str, dst: str, proto: int, length: int) -> bytes:
    return ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, length)


def pseudo6(src: str, dst: str, proto: int, length: int) -> bytes:
    return ip6(src) + ip6(dst) + struct.pack("!IBBBB", length, 0, 0, 0, proto)


def icmp(icmp_type: int, code: int, rest: bytes, payload: bytes = b"") -> bytes:
    body = struct.pack("!BBH", icmp_type, code, 0) + rest + payload
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def icmpv6(src: str, dst: str, icmp_type: int, code: int, body: bytes) -> bytes:
    message = struct.pack("!BBH", icmp_type, code, 0) + body
    value = checksum(pseudo6(src, dst, 58, len(message)) + message)
    return message[:2] + struct.pack("!H", value) + message[4:]


# ------------------------------------------------------------------ layer 4
def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = pseudo6(src, dst, 17, length) if ":" in src else pseudo4(src, dst, 17, length)
    value = checksum(pseudo + header + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, value) + payload


TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: str, *, window: int = 2920,
        mss: int | None = None, payload: bytes = b"") -> bytes:
    bits = 0
    for flag in flags:
        bits |= TCP_FLAGS[flag]
    options = struct.pack("!BBH", 2, 4, mss) if mss else b""
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 + len(options) // 4) << 4, bits, window, 0, 0)
    segment = header + options + payload
    value = checksum(pseudo4(src, dst, 6, len(segment)) + segment)
    return segment[:16] + struct.pack("!H", value) + segment[18:]


# --------------------------------------------------------------- applications
def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"


def dns(ident: int, flags: int, name: str, qtype: int, answers: list[bytes] | None = None) -> bytes:
    answers = answers or []
    return (struct.pack("!HHHHHH", ident, flags, 1, len(answers), 0, 0) + dns_name(name)
            + struct.pack("!HH", qtype, 1) + b"".join(answers))


def dns_a(address: str) -> bytes:
    return struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ip4(address)


def dhcp(op: int, xid: int, chaddr: str, message_type: int, *, yiaddr: str = "0.0.0.0",
         giaddr: str = "0.0.0.0") -> bytes:
    fixed = struct.pack("!BBBBIHH", op, 1, 6, 0, xid, 0, 0x8000)
    fixed += ip4("0.0.0.0") + ip4(yiaddr) + ip4("0.0.0.0") + ip4(giaddr)
    fixed += mac(chaddr) + bytes(10) + bytes(64) + bytes(128)
    return fixed + bytes.fromhex("63825363") + bytes([53, 1, message_type, 255])


def bgp(message_type: int, body: bytes = b"") -> bytes:
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), message_type) + body


def bgp_open(asn: int, hold: int, router_id: str) -> bytes:
    return bgp(1, struct.pack("!BHH", 4, asn, hold) + ip4(router_id) + b"\x00")


def ospf(message_type: int, router_id: str, body: bytes) -> bytes:
    header = struct.pack("!BBH", 2, message_type, 24 + len(body)) + ip4(router_id) + ip4("0.0.0.0")
    value = checksum(header + struct.pack("!HH", 0, 0) + body)
    return header + struct.pack("!HH", value, 0) + bytes(8) + body


def ospf_hello(router_id: str, hello: int, dead: int, dr: str, neighbors: list[str]) -> bytes:
    body = ip4("255.255.255.0") + struct.pack("!HBBI", hello, 0x02, 1, dead) + ip4(dr) + ip4("0.0.0.0")
    return ospf(1, router_id, body + b"".join(ip4(n) for n in neighbors))


def ospf_dbd(router_id: str, mtu: int) -> bytes:
    return ospf(2, router_id, struct.pack("!HBBI", mtu, 0x02, 0x07, 0x1000))


def ike(exchange: int, flags: int, message_id: int, next_payload: int, payloads: bytes,
        responder_spi: bytes = bytes(8)) -> bytes:
    length = 28 + len(payloads)
    return (bytes.fromhex("c0ffee0000000001") + responder_spi
            + struct.pack("!BBBBII", next_payload, 0x20, exchange, flags, message_id, length) + payloads)


def ike_payload(next_payload: int, body: bytes) -> bytes:
    return struct.pack("!BBH", next_payload, 0, 4 + len(body)) + body


def ike_notify(message_type: int) -> bytes:
    return ike_payload(0, struct.pack("!BBH", 0, 0, message_type))


def bpdu_config(root: str, cost: int, bridge: str, flags: int) -> bytes:
    return (struct.pack("!HBBB", 0, 0, 0x00, flags) + struct.pack("!H", 0x8000) + mac(root) + struct.pack("!I", cost)
            + struct.pack("!H", 0x8000) + mac(bridge) + struct.pack("!HHHHH", 0x8001, 0, 20 * 256, 2 * 256, 15 * 256))


def bpdu_rstp(root: str, cost: int, bridge: str, flags: int) -> bytes:
    return (struct.pack("!HBBB", 0, 2, 0x02, flags) + struct.pack("!H", 0x8000) + mac(root) + struct.pack("!I", cost)
            + struct.pack("!H", 0x8000) + mac(bridge) + struct.pack("!HHHHH", 0x8001, 0, 20 * 256, 2 * 256, 15 * 256)
            + b"\x00")


def lldp_tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack("!H", (tlv_type << 9) | len(value)) + value


def lldp(chassis: str, ttl: int, name: str) -> bytes:
    return (lldp_tlv(1, b"\x04" + mac(chassis)) + lldp_tlv(2, b"\x05" + b"eth0") + lldp_tlv(3, struct.pack("!H", ttl))
            + lldp_tlv(5, name.encode("ascii")) + lldp_tlv(0, b""))


def cdp(device_id: str) -> bytes:
    tlv = struct.pack("!HH", 1, 4 + len(device_id)) + device_id.encode("ascii")
    body = struct.pack("!BBH", 2, 180, 0) + tlv
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def lacp(actor: str, actor_state: int, partner: str, partner_state: int) -> bytes:
    def info(tlv_type: int, system: str, state: int) -> bytes:
        return (struct.pack("!BBH", tlv_type, 20, 0x8000) + mac(system) + struct.pack("!HHHB", 1, 0x8000, 1, state)
                + bytes(3))
    return (b"\x01\x01" + info(1, actor, actor_state) + info(2, partner, partner_state)
            + struct.pack("!BBH", 3, 16, 0) + bytes(12) + b"\x00\x00" + bytes(50))


# ------------------------------------------------------------------ capture
def build() -> list[tuple[str, float, bytes]]:
    frames: list[tuple[str, float, bytes]] = []
    clock = [0.0]
    ident = [0x1000]

    def add(name: str, frame: bytes, gap: float = 0.01) -> None:
        clock[0] += gap
        frames.append((name, BASE_TS + clock[0], frame))

    def v4(dst_mac: str, src_mac: str, src: str, dst: str, proto: int, payload: bytes, **kwargs) -> bytes:
        ident[0] += 1
        return eth(dst_mac, src_mac, 0x0800, ipv4(src, dst, proto, payload, ident=ident[0], **kwargs))

    def v6(dst_mac: str, src_mac: str, src: str, dst: str, next_header: int, payload: bytes, **kwargs) -> bytes:
        return eth(dst_mac, src_mac, 0x86DD, ipv6(src, dst, next_header, payload, **kwargs))

    # --- one TCP conversation to port 443, kept first so that it is stream 0
    c, s, cp, sp = "192.0.2.10", "198.51.100.20", 49152, 443

    def a_client(seq: int, ack: int, flags: str, **kwargs) -> bytes:
        return v4(R1, HOST, c, s, 6, tcp(c, s, cp, sp, seq, ack, flags, **kwargs))

    def a_server(seq: int, ack: int, flags: str, **kwargs) -> bytes:
        return v4(HOST, R1, s, c, 6, tcp(s, c, sp, cp, seq, ack, flags, **kwargs))

    big = filler(1460)
    add("tcp_syn", a_client(1000, 0, "S", mss=1460))
    add("tcp_synack", a_server(5000, 1001, "SA", mss=1460))
    add("tcp_ack", a_client(1001, 5001, "A"))
    add("tcp_data_1", a_client(1001, 5001, "A", payload=big))
    add("tcp_data_2_window_full", a_client(2461, 5001, "A", payload=big))
    add("tcp_ack_slow_zero_window", a_server(5001, 3921, "A", window=0), gap=0.3)
    add("tcp_window_update", a_server(5001, 3921, "A"))
    add("tcp_data_3", a_client(3921, 5001, "A", payload=big))
    add("tcp_data_5_after_gap", a_client(6841, 5001, "A", payload=big))
    add("tcp_ack_3", a_server(5001, 5381, "A"))
    add("tcp_dup_ack_1", a_server(5001, 5381, "A"))
    add("tcp_dup_ack_2", a_server(5001, 5381, "A"))
    add("tcp_fast_retransmit_4", a_client(5381, 5001, "A", payload=big), gap=0.005)
    add("tcp_retransmit_5", a_client(6841, 5001, "A", payload=big), gap=0.5)
    add("tcp_reset", a_server(5001, 8301, "RA"))

    # --- ARP
    add("arp_request", eth(BROADCAST, HOST, 0x0806, arp(1, HOST, "192.0.2.10", "00:00:00:00:00:00", "192.0.2.1")))
    add("arp_reply", eth(HOST, R1, 0x0806, arp(2, R1, "192.0.2.1", HOST, "192.0.2.10")))
    add("arp_probe", eth(BROADCAST, SRV, 0x0806, arp(1, SRV, "0.0.0.0", "00:00:00:00:00:00", "192.0.2.20")))
    add("arp_gratuitous", eth(BROADCAST, R1, 0x0806, arp(1, R1, "192.0.2.1", "00:00:00:00:00:00", "192.0.2.1")))
    add("arp_conflict", eth(HOST, R2, 0x0806, arp(2, R2, "192.0.2.1", HOST, "192.0.2.10")))

    # --- VLAN tagging
    add("vlan10_arp_request", eth(BROADCAST, HOST, 0x8100, dot1q(10, 0, 0x0806, arp(
        1, HOST, "192.0.2.10", "00:00:00:00:00:00", "192.0.2.1"))))
    ident[0] += 1
    voice = ipv4("192.0.2.30", "192.0.2.31", 17, udp("192.0.2.30", "192.0.2.31", 16384, 16384, filler(20)),
                 ident=ident[0], dscp=46)
    add("vlan20_priority5_voice", eth(SRV, HOST, 0x8100, dot1q(20, 5, 0x0800, voice)))
    ident[0] += 1
    inner = ipv4("192.0.2.40", "192.0.2.41", 17, udp("192.0.2.40", "192.0.2.41", 9, 9, filler(8)), ident=ident[0])
    add("qinq_outer100_inner10", eth(R2, R1, 0x88A8, dot1q(100, 0, 0x8100, dot1q(10, 0, 0x0800, inner))))
    add("double_tag_8100_outer1_inner30", eth(R2, SRV, 0x8100, dot1q(1, 0, 0x8100, dot1q(30, 0, 0x0800, inner))))

    # --- IPv4 and ICMP
    echo = struct.pack("!HH", 0x1234, 1)
    add("icmp_echo", v4(R1, HOST, c, s, 1, icmp(8, 0, echo, filler(32))))
    add("icmp_echo_reply", v4(HOST, R1, s, c, 1, icmp(0, 0, echo, filler(32))))
    probe_udp = udp(c, s, 33434, 33434, filler(8))
    add("udp_probe_ttl1", v4(R1, HOST, c, s, 17, probe_udp, ttl=1, df=False))
    quoted = ipv4(c, s, 17, probe_udp, ident=0x2222, ttl=1, df=False)[:28]
    add("icmp_time_exceeded", v4(HOST, R1, "192.0.2.1", c, 1, icmp(11, 0, bytes(4), quoted), df=False))
    quoted_df = ipv4(c, s, 17, udp(c, s, 40000, 9, filler(8)), ident=0x2223)[:28]
    add("icmp_frag_needed", v4(HOST, R1, "192.0.2.1", c, 1, icmp(3, 4, struct.pack("!HH", 0, 1400), quoted_df),
                               df=False))
    add("icmp_port_unreachable", v4(HOST, R1, s, c, 1, icmp(3, 3, bytes(4), quoted_df), df=False))
    add("icmp_redirect", v4(HOST, R1, "192.0.2.1", c, 1, icmp(5, 1, ip4("192.0.2.2"), quoted_df), df=False))
    datagram = udp(c, s, 40001, 9, filler(2000))
    ident[0] += 1
    fragment_id = ident[0]
    add("ip_fragment_first", eth(R1, HOST, 0x0800, ipv4(c, s, 17, datagram[:1480], ident=fragment_id, df=False,
                                                       mf=True)))
    add("ip_fragment_last", eth(R1, HOST, 0x0800, ipv4(c, s, 17, datagram[1480:], ident=fragment_id, df=False,
                                                      offset=185)))
    add("udp_jumbo_df", v4(R1, HOST, c, s, 17, udp(c, s, 40002, 9, filler(1600))))

    # --- DNS, mDNS and LLMNR
    resolver = "192.0.2.53"

    def query(name: str, sport: int, ident_: int, qtype: int = 1, gap: float = 0.01) -> None:
        add(name, v4(DNS_MAC, HOST, c, resolver, 17, udp(c, resolver, sport, 53, dns(
            ident_, 0x0100, "www.example.com" if "www" in name else "missing.example.com", qtype))), gap=gap)

    def answer(name: str, sport: int, ident_: int, flags: int, qname: str, qtype: int, answers, gap: float) -> None:
        add(name, v4(HOST, DNS_MAC, resolver, c, 17, udp(resolver, c, 53, sport, dns(ident_, flags, qname, qtype,
                                                                                    answers))), gap=gap)

    query("dns_query_www_a", 50001, 0x0101)
    answer("dns_response_www_a_slow", 50001, 0x0101, 0x8180, "www.example.com", 1, [dns_a("198.51.100.20")], 0.7)
    query("dns_query_missing_aaaa", 50002, 0x0102, qtype=28)
    answer("dns_response_nxdomain_very_slow", 50002, 0x0102, 0x8183, "missing.example.com", 28, [], 1.5)
    query("dns_query_missing_a", 50003, 0x0103)
    answer("dns_response_servfail", 50003, 0x0103, 0x8182, "missing.example.com", 1, [], 0.01)
    query("dns_query_www_a_again", 50004, 0x0104)
    answer("dns_response_truncated", 50004, 0x0104, 0x8380, "www.example.com", 1, [], 0.01)
    tcp_query = dns(0x0105, 0x0100, "www.example.com", 1)
    add("tcp_dns_query", v4(DNS_MAC, HOST, c, resolver, 6, tcp(c, resolver, 50005, 53, 9000, 3000, "PA",
                                                               payload=struct.pack("!H", len(tcp_query)) + tcp_query)))
    add("mdns_query", v4("01:00:5e:00:00:fb", HOST, c, "224.0.0.251", 17, udp(c, "224.0.0.251", 5353, 5353, dns(
        0, 0, "printer.local", 1)), ttl=255, df=False))
    add("llmnr_query", v4("01:00:5e:00:00:fc", HOST, c, "224.0.0.252", 17, udp(c, "224.0.0.252", 50006, 5355, dns(
        0x0106, 0, "fileserver", 1)), ttl=1, df=False))

    # --- DHCP and DHCPv6
    xid = 0x1A2B3C4D

    def from_client(message_type: int, chaddr: str = HOST, xid_: int = xid) -> bytes:
        return v4(BROADCAST, chaddr, "0.0.0.0", "255.255.255.255", 17, udp(
            "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, xid_, chaddr, message_type)), df=False)

    def from_server(message_type: int, server_mac: str, server: str) -> bytes:
        return v4(BROADCAST, server_mac, server, "255.255.255.255", 17, udp(
            server, "255.255.255.255", 67, 68, dhcp(2, xid, HOST, message_type, yiaddr="192.0.2.10")), df=False)

    add("dhcp_discover", from_client(1))
    add("dhcp_offer", from_server(2, DNS_MAC, resolver))
    add("dhcp_offer_rogue", from_server(2, ROGUE, "192.0.2.66"))
    add("dhcp_request", from_client(3))
    add("dhcp_ack", from_server(5, DNS_MAC, resolver))
    add("dhcp_nak", from_server(6, DNS_MAC, resolver))
    add("dhcp_decline_other_client", from_client(4, chaddr=R1, xid_=0x0BADF00D))
    add("dhcp_discover_relayed", v4(DNS_MAC, R1, "192.0.2.1", resolver, 17, udp(
        "192.0.2.1", resolver, 67, 67, dhcp(1, 0x0C0FFEE0, SRV, 1, giaddr="192.0.2.1")), df=False))
    ll_host, ll_router = "fe80::200:5eff:fe00:5310", "fe80::5eff:fe00:5301"
    solicit = bytes([1, 0xAB, 0xCD, 0xEF]) + struct.pack("!HHHH", 1, 10, 3, 1) + mac(HOST) + struct.pack("!HHH", 8, 2, 0)
    add("dhcpv6_solicit", v6("33:33:00:01:00:02", HOST, ll_host, "ff02::1:2", 17, udp(ll_host, "ff02::1:2", 546, 547,
                                                                                    solicit), hlim=1))

    # --- IPv6 and Neighbor Discovery
    g_host, g_router, far = "2001:db8::10", "2001:db8::1", "2001:db8:2::10"

    def slla(address: str) -> bytes:
        return bytes([1, 1]) + mac(address)

    def tlla(address: str) -> bytes:
        return bytes([2, 1]) + mac(address)

    add("nd_router_solicit", v6("33:33:00:00:00:02", HOST, ll_host, "ff02::2", 58, icmpv6(
        ll_host, "ff02::2", 133, 0, bytes(4) + slla(HOST)), hlim=255))
    add("nd_router_advert_managed", v6("33:33:00:00:00:01", R1, ll_router, "ff02::1", 58, icmpv6(
        ll_router, "ff02::1", 134, 0, struct.pack("!BBHII", 64, 0x80, 1800, 0, 0) + slla(R1)), hlim=255))
    solicited = "ff02::1:ff00:10"
    add("nd_dad_probe", v6("33:33:ff:00:00:10", HOST, "::", solicited, 58, icmpv6(
        "::", solicited, 135, 0, bytes(4) + ip6(g_host)), hlim=255))
    add("nd_neighbor_solicit", v6("33:33:ff:00:00:10", R1, g_router, solicited, 58, icmpv6(
        g_router, solicited, 135, 0, bytes(4) + ip6(g_host) + slla(R1)), hlim=255))
    add("nd_neighbor_advert", v6(R1, HOST, g_host, g_router, 58, icmpv6(
        g_host, g_router, 136, 0, struct.pack("!I", 0x60000000) + ip6(g_host) + tlla(HOST)), hlim=255))
    probe6 = udp(g_host, far, 33434, 33434, filler(8))
    add("udp6_probe_hlim1", v6(R1, HOST, g_host, far, 17, probe6, hlim=1))
    quoted6 = ipv6(g_host, far, 17, udp(g_host, far, 40000, 9, filler(8)), hlim=63)
    add("icmpv6_unreachable", v6(HOST, R1, g_router, g_host, 58, icmpv6(g_router, g_host, 1, 0, bytes(4) + quoted6)))
    add("icmpv6_packet_too_big", v6(HOST, R1, g_router, g_host, 58, icmpv6(
        g_router, g_host, 2, 0, struct.pack("!I", 1400) + quoted6)))
    fragment6 = struct.pack("!BBHI", 17, 0, 1, 0x00C0FFEE) + udp(g_host, far, 40001, 9, filler(1600))[:1448]
    add("ipv6_fragment_first", v6(R1, HOST, g_host, far, 44, fragment6))

    # --- Spanning tree
    stp_dst, llc_stp = "01:80:c2:00:00:00", bytes.fromhex("424203")
    add("stp_config_root", llc_frame(stp_dst, R1, llc_stp, bpdu_config(R1, 0, R1, 0x00)))
    add("stp_config_tc", llc_frame(stp_dst, R2, llc_stp, bpdu_config(R1, 4, R2, 0x01)))
    add("rstp_proposal", llc_frame(stp_dst, R2, llc_stp, bpdu_rstp(R1, 4, R2, 0x0E)))
    add("stp_tcn", llc_frame(stp_dst, R2, llc_stp, struct.pack("!HBB", 0, 0, 0x80)))
    add("pvst_plus", llc_frame("01:00:0c:cc:cc:cd", R1, bytes.fromhex("aaaa0300000c010b"),
                               bpdu_config(R1, 0, R1, 0x00) + struct.pack("!BHHH", 0, 0, 2, 10)))

    # --- LLDP, CDP and LACP
    add("lldp_advert", eth("01:80:c2:00:00:0e", R1, 0x88CC, lldp(R1, 120, "lab-sw1")))
    add("lldp_shutdown", eth("01:80:c2:00:00:0e", R2, 0x88CC, lldp(R2, 0, "lab-sw2")))
    add("cdp_advert", llc_frame("01:00:0c:cc:cc:cc", R1, bytes.fromhex("aaaa0300000c2000"), cdp("lab-sw1.example")))
    add("lacp_healthy", eth("01:80:c2:00:00:02", R1, 0x8809, lacp(R1, 0x3D, R2, 0x3D)))
    add("lacp_passive_defaulted_expired", eth("01:80:c2:00:00:02", R2, 0x8809, lacp(R2, 0xC4, R1, 0x00)))

    # --- OSPF
    def ospf_frame(src_mac: str, src: str, dst_mac: str, dst: str, message: bytes) -> bytes:
        return v4(dst_mac, src_mac, src, dst, 89, message, ttl=1, df=False)

    all_spf = ("01:00:5e:00:00:05", "224.0.0.5")
    add("ospf_hello_r1", ospf_frame(R1, "192.0.2.1", *all_spf, ospf_hello("192.0.2.1", 10, 40, "0.0.0.0", [])))
    add("ospf_hello_r2_timers", ospf_frame(R2, "192.0.2.2", *all_spf, ospf_hello("192.0.2.2", 5, 20, "192.0.2.1",
                                                                                 ["192.0.2.1"])))
    add("ospf_dbd_mtu1500", ospf_frame(R1, "192.0.2.1", R2, "192.0.2.2", ospf_dbd("192.0.2.1", 1500)))
    add("ospf_dbd_mtu1400", ospf_frame(R2, "192.0.2.2", R1, "192.0.2.1", ospf_dbd("192.0.2.2", 1400)))
    add("ospf_ls_update", ospf_frame(R1, "192.0.2.1", *all_spf, ospf(4, "192.0.2.1", struct.pack("!I", 0))))

    # --- BGP
    p1, p2, bp = "192.0.2.2", "192.0.2.1", 49200

    def b_client(seq: int, ack: int, flags: str, **kwargs) -> bytes:
        return v4(R1, R2, p1, p2, 6, tcp(p1, p2, bp, 179, seq, ack, flags, **kwargs))

    def b_server(seq: int, ack: int, flags: str, **kwargs) -> bytes:
        return v4(R2, R1, p2, p1, 6, tcp(p2, p1, 179, bp, seq, ack, flags, **kwargs))

    add("bgp_syn", b_client(2000, 0, "S", mss=1460))
    add("bgp_syn_retransmit", b_client(2000, 0, "S", mss=1460), gap=1.0)
    add("bgp_synack_small_mss", b_server(7000, 2001, "SA", mss=1200))
    add("bgp_ack", b_client(2001, 7001, "A"))
    add("bgp_open_as64512_hold20", b_client(2001, 7001, "PA", payload=bgp_open(64512, 20, "192.0.2.2")))
    add("bgp_open_as64513", b_server(7001, 2030, "PA", payload=bgp_open(64513, 180, "192.0.2.1")))
    add("bgp_keepalive_1", b_client(2030, 7030, "PA", payload=bgp(4)))
    add("bgp_keepalive_2", b_server(7030, 2049, "PA", payload=bgp(4)))
    add("bgp_update_end_of_rib", b_client(2049, 7049, "PA", payload=bgp(2, bytes(4))))
    add("bgp_notify_cease", b_server(7049, 2072, "PA", payload=bgp(3, bytes([6, 2]))))
    add("bgp_reset", b_client(2072, 7070, "RA"))
    add("bgp_notify_hold", v4(R1, SRV, "192.0.2.3", p2, 6, tcp("192.0.2.3", p2, 49201, 179, 4000, 8000, "PA",
                                                               payload=bgp(3, bytes([4, 0])))))

    # --- IPsec: IKEv2, ESP and NAT traversal
    g1, g2 = "192.0.2.1", "198.51.100.1"
    responder = bytes.fromhex("c0ffee0000000002")

    def ike_frame(name: str, initiator: bool, port: int, message: bytes) -> None:
        src, dst = (g1, g2) if initiator else (g2, g1)
        src_mac, dst_mac = (R1, R2) if initiator else (R2, R1)
        body = (bytes(4) if port == 4500 else b"") + message
        add(name, v4(dst_mac, src_mac, src, dst, 17, udp(src, dst, port, port, body), df=False))

    encrypted = ike_payload(0, filler(48))
    ike_frame("ike_sa_init", True, 500, ike(34, 0x08, 0, 40, ike_payload(0, filler(16))))
    ike_frame("ike_sa_init_no_proposal", False, 500, ike(34, 0x20, 0, 41, ike_notify(14), responder))
    ike_frame("ike_auth", True, 4500, ike(35, 0x08, 1, 46, encrypted, responder))
    ike_frame("ike_auth_resp_notify", False, 4500, ike(35, 0x20, 1, 41, ike_notify(24), responder))
    ike_frame("ike_informational", True, 4500, ike(37, 0x08, 2, 46, encrypted, responder))
    esp_packet = bytes.fromhex("c0ffee01") + struct.pack("!I", 1) + filler(64)
    add("esp_native", v4(R2, R1, g1, g2, 50, esp_packet, df=False))
    add("esp_in_udp", v4(R2, R1, g1, g2, 17, udp(g1, g2, 4500, 4500, bytes.fromhex("c0ffee02") + struct.pack("!I", 1)
                                                + filler(64)), df=False))
    add("nat_keepalive", v4(R2, R1, g1, g2, 17, udp(g1, g2, 4500, 4500, b"\xff"), df=False))

    # --- Tunnels
    ident[0] += 1
    passenger = ipv4("203.0.113.1", "203.0.113.2", 17, udp("203.0.113.1", "203.0.113.2", 9, 9, filler(16)),
                     ident=ident[0])
    add("gre_key100", v4(R2, R1, g1, g2, 47, struct.pack("!HHI", 0x2000, 0x0800, 100) + passenger, df=False))
    add("vxlan_vni10010", v4(R2, R1, g1, g2, 17, udp(g1, g2, 49300, 4789, struct.pack("!II", 0x08000000, 10010 << 8)
                                                    + eth(INNER_B, INNER_A, 0x0800, passenger)), df=False))

    def wg(name: str, initiator: bool, message: bytes) -> None:
        src, dst = (g1, g2) if initiator else (g2, g1)
        src_mac, dst_mac = (R1, R2) if initiator else (R2, R1)
        add(name, v4(dst_mac, src_mac, src, dst, 17, udp(src, dst, 51820, 51820, message), df=False))

    wg("wg_handshake_initiation", True, struct.pack("<II", 1, 0x11) + filler(140))
    wg("wg_handshake_response", False, struct.pack("<III", 2, 0x22, 0x11) + filler(80))
    wg("wg_transport_data", True, struct.pack("<IIQ", 4, 0x22, 0) + filler(48))
    return frames


def write_pcap(path: Path, frames: list[tuple[str, float, bytes]]) -> None:
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for _, stamp, frame in frames:
            seconds = int(stamp)
            micros = int(round((stamp - seconds) * 1_000_000))
            handle.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="write the capture to this file")
    parser.add_argument("--list", action="store_true", help="list frame numbers and names")
    args = parser.parse_args(argv)
    frames = build()
    if args.list or not args.out:
        for number, (name, _, frame) in enumerate(frames, 1):
            print(f"{number:3d}  {name}  ({len(frame)} bytes)")
    if args.out:
        write_pcap(args.out, frames)
        print(f"wrote {len(frames)} frames to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
