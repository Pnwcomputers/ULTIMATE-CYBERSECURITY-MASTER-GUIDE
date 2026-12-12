"""Parsers against synthetic output, including layouts they must refuse."""
import json
import unittest

from netkit import parse_ios, parse_linux
from netkit.parse_ios import ParseError

from .helpers import SNAPSHOTS


def fixture(device, name):
    return (SNAPSHOTS / device / name).read_text(encoding="utf-8")


class IosParserTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(parse_ios.version(fixture("lab-sw1", "show_version.txt")),
                         {"os_version": "17.09.04a", "hostname": "lab-sw1"})
        with self.assertRaises(ParseError):
            parse_ios.version("% Invalid input detected at '^' marker.")

    def test_interfaces_status(self):
        ports = {p["name"]: p for p in parse_ios.interfaces_status(fixture("lab-sw1", "show_interfaces_status.txt"))}
        self.assertEqual(len(ports), 7)
        self.assertEqual(ports["Gi1/0/2"]["description"], "LAB-CLIENT-A")
        self.assertEqual((ports["Gi1/0/2"]["vlan"], ports["Gi1/0/2"]["duplex"], ports["Gi1/0/2"]["speed"]),
                         ("10", "a-full", "a-1000"))
        self.assertEqual(ports["Gi1/0/5"]["description"], "")
        self.assertFalse(ports["Gi1/0/5"]["admin_up"])
        self.assertEqual(ports["Gi1/0/4"]["status"], "err-disabled")
        self.assertFalse(ports["Gi1/0/4"]["oper_up"])
        self.assertEqual(ports["Gi1/0/24"]["vlan"], "trunk")

    def test_interfaces_status_refuses_other_layouts(self):
        with self.assertRaises(ParseError):
            parse_ios.interfaces_status("Interface  IP-Address  OK? Method Status Protocol\n")
        with self.assertRaises(ParseError):
            parse_ios.interfaces_status("Port      Name               Status       Vlan       Duplex  Speed Type\nGi1/0/1\n")

    def test_interface_errors(self):
        counters = parse_ios.interface_errors(fixture("lab-sw1", "show_interfaces_counters_errors.txt"))
        self.assertEqual(counters["Gi1/0/6"]["FCS-Err"], 340)
        self.assertEqual(counters["Gi1/0/1"]["Align-Err"], 0)
        with self.assertRaises(ParseError):
            parse_ios.interface_errors("Port Align-Err FCS-Err\nGi1/0/1 0 zero\n")
        with self.assertRaises(ParseError):
            parse_ios.interface_errors("nothing useful")

    def test_vlan_brief_with_continuation_lines(self):
        text = ("VLAN Name                             Status    Ports\n"
                "---- -------------------------------- --------- -------------------------------\n"
                "10   LAB-USERS                        active    Gi1/0/1, Gi1/0/2\n"
                "                                                Gi1/0/3\n"
                "20   EMPTY                            active\n")
        vlans = parse_ios.vlan_brief(text)
        self.assertEqual(vlans[0]["ports"], ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"])
        self.assertEqual(vlans[1], {"id": 20, "name": "EMPTY", "status": "active", "ports": []})
        with self.assertRaises(ParseError):
            parse_ios.vlan_brief("no header here")

    def test_ip_route(self):
        routes = {r["prefix"]: r for r in parse_ios.ip_route(fixture("lab-sw1", "show_ip_route.txt"))}
        self.assertEqual(routes["0.0.0.0/0"]["protocol"], "static")
        self.assertEqual(routes["0.0.0.0/0"]["next_hops"], [{"via": "192.0.2.1", "interface": None}])
        self.assertEqual(routes["10.10.10.0/24"]["next_hops"], [{"via": None, "interface": "Vlan10"}])
        ospf = routes["10.20.0.0/24"]
        self.assertEqual((ospf["protocol"], ospf["distance"], ospf["metric"]), ("ospf", 110, 2))
        self.assertEqual([h["via"] for h in ospf["next_hops"]], ["192.0.2.1", "192.0.2.5"])
        self.assertEqual(ospf["next_hops"][1]["interface"], "GigabitEthernet1/0/23")

    def test_ip_route_inherits_mask_and_refuses_garbage(self):
        text = ("Gateway of last resort is not set\n\n"
                "      10.0.0.0/24 is subnetted, 2 subnets\n"
                "O IA     10.1.1.0 [110/3] via 192.0.2.1, 2d03h, Vlan10\n"
                "S        10.1.2.0 [1/0] via 192.0.2.1, Vlan10\n")
        routes = parse_ios.ip_route(text)
        self.assertEqual([r["prefix"] for r in routes], ["10.1.1.0/24", "10.1.2.0/24"])
        self.assertEqual(routes[1]["next_hops"][0]["interface"], "Vlan10")
        self.assertEqual(parse_ios.ip_route("Gateway of last resort is not set\n"), [])
        with self.assertRaises(ParseError):
            parse_ios.ip_route("% Invalid input")

    def test_lldp_neighbors(self):
        neighbors = parse_ios.lldp_neighbors_detail(fixture("lab-sw1", "show_lldp_neighbors_detail.txt"))
        self.assertEqual(len(neighbors), 3)
        self.assertEqual(neighbors[0], {"local_interface": "Gi1/0/1", "remote_device": "lab-rtr1",
                                        "remote_interface": "eth1", "remote_mgmt": "192.0.2.1"})
        self.assertEqual(parse_ios.lldp_neighbors_detail("Total entries displayed: 0\n"), [])
        with self.assertRaises(ParseError):
            parse_ios.lldp_neighbors_detail("% LLDP is not enabled")


class LinuxParserTests(unittest.TestCase):
    def test_links_and_addresses(self):
        links = {l["name"]: l for l in parse_linux.links(fixture("lab-rtr1", "ip_link.json"))}
        self.assertTrue(links["eth0"]["oper_up"])
        self.assertIsNone(links["lo"]["oper_up"])
        self.assertIs(links["eth2"]["oper_up"], False)
        self.assertFalse(links["eth2"]["admin_up"])
        self.assertEqual(links["eth1"]["mtu"], 1500)
        self.assertEqual(links["eth1"]["errors"]["rx_errors"], 0)
        addresses = parse_linux.addresses(fixture("lab-rtr1", "ip_address.json"))
        self.assertEqual(addresses["eth1"], ["192.0.2.1/28", "2001:db8:0:2::1/64"])

    def test_routes_default_and_multipath(self):
        v4 = parse_linux.routes(fixture("lab-rtr1", "ip_route.json"), 4)
        self.assertEqual(v4[0]["prefix"], "0.0.0.0/0")
        self.assertEqual(v4[0]["next_hops"], [{"via": "198.51.100.1", "interface": "eth0"}])
        v6 = parse_linux.routes(fixture("lab-rtr1", "ip_route6.json"), 6)
        self.assertIn("::/0", [r["prefix"] for r in v6])
        multi = json.dumps([{"dst": "10.9.0.5", "protocol": "bgp",
                             "nexthops": [{"gateway": "192.0.2.2", "dev": "eth0"}, {"gateway": "192.0.2.3", "dev": "eth1"}]}])
        route = parse_linux.routes(multi)[0]
        self.assertEqual(route["prefix"], "10.9.0.5/32")
        self.assertEqual(len(route["next_hops"]), 2)

    def test_bridge_vlans_expand_ranges(self):
        text = json.dumps([{"ifname": "swp1", "vlans": [{"vlan": 1, "flags": ["PVID", "Egress Untagged"]}, {"vlan": 10, "vlanEnd": 12}]},
                           {"ifname": "swp2", "vlans": [{"vlan": 10}]}])
        vlans = {v["id"]: v["ports"] for v in parse_linux.bridge_vlans(text)}
        self.assertEqual(vlans, {1: ["swp1"], 10: ["swp1", "swp2"], 11: ["swp1"], 12: ["swp1"]})
        self.assertEqual(parse_linux.bridge_vlans("[]"), [])

    def test_bad_json_and_shapes_are_refused(self):
        for parser, text in ((parse_linux.links, "{}"), (parse_linux.links, "not json"), (parse_linux.links, '[{"mtu": 1500}]'),
                             (parse_linux.routes, '[{"gateway": "192.0.2.1"}]'), (parse_linux.routes, '[{"dst": "not-a-prefix"}]'),
                             (parse_linux.bridge_vlans, '[{"ifname": "x", "vlans": [{"vlan": 5000}]}]'),
                             (parse_linux.addresses, '[{"addr_info": []}]'), (parse_linux.version, "  \n")):
            with self.subTest(parser=parser.__name__, text=text):
                with self.assertRaises(ParseError):
                    parser(text)
