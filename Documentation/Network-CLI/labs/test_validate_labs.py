"""Tests for validate_labs.py: the shipped labs pass, unsafe edits are caught."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import validate_labs as v  # noqa: E402


class LabCopy(unittest.TestCase):
    """Give each test a private copy of the labs to damage."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        for name, _checker in v.LABS:
            shutil.copytree(HERE / name, self.root / name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def edit(self, relative: str, old: str, new: str) -> None:
        path = self.root / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture text not found in {relative}")
        path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")

    def problems(self) -> list[str]:
        return list(v.validate(self.root))

    def assert_problem(self, fragment: str) -> None:
        found = self.problems()
        self.assertTrue(any(fragment in item for item in found), f"{fragment!r} not in {found}")


class ShippedLabs(LabCopy):
    def test_shipped_labs_are_clean(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_missing_lab_directory_is_reported(self) -> None:
        shutil.rmtree(self.root / "kathara-routed")
        self.assert_problem("kathara-routed: lab directory is missing")


class YamlSubset(unittest.TestCase):
    def test_parses_the_shipped_topology(self) -> None:
        text = (HERE / "containerlab-ospf" / "nclab-ospf.clab.yml").read_text(encoding="utf-8")
        document = v.parse_yaml_subset(text)
        self.assertEqual(document["name"], "nclab_ospf")
        topology = document["topology"]
        self.assertEqual(topology["defaults"], {"network-mode": "none"})
        self.assertEqual(sorted(topology["nodes"]), ["pc1", "pc2", "r1", "r2"])
        self.assertEqual(topology["nodes"]["r1"]["binds"],
                         ["r1/daemons:/etc/frr/daemons", "r1/frr.conf:/etc/frr/frr.conf",
                          "r1/vtysh.conf:/etc/frr/vtysh.conf"])
        self.assertEqual(topology["nodes"]["r1"]["sysctls"], {"net.ipv4.ip_forward": "1"})
        self.assertEqual(len(topology["nodes"]["pc1"]["exec"]), 3)
        self.assertEqual(topology["links"][1], {"endpoints": ["r1:eth2", "r2:eth2"]})
        self.assertEqual(len(topology["links"]), 3)

    def test_comment_inside_quotes_is_kept(self) -> None:
        self.assertEqual(v.parse_yaml_subset('a: "x # y"  # note\n'), {"a": "x # y"})

    def test_rejects_tabs(self) -> None:
        with self.assertRaises(v.YamlSubsetError):
            v.parse_yaml_subset("a:\n\tb: 1\n")

    def test_rejects_duplicate_keys(self) -> None:
        with self.assertRaises(v.YamlSubsetError):
            v.parse_yaml_subset("a: 1\na: 2\n")

    def test_rejects_free_text(self) -> None:
        with self.assertRaises(v.YamlSubsetError):
            v.parse_yaml_subset("just some words\n")


class Containerlab(LabCopy):
    FILE = "containerlab-ospf/nclab-ospf.clab.yml"

    def test_requires_network_mode_none(self) -> None:
        self.edit(self.FILE, "network-mode: none", "network-mode: bridge")
        self.assert_problem("network-mode must be 'none'")

    def test_rejects_management_network_section(self) -> None:
        self.edit(self.FILE, "name: nclab_ospf", "name: nclab_ospf\n\nmgmt:\n  network: custom")
        self.assert_problem("mgmt section is not allowed")

    def test_rejects_host_endpoint(self) -> None:
        self.edit(self.FILE, '["pc1:eth1", "r1:eth1"]', '["host:eth0", "r1:eth1"]')
        self.assert_problem("attaches the lab to the host")

    def test_rejects_macvlan_endpoint(self) -> None:
        self.edit(self.FILE, '["pc1:eth1", "r1:eth1"]', '["macvlan:eth0", "r1:eth1"]')
        self.assert_problem("attaches the lab to the host")

    def test_rejects_undefined_node(self) -> None:
        self.edit(self.FILE, '["pc2:eth1", "r2:eth1"]', '["pc9:eth1", "r2:eth1"]')
        self.assert_problem("names an undefined node")

    def test_rejects_reused_endpoint(self) -> None:
        self.edit(self.FILE, '["pc2:eth1", "r2:eth1"]', '["pc2:eth1", "r1:eth1"]')
        self.assert_problem("is used twice")

    def test_rejects_latest_image(self) -> None:
        self.edit(self.FILE, "image: alpine:3.22\n      exec:\n        - ip link set eth1 up\n"
                             "        - ip addr add 192.0.2.10/24",
                  "image: alpine:latest\n      exec:\n        - ip link set eth1 up\n"
                  "        - ip addr add 192.0.2.10/24")
        self.assert_problem("node pc1: image must carry a fixed tag")

    def test_rejects_published_ports(self) -> None:
        self.edit(self.FILE, "      binds:\n        - r1/daemons", "      ports:\n        - 8080:80\n      binds:\n        - r1/daemons")
        self.assert_problem("node r1: 'ports' is not allowed")

    def test_rejects_per_node_network_mode(self) -> None:
        self.edit(self.FILE, "      binds:\n        - r2/daemons", "      network-mode: host\n      binds:\n        - r2/daemons")
        self.assert_problem("node r2: 'network-mode' is not allowed")

    def test_rejects_bind_outside_lab(self) -> None:
        self.edit(self.FILE, "r1/frr.conf:/etc/frr/frr.conf", "/etc/shadow:/etc/frr/frr.conf")
        self.assert_problem("must stay inside the lab directory")

    def test_rejects_parent_directory_bind(self) -> None:
        self.edit(self.FILE, "r1/frr.conf:/etc/frr/frr.conf", "../secret:/etc/frr/frr.conf")
        self.assert_problem("must stay inside the lab directory")

    def test_rejects_missing_bind_source(self) -> None:
        (self.root / "containerlab-ospf" / "r2" / "frr.conf").unlink()
        self.assert_problem("bind source 'r2/frr.conf' does not exist")

    def test_rejects_private_address_in_router_config(self) -> None:
        self.edit("containerlab-ospf/r1/frr.conf", "203.0.113.1/30", "10.0.0.1/30")
        self.assert_problem("10.0.0.1 is outside the documentation ranges")

    def test_rejects_lab_name_with_dash(self) -> None:
        self.edit(self.FILE, "name: nclab_ospf", "name: nclab-ospf")
        self.assert_problem("lab name must use lowercase letters")


class Kathara(LabCopy):
    def test_rejects_bridged_device(self) -> None:
        self.edit("kathara-routed/lab.conf", 'pc1[image]="kathara/base"',
                  'pc1[image]="kathara/base"\npc1[bridged]="true"')
        self.assert_problem("option 'bridged' is not allowed")

    def test_rejects_external_links_file(self) -> None:
        (self.root / "kathara-routed" / "lab.links").write_text('A[external]="eth0"\n', encoding="utf-8")
        self.assert_problem("lab.links connects the lab to host interfaces")

    def test_rejects_missing_startup_file(self) -> None:
        (self.root / "kathara-routed" / "pc2.startup").unlink()
        self.assert_problem("pc2.startup is missing")

    def test_rejects_single_device_collision_domain(self) -> None:
        self.edit("kathara-routed/lab.conf", 'pc2[0]="B"', 'pc2[0]="C"')
        self.assert_problem("collision domain C has only one device")

    def test_rejects_unofficial_image(self) -> None:
        self.edit("kathara-routed/lab.conf", 'r1[image]="kathara/base"', 'r1[image]="example/router"')
        self.assert_problem("device r1: image must be an official kathara/* image")

    def test_rejects_invalid_device_name(self) -> None:
        self.edit("kathara-routed/lab.conf", 'pc1[0]="A"', 'PC1[0]="A"')
        self.assert_problem("device name 'PC1' is not valid")

    def test_rejects_public_address_in_startup(self) -> None:
        self.edit("kathara-routed/pc1.startup", "192.0.2.10/24", "8.8.8.8/24")
        self.assert_problem("8.8.8.8 is outside the documentation ranges")


class MininetLab(LabCopy):
    FILE = "mininet-routed/topo.py"

    def test_requires_controller_none(self) -> None:
        self.edit(self.FILE, "switch=OVSBridge, controller=None", "switch=OVSBridge")
        self.assert_problem("must be created with controller=None")

    def test_rejects_nat_import(self) -> None:
        self.edit(self.FILE, "from mininet.node import Node, OVSBridge",
                  "from mininet.node import Node, OVSBridge\nfrom mininet.nodelib import NAT")
        self.assert_problem("importing 'NAT' is not allowed")

    def test_rejects_add_nat_call(self) -> None:
        self.edit(self.FILE, "    net.start()", "    net.addNAT().configDefault()\n    net.start()")
        self.assert_problem("'addNAT' would attach")

    def test_rejects_host_interface(self) -> None:
        self.edit(self.FILE, "    net.start()", "    Intf('eth0', node=net['s1'])\n    net.start()")
        self.assert_problem("'Intf' would attach")

    def test_reports_syntax_error(self) -> None:
        self.edit(self.FILE, "def main() -> int:", "def main( -> int:")
        self.assert_problem("mininet-routed: topo.py:")

    def test_rejects_private_address(self) -> None:
        self.edit(self.FILE, 'ip="192.0.2.10/24"', 'ip="172.16.0.10/24"')
        self.assert_problem("172.16.0.10 is outside the documentation ranges")


class NetnsLab(LabCopy):
    FILE = "netns-routed/lab.sh"

    def test_rejects_change_in_host_namespace(self) -> None:
        self.edit(self.FILE, '  echo "Lab is up', '  ip link add veth9 type veth peer name veth10\n  echo "Lab is up')
        self.assert_problem("changes state outside a lab namespace")

    def test_rejects_ip_all(self) -> None:
        self.edit(self.FILE, '      ip netns del "$ns"', "      ip -all netns del")
        self.assert_problem("'ip -all' would touch namespaces")

    def test_rejects_host_sysctl(self) -> None:
        self.edit(self.FILE, '  ip netns exec "$NS_R1" sysctl -q -w net.ipv4.ip_forward=1',
                  "  sysctl -q -w net.ipv4.ip_forward=1")
        self.assert_problem("sysctl must run inside a lab namespace")

    def test_rejects_firewall_commands(self) -> None:
        self.edit(self.FILE, '  echo "Lab is up', '  iptables -t nat -A POSTROUTING -j MASQUERADE\n  echo "Lab is up')
        self.assert_problem("must not touch firewall rules")

    def test_requires_strict_mode(self) -> None:
        self.edit(self.FILE, "set -euo pipefail", "set -e")
        self.assert_problem("'set -euo pipefail' is required")

    def test_rejects_global_ipv6_outside_documentation_range(self) -> None:
        self.edit(self.FILE, "2001:db8:1::10/64", "2606:4700::10/64")
        self.assert_problem("2606:4700::10 is outside 2001:db8::/32")

    @unittest.skipUnless(shutil.which("bash"), "bash is not installed")
    def test_reports_shell_syntax_error(self) -> None:
        self.edit(self.FILE, "lab_down() {", "lab_down() ((")
        self.assert_problem("bash -n failed")


class Addresses(unittest.TestCase):
    def collect(self, text: str) -> list[str]:
        problems = v.Problems()
        v.check_addresses("lab", Path("file"), text, problems)
        return list(problems)

    def test_documentation_ranges_pass(self) -> None:
        self.assertEqual(self.collect("192.0.2.1 198.51.100.7/24 203.0.113.254 127.0.0.1 2001:db8:2::1/64"), [])

    def test_version_strings_and_mac_addresses_are_ignored(self) -> None:
        self.assertEqual(self.collect("frr:10.5.1 alpine:3.22 00:00:5e:00:53:10 12:30:45"), [])

    def test_private_and_public_addresses_fail(self) -> None:
        self.assertEqual(len(self.collect("10.1.2.3 and 172.16.5.4, then 8.8.4.4.")), 3)


if __name__ == "__main__":
    unittest.main()
