#!/usr/bin/env python3
"""Routed two-subnet practice lab for Mininet.

    pc1 (192.0.2.10) -- s1 -- r1 -- s2 -- pc2 (198.51.100.10)

The switches are Open vSwitch bridges in standalone mode, so no OpenFlow
controller is started or contacted. No NAT node and no host interface is
attached: the topology has no path to any real network.

Run as root on a Linux host with Mininet and Open vSwitch installed:

    sudo python3 topo.py --test    build, ping every pair, tear down
    sudo python3 topo.py           build and open the Mininet prompt

If a run is interrupted, clean up with: sudo mn -c
"""
import argparse
import sys

from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSBridge
from mininet.topo import Topo


class LinuxRouter(Node):
    """A node with IPv4 forwarding enabled in its own network namespace."""

    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl net.ipv4.ip_forward=0")
        super().terminate()


class RoutedTopo(Topo):
    """One router, two switched subnets, one host on each."""

    def build(self, **_opts):
        router = self.addNode("r1", cls=LinuxRouter, ip="192.0.2.1/24")
        s1 = self.addSwitch("s1")
        s2 = self.addSwitch("s2")
        self.addLink(s1, router, intfName2="r1-eth0", params2={"ip": "192.0.2.1/24"})
        self.addLink(s2, router, intfName2="r1-eth1", params2={"ip": "198.51.100.1/24"})
        pc1 = self.addHost("pc1", ip="192.0.2.10/24", defaultRoute="via 192.0.2.1")
        pc2 = self.addHost("pc2", ip="198.51.100.10/24", defaultRoute="via 198.51.100.1")
        self.addLink(pc1, s1)
        self.addLink(pc2, s2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Routed two-subnet Mininet lab")
    parser.add_argument("--test", action="store_true", help="ping every pair and exit")
    args = parser.parse_args()

    setLogLevel("info")
    net = Mininet(topo=RoutedTopo(), switch=OVSBridge, controller=None)
    net.start()
    try:
        if args.test:
            lost = net.pingAll()
            return 0 if lost == 0 else 1
        CLI(net)
        return 0
    finally:
        net.stop()


if __name__ == "__main__":
    sys.exit(main())
