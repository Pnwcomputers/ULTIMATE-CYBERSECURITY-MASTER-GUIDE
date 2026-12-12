# Reproducible Isolated Network Labs

_Last reviewed: 2026-12-11_

[Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Protocol library](../protocols/README.md) · [Lab platforms compared](lab-platforms.md)

Small topologies defined entirely in text files, so the same lab can be rebuilt, broken and repaired as often as needed. Each lab uses documentation-range addresses and has no connection to a real network.

> [!WARNING]
> Run these labs only on a machine you own or administer, preferably a disposable virtual machine. They need root, and the container-based labs pull images from public registries. Never attach a lab to a production network or reuse production addresses, names or credentials in one.

## Verification Status

| Check | Status |
|---|---|
| Lab files pass `validate_labs.py` (isolation, address ranges, pinned images, cross-references) | Run locally on 2026-12-12 and in the `offline-checks` job of the [Network CLI workflow](../../../.github/workflows/network-cli.yml) |
| Validator catches unsafe edits (44 unit tests) | Run locally on 2026-12-12 and in the same job |
| `netns-routed`, IPv4 only | Run as root on 2026-12-12 in a disposable Ubuntu 24.04 container: build, the four IPv4 connectivity checks, the three isolation checks and teardown all passed. That kernel has no IPv6 support, so a copy of `lab.sh` with its IPv6 lines removed was used |
| `netns-routed`, complete script including IPv6 | Run on 2026-12-12 by the `namespace-lab` job of the Network CLI workflow on a GitHub-hosted `ubuntu-24.04` runner (image 20261129.29.1, Actions run 48936271068): `up`, all eight checks in `test` including the IPv6 ping, `status` and `down` passed, and no namespace or host interface was left behind. The job repeats on every change to this library; it has not been run on any other machine |
| `containerlab-ospf` router configuration syntax | `vtysh -C` (parse only, no daemon started) accepted both `frr.conf` files with FRRouting 8.4.4 from Ubuntu 24.04 on 2026-12-12. Not checked against the pinned 10.5.1 image |
| `kathara-routed`, `mininet-routed`, `containerlab-ospf` | **Not executed.** Written against the tools' documentation and statically validated only |

Treat the three unexecuted labs as reviewed drafts: a tool version change or a typo that static checks cannot see may still need a small fix on first use.

## The Labs

| Lab | Tool | Topology | Needs |
|---|---|---|---|
| [netns-routed](netns-routed/lab.sh) | Linux network namespaces (iproute2) | pc1, router, pc2; IPv4 and IPv6 | Linux, root, `ip`, `ping` |
| [kathara-routed](kathara-routed/lab.conf) | Kathará | pc1, router, pc2; IPv4 | Docker, Kathará |
| [mininet-routed](mininet-routed/topo.py) | Mininet | pc1, switch, router, switch, pc2; IPv4 | Linux, root, Mininet, Open vSwitch |
| [containerlab-ospf](containerlab-ospf/nclab-ospf.clab.yml) | Containerlab with FRRouting | pc1, r1, r2, pc2; OSPF between the routers | Linux, Docker, Containerlab |

Address plan, shared by all four:

| Segment | Prefix | Hosts |
|---|---|---|
| LAN A | `192.0.2.0/24`, `2001:db8:1::/64` | pc1 `.10`, router `.1` |
| LAN B | `198.51.100.0/24`, `2001:db8:2::/64` | pc2 `.10`, router `.1` |
| Transit (OSPF lab only) | `203.0.113.0/30` | r1 `.1`, r2 `.2` |

To choose a platform for larger or vendor-image labs, see [lab platforms compared](lab-platforms.md).

## How the Labs Stay Isolated

| Lab | Mechanism |
|---|---|
| netns-routed | Three namespaces named `nclab-*`. Both ends of each veth pair are created inside those namespaces, so nothing is added to the host's own interfaces, routes or firewall. Teardown deletes only those three namespaces |
| kathara-routed | No `bridged` option and no `lab.links` or `lab.ext` file, so no device has an interface outside its collision domains |
| mininet-routed | Switches are Open vSwitch bridges in standalone mode with `controller=None`; no NAT node and no host interface is added |
| containerlab-ospf | `network-mode: none` as the topology default removes the management interface from every node. Containerlab otherwise attaches each node to a Docker bridge with outbound access |

`validate_labs.py` enforces each of these, and fails if an edit introduces a host attachment, a published port, an unpinned image or an address outside the documentation ranges.

## Validate Before Running

```bash
python validate_labs.py
python -m unittest discover -s . -p "test_*.py"
```

Both commands only read files. The second also runs the tests for the [offline drift lab](../automation-labs.md) that lives in this directory.

## Run: Linux Namespaces

```bash
cd netns-routed
sudo ./lab.sh up
sudo ./lab.sh test
sudo ./lab.sh status
sudo ./lab.sh exec pc1 ping -c 3 198.51.100.10
sudo ./lab.sh down
```

`exec` runs any command inside one node: `pc1`, `r1` or `pc2`.

## Run: Kathará

```bash
kathara lstart --noterminals -d kathara-routed
kathara linfo -d kathara-routed
kathara connect -d kathara-routed pc1
kathara lclean -d kathara-routed
```

Use `lclean` with the lab directory to stop this lab. `kathara wipe` removes every Kathará device belonging to the user, not only this lab's.

## Run: Mininet

```bash
cd mininet-routed
sudo python3 topo.py --test
sudo python3 topo.py
```

The second form opens the Mininet prompt; `pc1 ping -c 3 pc2` runs a command on a node and `exit` tears the lab down. After an interrupted run, `sudo mn -c` cleans up; it removes all Mininet state on the machine.

## Run: Containerlab With OSPF

```bash
cd containerlab-ospf
sudo containerlab deploy -t nclab-ospf.clab.yml
sudo docker exec clab-nclab_ospf-r1 vtysh -c 'show ip ospf neighbor'
sudo docker exec clab-nclab_ospf-pc1 ping -c 3 198.51.100.10
sudo containerlab destroy -t nclab-ospf.clab.yml --cleanup
```

Allow up to a minute after deployment for the OSPF adjacency to reach Full and routes to appear. The routers bind their FRRouting configuration from the `r1` and `r2` directories; edits there take effect on the next deploy.

The images (`quay.io/frrouting/frr:10.5.1` and `alpine:3.22`) are pinned by tag. For stronger reproducibility, pull them once, record their digests, and reference the digests in your own copy.

## Exercises

Work through each with the matching playbook open. Record what you observe before you fix anything, using the evidence record in the [playbook index](../troubleshooting/README.md). The commands below are for the namespace lab; the same faults can be introduced in the others.

| Fault to Introduce | Command | Playbook | What You Should Find |
|---|---|---|---|
| Return route missing | `sudo ./lab.sh exec pc2 ip route del default` | [Routing](../troubleshooting/routing.md) | Requests reach pc2's segment; no replies return |
| Router not forwarding | `sudo ./lab.sh exec r1 sysctl -w net.ipv4.ip_forward=0` | [Connectivity](../troubleshooting/connectivity.md) | Gateway answers; nothing beyond it does |
| Smaller MTU on one link | `sudo ./lab.sh exec r1 ip link set eth1 mtu 1400` | [MTU](../troubleshooting/mtu.md) | Full-size do-not-fragment pings fail with "message too long"; smaller ones pass |
| Interface down | `sudo ./lab.sh exec r1 ip link set eth0 down` | [Connectivity](../troubleshooting/connectivity.md) | pc1's neighbor entry for the gateway goes stale, then fails |
| Wrong mask on a host | `sudo ./lab.sh exec pc1 ip address replace 192.0.2.10/32 dev eth0` | [Connectivity](../troubleshooting/connectivity.md) | The default route's next hop is no longer on-link |
| IPv6 default route missing | `sudo ./lab.sh exec pc1 ip -6 route del default` | [IPv6](../troubleshooting/ipv6.md) | IPv4 works; IPv6 has no route off the segment |
| OSPF hello mismatch (Containerlab lab) | In `vtysh` on r1: `configure terminal`, `interface eth2`, `ip ospf hello-interval 5` | [Routing](../troubleshooting/routing.md) | The adjacency drops after the dead interval and does not re-form |

Rebuild from clean after each exercise with `down` and `up`. That is the point of a reproducible lab: there is never a need to remember how to undo a fault.

Capture practice: run `sudo ./lab.sh exec r1 tcpdump -n -i eth0 -c 20` while pinging, then match what you see with the [ARP](../protocols/arp.md), [IPv4 & ICMP](../protocols/ipv4-icmp.md) and [IPv6 & Neighbor Discovery](../protocols/ipv6-ndp.md) pages.

Offline review practice: save the output of the read-only commands that `netkit collect` lists for Linux from inside `r1`, then run the [netkit toolkit](../toolkit/README.md) checks against the saved files.

## See Also

- [Lab platforms compared](lab-platforms.md)
- [Offline drift lab](../automation-labs.md), which needs no network at all
- [Linux networking](../linux-networking.md) · [FRRouting](../frrouting.md) · [Open vSwitch](../open-vswitch.md)
- [Virtual machines](../../virtualmachines.md) for building a disposable lab host

---
[⬅️ Back to Master Index](../../../README.md) | [🎯 Role Navigation](../../../START_HERE.md) | [Legal Notice](../../../LEGAL.md)
