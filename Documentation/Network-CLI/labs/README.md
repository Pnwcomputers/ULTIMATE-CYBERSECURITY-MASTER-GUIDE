<a id="reproducible-isolated-network-labs"></a>

# 🧪 Reproducible Isolated Network Labs

<!-- section-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Reproducible isolated networking practice and validation**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md) · [Networking & Network Engineering](../../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Network_Labs-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11_

> [!WARNING]
> Run these labs only on a machine you own or administer, preferably a disposable virtual machine. They need root, and the container-based labs pull images from public registries. Never attach a lab to a production network or reuse production addresses, names or credentials in one.

## 🎯 Purpose

Provide small text-defined network topologies that can be rebuilt and tested.

Small topologies defined entirely in text files, so the same lab can be rebuilt, broken and repaired as often as needed. Each lab uses documentation-range addresses and has no connection to a real network.

## ⚙️ Function

Index isolation checks, platform-specific lab instructions and reproducible evidence.

## 🏆 Goal

Practice routing, switching and diagnosis without connecting the lab to a production network.

## 📋 When To Use

Learning network behavior or reproducing a fault in an authorized disposable environment.

## 📑 Table Of Contents

- [Verification Status](#-verification-status)
- [The Labs](#-the-labs)
- [How The Labs Stay Isolated](#️-how-the-labs-stay-isolated)
- [Validate Before Running](#-validate-before-running)
- [Run: Linux Namespaces](#-run-linux-namespaces)
- [Run: Kathará](#️-run-kathará)
- [Run: Mininet](#️-run-mininet)
- [Run: Containerlab With OSPF](#️-run-containerlab-with-ospf)
- [Exercises](#-exercises)
- [Check a Page's Commands Against Real Software](#-check-a-pages-commands-against-real-software)
- [See Also](#-see-also)

<a id="verification-status"></a>
## ✅ Verification Status

Every lab is built, tested and removed by the [Network CLI workflow](../../../.github/workflows/network-cli.yml) on each change to this library. The results below are from Actions run 48947201472 on 2026-12-12, on a GitHub-hosted `ubuntu-24.04` runner (image 20261129.29.1). No lab has been run on any other machine, and none involves vendor equipment.

| Check | Job | What Ran and Passed |
|---|---|---|
| Lab files pass `validate_labs.py` (isolation, address ranges, pinned images, cross-references) | `offline-checks` | The validator and its 44 unit tests, which confirm it catches unsafe edits |
| `netns-routed` | `namespace-lab` | `up`, all eight checks in `test` including the IPv6 ping, `status` and `down`; no namespace or host interface was left behind |
| `mininet-routed` | `mininet-lab` | Mininet 2.3.0 and Open vSwitch 3.3.9 from the Ubuntu 24.04 archive; `topo.py --test` delivered 6 of 6 pings; the host's links and bridges were identical before and after |
| `kathara-routed` | `kathara-lab` | Kathará 3.9.0 installed from the hash-locked [requirements-kathara-lab.txt](requirements-kathara-lab.txt), Docker 28.0.4; pings in both directions with no loss, forwarding on in `r1`, only documentation-range addresses on every device, a ping to an address outside the lab fails, and `lclean` left no container behind |
| `containerlab-ospf` | `containerlab-ospf-lab` | Containerlab 0.83.0 (download checked against a SHA-256) and the pinned FRRouting image, which reports itself as 10.5.1; the adjacency reached Full, each router learned the far LAN through OSPF, pings in both directions with no loss, every node had network mode `none` and no `eth0`, and `destroy --cleanup` left no container behind |
| OSPF hello-mismatch exercise | `containerlab-ospf-lab` | After `ip ospf hello-interval 5` on r1, the adjacency dropped and did not re-form, as the exercise table says |
| Platform-page commands on real software | `namespace-lab`, `mininet-lab`, `containerlab-ospf-lab` | [check_page_commands.py](check_page_commands.py) ran the inspection tables: [Linux](../linux-networking.md) 15 of 16 accepted (`nmcli` is not installed on the runner), [Open vSwitch](../open-vswitch.md) 24 of 24 on 3.3.9, [FRRouting](../frrouting.md) 23 of 23 on 10.5.1 |
| `netkit collect --live` | `namespace-lab` | [collect-with-netkit.sh](netns-routed/collect-with-netkit.sh) started a throwaway OpenSSH 9.6 server inside `r1` and collected from `pc1`: the dry run wrote nothing, the live run produced a complete six-output snapshot, and a second run refused to overwrite it |

Image digests recorded by that run: `quay.io/frrouting/frr@sha256:848482643a8d6f56452b659ea68f6138472bb57414a4f295a7c4107a0416269c`, `alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` and `kathara/base@sha256:8a2e70ac8f51bb283b8549fd686f65f9a1ef4487fe2c81849cb74d301e61970b`. Kathará's lab file names no image, so it uses whatever `kathara/base` is current.

What that does not cover: other distributions, other tool versions, rootless Docker, and machines without IPv6. One such machine was tried: in a container whose kernel has no IPv6, `netns-routed` passed only with its IPv6 lines removed, and Kathará refused to start.

<a id="the-labs"></a>
## 🧪 The Labs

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

<a id="how-the-labs-stay-isolated"></a>
## 🛡️ How The Labs Stay Isolated

| Lab | Mechanism |
|---|---|
| netns-routed | Three namespaces named `nclab-*`. Both ends of each veth pair are created inside those namespaces, so nothing is added to the host's own interfaces, routes or firewall. Teardown deletes only those three namespaces |
| kathara-routed | No `bridged` option and no `lab.links` or `lab.ext` file, so no device has an interface outside its collision domains |
| mininet-routed | Switches are Open vSwitch bridges in standalone mode with `controller=None`; no NAT node and no host interface is added |
| containerlab-ospf | `network-mode: none` as the topology default removes the management interface from every node. Containerlab otherwise attaches each node to a Docker bridge with outbound access |

`validate_labs.py` enforces each of these, and fails if an edit introduces a host attachment, a published port, an unpinned image or an address outside the documentation ranges.

<a id="validate-before-running"></a>
## ✅ Validate Before Running

```bash
python validate_labs.py
python -m unittest discover -s . -p "test_*.py"
```

Both commands only read files. The second also runs the tests for the [offline drift lab](../automation-labs.md) and for `check_page_commands.py`, which live in this directory.

<a id="run-linux-namespaces"></a>
## 🐧 Run: Linux Namespaces

```bash
cd netns-routed
sudo ./lab.sh up
sudo ./lab.sh test
sudo ./lab.sh status
sudo ./lab.sh exec pc1 ping -c 3 198.51.100.10
sudo ./lab.sh down
```

`exec` runs any command inside one node: `pc1`, `r1` or `pc2`.

<a id="run-kathará"></a>
## ▶️ Run: Kathará

```bash
kathara lstart --noterminals -d kathara-routed
kathara linfo -d kathara-routed
kathara connect -d kathara-routed pc1
kathara lclean -d kathara-routed
```

Use `lclean` with the lab directory to stop this lab. `kathara wipe` removes every Kathará device belonging to the user, not only this lab's.

A Kathará installed with `pip` has no `kathara` command; run `python -m kathara` in its place, as the workflow does. `python -m kathara lstart --print -d kathara-routed` checks the lab files without starting anything. Kathará sets IPv6 kernel settings on every device, so it needs a host kernel with IPv6.

<a id="run-mininet"></a>
## ▶️ Run: Mininet

```bash
cd mininet-routed
sudo python3 topo.py --test
sudo python3 topo.py
```

The second form opens the Mininet prompt; `pc1 ping -c 3 pc2` runs a command on a node and `exit` tears the lab down. After an interrupted run, `sudo mn -c` cleans up; it removes all Mininet state on the machine.

<a id="run-containerlab-with-ospf"></a>
## ▶️ Run: Containerlab With OSPF

```bash
cd containerlab-ospf
sudo containerlab deploy -t nclab-ospf.clab.yml
sudo docker exec clab-nclab_ospf-r1 vtysh -c 'show ip ospf neighbor'
sudo docker exec clab-nclab_ospf-pc1 ping -c 3 198.51.100.10
sudo containerlab destroy -t nclab-ospf.clab.yml --cleanup
```

Allow up to a minute after deployment for the OSPF adjacency to reach Full and routes to appear. The routers bind their FRRouting configuration from the `r1` and `r2` directories; edits there take effect on the next deploy. Each directory also holds a one-line `vtysh.conf`, which stops `vtysh` from printing a missing-file warning before every command.

The images (`quay.io/frrouting/frr:10.5.1` and `alpine:3.22`) are pinned by tag. For stronger reproducibility, pull them once, record their digests, and reference the digests in your own copy.

<a id="exercises"></a>
## 🧪 Exercises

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

Offline review practice: save the output of the read-only commands that `netkit collect` lists for Linux from inside `r1`, then run the [netkit toolkit](../toolkit/README.md) checks against the saved files. With the namespace lab up, `./collect-with-netkit.sh` (run as an ordinary user with `sudo` rights, not as root) does this over a real SSH session and removes its keys and server afterwards.

<a id="check-a-pages-commands-against-real-software"></a>
## ✅ Check a Page's Commands Against Real Software

`check_page_commands.py` reads the inspection table of a platform page and runs each command, so a command that the installed software rejects is found by a machine and not by a reader.

```bash
python check_page_commands.py --list
python check_page_commands.py --profile linux --runner sudo
```

Without `--profile` it runs nothing. A command runs only if it matches the read-only patterns in [page-command-profiles.json](page-command-profiles.json); anything else is reported as failed and not executed. No shell is involved. Profiles exist for Linux, FRRouting and Open vSwitch, the three platforms that can be installed on a disposable runner. Vendor platforms have no profile, because there is nothing to run them on.

<a id="see-also"></a>
## 📎 See Also

- [Lab platforms compared](lab-platforms.md)
- [Offline drift lab](../automation-labs.md), which needs no network at all
- [Linux networking](../linux-networking.md) · [FRRouting](../frrouting.md) · [Open vSwitch](../open-vswitch.md)
- [Virtual machines](../../virtualmachines.md) for building a disposable lab host
- **Offline companion:** [Stealing the Network defensive model tests](../../../CaseStudies/Stealing-the-Network/reproducible-labs.md) provides dependency-free synthetic policy, drift and evidence assertions. These are separate from the live isolated networking labs below.
- **Nearby pages:** [Troubleshooting playbooks](../troubleshooting/README.md) · [Protocol library](../protocols/README.md) · [Lab platforms compared](lab-platforms.md)

---

<!-- section-footer -->
[Networking Hub](../../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
