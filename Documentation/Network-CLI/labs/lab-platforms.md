# Network Lab Platforms Compared

_Last reviewed: 2026-12-11_

[Practice labs](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md)

Seven ways to build a practice network, compared on the points that decide which one fits: what it actually runs, what it costs, where the device images come from, and how it connects to the outside world.

> [!NOTE]
> Compiled from each project's own documentation and release pages on 2026-12-11. Versions, prices and limits change; check the linked source before relying on a figure. None of the platforms was installed or run for this comparison. Cisco Modeling Labs details and two GNS3 pages were read through a summarizing fetch and are less certain than the rest.

## At a Glance

| Platform | What It Runs | Cost | Device Images | Topology as Text |
|---|---|---|---|---|
| [GNS3](https://docs.gns3.com/docs) | Real images in emulators (Dynamips, QEMU, Docker) plus a few built-in simulated devices | Free, GPL-3.0 | You supply vendor images | `.gns3` JSON project; REST API |
| [EVE-NG](https://www.eve-ng.net/index.php/features-compare/) | Real images under KVM/QEMU, IOL, Dynamips, Docker | Free "Freemium" tier with node limits; paid Base and corporate tiers. Community edition reached end of life in June 2026 | Not provided | XML lab files; API |
| [Containerlab](https://containerlab.dev/) | Containers, and virtual-machine images wrapped in containers | Free, BSD-3-Clause | Open images are pulled; vendor images you load yourself | `*.clab.yml` YAML with a JSON schema |
| [Cisco Modeling Labs](https://developer.cisco.com/docs/modeling-labs/cml-free/) | Real Cisco images as virtual machines | Free tier with 5 network and 5 auxiliary nodes; paid Personal and Enterprise tiers | Cisco reference images included for the tier | YAML lab export; REST API and Python client |
| [Cisco Packet Tracer](https://www.netacad.com/cisco-packet-tracer) | A simulation. No real device images | Free with a Networking Academy account | Not applicable | Not verified |
| [Mininet](https://mininet.org/walkthrough/) | Linux network namespaces and software switches on one kernel | Free, BSD-3-Clause | None needed | Python API and the `mn` command |
| [Kathará](https://www.kathara.org/) | Docker containers on virtual collision domains; Kubernetes for large labs | Free, GPL-3.0 | `kathara/*` images provided | `lab.conf` directory; Python API |

## Requirements & Fit

| Platform | Host Needs | Good For | Less Suited To |
|---|---|---|---|
| GNS3 | GUI plus a server or the GNS3 VM; hardware virtualization for QEMU nodes | Mixed-vendor labs with real images and a graphical canvas | Unattended, scripted rebuilds |
| EVE-NG | Bare metal or a supported hypervisor with nested virtualization; Intel VT-x/EPT is mandatory. Not supported on Hyper-V, VirtualBox, the large public clouds or Apple silicon | Large multi-vendor labs in a browser | Laptops without nested virtualization; non-personal use on the free tier |
| Containerlab | Linux with Docker; nested virtualization only for VM-based nodes | Fast, repeatable labs kept in version control; routing and data-center designs | Platforms that exist only as heavyweight VM images |
| Cisco Modeling Labs | 8 GB RAM, 4 or more cores, VT-x/EPT; fully supported on Intel only | Cisco certification study with genuine images | Multi-vendor labs on the free tier's node limits |
| Packet Tracer | Windows, macOS or Ubuntu desktop | Learning concepts and Cisco course activities | Anything that depends on real software behavior or full command coverage |
| Mininet | Linux and root | Switching, SDN and protocol experiments at scale on one machine | Software that needs its own kernel or operating system |
| Kathará | Docker on Linux, macOS or Windows | Teaching labs and routing exercises that must run on any desktop | Vendor operating systems, unless wrapped as VM-in-container images |

## Simulation, Emulation & Why It Matters

A **simulator** such as Packet Tracer models device behavior in its own code. Commands that the model does not implement are simply absent, and timing, bugs and defaults are the model's, not the product's. An **emulator** runs the vendor's real software image on virtual hardware, so behavior matches the product, at the cost of memory, CPU and the need for a licensed image. **Namespace and container** tools such as Mininet, Kathará and Containerlab run real Linux networking and real open-source routing daemons at very low cost, and can wrap vendor virtual machines when needed.

Evidence from a simulator shows that a design is plausible. Evidence that a specific command or version behaves a certain way needs an emulator or the real device.

## Outside Connectivity

This is the property to check first. A lab that can reach your real network can leak routes, answer DHCP, or expose default credentials.

| Platform | Default | How a Lab Reaches Outside |
|---|---|---|
| GNS3 | Topologies have no outside link until one is added | NAT node (outbound only, through the GNS3 VM or libvirt) or Cloud node (bridges to a host interface) |
| EVE-NG | Lab networks are internal until a cloud network is attached | NAT cloud, or management and bridged cloud networks tied to host interfaces |
| Containerlab | **Not isolated.** Every node gets a management interface on a Docker bridge with outbound access, and Containerlab opens host access to it | Management network by default; `host`, `macvlan` and bridge endpoints for data links |
| Cisco Modeling Labs | No outside link until an External Connector is added | External Connector node, in NAT mode by default or bridged to the server's interface |
| Packet Tracer | Not verified | Not verified |
| Mininet | Isolated from the LAN and the internet | `NAT` node or `--nat`, or adding a hardware interface to a switch |
| Kathará | Isolated collision domains | `bridged` option on a device (NAT to the host), or `lab.links` with `external` |

For Containerlab, set `network-mode: none` as a topology default to remove the management interface entirely, as the [OSPF lab](containerlab-ospf/nclab-ospf.clab.yml) here does, or define a management network with masquerading disabled.

## Licensing & Images

- Vendor images are licensed software. GNS3 and EVE-NG do not supply them; download them only from the vendor under an entitlement that covers lab use.
- EVE-NG's free tier is licensed for personal learning and non-commercial testing.
- Cisco Modeling Labs' free tier needs a Cisco account to download and no licence to apply. Unmanaged switches and external connectors do not count against its node limits.
- Open-source network operating systems avoid the question: FRRouting, VyOS, SONiC virtual switch images, OpenWrt and plain Linux all run under Containerlab, Kathará or Mininet.

## Choosing

| If You Need | Start With |
|---|---|
| Protocol and troubleshooting practice with nothing to install but Linux | Network namespaces: the [netns-routed lab](netns-routed/lab.sh) |
| Routing-protocol labs kept in Git | Containerlab with FRRouting |
| A classroom lab that runs on any student laptop | Kathará |
| Switching, VLAN and OpenFlow experiments | Mininet |
| Genuine Cisco software for certification | Cisco Modeling Labs |
| Many vendors' real images with a graphical canvas | GNS3 or EVE-NG |
| An introduction to networking concepts | Packet Tracer |

## Not Verified

- EVE-NG: which free-tier node limit applies in practice (the comparison page lists both a per-instance and a per-lab figure), the billing period for paid tiers, and how cloud networks map to host interfaces.
- Packet Tracer: file format, API, external connectivity and command coverage. Only its description as a simulation tool and its availability terms were read from Cisco's pages.
- Cisco Modeling Labs: exact patch version and Enterprise pricing.
- GNS3: whether the documentation site reflects the 3.x series.
- The "Default" entries for GNS3, EVE-NG and Cisco Modeling Labs in the outside-connectivity table are inferred from how their connector nodes are documented. None of the pages read states outright that a lab without a connector is isolated.

## References

- [GNS3 documentation](https://docs.gns3.com/docs) and [NAT node](https://docs.gns3.com/docs/using-gns3/advanced/the-nat-node)
- [EVE-NG feature comparison](https://www.eve-ng.net/index.php/features-compare/), [Community edition status](https://www.eve-ng.net/index.php/community/) and [supported systems](https://www.eve-ng.net/index.php/supported-hardware-and-software-systems/)
- [Containerlab topology definition](https://containerlab.dev/manual/topo-def-file/), [network wiring](https://containerlab.dev/manual/network/) and [installation](https://containerlab.dev/install/)
- [Cisco Modeling Labs free tier](https://developer.cisco.com/docs/modeling-labs/cml-free/), [external connectors](https://developer.cisco.com/docs/modeling-labs/networking-external-connectors/) and [system requirements](https://developer.cisco.com/docs/modeling-labs/system-requirements/)
- [Cisco Packet Tracer](https://www.netacad.com/cisco-packet-tracer)
- [Mininet walkthrough](https://mininet.org/walkthrough/) and [introduction](https://github.com/mininet/mininet/wiki/Introduction-to-Mininet)
- [Kathará lab.conf](https://www.kathara.org/man-pages/kathara-lab.conf.5.html) and [lab.links](https://www.kathara.org/man-pages/kathara-lab.links.5.html)
- [ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html) and [ip-link(8)](https://man7.org/linux/man-pages/man8/ip-link.8.html)

## See Also

- [Practice labs](README.md)
- [Virtual machines](../../virtualmachines.md)
- [Offline drift lab](../automation-labs.md)

---
[⬅️ Back to Master Index](../../../README.md) | [🎯 Role Navigation](../../../START_HERE.md) | [Legal Notice](../../../LEGAL.md)
