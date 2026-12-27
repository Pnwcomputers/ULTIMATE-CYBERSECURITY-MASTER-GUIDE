<a id="network-device-cli-reference--cheat-sheets"></a>

# ⌨️ Network Device CLI Reference & Cheat Sheets

<!-- section-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Multivendor network administration, configuration and command references**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md) · [Networking & Network Engineering](../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Network_CLI-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11. Vendor-documentation review; no live device execution._

## 🎯 Purpose

Provide a central device CLI reference for supported platforms.

## ⚙️ Function

Connect platform guides, read-only inspection commands, troubleshooting, automation and practice labs.

## 🏆 Goal

Find the right command and verify it against the device version before applying changes.

## 📋 When To Use

Inspecting network devices, comparing vendor commands or planning authorized configuration changes.

## 📑 Table Of Contents

- [Platform Guides](#-platform-guides)
- [Working Material](#-working-material)
- [Safe Operational Workflow](#️-safe-operational-workflow)
- [Troubleshooting Sequence](#-troubleshooting-sequence)
- [Automation](#-automation)
- [Practice Labs](#-practice-labs)
- [See Also](#-see-also)

<a id="platform-guides"></a>
## 📟 Platform Guides

| Platform | Detailed instructions | Scope |
|---|---|---|
| OpenWrt | [OpenWrt CLI](openwrt.md) | BusyBox, UCI, ubus, firewall4; 24.10 and 25.12 package differences |
| MikroTik | [RouterOS CLI](mikrotik-routeros.md) | RouterOS v7 routers and switches, not SwOS |
| Cisco | [Cisco IOS and IOS XE CLI](cisco-ios-xe.md) | IOS-style routers and Catalyst switches; feature availability varies |
| Ubiquiti UniFi | [UniFi CLI](unifi.md) | Cloud Gateway, adopted devices, official API |
| Ubiquiti EdgeRouter | [EdgeOS CLI](edgeos.md) | Operational and candidate modes |
| Netgate pfSense | [pfSense CLI](pfsense.md) | CE/Plus, FreeBSD and PF |
| OPNsense | [OPNsense CLI](opnsense.md) | PF, configd, API |
| Juniper | [Junos CLI](juniper-junos.md) | Junos routers, switches and SRX |
| Automation | [Python network automation](python-network-automation.md) | Netmiko, NAPALM, Ansible and Nornir |
| Fortinet | [Reference](fortios.md) | FortiGate VDOMs and policy |
| Aruba AOS-CX | [Reference](aruba-aos-cx.md) | Switching and checkpoints |
| Aruba AOS-8 | [Reference](aruba-aos8.md) | Wireless controller diagnostics |
| VyOS | [Reference](vyos.md) | Candidate routing and firewall configuration |
| Cisco NX-OS | [Reference](cisco-nx-os.md) | Nexus switching and checkpoints |
| Cisco IOS XR | [Reference](cisco-ios-xr.md) | Router candidate transactions |
| Cisco ASA | [Reference](cisco-asa.md) | Security appliance inspection |
| Linux | [Reference](linux-networking.md) | iproute2, nftables and namespaces |
| Windows | [Reference](windows-networking.md) | PowerShell and CMD |
| Configuration management | [Reference](configuration-management.md) | NetBox, Oxidized, RANCID and drift |
| Arista | [Arista EOS CLI](arista-eos.md) | Switching, configuration sessions and checkpoints |
| Dell | [Dell SmartFabric OS10 CLI](dell-os10.md) | Data-center switching, transaction mode |
| Cisco Business | [Cisco Business 350 and Catalyst 1300 CLI](cisco-business.md) | Small-business managed switches; not IOS |
| SONiC | [SONiC CLI](sonic.md) | Open network operating system, ConfigDB |
| TP-Link Omada | [Omada CLI](tp-link-omada.md) | Standalone and controller-adopted switches, gateways and access points |
| Palo Alto Networks | [PAN-OS CLI](palo-alto-pan-os.md) | Firewall candidate and running configuration, policy tests |
| Check Point | [Gaia CLI](check-point-gaia.md) | Clish, expert mode and gateway diagnostics |
| SonicWall | [SonicOS CLI](sonicwall-sonicos.md) | SonicOS 7 firewall CLI with staged commit |
| Open vSwitch | [Open vSwitch CLI](open-vswitch.md) | Bridges, ports, OpenFlow and tracing |
| Proxmox VE | [Proxmox VE networking CLI](proxmox-ve.md) | Host bridges, VLAN-aware bridges, SDN and firewall |
| FRRouting | [FRRouting CLI](frrouting.md) | vtysh, OSPF, BGP and EVPN on Linux |
| OpenBSD | [OpenBSD networking CLI](openbsd.md) | ifconfig, route, PF and the base routing daemons |
| Offline automation lab | [Reference](automation-labs.md) | Python snapshot comparison and tests |
| All platforms | [Cross-vendor cheat sheet](cheat-sheet.md) | Fast task-to-command lookup |

<a id="working-material"></a>
## 🧰 Working Material

| Need | Go to | What is there |
|---|---|---|
| Diagnose a fault step by step | [Troubleshooting playbooks](troubleshooting/README.md) | Ten multivendor playbooks: connectivity, VLAN, DNS and DHCP, routing, VPN, NAT, spanning tree, MTU, IPv6, performance |
| Design a resilient network | [Redundant network architecture & 5G](../redundant-network-architecture.md) | WAN failover, gateway HA, switching redundancy, deployment profiles and acceptance tests |
| Choose & configure a network layout | [Network Architecture Handbook](../Network-Architecture/README.md) | Four designs per scale, diagrams, IP plans, equipment sizing and testing |
| Read a protocol in a capture | [Protocol library](protocols/README.md) | Header diagrams, failure signatures and Wireshark display filters for thirteen protocol families |
| Review saved device output offline | [netkit toolkit](toolkit/README.md) | Inventory, backups, interfaces, VLANs, routes, health, topology, firewall review and reports; read-only by default, tested against fixtures |
| Practise on a disposable network | [Practice labs](labs/README.md) | Four isolated, text-defined labs and a [lab platform comparison](labs/lab-platforms.md) |
| Print a reference | [Printable sheets](printables/README.md) | Seven US Letter sheets generated from this library |

<a id="safe-operational-workflow"></a>
## 🛡️ Safe Operational Workflow

1. Obtain authorization, identify device model, firmware, management access and network role.
2. Collect read-only state: interface status, routes, neighbor tables, VLAN membership, policies and logs.
3. Compare intended topology with actual forwarding and policy. A VLAN is not a firewall.
4. Before writing, obtain a secure backup, local or out-of-band access, approved change window and rehearsed recovery plan.
5. Make one small change, validate management reachability and allowed/denied flows from authorized test hosts, then record the change and persist if appropriate.
6. If validation fails, restore the known-good state; verify again. Do not clear counters or logs before capturing evidence.

| Platform | Configuration semantics |
|---|---|
| OpenWrt | UCI edits are staged; commit writes to disk, service reload applies relevant settings. Some files and runtime settings are outside UCI. |
| RouterOS | Changes normally apply and persist immediately. Safe Mode can undo eligible changes on abnormal disconnect; it is not a universal transaction. |
| Cisco IOS/XE | Configuration commands change running state immediately; saving copies running to startup configuration. Replacing or merging configuration are distinct operations. |
| UniFi | Controller/application is authoritative; use supported UI/API and backups. |
| EdgeOS | Candidate changes require commit to apply, then save to persist. |
| pfSense / OPNsense | Appliance configuration generates PF and services; use supported UI/API where available. |
| Junos | Candidate changes activate on commit; confirmed commit can roll back on timeout. |
| FortiOS | Save mode and VDOM/HA context determine change behavior. |
| AOS-CX / NX-OS | Running changes and explicit save; platform checkpoints where supported. |
| AOS-8 | Hierarchical management node and inherited settings; use supported management workflows. |
| VyOS | Candidate commit and explicit save; confirmed commit recovery varies. |
| IOS XR | Candidate commit activates configuration; commit history and confirmed commit. |
| ASA | Running changes and write memory; FTD has a separate controller. |
| Linux / Windows | Runtime and persistent settings depend on the OS manager or policy source. |
| Arista EOS | Running changes and explicit save; configuration sessions stage a change and apply it in one step. |
| Dell OS10 | Immediate by default; transaction mode stages changes until commit. Saving is a separate step in both. |
| Cisco Business | Running changes and explicit save. No candidate configuration or rollback timer. |
| SONiC | `config` commands change ConfigDB at once; nothing is saved to the startup file until an explicit save. |
| Omada | A standalone device keeps its own configuration; an adopted device takes it from the controller. |
| PAN-OS | Changes go to a candidate configuration and take effect on commit. |
| Gaia | Clish changes apply immediately and need an explicit save. Security policy is installed from the management server. |
| SonicOS | Changes are staged and take effect on an explicit commit. |
| Open vSwitch | The database is the persistent state, changed atomically per command. OpenFlow entries and `ovs-appctl` settings are runtime-only. |
| Proxmox VE | Interface changes from the web interface are staged in a separate file until applied. |
| FRRouting | Running changes and explicit write to the integrated configuration file. |
| OpenBSD | Runtime commands and boot-time files are separate; a runtime change is not persistent. |

Use SSH with verified host keys, least-privilege accounts, and management VLAN/VPN access. Serial settings depend on hardware; check the vendor manual. Avoid Telnet. Configurations, serial numbers, logs, DHCP leases, VPN details and packet captures may contain secrets or customer identifiers; keep them encrypted and redact before publishing.

<a id="troubleshooting-sequence"></a>
## 🩹 Troubleshooting Sequence

    Physical link -> VLAN / bridge -> IP / ARP / IPv6 neighbor
                  -> routing -> firewall / ACL / NAT -> DNS / application

Each stage has a playbook with a decision path, commands by platform and capture filters: see the [troubleshooting playbooks](troubleshooting/README.md). The [protocol library](protocols/README.md) explains what each stage looks like in a capture.

Check both directions. Counters may not represent hardware-offloaded, FastTrack or otherwise bypassed paths. An empty neighbor table or zero rule hits is not proof that a device is absent or a policy works.

<a id="automation"></a>
## 🤖 Automation

Use a known inventory of approved targets. OpenWrt: SSH plus ubus JSON; RouterOS: authenticated API/REST where supported or SSH; IOS XE: NETCONF/RESTCONF with supported YANG models or SSH. Prefer structured output, pinned dependencies, verified host keys and read-only commands. Never interpolate untrusted values into device CLI. Record device version, timestamp, command, exit/transport errors, output completeness and redacted results. A failed or unsupported command means unknown state, not a clean audit. Test changes in a disposable lab, not a production fleet.

See [Python network automation](python-network-automation.md) for a dry-run-first example, [configuration management](configuration-management.md) for inventory and drift, [offline automation lab](automation-labs.md) for executable exercises, and the [netkit toolkit](toolkit/README.md) for reviewing saved output without touching a device.

<a id="practice-labs"></a>
## 🧪 Practice Labs

Use disposable pfSense or OPNsense VMs, a licensed/supported Junos virtual lab, an approved spare UniFi or EdgeRouter device, an OpenWrt VM, MikroTik CHR (license and features vary) and Cisco Modeling Labs or Packet Tracer (simulator coverage varies). Build an isolated two-client topology with separate management access. Record initial state, introduce a benign description change, verify it, revert it; then test VLAN membership, routing and approved firewall policy in separate exercises. Never connect an unreviewed lab image to production.

For labs that need no vendor image, the [practice labs](labs/README.md) define one small routed network four ways, using Linux namespaces, Kathará, Mininet and Containerlab with FRRouting, with break-and-fix exercises tied to the playbooks. The [lab platform comparison](labs/lab-platforms.md) covers GNS3, EVE-NG, Containerlab, Cisco Modeling Labs, Packet Tracer, Mininet and Kathará.

<a id="related-reading"></a>
## 📎 See Also

- [Network segmentation, VLANs and ACLs](../network-segmentation-dmz-acl-vlan.md)
- [Network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md)
- [Network TAPs and SPAN](../network-taps-and-packet-visibility.md)
- [Wireshark cheat sheet](../wireshark-cheatsheet.md)
- [General CLI field reference](../devhints-cli-field-reference.md)
- [Development environments](../../Programming/development-environment.md)
- [CLI programming and automation](../../Data-Engineering/CLI-Programming/README.md)
- [MITM detection and prevention](../mitm-detection-prevention.md)
- [Wireshark master filters](../wireshark-master-filters.md)
- [DNS hijacking and secure DNS](../dns-hijacking-secure-dns.md)
- [VPN guide](../VPN.md)
- [Virtual machines](../virtualmachines.md)
- [Proxmox security monitoring and visibility](../../Homelab/proxmox-security-monitoring-visibility.md)
- [OpenBSD PF firewall](../../IncidentResponse/Firewalls/openbsd_pf.md)
- **Root subject hub:** [Networking & Network Engineering](../../Networking/README.md) provides a learning path across architecture, troubleshooting, physical networks, protocol analysis and security.
- **Nearby pages:** [Programming](../../Programming/README.md) · [CLI Automation](../../Data-Engineering/CLI-Programming/README.md)

---

<!-- section-footer -->
[Networking Hub](../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
