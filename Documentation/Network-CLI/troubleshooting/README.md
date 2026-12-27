<a id="multivendor-network-troubleshooting-playbooks"></a>

# 🩺 Multivendor Network Troubleshooting Playbooks

<!-- section-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Symptom-driven multivendor diagnosis and evidence collection**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md) · [Networking & Network Engineering](../../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Troubleshooting-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11_

> [!NOTE]
> The playbooks are a documentation review. Vendor commands are taken from the platform pages in this library, each of which cites the vendor documentation it was checked against and states its version scope. Nothing here was executed on production devices. Host commands for Linux and Windows are standard operating-system tools.

## 🎯 Purpose

Organize repeatable network troubleshooting by symptom.

Ten symptom-driven playbooks. Each one gives a decision path, the read-only commands to run on each platform, how to read what comes back, what to look for in a capture, and which actions need a change approval.

## ⚙️ Function

Connect diagnostic playbooks to protocol references, platform commands and evidence records.

## 🏆 Goal

Locate the cause of a fault before proposing a controlled change.

## 📋 When To Use

Investigating connectivity, routing, DNS, VLAN, VPN, MTU or performance problems.

## 📑 Table Of Contents

- [Playbooks](#-playbooks)
- [Method](#-method)
- [Rules For Every Playbook](#-rules-for-every-playbook)
- [Evidence Record](#-evidence-record)
- [Tools That Support The Playbooks](#️-tools-that-support-the-playbooks)
- [See Also](#-see-also)

<a id="playbooks"></a>
## 📂 Playbooks

| Symptom | Playbook | Starts At |
|---|---|---|
| A host or subnet cannot reach something | [Connectivity](connectivity.md) | Link, then gateway, then path |
| Hosts in the same VLAN cannot talk, or the wrong hosts can | [VLAN](vlan.md) | Access port, trunk, tagging |
| Names do not resolve, or clients get no address | [DNS & DHCP](dns-dhcp.md) | Client configuration, then server and relay |
| A route is missing, wrong or flapping | [Routing](routing.md) | Route lookup, then protocol adjacency |
| A tunnel will not come up or passes no traffic | [VPN](vpn.md) | Reachability, negotiation, selectors, MTU |
| Traffic leaves but replies never match, or a published service is unreachable | [NAT](nat.md) | Translation table, rule order, return path |
| Broadcast storm, MAC flapping, unexpected blocked port | [Spanning tree](stp.md) | Root bridge, port roles, topology changes |
| Small packets work and large ones fail | [MTU](mtu.md) | Path MTU, tunnel overhead, ICMP filtering |
| IPv4 works and IPv6 does not | [IPv6](ipv6.md) | Router advertisements, neighbor discovery, ICMPv6 filtering |
| Everything works, slowly | [Performance](performance.md) | Errors and duplex, loss, queueing, device load |

Not sure where to start? Use [Connectivity](connectivity.md). It hands off to the others at the point where the evidence diverges.

<a id="method"></a>
## 🧭 Method

    1. Define    What exactly fails, for whom, since when, and what changed?
    2. Bound     Find one thing that works and one that fails. The fault is between them.
    3. Observe   Collect read-only state from both ends and the middle.
    4. Explain   State one cause that accounts for every observation.
    5. Test      Predict what one more observation would show if you are right. Look.
    6. Change    One approved change, with a way back. Verify. Record.

Most wasted time comes from skipping step 2 and from changing something before step 5.

<a id="rules-for-every-playbook"></a>
## 📐 Rules For Every Playbook

- **Authorization first.** Work only on networks you administer or are authorized in writing to examine.
- **Read before you write.** The command tables contain only commands that display state. Anything that sends test traffic is marked **active**. Anything that changes state is listed separately under "Changes That Need Approval".
- **Do not clear evidence.** Clearing counters, ARP tables, sessions or logs destroys the record of the fault and can itself interrupt traffic.
- **No unbounded debug.** Debug and packet-trace commands can overload a device. Use counters, logs and a bounded capture first.
- **Check both directions.** Most "one-way" faults are a return-path problem.
- **Unknown is not healthy.** An unsupported command, an empty table, a zero counter on an offloaded path or a timed-out session tells you nothing. Record it as unknown.
- **Outputs are sensitive.** Configurations, state tables, captures and logs contain addresses, names and sometimes secrets. Redact before sharing.

<a id="evidence-record"></a>
## 🧾 Evidence Record

Copy this into the ticket before starting. Filling it in is half of the diagnosis.

    Symptom:
    First seen / last known good:
    Recent changes:
    Works from:                      Fails from:
    Source (IP, MAC, VLAN, port):
    Destination (IP, name, port):
    Path (devices in order):
    Observations (time, device, command, result):
    Unknowns:
    Hypothesis:
    Test and result:
    Change made (ticket, approver, rollback):
    Verified by:

<a id="tools-that-support-the-playbooks"></a>
## 🛠️ Tools That Support The Playbooks

| Need | Use |
|---|---|
| The header layout and capture filters for a protocol | [Protocol library](../protocols/README.md) |
| Commands for one platform, with version scope and cautions | [Platform pages](../README.md#platform-guides) |
| Offline review of saved command output, VLANs, routes and firewall rules | [Netkit toolkit](../toolkit/README.md) |
| A safe place to reproduce a fault | [Practice labs](../labs/README.md) |
| A one-page version to print | [Printable references](../printables/README.md) |
| A full network audit procedure | [Network audit playbook](../../../PlayBooks/NetworkAuditPlayBook.md) |

<a id="see-also"></a>
## 📎 See Also

- [Network segmentation, DMZ, ACL & VLAN design](../../network-segmentation-dmz-acl-vlan.md)
- [Network taps & packet visibility](../../network-taps-and-packet-visibility.md)
- [Wireshark cheat sheet](../../wireshark-cheatsheet.md)
- [Man-in-the-middle detection & prevention](../../mitm-detection-prevention.md)
- [Security playbooks](../../../PlayBooks/README.md)
- **Nearby pages:** [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md) · [Practice labs](../labs/README.md)

---

<!-- section-footer -->
[Networking Hub](../../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
