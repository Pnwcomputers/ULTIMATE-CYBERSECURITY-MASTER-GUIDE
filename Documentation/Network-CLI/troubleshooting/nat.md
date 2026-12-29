# 🩹 NAT Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices. Translation and state tables list who is talking to whom; treat the output as sensitive.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when outbound connections fail only through a translating device, a published service is unreachable from outside, internal clients cannot reach a service by its public address, or replies arrive from an unexpected address.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Does the packet reach the translating device?            no -> Routing playbook
Does a NAT rule match it?  (rule order, interface, zones, addresses, ports)
  no  -> rule missing, or an earlier rule matches first
  yes -> Is the translation what you expect? (address, port, direction)
           no  -> wrong rule matched, or the pool is exhausted
           yes -> Does policy permit the flow, written against the right addresses?
                    no  -> firewall rule uses pre-NAT where it should use post-NAT, or the reverse
                    yes -> Do replies come back to this same device?
                             no  -> asymmetric return path; the reply is never un-translated
                             yes -> look beyond NAT: the server, its own firewall, its default gateway
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Draw the flow with four addresses**: source and destination before translation, source and destination after. Most NAT faults are one of those four being different from what someone assumed.
2. **Find the matching rule.** NAT rules are evaluated in order on almost every platform, and on most of them the first match wins; OpenBSD is the exception described under the table. Use a policy-test command where the platform has one; it is safer and faster than generating traffic.
3. **Read the translation or state table** for the flow while it is being attempted.
4. **Check which addresses the security policy expects.** Platforms differ on whether filter rules see addresses before or after translation, and it differs again between source and destination NAT. The platform page says which.
5. **Check the return path.** The reply must pass back through the same device, or the same cluster, that created the translation. A server whose default gateway is a different router sends replies around the NAT.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | NAT Rules | Translations or States | Test Without Traffic |
|---|---|---|---|
| [PAN-OS](../palo-alto-pan-os.md) | `show running nat-policy` | `show session id 12345`, `show running ippool` | `test nat-policy-match`, `test security-policy-match` |
| [FortiOS](../fortios.md) | `show firewall policy`, `show firewall central-snat-map` | `diagnose sys session stat`, `diagnose sys session list` | See the platform page |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show nat-policies` | `show firewall connection-status` | Not found in the documentation reviewed |
| [Check Point Gaia](../check-point-gaia.md) | On the Management Server | `fw ctl conntab`, `fw ctl pstat` (Expert mode) | Not found in the documentation reviewed |
| [Cisco ASA](../cisco-asa.md) | `show nat` | `show xlate count`, `show xlate`, `show conn count` | `packet-tracer` simulates a packet; it is an active test |
| [Cisco IOS XE](../cisco-ios-xe.md) | `show running-config` | `show ip nat translations` | Not applicable |
| [Juniper Junos](../juniper-junos.md) SRX | `show security nat source rule all` | `show security flow session summary` | See the platform page |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/ip/firewall/nat/print stats` | See the platform page | Not applicable |
| [EdgeOS](../edgeos.md) | `show nat rules` | See the platform page | Not applicable |
| [OpenBSD](../openbsd.md) | `pfctl -sr`, `pfctl -a '*' -sr` | `pfctl -ss` | `pfctl -nf /etc/pf.conf` checks syntax only |
| [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | `pfctl -sn` | `pfctl -ss` | Not applicable |
| [Linux](../linux-networking.md), [OpenWrt](../openwrt.md) | `nft list ruleset` | `conntrack -L` where conntrack-tools is installed | Not applicable |
| [Proxmox VE](../proxmox-ve.md) | `iptables-save` or `nft list ruleset` | As Linux | `pve-firewall compile` shows generated filter rules |

On OpenBSD, translation is written as part of ordinary `pass` and `match` rules (`nat-to`, `rdr-to`), so `pfctl -sr` shows it; the FreeBSD-based appliances keep separate NAT rules shown by `pfctl -sn`.

Rule order also differs. On the FreeBSD-based appliances the first matching `nat` or `rdr` rule decides. On OpenBSD the last matching `pass` rule decides unless a rule uses `quick`, and a `match` rule with `nat-to` or `rdr-to` translates as soon as it matches, so the rules after it see the translated address. Where the table below says an earlier rule matched, on OpenBSD look for a later one.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| No translation entry while the client is trying | Packet never arrives, or no rule matches | Capture on the inside interface; check rule order and interface or zone |
| Entry exists with an unexpected translated address | An earlier, broader rule matched | Reorder or narrow (change) |
| Outbound works for a while and then new connections fail | Source-port or pool exhaustion | Pool utilization; number of translations per source |
| Port forward works from outside and not from inside | Hairpin (loopback) NAT not configured | Add hairpin NAT or use split-horizon DNS (change) |
| Port forward shows a translation and the server never replies | Server's default gateway is another router, or its host firewall drops the translated source | Server's route back and host firewall |
| Replies leave the server and never reach the client | Return path bypasses the NAT device | [Routing](routing.md) step 5 |
| Works through one cluster member and not the other | Translations are not synchronized, or asymmetric routing across members | Cluster sync state |
| Site-to-site VPN traffic is translated | A general outbound NAT rule matches before the tunnel does | Add a no-NAT rule above it (change); see [VPN](vpn.md) |
| Protocol with embedded addresses fails (SIP, FTP active mode) | Helper (ALG) missing, or present and rewriting badly | Compare payload addresses in captures on both sides |
| Rule counters stay at zero while traffic flows | Traffic is offloaded or accelerated past the counter | Do not conclude the rule is unused |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture on both sides of the translating device at the same time and match packets by something NAT leaves alone: TCP sequence numbers, the IP identification field or payload. See [TCP & UDP](../protocols/tcp-udp.md).

| Filter | Tells You |
|---|---|
| `tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.port == 443` | New connection attempts; compare inside and outside captures to see the translation |
| `tcp.flags.syn == 1 and tcp.flags.ack == 1` | Whether the server's reply reaches the outside interface |
| `tcp.flags.reset == 1` | A reset from the server, or from a device that has no state for the reply |
| `icmp.type == 3` | Unreachable messages, often from the device that had no translation |
| `ip.addr == 198.51.100.20 and tcp.port == 443` | One published service, to follow a single flow end to end |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Adding, reordering or editing NAT rules and the policy rules that go with them.
- Clearing translation, state or session tables. Every established connection through the device is cut.
- Changing a server's default gateway.

<a id="see-also"></a>
## 📎 See Also

- [Connectivity playbook](connectivity.md) · [VPN playbook](vpn.md) · [Routing playbook](routing.md)
- [Netkit `firewall-review`](../toolkit/README.md) for offline review of normalized rule exports
- [OpenBSD PF firewall guide](../../../IncidentResponse/Firewalls/openbsd_pf.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
