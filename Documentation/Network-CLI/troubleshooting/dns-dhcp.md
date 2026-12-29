# 🩹 DNS & DHCP Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step — DHCP](#-step-by-step--dhcp) · [Step By Step — DNS](#-step-by-step--dns) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Queries marked **active** send a DNS request. Nothing here was executed on production systems.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this when clients receive no address, the wrong address, or the wrong options, or when names fail to resolve, resolve slowly, or resolve to the wrong answer.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Does the client have an address from the expected pool?
  no  -> DHCP path
           Discover leaves the client?            no -> client, link, VLAN
           Reaches a server or relay?             no -> relay (helper) configuration, filtering
           Server offers?                         no -> scope, pool exhausted, reservation, server down
           Offer returns to the client?           no -> relay return path, DHCP snooping
  yes -> DNS path
           Client has the intended resolvers?     no -> DHCP options or static configuration
           Resolver reachable on UDP and TCP 53?  no -> Connectivity playbook
           Resolver answers this name?            no -> forwarder, zone, split-horizon view
           Answer is correct?                     no -> stale cache, wrong view, tampering
```

<a id="step-by-step--dhcp"></a>
## 🌐 Step By Step — DHCP

1. **Read the client.** Does it have a lease, from which server, with which gateway and DNS servers, and when does it expire? A self-assigned address means no offer arrived.
2. **Find the server or relay for the VLAN.** On a routed VLAN the gateway relays broadcasts to the server. Confirm the relay address is configured on the right interface and that the server is reachable from the relay's address.
3. **Read the server.** Scope for the subnet present, addresses free, no conflicting reservation, and a log entry for the client's MAC.
4. **Check protections.** DHCP snooping drops server messages arriving on untrusted ports. An uplink that was not marked trusted blocks every offer.

<a id="step-by-step--dns"></a>
## 🌐 Step By Step — DNS

1. **Read the client's resolver configuration**, including any per-interface or VPN-supplied resolvers and search suffixes.
2. **Ask each resolver directly** for the failing name and for a name that is known to work.
3. **Compare** the answer from the internal resolver with the answer from the authoritative server. A difference is a cache, forwarding or split-horizon issue.
4. **Retry over TCP.** Large answers are truncated over UDP and retried over TCP; a firewall that allows only UDP 53 breaks exactly those names.

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | DHCP Lease or Bindings | Resolver Configuration |
|---|---|---|
| [Linux](../linux-networking.md) | `ip -br addr`, `nmcli device show eth0` | `resolvectl status`, `cat /etc/resolv.conf` |
| [Windows](../windows-networking.md) | `ipconfig /all` | `Get-DnsClientServerAddress` |
| [Cisco IOS XE](../cisco-ios-xe.md) as server | `show ip dhcp binding` | Not applicable |
| [MikroTik RouterOS](../mikrotik-routeros.md) | `/ip/dhcp-server/lease/print`, `/ip/dhcp-client/print` | `/ip/dns/print` |
| [OpenWrt](../openwrt.md) | `cat /tmp/dhcp.leases` | `uci show network` |
| [EdgeOS](../edgeos.md) | `show dhcp leases` | `show configuration commands` |
| [OpenBSD](../openbsd.md) | `dhcpleasectl -l em0` | The resolv.conf file |
| [TP-Link Omada](../tp-link-omada.md) switch | `show ip dhcp snooping` | Not applicable |
| [pfSense](../pfsense.md), [OPNsense](../opnsense.md), [UniFi](../unifi.md) | Leases are shown in the appliance or controller interface | Appliance or controller interface |

**Active** queries from an authorized client:

| Purpose | Linux | Windows |
|---|---|---|
| Ask the configured resolver | `dig www.example.com` | `Resolve-DnsName www.example.com` |
| Ask one resolver directly | `dig @192.0.2.53 www.example.com` | `Resolve-DnsName www.example.com -Server 192.0.2.53` |
| Force TCP | `dig +tcp @192.0.2.53 www.example.com` | `Resolve-DnsName www.example.com -Server 192.0.2.53 -TcpOnly` |
| Reverse lookup | `dig -x 192.0.2.10` | `Resolve-DnsName 192.0.2.10` |
| Follow delegation from the root | `dig +trace www.example.com` | Not available in `Resolve-DnsName` |

`dig +trace` queries root and authoritative servers directly and is often blocked by egress policy; a failure there may be the policy working.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Self-assigned address on one VLAN only | Relay missing or wrong on that VLAN's gateway | Read the gateway interface configuration |
| Self-assigned address on one switch only | DHCP snooping with an untrusted uplink, or VLAN not carried | Snooping state; [VLAN](vlan.md) |
| Some clients get addresses and new ones do not | Pool exhausted, often by short-lived devices or long leases | Server scope statistics |
| Clients get addresses from an unexpected server | Rogue or forgotten DHCP server | Find its MAC in the capture and trace the port |
| Correct address, wrong gateway or DNS | Scope options, or a second server answering | Compare options in the offers |
| Name resolves by one resolver and not another | Forwarder, conditional forwarding or split-horizon view | Query each directly |
| `SERVFAIL` for one domain | Upstream or DNSSEC validation failure for that domain | Query the authoritative servers |
| `NXDOMAIN` for a name that exists | Wrong view, search suffix confusion, or a stale negative cache | Query with the full name and a trailing dot |
| First lookup slow, then fast | First resolver in the list is unreachable and the client waits before trying the next | Reachability of each configured resolver |
| Small answers work and large ones fail | TCP 53 or large UDP blocked; truncation | Retry with TCP |
| Answers differ from the authoritative data | Cache poisoning, interception or a filtering resolver | [DNS hijacking & secure DNS](../../dns-hijacking-secure-dns.md) |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture on the client and on the server side of the relay. See [DHCP](../protocols/dhcp.md) and [DNS](../protocols/dns.md).

| Filter | Tells You |
|---|---|
| `dhcp.hw.mac_addr == 00:00:5e:00:53:10` | The whole exchange for one client: which of the four messages is missing |
| `dhcp.option.dhcp == 2` | Offers, and from which servers |
| `dhcp.option.dhcp == 6` | Servers refusing a request (NAK), typical after a subnet move |
| `dhcp.ip.relay != 0.0.0.0` | Relayed messages and the relay address the server will reply to |
| `dns.flags.response == 0 and dns.qry.name == "www.example.com"` | Queries for the failing name and where they are sent |
| `dns.flags.rcode != 0` | Error responses of any kind |
| `dns.flags.truncated == 1` | Truncated answers that should be followed by a TCP retry |
| `dns.time > 1` | Responses that took more than a second |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Editing scopes, reservations, options or lease times.
- Adding or changing a relay address or DHCP snooping trust.
- Changing forwarders, zones or records.
- Flushing a resolver cache on a shared server. Flushing a single client's cache affects only that client and is low-risk.

<a id="see-also"></a>
## 📎 See Also

- [Connectivity playbook](connectivity.md) · [VLAN playbook](vlan.md) · [IPv6 playbook](ipv6.md)
- [DNS hijacking & secure DNS](../../dns-hijacking-secure-dns.md)
- [DNS](../protocols/dns.md) · [DHCP](../protocols/dhcp.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
