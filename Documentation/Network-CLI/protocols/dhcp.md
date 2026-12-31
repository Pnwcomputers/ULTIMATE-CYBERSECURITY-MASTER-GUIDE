# 🌐 DHCP — Dynamic Host Configuration Protocol

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how DHCP hands out addresses and settings, and what to look for in a capture.

Leases addresses and hands out the gateway, resolver and other settings a host needs to start talking.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | DHCPv4 | DHCPv6 |
|---|---|---|
| Transport | UDP 67 server and relay, UDP 68 client | UDP 547 server and relay, UDP 546 client |
| Discovery | Broadcast to 255.255.255.255 | Multicast to `ff02::1:2` |
| Default gateway | Option 3 | Not provided. Hosts learn routers from Router Advertisements |
| Crossing routers | Needs a relay agent (IP helper) on the client's gateway | Needs a DHCPv6 relay |
| Standards | RFC 2131, RFC 2132, RFC 3046 (option 82) | RFC 8415 |

<a id="dhcpv4-message"></a>
## 📌 DHCPv4 Message

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       op      |     htype     |      hlen     |      hops     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      xid (transaction ID)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              secs             |     flags (B = broadcast)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         ciaddr (client address, if already configured)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       yiaddr ("your" address being offered or assigned)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           siaddr (next server, used for boot files)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  giaddr (relay agent address)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+           chaddr (client hardware address, 16 bytes)          +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             sname (64 bytes) and file (128 bytes)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Magic cookie 99.130.83.99, then options (variable)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| op | 1 for client messages, 2 for server messages |
| xid | Transaction ID chosen by the client; ties the four messages together |
| flags | Broadcast bit asks the server to reply by broadcast |
| giaddr | Set by the relay agent. The server uses it to choose the scope and to send the reply back |
| chaddr | Client MAC address |

```text
Client                     Relay (if any)                   Server
  | DISCOVER  (broadcast)        |                              |
  |----------------------------->|  unicast, giaddr = relay     |
  |                              |----------------------------->|
  | OFFER     yiaddr = offered   |                              |
  |<-----------------------------|<-----------------------------|
  | REQUEST   (broadcast, names the chosen server)              |
  |----------------------------->|----------------------------->|
  | ACK       lease, mask, router, DNS                          |
  |<-----------------------------|<-----------------------------|
```

| Option 53 Value | Message |
|---|---|
| 1 | Discover |
| 2 | Offer |
| 3 | Request |
| 4 | Decline (client found the address in use) |
| 5 | ACK |
| 6 | NAK (server refuses the requested address) |
| 7 | Release |
| 8 | Inform |

Other options seen in most leases: 1 subnet mask, 3 router, 6 DNS servers, 15 domain name, 51 lease time, 54 server identifier, 82 relay agent information.

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

Wireshark 3.0 and later name the protocol `dhcp`. Older releases used `bootp`.

| Filter | Shows |
|---|---|
| `dhcp` | All DHCPv4 |
| `dhcp.option.dhcp == 1` | Discover |
| `dhcp.option.dhcp == 2` | Offer |
| `dhcp.option.dhcp == 3` | Request |
| `dhcp.option.dhcp == 5` | ACK |
| `dhcp.option.dhcp == 6` | NAK |
| `dhcp.option.dhcp == 4` | Decline |
| `dhcp.hw.mac_addr == 02:00:5e:00:53:01` | One client's exchange |
| `dhcp.id == 0x1a2b3c4d` | One transaction |
| `dhcp.ip.relay != 0.0.0.0` | Messages that passed through a relay agent |
| `dhcp.option.dhcp == 2 and ip.src != 192.0.2.53` | Offers from any server other than the approved one |
| `dhcpv6` | All DHCPv6 |
| `dhcpv6.msgtype == 1` | DHCPv6 Solicit |

<a id="what-to-check"></a>
## ❓ What To Check

- Discover with no Offer: no server or relay in that VLAN, the scope is exhausted, or DHCP snooping is dropping it. Follow the [DNS and DHCP playbook](../troubleshooting/dns-dhcp.md).
- Offers from an unexpected source address are a rogue DHCP server. Preserve the capture and treat it as a security event.
- NAK after Request usually means the client asked for a lease from another subnet after moving VLANs.
- Repeated Decline messages point to an address conflict with a statically configured host.
- A client with a 169.254.0.0/16 address gave up on DHCP. Look for where its Discover stopped.

<a id="references"></a>
## 📚 References

- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)
- [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132)
- [RFC 8415](https://www.rfc-editor.org/rfc/rfc8415)
- [IANA BOOTP and DHCP parameters](https://www.iana.org/assignments/bootp-dhcp-parameters/bootp-dhcp-parameters.xhtml)
- [Wireshark DHCP display filter reference](https://www.wireshark.org/docs/dfref/d/dhcp.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [DNS & DHCP Troubleshooting Playbook](../troubleshooting/dns-dhcp.md)
- [Network Testers: Field Guides](../../../Networking/Network-Testers/README.md): handheld testers for checks at the wall jack

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
