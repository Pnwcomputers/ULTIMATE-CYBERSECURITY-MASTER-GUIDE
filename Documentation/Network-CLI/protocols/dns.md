# 🌐 DNS — Domain Name System

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how DNS resolves names, and what to look for in a capture.

Name resolution. Most "the network is down" reports that are not link failures turn out to be DNS.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Transport | UDP 53 first; TCP 53 for truncated answers, zone transfers and large responses |
| Encrypted variants | DNS over TLS on TCP 853, DNS over HTTPS on TCP 443 (not visible as DNS in a capture) |
| Local-link relatives | mDNS on UDP 5353, LLMNR on UDP 5355 |
| Header size | 12 bytes |
| Standards | RFC 1034, RFC 1035, RFC 6891 (EDNS0), RFC 7858 (DoT), RFC 8484 (DoH) |

<a id="message-header"></a>
## 🌐 Message Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Transaction ID        |Q| Opcode|A|T|R|R|Z|A|C| RCODE |
|                               |R|       |A|C|D|A| |D|D|       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      QDCOUNT (questions)      |       ANCOUNT (answers)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      NSCOUNT (authority)      |      ARCOUNT (additional)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Question, Answer, Authority and Additional sections      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Meaning |
|---|---|
| Transaction ID | Matches a response to its query |
| QR | 0 query, 1 response |
| AA | Answer came from an authoritative server |
| TC | Truncated; the client should retry over TCP |
| RD, RA | Recursion desired by the client, recursion available on the server |
| AD, CD | DNSSEC: data authenticated, checking disabled |
| RCODE | 0 NoError, 1 FormErr, 2 ServFail, 3 NXDomain, 5 Refused |

| Record Type | Number | Holds |
|---|---|---|
| A | 1 | IPv4 address |
| NS | 2 | Authoritative name server |
| CNAME | 5 | Alias to another name |
| SOA | 6 | Zone authority and negative-cache timer |
| PTR | 12 | Reverse lookup |
| MX | 15 | Mail exchanger |
| TXT | 16 | Text, including SPF and verification records |
| AAAA | 28 | IPv6 address |
| SRV | 33 | Service location, used heavily by Active Directory |
| HTTPS | 65 | Service binding for HTTPS endpoints |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `dns` | All DNS on standard ports |
| `dns.flags.response == 0` | Queries |
| `dns.flags.response == 1 and dns.flags.rcode != 0` | Responses that report an error |
| `dns.flags.rcode == 3` | NXDomain: the name does not exist |
| `dns.flags.rcode == 2` | ServFail: the resolver could not get an answer |
| `dns.qry.name == "www.example.com"` | Queries and responses for one exact name |
| `dns.qry.name contains "example"` | Names containing a string |
| `dns.qry.type == 28` | AAAA lookups |
| `dns.time > 0.5` | Responses that took more than half a second |
| `dns.flags.truncated == 1` | Truncated responses that force a TCP retry |
| `dns.flags.response == 1 and dns.count.answers == 0` | Responses with no answer records |
| `dns and tcp` | DNS carried over TCP |
| `mdns or llmnr` | Link-local name resolution fallbacks |

<a id="what-to-check"></a>
## ❓ What To Check

- Queries leaving with no response: wrong resolver address, a filter on UDP 53, or the resolver is down. Follow the [DNS and DHCP playbook](../troubleshooting/dns-dhcp.md).
- A response from an address the client did not query is either NAT or interception. See [DNS hijacking and secure DNS](../../dns-hijacking-secure-dns.md).
- Truncated UDP responses with no TCP follow-up mean TCP 53 is blocked or EDNS0 sizes are being mangled.
- Clients falling back to LLMNR or mDNS for names that should resolve centrally means the configured resolver failed first.
- A fast NXDomain and a slow timeout need different fixes. Filter on `dns.time` and the response code together.

<a id="references"></a>
## 📚 References

- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035)
- [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891)
- [IANA DNS parameters](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml)
- [Wireshark DNS display filter reference](https://www.wireshark.org/docs/dfref/d/dns.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [DNS & DHCP Troubleshooting Playbook](../troubleshooting/dns-dhcp.md)
- [DNS Hijacking, Secure DNS, DNSSEC, DoH, DoT & Resolver Defense](../../dns-hijacking-secure-dns.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
