# 🌐 BGP — Border Gateway Protocol

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how BGP sessions exchange routes, and what to look for in a capture.

Path-vector routing between autonomous systems, and increasingly inside data centers. Sessions are explicit, long-lived TCP connections.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| Transport | TCP 179. One side connects, the other listens |
| Session types | eBGP between different AS numbers, iBGP within one |
| eBGP TTL | 1 by default, so peers must be directly connected unless multihop or TTL security is configured |
| Default timers | Keepalive 60 s and Hold 180 s on many implementations; the lower Hold Time offered wins |
| Authentication | TCP MD5 (RFC 2385) or TCP-AO (RFC 5925) |
| Standards | RFC 4271, RFC 4760 (multiprotocol), RFC 6793 (4-byte AS), RFC 8212 (default deny for eBGP) |

<a id="message-header"></a>
## 🌐 Message Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                  Marker (16 bytes, all ones)                  +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Length (19-4096)       |   Type (1-5)  |  Message body |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

OPEN message body (after the 19-byte header)
Offset  Bytes  Field
     0      1  Version (4)
     1      2  My Autonomous System (AS_TRANS 23456 when the AS is 4-byte)
     3      2  Hold Time (seconds; 0 or at least 3)
     5      4  BGP Identifier (router ID)
     9      1  Optional Parameters Length
    10    var  Optional Parameters: capabilities (variable)
```

| Type | Message | Purpose |
|---|---|---|
| 1 | OPEN | Version, AS number, Hold Time, router ID, capabilities |
| 2 | UPDATE | Withdrawn routes, path attributes, reachable prefixes |
| 3 | NOTIFICATION | Error report; the session closes after it |
| 4 | KEEPALIVE | Header only, 19 bytes |
| 5 | ROUTE-REFRESH | Ask the peer to resend its routes |

| Session State | Meaning | Stuck Here Suggests |
|---|---|---|
| Idle | Not trying, or backing off after an error | Administratively down, no route to the peer |
| Connect or Active | Trying to open TCP 179 | Filter, wrong peer address, wrong source interface, TTL too low |
| OpenSent or OpenConfirm | TCP is up, negotiating | AS number or router ID mismatch, capability or authentication failure |
| Established | Exchanging routes | Healthy. Zero prefixes received is a policy question, not a session one |

| NOTIFICATION Major Code | Meaning |
|---|---|
| 1 | Message header error |
| 2 | OPEN message error (subcode 2 is bad peer AS) |
| 3 | UPDATE message error |
| 4 | Hold timer expired |
| 5 | Finite state machine error |
| 6 | Cease (subcodes include maximum prefixes reached and administrative shutdown) |

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `bgp` | All BGP messages |
| `tcp.port == 179 and tcp.flags.syn == 1` | Session attempts, including ones that never complete |
| `bgp.type == 1` | OPEN |
| `bgp.type == 2` | UPDATE |
| `bgp.type == 3` | NOTIFICATION, the reason a session dropped |
| `bgp.type == 4` | KEEPALIVE |
| `bgp.open.myas == 64512` | OPEN messages from one AS |
| `bgp.open.holdtime < 30` | Peers offering an aggressive hold time |
| `bgp.notify.major_error == 4` | Hold timer expired |
| `bgp.notify.major_error == 6` | Cease |
| `tcp.port == 179 and tcp.flags.reset == 1` | Resets on the BGP port |
| `tcp.port == 179 and tcp.analysis.retransmission` | Loss on the session itself |

Sessions protected with TCP MD5 or TCP-AO still dissect as BGP. A SYN that is silently ignored when everything else looks right is the usual sign of a key mismatch.

<a id="what-to-check"></a>
## ❓ What To Check

- Use the session state to decide where to look. Active means fix reachability and filters before touching BGP configuration: [routing playbook](../troubleshooting/routing.md).
- Read the NOTIFICATION. It names the error, and the side that sent it is the side that objected.
- Hold timer expiry with a healthy link points to CPU starvation, control-plane policing or path MTU problems carrying large UPDATE messages.
- Established with no routes: inbound or outbound policy, a missing address family, or RFC 8212 default deny on eBGP.

<a id="references"></a>
## 📚 References

- [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271)
- [RFC 8212](https://www.rfc-editor.org/rfc/rfc8212)
- [IANA BGP parameters](https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml)
- [FRRouting BGP documentation](https://docs.frrouting.org/en/latest/bgp.html)
- [Wireshark BGP display filter reference](https://www.wireshark.org/docs/dfref/b/bgp.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [Routing Troubleshooting Playbook](../troubleshooting/routing.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
