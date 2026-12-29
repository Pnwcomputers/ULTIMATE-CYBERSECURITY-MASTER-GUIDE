# 🌐 IPsec — IKEv2, ESP & NAT Traversal

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [At A Glance](#-at-a-glance) · [Wireshark Display Filters](#-wireshark-display-filters) · [What To Check](#-what-to-check)

[Protocol library](README.md) · [Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

## 🎯 Purpose

Explain how IPsec tunnels are negotiated and protected, and what to look for in a capture.

IKE negotiates keys and policy on UDP; ESP carries the protected traffic. Troubleshooting is mostly a matter of finding which of the two stopped, and at which exchange.

<a id="at-a-glance"></a>
## ⚡ At A Glance

| Item | Value |
|---|---|
| IKE | UDP 500; moves to UDP 4500 when NAT is detected |
| ESP | IP protocol 50, or inside UDP 4500 when NAT traversal is active |
| AH | IP protocol 51. Authenticates the outer header, so it cannot cross NAT; rarely used |
| Modes | Tunnel mode wraps the whole inner packet; transport mode protects only the payload |
| Overhead | Roughly 50 to 73 bytes in tunnel mode depending on cipher, integrity and NAT traversal |
| Standards | RFC 7296 (IKEv2), RFC 4303 (ESP), RFC 3948 (UDP encapsulation), RFC 4301 (architecture) |

<a id="ikev2-header"></a>
## 🌐 IKEv2 Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                IKE SA Initiator's SPI (64 bits)               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                IKE SA Responder's SPI (64 bits)               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Next Payload | MjVer | MnVer | Exchange Type |     Flags     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Message ID                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             Length                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Exchange Type | Name | What Happens |
|---|---|---|
| 34 | IKE_SA_INIT | Proposals, Diffie-Hellman values, nonces, NAT detection. Unencrypted |
| 35 | IKE_AUTH | Identities, authentication, first child SA and traffic selectors. Encrypted |
| 36 | CREATE_CHILD_SA | More child SAs and rekeying |
| 37 | INFORMATIONAL | Deletes, errors, dead peer detection |

Flags: Initiator marks who started the IKE SA, Response marks a reply. The Message ID starts at 0 for IKE_SA_INIT and 1 for IKE_AUTH, and a response carries the ID of its request.

| Notify Value | Name | Usually Means |
|---|---|---|
| 14 | NO_PROPOSAL_CHOSEN | Cipher, integrity, PRF or DH group lists do not overlap |
| 17 | INVALID_KE_PAYLOAD | Responder wants a different DH group; the initiator should retry |
| 24 | AUTHENTICATION_FAILED | Pre-shared key, certificate or identity mismatch |
| 38 | TS_UNACCEPTABLE | Traffic selectors (protected subnets) do not match |

<a id="esp-packet"></a>
## 🌐 ESP Packet

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Security Parameters Index (SPI)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Payload Data (IV when required, then ciphertext; variable)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Padding (0-255 bytes)     |   Pad Length  |  Next Header  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Integrity Check Value (ICV, variable)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Only the SPI and sequence number are readable. With NAT traversal the ESP packet follows a UDP 4500 header, and IKE packets on that port start with four zero bytes (the non-ESP marker) so the two can be told apart.

```text
Initiator                                   Responder
  | IKE_SA_INIT   SA, KE, Nonce, NAT-D   UDP 500  |
  |---------------------------------------------->|
  | IKE_SA_INIT   SA, KE, Nonce, NAT-D            |
  |<----------------------------------------------|
  | IKE_AUTH      IDi, AUTH, SA2, TSi, TSr        |   UDP 4500 from here if NAT was detected
  |---------------------------------------------->|
  | IKE_AUTH      IDr, AUTH, SA2, TSi, TSr        |
  |<----------------------------------------------|
  | ESP           SPI chosen by the receiver      |
  |<=============================================>|
```

<a id="wireshark-display-filters"></a>
## 🌐 Wireshark Display Filters

| Filter | Shows |
|---|---|
| `isakmp` | All IKE, versions 1 and 2 |
| `udp.port == 500 or udp.port == 4500` | IKE and NAT-traversal traffic even if not dissected |
| `isakmp.exchangetype == 34` | IKE_SA_INIT |
| `isakmp.exchangetype == 35` | IKE_AUTH |
| `isakmp.exchangetype == 37` | INFORMATIONAL, including deletes and dead peer detection |
| `isakmp.notify.msgtype == 14` | NO_PROPOSAL_CHOSEN |
| `isakmp.notify.msgtype == 24` | AUTHENTICATION_FAILED (visible only when the payload is unencrypted or decrypted) |
| `esp` | ESP, native or UDP-encapsulated |
| `esp.spi == 0xc0ffee01` | One direction of one child SA |
| `ip.proto == 50` | Native ESP without relying on the dissector |
| `udpencap` | UDP-encapsulated ESP and keepalives on UDP 4500 |

Everything after IKE_SA_INIT is encrypted. Without keys the capture still answers the most useful questions: did both directions arrive, on which port, and did ESP start flowing.

<a id="what-to-check"></a>
## ❓ What To Check

- IKE_SA_INIT sent and never answered: UDP 500 filtered, wrong peer address, or the responder has no matching gateway. Follow the [VPN playbook](../troubleshooting/vpn.md).
- IKE completes and ESP flows one way only: a filter on protocol 50 or UDP 4500, asymmetric routing, or mismatched traffic selectors and routes.
- Tunnel up, small packets pass, large ones fail: ESP overhead exceeded the path MTU. See the [MTU playbook](../troubleshooting/mtu.md).
- Sequence number gaps or replays in one SPI point to loss or reordering in the underlay.
- Pre-shared keys and private keys are secrets. Never paste them into a ticket; compare hashes or re-enter them on both sides.

<a id="references"></a>
## 📚 References

- [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296)
- [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303)
- [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948)
- [IANA IKEv2 parameters](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
- [Wireshark ISAKMP display filter reference](https://www.wireshark.org/docs/dfref/i/isakmp.html)

## 📎 See Also

- [Wireshark Field Cheat Sheet](../../wireshark-cheatsheet.md)
- [VPN Troubleshooting Playbook](../troubleshooting/vpn.md)
- [MTU & Fragmentation Troubleshooting Playbook](../troubleshooting/mtu.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
