# 🩹 VPN Troubleshooting Playbook

<!-- networking-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Decision Path](#-decision-path) · [Step By Step](#-step-by-step) · [Commands By Platform](#️-commands-by-platform)

> [!NOTE]
> Every command in the tables displays state. Nothing here was executed on production devices. Pre-shared keys, private keys and full security-association dumps are secrets: never paste them into a ticket or chat.

[Playbook index](README.md) · [Network CLI library](../README.md) · [Protocol library](../protocols/README.md) · [Field cheat sheet](../cheat-sheet.md)

## 🎯 Purpose

Use this for site-to-site and remote-access tunnels, IPsec or WireGuard, that will not establish, establish and pass no traffic, pass traffic one way, or drop periodically.

<a id="decision-path"></a>
## 🔀 Decision Path

```text
Can the two endpoints reach each other on the outer addresses?
  no  -> Connectivity playbook; check UDP 500 and 4500, ESP, or the WireGuard port
  yes -> Does the key exchange complete?
           no  -> proposals, identities, authentication, time, NAT traversal
           yes -> Are data-plane associations (child SAs) installed in both directions?
                    no  -> traffic selectors or protected-network mismatch
                    yes -> Do the encrypt and decrypt counters both rise?
                             only encrypt  -> the far end is not receiving, or not replying
                             only decrypt  -> local routing or policy does not send replies into the tunnel
                             both          -> MTU, or a problem beyond the tunnel
```

<a id="step-by-step"></a>
## 🔄 Step By Step

1. **Outer reachability.** Each endpoint must reach the other's public address on the right protocol and port. A ping that works proves little, because the firewalls in between treat UDP 500, UDP 4500, ESP and ICMP separately.
2. **Phase one.** Find the negotiation state and the last error on both sides. The responder's log is the useful one: an initiator often sees only a timeout.
3. **Phase two.** Confirm that child security associations exist for the networks that should be protected, with matching selectors on both sides.
4. **Counters.** Send a little test traffic and watch encapsulation and decapsulation counters on both ends. Which counter stays flat tells you which direction is broken.
5. **Routing and policy.** Traffic has to be routed into the tunnel and permitted by policy, and it must not be translated by a NAT rule that fires before the tunnel does.
6. **MTU.** If small packets pass and large ones do not, go to [MTU](mtu.md).

<a id="commands-by-platform"></a>
## ⌨️ Commands By Platform

| Platform | Tunnel & Association State |
|---|---|
| [PAN-OS](../palo-alto-pan-os.md) | `show vpn ike-sa`, `show vpn ipsec-sa`, `show vpn flow` |
| [FortiOS](../fortios.md) | `get vpn ipsec tunnel summary`, `diagnose vpn ike gateway list`, `diagnose vpn tunnel list` |
| [SonicWall SonicOS](../sonicwall-sonicos.md) | `show vpn tunnels`, `show vpn policies` |
| [Check Point Gaia](../check-point-gaia.md) | `vpn tu tlist` (Expert mode) |
| [TP-Link Omada](../tp-link-omada.md) gateway | `show crypto ipsec sa map_name` |
| [Linux](../linux-networking.md) with WireGuard | `wg show` |
| [Linux](../linux-networking.md) with strongSwan | `swanctl --list-sas`, `ip xfrm policy` |
| [Cisco ASA](../cisco-asa.md) | `show crypto ikev2 sa`, `show crypto ipsec sa`, `show vpn-sessiondb` |
| [OpenBSD](../openbsd.md) | `ipsecctl -sa`, `ikectl show sa`, `ifconfig wg0` |
| [pfSense](../pfsense.md), [OPNsense](../opnsense.md) | Status pages in the appliance interface; `swanctl --list-sas`, `wg show`, and `ifconfig -a` for tunnel interfaces |
| [MikroTik RouterOS](../mikrotik-routeros.md), [Cisco IOS XE](../cisco-ios-xe.md), [Juniper Junos](../juniper-junos.md) | Not yet covered on the platform pages; use the vendor's IPsec reference |

`wg show` prints the latest handshake time and transfer counters per peer, and prints private and preshared keys as `(hidden)` unless `WG_HIDE_KEYS=never` is set. The `dump`, `private-key` and `preshared-keys` forms of `wg show`, and `wg showconf`, print the keys. `ip xfrm state` prints key material, `ipsecctl -k` does on OpenBSD, and `setkey -D` can on FreeBSD; do not capture that output into a ticket. The `wg` and `swanctl` commands are standard tools for those implementations and were not part of the vendor-documentation review.

<a id="reading-the-evidence"></a>
## 🧾 Reading The Evidence

| Observation | Likely Cause | Next |
|---|---|---|
| Initiator sends, nothing returns | UDP 500 filtered, wrong peer address, or the responder has no configuration matching this source | Capture on the responder's outside interface |
| `NO_PROPOSAL_CHOSEN` | Encryption, integrity, PRF or Diffie-Hellman group lists do not overlap | Compare proposals line by line |
| `AUTHENTICATION_FAILED` | Pre-shared key, certificate or identity mismatch | Compare identities first; re-enter the key on both sides rather than reading it aloud |
| Negotiation restarts on UDP 4500 and then fails | NAT detected and UDP 4500 is blocked | Permit UDP 4500 both ways |
| Phase one up, no child SA, `TS_UNACCEPTABLE` | Protected networks differ between the two ends | Make selectors mirror images |
| Tunnel up, encrypt counter rises, decrypt stays at zero | Far end not replying, or ESP blocked on the return path | Far-end counters and routing |
| Tunnel up, decrypt rises, encrypt stays at zero | Local route or policy does not send the replies into the tunnel, or NAT translates them first | Route lookup and NAT rule order; see [NAT](nat.md) |
| Tunnel drops at a fixed interval and recovers | Lifetime mismatch or rekey failure | Compare lifetimes; read the log at the rekey time |
| Tunnel drops when idle | A NAT device on the path expired its mapping | Enable keepalives or dead peer detection (change) |
| Certificates rejected on one side only | Clock wrong, or the issuing chain is not trusted there | Time source and trust store |
| WireGuard: latest handshake never updates | Port blocked, wrong endpoint, or a public key mismatch. WireGuard does not answer packets it cannot authenticate | Capture UDP on the listener; compare public keys, never private ones |
| WireGuard: handshake fine, no traffic | Allowed-IPs do not cover the traffic, or two peers claim the same range | Compare allowed-IP lists with the routes |
| Works for small packets only | Tunnel overhead exceeds the path MTU | [MTU](mtu.md) |

<a id="in-a-capture"></a>
## 🌐 In A Capture

Capture on the outside interface of each endpoint. Negotiation after the first exchange is encrypted, so the capture answers "did it arrive and on which port" rather than "what did it say". See [IPsec](../protocols/ipsec-ike.md) and [Tunnels](../protocols/tunnels.md).

| Filter | Tells You |
|---|---|
| `udp.port == 500 or udp.port == 4500` | Whether negotiation packets flow in both directions |
| `isakmp.exchangetype == 34` | IKE_SA_INIT, the unencrypted first exchange, with both sides' proposals |
| `isakmp.notify.msgtype == 14` | NO_PROPOSAL_CHOSEN |
| `esp` | Whether protected traffic flows, and in which direction |
| `ip.proto == 50` | Native ESP, when there is no NAT traversal |
| `wg.type == 1 or wg.type == 2` | WireGuard handshake initiations and responses |
| `icmp.type == 3 and icmp.code == 4` | "Fragmentation needed" messages that must reach the sender for path MTU discovery to work |

<a id="changes-that-need-approval"></a>
## 🆕 Changes That Need Approval

- Changing proposals, lifetimes, identities, keys, selectors or allowed-IPs.
- Resetting or clearing a tunnel or its security associations. Every flow through it is interrupted.
- Changing firewall or NAT rules on the path.
- Enabling IKE debugging.

<a id="see-also"></a>
## 📎 See Also

- [MTU playbook](mtu.md) · [NAT playbook](nat.md) · [Routing playbook](routing.md)
- [VPN fundamentals](../../VPN.md)
- [IPsec — IKEv2, ESP & NAT traversal](../protocols/ipsec-ike.md) · [Tunnels — GRE, VXLAN & WireGuard](../protocols/tunnels.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
