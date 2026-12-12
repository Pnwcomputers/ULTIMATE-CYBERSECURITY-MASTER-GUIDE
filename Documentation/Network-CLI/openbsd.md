# OpenBSD Networking CLI

_Last reviewed: 2026-12-11_

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

> [!NOTE]
> Documentation review against OpenBSD 8.0. The manual-page site became unreachable during the review, so most text was read from the manual sources in the official OpenBSD source mirror (the development branch) and from the FAQ. Small differences from the 8.0 release pages are possible. Nothing was executed.

Scope: OpenBSD as a router, firewall or routing daemon host: `ifconfig`, `route`, PF, and OpenBGPD and OpenOSPFD. PF rule design is covered in the [OpenBSD PF firewall guide](../../IncidentResponse/Firewalls/openbsd_pf.md). FreeBSD-based appliances have their own pages: [pfSense](pfsense.md) and [OPNsense](opnsense.md), whose PF has diverged from OpenBSD's.

## Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `ifconfig` | All interfaces: flags, addresses, media, groups |
| `ifconfig em0` | One interface |
| `ifconfig em0 media` | Supported media types |
| `ifconfig bridge0 addr` | MAC addresses learned by a bridge |
| `netstat -rn` | Routing tables, numeric |
| `route -n show -inet` | IPv4 routing table |
| `route -n show -inet6` | IPv6 routing table |
| `route -n get 192.0.2.10` | Which route a destination would use |
| `netstat -i` | Interface packet and error counters |
| `netstat -s` | Per-protocol statistics |
| `arp -an` | ARP table without name lookups |
| `ndp -an` | IPv6 neighbor table without name lookups |
| `pfctl -sr` | Loaded PF ruleset |
| `pfctl -ss` | PF state table (sensitive) |
| `pfctl -si` | PF status and counters |
| `pfctl -s Tables` | PF tables |
| `pfctl -t TABLE -T show` | Contents of one table |
| `pfctl -s memory` | PF memory limits |
| `pfctl -nf /etc/pf.conf` | Parses the rules file and reports errors without loading it |
| `tcpdump -n -e -ttt -i pflog0` | Live view of packets logged by PF rules |
| `tcpdump -n -e -ttt -r /var/log/pflog` | Saved PF log |
| `rcctl ls started` | Running services |
| `rcctl check bgpd` | Whether one daemon is running |
| `dhcpleasectl -l em0` | The DHCP lease configured on an interface |
| `bgpctl show summary` | BGP sessions |
| `bgpctl show neighbor 192.0.2.1` | One BGP peer in detail |
| `bgpctl show rib` | BGP routing information base |
| `ospfctl show neighbor` | OSPF neighbors |
| `ospfctl show interfaces` | OSPF interfaces |
| `sysctl net.inet.ip.forwarding` | Whether IPv4 forwarding is on |
| `sh /etc/netstart -n` | Shows what the network startup script would do, without doing it |

Persistent configuration files: `/etc/hostname.IF` for each interface, `/etc/mygate` for default gateways, `/etc/pf.conf`, `/etc/sysctl.conf`, `/etc/bgpd.conf` and `/etc/ospfd.conf`.

## Configuration Model & Change Control

Runtime and persistent configuration are separate.

| Layer | Runtime | Persistent |
|---|---|---|
| Interfaces | `ifconfig` | `/etc/hostname.IF`, read at boot |
| Routes | `route` | `/etc/mygate` and `hostname.IF` lines |
| Kernel settings | `sysctl` | `/etc/sysctl.conf`, read at boot |
| Packet filter | `pfctl -f FILE` loads a ruleset | `/etc/pf.conf` |

A runtime change is lost at reboot unless the file is also edited, and a file edit does nothing until it is loaded or the system reboots. The FAQ recommends a reboot after significant network changes.

`pfctl -f` replaces the whole ruleset in one step. Always parse first:

```bash
pfctl -nf /etc/pf.conf
```

## Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. `pfctl -d` and `pfctl -F all` remove the firewall's protection.

| Command | Effect |
|---|---|
| `pfctl -f /etc/pf.conf` | Replaces the loaded ruleset |
| `pfctl -d` | Disables packet filtering |
| `pfctl -F all` | Flushes rules, states and tables |
| `ifconfig em0 down` | Takes the interface down and disables routes through it |
| `route flush` | Deletes all gateway routes |
| `sh /etc/netstart` | Reapplies interface configuration from the `hostname.IF` files |
| `dhcpleasectl em0` | Without `-l`, requests a new lease |
| `bgpctl neighbor PEER clear` | Resets a BGP session |
| `bgpctl reload` | Reloads the BGP daemon configuration |
| `ospfctl fib decouple` | Removes learned routes from the kernel table |

## Backup & Rollback

- There is no commit or rollback command. Copy a file before editing it, and keep a console session open while loading PF rules remotely.
- The daily `security` script keeps `.current` and `.backup` copies under `/var/backups` of files listed in `/etc/changelist`, including `pf.conf`, `sysctl.conf`, `bgpd.conf` and `ospfd.conf`. For `/etc/hostname.*` it stores only checksums, not content.
- A common safeguard when loading rules over SSH is a scheduled reload of the previous file that is cancelled once access is confirmed. Test that pattern in a lab first.

## Automation

There is no configuration API. `bgpctl -j` produces JSON and `bgpctl show metrics` produces OpenMetrics output. Everything else is text over SSH; keep parsers tolerant and treat a parse failure as unknown state.

## Pitfalls

- In PF the **last** matching rule decides, unless a rule uses `quick`. This is the opposite of first-match firewalls and ACLs.
- A packet that matches no rule is passed by default. Start rulesets with an explicit default block.
- A `sysctl` set at runtime is not permanent.
- `rcctl disable pf` takes effect only at the next reboot.
- After `bgpctl reload`, changes to IPsec and TCP MD5 settings apply only when the session resets.
- OpenBSD 8.0 stopped `pfctl -s all` from printing the operating-system fingerprint list, which changes the size and shape of saved output.

## Not Verified

- Commands to display `veb(4)` learned addresses or `trunk(4)` LACP state.
- `route -n show -inet6` and the `sysctl` query form are composed from the manual synopsis, not copied from an example.

## References

- [ifconfig(8)](https://man.openbsd.org/ifconfig.8)
- [route(8)](https://man.openbsd.org/route.8)
- [pfctl(8)](https://man.openbsd.org/pfctl.8)
- [hostname.if(5)](https://man.openbsd.org/hostname.if.5)
- [bgpctl(8)](https://man.openbsd.org/bgpctl.8)
- [OpenBSD FAQ: networking](https://www.openbsd.org/faq/faq6.html)
- [PF user's guide: configuration](https://www.openbsd.org/faq/pf/config.html)
- [PF user's guide: logging](https://www.openbsd.org/faq/pf/logging.html)
- [OpenBSD 8.0 release](https://www.openbsd.org/80.html)

## See Also

- [OpenBSD PF firewall guide](../../IncidentResponse/Firewalls/openbsd_pf.md)
- [pfSense](pfsense.md) · [OPNsense](opnsense.md)
- [NAT playbook](troubleshooting/nat.md) · [Routing playbook](troubleshooting/routing.md) · [Connectivity playbook](troubleshooting/connectivity.md)

---
[⬅️ Back to Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
