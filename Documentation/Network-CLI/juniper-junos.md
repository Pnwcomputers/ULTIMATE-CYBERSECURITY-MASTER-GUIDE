# ⌨️ Juniper Junos OS — CLI Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Juniper devices running Junos OS.

Reviewed 2026-12-11; vendor documentation reviewed, no live tests. Scope: Junos OS routers, EX/QFX switches and SRX firewalls; Junos OS Evolved and non-ELS switching can differ. Use model-specific command references.

<a id="cli-modes"></a>
## ⌨️ CLI Modes

Operational mode ends in >. Enter configure (or configure private/exclusive according to your change-control policy) for candidate configuration mode, which ends in #. In configuration mode, run executes operational commands. Use question mark and Tab for help, and exit to move up or leave. Do not confuse operational show configuration with candidate show.

| Command | Purpose |
|---|---|
| `show version` | Release and model |
| `show chassis hardware` | Hardware inventory, sensitive serials |
| `show system uptime` | Uptime |
| `show system alarms` | System alarms |
| `show interfaces terse` | Interface admin/link/protocol status |
| `show interfaces extensive` | Detailed counters; potentially large |
| `show route` | Active routing information |
| `show route table inet6.0` | IPv6 unicast routes where table exists |
| `show arp no-resolve` | IPv4 neighbor cache |
| `show ipv6 neighbors` | IPv6 neighbors |
| `show vlans` | VLANs on supported switching platforms |
| `show ethernet-switching table` | Learned MACs on supported switches |
| `show lldp neighbors` | Discovery information if enabled |
| `show ospf neighbor` | OSPFv2 adjacencies |
| `show bgp summary` | BGP peers |
| `show firewall` | Stateless firewall filters and counters |
| `show security policies` | SRX zone policies |
| `show security flow session summary` | SRX session counts |
| `show security nat source rule all` | SRX source NAT rules |
| `show log messages \| last 50` | Recent log entries if configured |
| `show configuration \| display set` | Active configuration commands; sensitive |
| `show system commit` | Commit history and pending confirmed rollback |
| `ping 192.0.2.2 count 3` | Active lab probe |

Junos firewall filters and SRX stateful policies differ. Inspect policy direction, zones, attachment and forwarding behavior. Interface family, switching style and VLAN syntax depend on hardware. Operational output modifiers include match, except, display set and display xml where supported.

<a id="candidate-and-rollback-lab"></a>
## 🧪 Candidate & Rollback Lab

Use a spare interface on an isolated lab device; ge-0/0/1 is illustrative. Record the original description and ensure nobody else has pending edits.

```text
configure exclusive
set interfaces ge-0/0/1 description LAB-REFERENCE
show | compare
commit check
rollback 0
show | compare
exit
```

This validates and discards an uncommitted candidate. Do not use rollback 0 when another person's candidate edits are present. For an approved change, re-stage and review, then use a confirmed commit with an appropriate timeout and comment, for example commit confirmed 5 comment "lab description". Verify via independent management access and operational checks; explicitly confirm with commit comment "validated lab description" before expiry. A commit check can also confirm a pending confirmed commit, so do not run it casually after activation. Recent releases require commit comments. A confirmed commit has a rollback timer; it is not a substitute for backup and physical access.

Rollback 1 loads a prior committed configuration into the candidate; it does not activate it until commit. Verify the intended revision with commit history and compare, and avoid reverting unrelated changes. Use protected configuration exports and supported restore workflows.

<a id="automation"></a>
## 🤖 Automation

Use supported NETCONF/XML RPCs or Junos PyEZ for structured data, with verified SSH keys and scoped accounts. CLI display xml can aid controlled parsing; feature and schema support depend on release. See [Python automation](python-network-automation.md).

<a id="official-references"></a>
## 📚 References

- [Interface terse command](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-interfaces-terse.html)
- [Routing table command](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-route-table.html)
- [Commit workflow](https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/junos-configuration-commit.html)
- [Rollback](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/rollback.html)
- [NETCONF confirmed commit](https://www.juniper.net/documentation/us/en/software/junos/netconf/topics/ref/tag/netconf-commit.html)

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
