# 🛡️ VyOS — Routing & Firewall CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for VyOS.

Scope: VyOS 1.4 and rolling documentation; verify installed release and firewall syntax. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Version and build |
| `show interfaces` | Interface status |
| `show ip route` | IPv4 routes |
| `show ipv6 route` | IPv6 routes |
| `show arp` | ARP table |
| `show configuration commands` | Active configuration, sensitive |
| `show ip bgp summary` | BGP summary if configured |
| `show ip ospf neighbor` | OSPF neighbors |
| `show log` | Logs |
| `ping 192.0.2.2` | Active probe; stop promptly |

<a id="candidate-configuration-and-recovery"></a>
## ♻️ Candidate Configuration & Recovery

Operational mode uses a dollar prompt; configure enters candidate mode. set and delete stage changes. compare reviews differences; commit activates and save persists to boot configuration. Use run for operational commands in configuration mode.

In a lab, choose a spare interface, record its description, enter configure, stage set interfaces ethernet eth1 description LAB-REFERENCE (substitute actual interface), inspect compare and discard the candidate before exit. For approved applied changes, commit-confirm followed by confirm can provide a rollback timer. Check installed release and commit-confirm action: older releases may reboot when the timer expires. Save only the validated configuration. Keep secure off-device backups, out-of-band access and a rehearsed restore process.

Do not reuse EdgeOS or older VyOS firewall examples without checking the release-specific configuration tree.

<a id="references"></a>
## 📚 References

- [Rolling CLI reference](https://docs.vyos.io/en/rolling/cli.html)
- [Quick start](https://docs.vyos.io/en/rolling/quick-start.html)

<a id="see-also"></a>
## 📎 See Also

- [MikroTik RouterOS v7 CLI Instructions & Reference](./mikrotik-routeros.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
