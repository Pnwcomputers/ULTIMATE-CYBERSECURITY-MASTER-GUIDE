# ⌨️ HPE Aruba Networking AOS-CX — Switch CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for HPE Aruba AOS-CX switches.

Scope: AOS-CX 10.x, not AOS-Switch/ProCurve or wireless AOS-8. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Software release |
| `show system` | System information |
| `show interface brief` | Link status |
| `show interface 1/1/1` | Example physical interface |
| `show vlan` | VLAN inventory |
| `show mac-address-table` | MAC forwarding table |
| `show lldp neighbor-info` | Discovery neighbors |
| `show spanning-tree` | STP state |
| `show lacp interfaces` | Link aggregation |
| `show ip interface brief` | L3 interface summary, model dependent |
| `show ip route` | Routing table |
| `show arp` | ARP cache |
| `show access-list` | ACL information |
| `show running-config` | Sensitive current configuration |
| `show checkpoint` | Checkpoint list |
| `show logging` | Event logs |

<a id="modes-and-persistence"></a>
## ⚔️ Modes & Persistence

Use privileged manager mode to inspect and configure terminal for configuration. Changes generally apply to running configuration; copy running-config startup-config persists all running changes. Check Central ownership before editing locally. Port numbering and supported routing features vary.

AOS-CX checkpoints support restoration of known configurations. In an isolated lab create a named checkpoint using the model-specific reference, verify it exists with show checkpoint, change an unused port description, verify, and restore the original description. For remote work, run `checkpoint auto 10` first: the switch goes back to the saved state after 10 minutes unless you enter `checkpoint auto confirm` ([checkpoint auto](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.18.xxxx/HTML/CLI_6300-6400/checkpoint-commands/checkpoint-auto.html), 1 to 60 minutes). checkpoint rollback NAME is a state-changing recovery operation; it can undo other changes and disrupt management. Review configuration differences and test recovery before use.

<a id="references"></a>
## 📚 References

- [6300/6400 checkpoint command reference](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.18.xxxx/HTML/CLI_6300-6400/checkpoint-commands/checkpoint-commands.html)
- [6300/6400 rollback](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.18.xxxx/HTML/CLI_6300-6400/checkpoint-commands/checkpoint-rollback.html)

<a id="see-also"></a>
## 📎 See Also

- [HPE Aruba Networking AOS-8 — Wireless Controller CLI](./aruba-aos8.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
