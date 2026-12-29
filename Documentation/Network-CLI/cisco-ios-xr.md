# ⌨️ Cisco IOS XR — Router CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Cisco IOS XR routers.

Scope: IOS XR on supported router families; not IOS or IOS XE. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | OS release |
| `show platform` | Node status |
| `show inventory` | Hardware inventory |
| `show interfaces brief` | Interface summary |
| `show ipv4 interface brief` | IPv4 interface summary |
| `show route` | Routing table |
| `show arp` | ARP cache |
| `show bgp summary` | BGP summary where configured |
| `show ospf neighbor` | OSPF peers |
| `show running-config` | Active configuration |
| `show configuration commit list` | Commit history |
| `show logging` | Logs |

<a id="transaction-model"></a>
## 🤖 Transaction Model

IOS XR uses a target/candidate configuration. Enter configure to stage edits and inspect show configuration before commit. A successful normal commit activates the configuration; do not use IOS XE's copy running-config startup-config as the normal persistence procedure. Supported confirmed commits provide timed recovery; check release-specific syntax, units and confirmation procedure. Rollback commands operate on commit history and can affect other changes.

Lab: review the current commit history and stage a description on a confirmed spare interface. Inspect the candidate, use abort to leave without committing, and verify the active configuration was unchanged. Rehearse approved commits and rollback separately on a disposable router.

<a id="references"></a>
## 📚 References

- [Cisco 8000 configuration management command reference](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-management/b-system-management/m-conf-mgmt-commands.html)

<a id="see-also"></a>
## 📎 See Also

- [Cisco IOS & IOS XE CLI Instructions & Reference](./cisco-ios-xe.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
