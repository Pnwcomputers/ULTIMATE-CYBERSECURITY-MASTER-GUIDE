# ⌨️ Cisco Nexus — NX-OS CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Cisco Nexus switches running NX-OS.

Scope: Nexus 9000 NX-OS standalone mode; ACI-managed switches and other Nexus families differ. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | NX-OS version |
| `show inventory` | Hardware inventory |
| `show interface brief` | Interface summary |
| `show interface status` | Switchport status |
| `show vlan brief` | VLAN inventory |
| `show interface trunk` | Trunk status |
| `show mac address-table` | MAC table |
| `show port-channel summary` | Port channels |
| `show vpc brief` | vPC status where configured |
| `show feature` | Feature enablement |
| `show ip route` | IPv4 routes |
| `show ip arp` | ARP cache |
| `show running-config` | Sensitive configuration |
| `show checkpoint summary` | Checkpoint inventory |
| `show logging logfile` | Logs |

<a id="configuration-model"></a>
## ⚙️ Configuration Model

Configuration changes generally apply immediately; copy running-config startup-config saves them. Features may require explicit enablement; do not enable features during inventory. Check VDC, VRF and vPC peer context. ACI-managed fabric uses its own controller model.

NX-OS supports checkpoint-based configuration rollback on applicable models. The documented show diff rollback-patch command previews differences; verify exact syntax for the release. Rollback changes live configuration and may affect unrelated settings. Lab: record a spare port description, take a supported checkpoint, change the description, verify, and restore the original description. Practice full checkpoint recovery only in isolation.

<a id="references"></a>
## 📚 References

- [Nexus 9000 rollback guide 10.3(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-103x/m-configuring-rollback-10x.html)
- [Cisco product documentation](https://www.cisco.com/c/en/us/support/index.html)

<a id="see-also"></a>
## 📎 See Also

- [Cisco IOS & IOS XE CLI Instructions & Reference](./cisco-ios-xe.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
