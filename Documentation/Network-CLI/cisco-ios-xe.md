# ⌨️ Cisco IOS & IOS XE CLI Instructions & Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

 [Library](README.md) · [Master Guide](../../README.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands, a small safe change example and rollback steps for Cisco IOS and IOS XE.

Scope: common IOS/IOS XE routing and Catalyst switching. Model, license and release matter; Catalyst examples are not universal IOS router commands. IOS XR, NX-OS, ASA/FTD, Meraki and Cisco Business switches have separate command references. Determine actual OS with show version.

<a id="modes-and-navigation"></a>
## 🔄 Modes & Navigation

| Prompt (illustrative) | Meaning | Transition |
|---|---|---|
| Device> | User EXEC | enable (if authorized) |
| Device# | Privileged EXEC | configure terminal enters global configuration |
| Device(config)# | Global configuration | interface NAME enters interface mode |
| Device(config-if)# | Interface configuration | exit up one level; end to privileged EXEC |
| Device(config-vlan)# | VLAN configuration | exit or end |

Prompts are not part of commands. Use ? for contextual help and Tab completion. Use full syntax in documentation and automation. `terminal length 0` disables pagination for the current session on supported platforms; restore the prior setting or close session. Use SSH, not Telnet; verify device identity and privilege.

<a id="read-only-reference-privileged-exec"></a>
## ⚔️ Read-Only Reference (Privileged EXEC)

| Command | Purpose |
|---|---|
| `show version`, `show inventory` | OS, model and hardware inventory |
| `show clock` | Device time |
| `show running-config`, `show startup-config` | Active vs boot config; sensitive |
| `show ip interface brief`, `show ipv6 interface brief` | L3 interface addresses/status |
| `show interfaces`, `show interfaces description` | Link, errors and descriptions |
| `show interfaces status` | Catalyst port status |
| `show interfaces counters errors` | Catalyst interface errors |
| `show vlan brief` | Catalyst VLAN inventory and access ports |
| `show interfaces trunk` | Catalyst operational trunks and allowed VLANs |
| `show interfaces switchport` | Catalyst L2 port mode and VLAN settings |
| `show mac address-table` | Catalyst learned MACs |
| `show spanning-tree summary` | Catalyst STP mode and summary |
| `show etherchannel summary` | Catalyst link aggregation |
| `show cdp neighbors detail`, `show lldp neighbors detail` | Discovery, if enabled/supported |
| `show ip route`, `show ipv6 route` | Route tables |
| `show ip arp`, `show ipv6 neighbors` | Neighbor mappings |
| `show ip ospf neighbor` | OSPFv2 adjacencies, if configured |
| `show ip bgp summary` | BGP IPv4 status on applicable releases |
| `show access-lists`, `show ip interface` | ACLs, counters and interface attachment |
| `show ip nat translations` | NAT entries where supported/configured |
| `show ip dhcp binding` | DHCP bindings when acting as DHCP server |
| `show ip ssh`, `show users` | SSH status and current sessions |
| `show logging` | Buffered logs and logging status |
| `show monitor session all` | Catalyst SPAN sessions where supported |
| `show running-config interface GigabitEthernet1/0/1` | Selected real interface configuration |
| `ping 192.0.2.2`, `traceroute 192.0.2.2` | Active diagnostics to approved lab host |

Use output filtering such as `show running-config | include ^hostname` where supported. Confirm actual interfaces and features with context help. Avoid broad debug commands or counter-clearing on production equipment. ACL existence alone does not prove correct attachment, direction or forwarding behavior.

<a id="small-configuration-change-isolated-lab"></a>
## 🧪 Small Configuration Change (Isolated Lab)

Record the actual original interface description and status. Choose an unused lab port (example Catalyst interface shown). Do not paste prompts.

```text
configure terminal
interface GigabitEthernet1/0/1
description LAB-REFERENCE
end
show running-config interface GigabitEthernet1/0/1
```

This changes running configuration immediately. Restore the recorded description (or use no description only if there originally was none), then verify. Save an approved final configuration with `copy running-config startup-config`; this saves all running changes, not just yours.

VLAN configuration is device-specific. On an isolated Catalyst lab, the commands vlan 20, name LAB, switchport mode access and switchport access vlan 20 are used in their respective global/VLAN/interface modes. Before moving any port, confirm management path, VLAN existence, trunk allowed/native VLANs, STP and VTP behavior. A trunk change may disconnect clients. See the vendor configuration guide below for complete procedures.

<a id="backup-and-rollback"></a>
## ♻️ Backup & Rollback

Check filesystem names with `show file systems`. Use a supported secure destination for an authorized running configuration copy. On supported systems, archive configuration and configure replace can restore a complete saved configuration; consult model-specific documentation and test rollback before use. For remote work, use the timed form so a lost session undoes itself: `configure replace flash:known-good.cfg list time 10` reverts after 10 minutes unless you enter `configure confirm` ([Cisco, confirmed change](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-rollback-confirmed-change.html)). It needs a configuration archive set up first. Copying a configuration into running-config generally merges it, rather than replacing it. Merely exiting configuration mode does not undo edits; a reload is disruptive and may not restore the expected state. Do not erase startup configuration, reset, reload or change management access without explicit approval and recovery access.

<a id="automation-and-platform-distinctions"></a>
## 🤖 Automation & Platform Distinctions

Use supported IOS XE NETCONF/RESTCONF and YANG models where appropriate; CLI over SSH requires prompt, privilege and paging handling. NX-OS has its own feature enablement, interface names and checkpoint/rollback model; IOS XR uses commit-oriented configuration; ASA has security-appliance-specific ACL/NAT semantics. Do not reuse configuration scripts across these platforms without adapting and testing.

<a id="official-references"></a>
## 📚 References

- [Catalyst interface and hardware commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/command_reference/b_179_9300_cr/interface_and_hardware_commands.html)
- [Catalyst Layer 2/3 commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/command_reference/b_1714_9300_cr/layer_2_3_commands.html)
- [Catalyst 9000 VLAN configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide/configure-vlan.html)
- [IOS XE configuration replace](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/config-replace/configuration-replace.html)
- [Cisco product documentation](https://www.cisco.com/c/en/us/support/index.html)

Documentation checked 2026-12-11; examples not executed against Cisco hardware.

<a id="see-also"></a>
## 📎 See Also

- [Cisco Nexus — NX-OS CLI](./cisco-nx-os.md)
- [Cisco IOS XR — Router CLI](./cisco-ios-xr.md)
- [Cisco ASA — Security Appliance CLI](./cisco-asa.md)
- [Network Configuration Management and Drift Detection](./configuration-management.md)
- [Network Device CLI — Cross-Vendor Field Cheat Sheet](./cheat-sheet.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
