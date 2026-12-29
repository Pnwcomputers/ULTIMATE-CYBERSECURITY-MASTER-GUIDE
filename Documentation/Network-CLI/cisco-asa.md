# 🛡️ Cisco ASA — Security Appliance CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Cisco ASA firewalls.

Scope: ASA software, following the current Cisco Secure Firewall ASA Series Command Reference, which is not tied to one release; FTD managed by FMC/FDM uses a different configuration authority. Documentation-based reference, reviewed 2026-12-11 and re-checked 2026-12-12; not executed on devices. The re-check used search-engine extracts of Cisco's command reference because the vendor site could not be opened directly. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | ASA software version |
| `show inventory` | Hardware inventory |
| `show interface ip brief` | Interface IP status |
| `show interface` | Interface counters |
| `show route` | Routing table |
| `show arp` | ARP cache |
| `show access-list` | ACL contents and hit counts |
| `show running-config access-group` | Which ACL is applied to which interface and direction |
| `show nat` | NAT rules |
| `show xlate count` | Translation count |
| `show conn count` | Connection count |
| `show conn` | Active connections; `detail` adds flags and translation information. Can be very large |
| `show xlate` | Active NAT translations |
| `show asp drop` | Packets and flows dropped by the accelerated security path, counted by reason |
| `show mode` | Single or multiple context mode |
| `show failover` | Failover configuration, the state of each unit and statistics |
| `show crypto ikev2 sa` | IKEv2 security associations |
| `show crypto ipsec sa` | IPsec security associations with per-association packet counters |
| `show vpn-sessiondb` | VPN sessions; `summary` and `detail` forms exist |
| `show running-config` | Sensitive configuration |
| `show logging` | Log configuration and buffer |

<a id="policy-and-change-workflow"></a>
## 🔄 Policy & Change Workflow

Verify single/multiple-context mode, active/standby status, interface security levels, ACL direction and NAT rule ordering. Existing connections may behave differently from new connections after a policy change. Use supported inspection before changing anything. Avoid clearing connections or translations.

`packet-tracer` builds a simulated packet and reports how each processing phase treats it under the current configuration. It is an active test, not a passive read: it exercises the data path, so use it only with approval.

ASA CLI changes normally take effect in running configuration; `write memory` persists it. In multiple context mode `write memory` saves only the current context, and `write memory all`, entered in the system execution space, saves every context. Do not apply IOS XR candidate or NX-OS checkpoint assumptions. Back up configurations using vendor-supported tools, preserve recovery access and test restore on matching lab software. In a lab, record an unused interface description and practice an approved inverse change before saving. FTD's diagnostic CLI is not a substitute for FMC/FDM policy deployment.

<a id="references"></a>
## 📚 References

- [Cisco ASA support and command references](https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/series.html)
- [ASA Series Command Reference, S commands](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/S/asa-command-ref-S/asa-command-ref-S_CLT_chapter.html)
- [ASA Series Command Reference, pa to pn commands](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R/pa-pn-commands.html)
- [Debug packet and flow drops with the show asp drop command](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/show_asp_drop_command_usage/show-asp-drop-command-usage.html)

<a id="not-verified"></a>
## ⚠️ Not Verified

- `show mode` and the exact output of `show failover` were not re-read on 2026-12-12; only their index entries were seen.
- Options of `packet-tracer`, and which of them transmit a real packet.
- Differences between ASA releases; the command reference is cumulative, so a command listed there may be newer than the installed software.

<a id="see-also"></a>
## 📎 See Also

- [Cisco IOS & IOS XE CLI Instructions & Reference](./cisco-ios-xe.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
