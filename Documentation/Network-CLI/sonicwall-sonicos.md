# ⌨️ SonicWall SonicOS CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the SonicOS/X 7 E-CLI Reference Guide (2021) and the SonicOS Command Line Interface Reference Guide (December 2024), against SonicOS 7.3 and 8.2 release notes. Commands were read in those PDFs and were not executed on firewalls. The older guide is the source for most syntax below; confirm with `?` on current firmware. A second pass on 2026-12-12 could not open the PDFs and used search-engine extracts of the vendor's administration guides and knowledge base.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for SonicWall firewalls.

Scope: SonicWall Gen 7 and Gen 8 firewalls (TZ, NSa, NSsp, NSv) running SonicOS. The web interface and Network Security Manager are the usual management paths; the CLI is most useful for inspection, export and recovery.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show status` | System status; `show status system` and `show status interfaces` narrow it |
| `show version` | Firmware version |
| `show interfaces` | All interfaces |
| `show interfaces statistics` | Interface counters |
| `show interface X1` | One interface |
| `show interface ipv6 X1` | IPv6 settings of one interface |
| `show arp entries` | ARP entries |
| `show ndp entries` | IPv6 neighbor entries |
| `show route-policies` | Route policies, IPv4 and IPv6 |
| `show route-policies ipv6` | IPv6 route policies only |
| `show routing ospf neighbor` | OSPF neighbors |
| `show routing bgp summary` | BGP peers |
| `show zones` | Security zones |
| `show access-rules` | Access rules; `from ZONE to ZONE` narrows the list |
| `show security-policies` | Security policies on policy-mode firmware |
| `show nat-policies` | NAT policies; add `statistics` |
| `show firewall connection-status` | Connection counts |
| `show user status active` | Authenticated users |
| `show vpn tunnels` | VPN tunnel state |
| `show vpn policies` | VPN policy definitions |
| `show high-availability status` | High-availability role and state |
| `show failover-lb status` | WAN failover and load-balancing state |
| `show log view` | Event log |
| `show current-config` | Running configuration (sensitive) |
| `show pending-config` | Changes staged and not yet committed |
| `show tech-support-report` | Diagnostic bundle (sensitive) |

The 2024 guide adds `match WORD` and `except WORD` output filters to most `show` commands.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

`configure` enters configuration mode. Changes are staged and take effect only after an explicit `commit`.

| Command | Effect |
|---|---|
| `show pending-config` | Lists staged changes |
| `commit` | Applies staged changes. Inside a submode it applies only that submode's changes; run it from the top configuration level to apply everything |
| `cancel` | Discards the current changes and returns to the previous mode |

The REST API follows the same staged model: changes sit in a pending configuration until committed, and are discarded when the API session ends.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. `restore-defaults` erases all settings.

| Command | Effect |
|---|---|
| `commit` | Applies staged configuration |
| `restart` | Restarts SonicOS |
| `restore-defaults` | Returns the firewall to factory defaults |
| `safemode` | Restarts into SafeMode, where the CLI is not available |
| `boot ...` | Boots a chosen firmware image or backup, optionally with factory settings |
| `shutdown X2` in configuration mode | Shuts down an interface |
| `clear log` | Deletes all log entries |
| `clear arp cache entries` | Clears learned ARP entries |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `export current-config cli scp URL` or `export current-config exp scp URL` sends the configuration to a server. The `exp` form is the firewall's native settings file. Use SCP, not FTP, and store the file as sensitive.
- `local-backup create retain comment TEXT` stores a backup on the appliance; rolling back means booting with that backup.
- Take the export before `commit`, and keep the web interface or console reachable for the first commit of a change.

<a id="automation"></a>
## 🤖 Automation

The SonicOS API is REST over HTTPS. It is enabled in configuration mode with `administration`, `sonicos-api`, `enable` and then `commit`; one vendor article says it is already enabled by default on SonicOS 7. Authentication uses `/api/sonicos/auth`; staged changes are committed with a POST to `/api/sonicos/config/pending` and cancelled with a DELETE. For a read-only review, use GET requests only and an account with read-only privileges.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- A `commit` inside a submode is partial. Staged changes elsewhere remain pending and can be committed later by someone else.
- Another administrator can preempt a configuration session; the preempted administrator is moved to non-configuration mode or logged out.
- The 2021 CLI guide states there is no CLI lockout after failed logins. The SonicOS 7.0, 7.3 and 8 administration guides document a "Max login attempts through CLI" setting (default 5, range 3 to 15), so treat the older statement as superseded and check that setting. Restrict management access by source address and interface either way.
- Commands and conventions differ between appliance families and firmware generations.

<a id="not-verified"></a>
## ⚠️ Not Verified

- Any policy-match or packet-test command, and any MAC or bridge table command.
- Which SonicOS release the 2024 guide targets, and the 8.x `boot` syntax.
- These commands were read in the 2021 PDF and could not be found again in the 2026-12-12 search extracts: `local-backup create retain comment TEXT`, `show firewall connection-status`, `show security-policies`, `show status system`, `show status interfaces` and `show user status active`. That is weaker evidence, not proof they are wrong.
- The interface shutdown form. One extract suggests a `shutdown-port` keyword on some releases instead of `shutdown X2`.

<a id="references"></a>
## 📚 References

- [SonicOS/X 7 E-CLI Reference Guide](https://www.sonicwall.com/techdocs/pdf/sonicosx-7-command-line-interface-reference-guide.pdf)
- [SonicOS Command Line Interface Reference Guide (2024)](https://assets-cms.sonicwall.com/technical-documentation/pdf/232-006169-00_RevA_SonicOS_CommandLineInterface_ReferenceGuide/232-006169-00_RevA_SonicOS_CommandLineInterface_ReferenceGuide.pdf)
- [SonicOS API guide](https://assets-cms.sonicwall.com/technical-documentation/pdf/sonicos-7-0-0-0-api/sonicos-7-0-0-0-api.pdf)
- [Enabling the API through the CLI](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/About_SonicOS_API/enabling-through-the-cli.htm)
- [SonicOS 8.2.3 release notes](https://www.sonicwall.com/support/technical-documentation/docs/sonicos8-release_notes/Content/SonicOS-8-2-3-8015.htm)
- [SonicOS 7.3.4 release notes](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7.3-release_notes/Content/sonicos-7-3-4-7015.htm)

<a id="see-also"></a>
## 📎 See Also

- [NAT playbook](troubleshooting/nat.md) · [VPN playbook](troubleshooting/vpn.md) · [Connectivity playbook](troubleshooting/connectivity.md)
- [IPsec — IKEv2, ESP & NAT traversal](protocols/ipsec-ike.md)
- [Netkit firewall review](toolkit/README.md) for offline rule review of exported, normalized policy

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
