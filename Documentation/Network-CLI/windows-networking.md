# 🪟 Windows Networking — PowerShell & CMD

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Windows networking.

Scope: Windows 11 and Windows Server with inbox networking modules; check installed cmdlet availability. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `Get-ComputerInfo` | Operating system, version and hardware properties; slow, so narrow it with `-Property` |
| `Get-NetAdapter` | Adapter status |
| `Get-NetAdapterStatistics` | Interface counters |
| `Get-NetIPConfiguration -Detailed` | IP configuration |
| `Get-NetIPAddress` | IPv4 and IPv6 addresses |
| `Get-NetRoute` | Route inventory |
| `Get-NetNeighbor` | Neighbor cache |
| `Get-DnsClientServerAddress` | DNS servers |
| `Get-NetConnectionProfile` | Network category |
| `Get-NetTCPConnection -State Listen` | Listening TCP sockets |
| `Get-NetUDPEndpoint` | UDP endpoints |
| `Get-NetFirewallProfile` | Firewall profile settings |
| `Get-NetFirewallRule -PolicyStore ActiveStore` | Effective firewall rule inventory |
| `Resolve-DnsName example.com` | Active DNS query |
| `Test-NetConnection 192.0.2.2 -Port 443` | Active authorized connectivity check |
| `ipconfig /all` | CMD-compatible adapter details |
| `route print` | CMD-compatible routes |

<a id="object-oriented-inspection"></a>
## 📌 Object-Oriented Inspection

PowerShell returns objects: filter using Where-Object, select named properties and export approved data with ConvertTo-Json or Export-Csv. Do not parse formatted tables as a stable data contract. Rule port/address conditions live in associated filter objects; rule name alone does not establish actual traffic behavior. Check active profile, policy source, VPN and Hyper-V context.

Lab: take a read-only snapshot with Get-NetIPConfiguration, Get-NetRoute and Get-NetFirewallProfile. Test one known lab endpoint and compare DNS, route and firewall behavior. Do not reset Winsock, change addresses, disable firewalls or flush DNS as default troubleshooting; use approved change control and a rollback plan.

<a id="references"></a>
## 📚 References

- [NetTCPIP module](https://learn.microsoft.com/en-us/powershell/module/nettcpip/?view=windowsserver2025-ps)
- [Firewall profile command](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile)

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
