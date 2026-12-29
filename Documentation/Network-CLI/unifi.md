# ⌨️ Ubiquiti UniFi — Gateway & Device CLI Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Shell Quick Reference](#️-shell-quick-reference)

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Network automation](python-network-automation.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Ubiquiti UniFi gateways and devices.

Reviewed 2026-12-11; documentation review, not device-tested. Scope: modern UniFi Cloud Gateways (including UCG-Max and Dream Machine families), adopted switches and access points. Legacy USG and EdgeRouter are different environments. A CloudKey is a management console, not a router.

<a id="access-and-management-model"></a>
## 🔑 Access & Management Model

UniFi Network is the configuration authority. Prefer its Debug Console, device statistics, support files and official API. SSH is a privileged troubleshooting channel, not a stable configuration API. Console SSH credentials differ from adopted-device credentials; follow the official connection guide. Enable access only when needed, restrict to the management network and verify host keys. Do not assume root or a single default password on every device.

<a id="shell-quick-reference"></a>
## ⌨️ Shell Quick Reference

These are common Linux utilities, not guaranteed UniFi commands. Availability varies by product, firmware and shell; use command -v to check. Run only on an approved device.

| Command | Purpose |
|---|---|
| `uname -a` | Kernel and architecture, not necessarily UniFi firmware version |
| `uptime` | Uptime and load |
| `df -h` | Storage usage |
| `ip link show` | Kernel link status |
| `ip -s link` | Interface counters |
| `ip addr show` | Address assignments |
| `ip route show` | IPv4 routes |
| `ip -6 route show` | IPv6 routes |
| `ip neigh show` | Neighbor cache |
| `bridge vlan show` | Bridge VLAN membership, if utility and bridge exist |
| `bridge fdb show` | Bridge forwarding table where available |
| `ss -lnt` | Listening TCP sockets, if installed |
| `logread` | Log buffer on devices that provide it |
| `journalctl -n 100 --no-pager` | Recent journal on systemd-based devices only |
| `ping -c 3 192.0.2.2` | Active probe to an approved test endpoint |

Do not assume the kernel bridge, route or firewall view exposes all hardware-offloaded traffic or controller policy. For a Cloud Gateway, inspect the actual UniFi Network version, WAN status, VLAN assignments, client associations, firewall policy and VPN status in the application. A successful ping does not validate segmentation.

<a id="configuration-and-backup"></a>
## ♻️ Configuration & Backup

Make persistent changes in UniFi Network or through a documented API operation supported by that installed version. Avoid direct iptables/nftables edits, database edits, unofficial package installs and legacy config.gateway.json recipes on modern gateways. Controller provisioning can overwrite shell edits. Use a System Config Backup for supported consoles and a Network backup as appropriate for standalone Network deployments; verify the restore procedure and maintain local access.

Lab: record an unused port's name and profile, change only its description in the application, verify provisioning, and restore the original value. For a VLAN exercise, use a spare switch and test clients; document tagged/untagged membership and allowed inter-zone flows.

<a id="automation"></a>
## 🤖 Automation

Official Network API documentation is available in Network > Integrations on supported versions. Site Manager API is separate. Use a restricted key if the installed API supports appropriate scope, TLS validation and documented endpoints; never assume unofficial controller endpoints are supported. For inventory, select documented read operations only.

<a id="official-references"></a>
## 📚 References

- [Debug Console and SSH](https://help.ui.com/hc/en-us/articles/204909374-Connecting-to-UniFi-with-Debug-Tools-SSH)
- [Official UniFi API](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API)
- [Logging](https://help.ui.com/hc/en-us/articles/204959834-Advanced-Logging-Information)
- [Backups and migration](https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi)
- [SSH keys](https://help.ui.com/hc/en-us/articles/235247068-Adding-SSH-Keys-to-UniFi-Devices)
- [EdgeOS is a separate platform](edgeos.md)

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Python Network Automation — Multivendor Operations](python-network-automation.md)
- [Ubiquiti EdgeRouter — EdgeOS CLI Reference](edgeos.md)
- [TP-Link Omada CLI](tp-link-omada.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
