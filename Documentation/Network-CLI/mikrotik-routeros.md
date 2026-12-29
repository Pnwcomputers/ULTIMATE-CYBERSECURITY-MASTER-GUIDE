# ⌨️ MikroTik RouterOS v7 CLI Instructions & Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

 [Library](README.md) · [Master Guide](../../README.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give read-only commands and safe change, backup and scripting basics for MikroTik RouterOS v7.

Scope: RouterOS v7, including CHR and RouterBOARD hardware. SwOS is not RouterOS. Wireless packages, switch-chip offload, features and menus vary. Older v6 routing syntax is not assumed.

<a id="console-basics"></a>
## ⌨️ Console Basics

Use authorized SSH or a local serial/WinBox terminal. Verify the host key, use a restricted account and restrict management reachability. Start paths with / to address root menus; Tab completes, F1 opens help on v7, and .. moves up. Common verbs: print (list), get (retrieve property), find (match entries), set (modify), add, remove, enable, disable, export. Prefer full commands; row numbers are session-dependent, not stable identifiers.

<a id="read-only-reference"></a>
## 📚 Read-Only Reference

| Command | Purpose |
|---|---|
| `/system/resource/print` | OS version, uptime and hardware resources |
| `/system/package/print` | Installed packages |
| `/system/routerboard/print` | Board and firmware on supported hardware |
| `/interface/print detail` | Interface configuration and flags |
| `/interface/print stats` | Interface counters |
| `/ip/address/print` | IPv4 assignments |
| `/ipv6/address/print` | IPv6 assignments |
| `/ip/route/print detail` | IPv4 routes |
| `/routing/route/print detail` | RouterOS v7 routing view |
| `/ipv6/route/print` | IPv6 routes |
| `/ip/arp/print`, `/ipv6/neighbor/print` | Neighbor tables |
| `/interface/bridge/print` | Bridge settings |
| `/interface/bridge/port/print` | Member ports and PVID |
| `/interface/bridge/vlan/print` | Bridge VLAN membership |
| `/interface/bridge/host/print` | Learned MAC addresses |
| `/interface/vlan/print` | Routed VLAN interfaces |
| `/ip/neighbor/print` | Discovery neighbors |
| `/ip/dhcp-server/lease/print` | DHCP server leases |
| `/ip/dhcp-client/print` | DHCP client status |
| `/ip/dns/print` | Resolver settings |
| `/ip/firewall/filter/print stats` | IPv4 filter counters |
| `/ip/firewall/nat/print stats` | IPv4 NAT counters |
| `/ipv6/firewall/filter/print stats` | IPv6 filter counters |
| `/ip/service/print` | IP management services |
| `/user/print` | Local account inventory, sensitive |
| `/log/print` | Logs |
| `/export` | Text configuration, sensitive even when secrets omitted |
| `/ping 192.0.2.2 count=3` | Active diagnostic to an authorized host |

For targeted review: `/ip/firewall/filter/print detail where chain=input` (traffic destined for the router); inspect forward separately for transit traffic. FastTrack and switch-chip offload can limit visibility. Verify bridge CPU membership, PVID, tagged/untagged membership and actual forwarding before changing VLAN settings.

<a id="changes-safe-mode-and-backups"></a>
## ⚠️ Changes, Safe Mode & Backups

Configuration normally applies and persists immediately. Enter Safe Mode with Ctrl+X (or F4 in supported terminals) and confirm the SAFE prompt. Eligible changes are undone when the session ends abnormally; history capacity is limited and concurrent changes can also be affected. Exit Safe Mode deliberately to keep validated changes. Do not depend on Safe Mode instead of a tested backup and out-of-band access.

Lab-only identity example: record `/system/identity/print`; enter Safe Mode; run `/system/identity/set name=lab-router`; verify with `/system/identity/print`; restore the actual recorded name before exiting Safe Mode if practicing rollback.

`/export file=lab-config` writes a text .rsc export; by default it omits sensitive values and many defaults, so it is not a full backup. `/system/backup/save name=lab-backup` creates a binary backup; configure encryption according to the installed version, protect it as a secret, and copy off-device. Binary backups are intended for compatible hardware/version, generally the same device. Do not import unreviewed scripts or restore production backups in a shared lab.

<a id="scripting-basics"></a>
## 💻 Scripting Basics

```text
:put [/system/resource/get version]
:foreach item in=[/interface/find] do={ :put [/interface/get $item name] }
```

These print version and interface names without modifying settings. RouterOS scripting is not Bash. Use stable names/IDs, check that a selector matches the expected count before a write, and test scripts offline. Supported v7 versions offer import dry-run in verbose mode; verify availability in on-device help. For integration use supported RouterOS API or REST over authenticated, restricted connections.

<a id="official-references"></a>
## 📚 References

- [RouterOS console](https://manual.mikrotik.com/docs/management-tools/console/)
- [Configuration management and Safe Mode](https://manual.mikrotik.com/docs/getting-started/configuration-management/)
- [CLI menu reference](https://manual.mikrotik.com/docs/cli-reference/)
- [Scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)
- [Bridging and switching](https://manual.mikrotik.com/docs/bridging-and-switching/)
- [Firewall](https://manual.mikrotik.com/docs/firewall-and-quality-of-service/firewall/)
- [Securing your router](https://manual.mikrotik.com/docs/getting-started/securing-your-router/)

Documentation checked 2026-12-11; examples not executed against RouterOS.

<a id="see-also"></a>
## 📎 See Also

- [RouterSploit: Embedded Device Security & Controlled Router Assessments](../../Tradecraft/routersploit-guide.md)
- [OpenWrt CLI Instructions & Reference](./openwrt.md)
- [VyOS — Routing and Firewall CLI](./vyos.md)
- [Network Device CLI — Cross-Vendor Field Cheat Sheet](./cheat-sheet.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
