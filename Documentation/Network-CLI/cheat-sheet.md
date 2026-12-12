# Network Device CLI — Cross-Vendor Field Cheat Sheet

[Library](README.md) · [OpenWrt](openwrt.md) · [MikroTik](mikrotik-routeros.md) · [Cisco](cisco-ios-xe.md)

Read-only inspection unless labeled otherwise. Cisco examples target IOS/IOS XE; switch features are Catalyst-specific. OpenWrt utilities may need packages. RouterOS paths target v7. Use real device/interface names. See individual guides for version and privilege notes.

| Task | OpenWrt | MikroTik RouterOS | Cisco IOS/XE |
|---|---|---|---|
| OS and model | `ubus call system board` | `/system/resource/print` | `show version` |
| Link state | `ip link show` | `/interface/print` | `show interfaces` |
| Counters | `ip -s link` | `/interface/print stats` | `show interfaces counters errors` |
| IP addresses | `ip addr show` | `/ip/address/print` | `show ip interface brief` |
| IPv6 addresses | `ip -6 addr show` | `/ipv6/address/print` | `show ipv6 interface brief` |
| Routes | `ip route show` | `/ip/route/print` | `show ip route` |
| IPv6 routes | `ip -6 route show` | `/ipv6/route/print` | `show ipv6 route` |
| ARP | `ip neigh show` | `/ip/arp/print` | `show ip arp` |
| IPv6 neighbors | `ip -6 neigh show` | `/ipv6/neighbor/print` | `show ipv6 neighbors` |
| VLAN membership | `bridge vlan show` | `/interface/bridge/vlan/print` | `show vlan brief` and `show interfaces trunk` |
| Learned MACs | `bridge fdb show` | `/interface/bridge/host/print` | `show mac address-table` |
| DHCP leases | `cat /tmp/dhcp.leases` | `/ip/dhcp-server/lease/print` | `show ip dhcp binding` |
| Firewall / ACL | `nft list ruleset` | `/ip/firewall/filter/print stats` | `show access-lists` |
| NAT | `nft list ruleset` | `/ip/firewall/nat/print stats` | `show ip nat translations` |
| Logs | `logread` | `/log/print` | `show logging` |
| Config inspection (sensitive) | `uci show` | `/export` | `show running-config` |
| Config change review | `uci changes` | `/system/history/print` | Compare running and startup configs securely |
| Active lab ping | `ping -c 3 192.0.2.2` | `/ping 192.0.2.2 count=3` | `ping 192.0.2.2` |

## Change-control reminders

| Task (state-changing or sensitive) | OpenWrt | RouterOS | IOS/XE |
|---|---|---|---|
| Backup | `sysupgrade -b /tmp/lab-backup.tar.gz` | `/export file=lab-config` plus protected binary backup | Secure configuration copy to supported destination |
| Apply | Commit specific UCI package and reload relevant service | Immediate | Immediate running state |
| Persist | `uci commit PACKAGE` | Normally automatic | `copy running-config startup-config` |
| Roll back | Revert uncommitted edit or restore previous committed values | Safe Mode or documented restore | Supported configure replace or inverse change |

Do not execute a save, reload, reset, restore, package install, firewall modification or VLAN change without explicit scope, backups and recovery access. Config exports and logs may expose secrets. Verify with independent authorized endpoint tests, not counters alone.

Source and verification notes: see each platform guide. No live-device tests performed.
