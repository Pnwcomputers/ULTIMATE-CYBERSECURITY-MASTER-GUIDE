# ⌨️ Network Device CLI — Cross-Vendor Field Cheat Sheet

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Enterprise & Host CLI Quick Reference](#️-enterprise--host-cli-quick-reference)

[Library](README.md) · [OpenWrt](openwrt.md) · [MikroTik](mikrotik-routeros.md) · [Cisco](cisco-ios-xe.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md) · [Printable sheets](printables/README.md)

## 🎯 Purpose

Put the everyday inspection commands of the main network platforms side by side.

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

<a id="additional-platforms--operational-inspection"></a>
## 🏗️ Additional Platforms — Operational Inspection

| Task | UniFi Linux shell (if available) | EdgeOS operational mode | Junos operational mode |
|---|---|---|---|
| Version | Controller device details | `show version` | `show version` |
| Link state | `ip link show` | `show interfaces` | `show interfaces terse` |
| Routes | `ip route show` | `show ip route` | `show route` |
| Neighbors | `ip neigh show` | `show arp` | `show arp no-resolve` |
| VLANs | Controller and `bridge vlan show` | Configuration and interface status | `show vlans` (switches) |
| Firewall | Controller policy | `show firewall` | `show firewall`; SRX `show security policies` |
| Configuration | Controller backup | `show configuration commands` | `show configuration` |
| Logs | Controller or supported device log utility | `show log` | `show log messages` |

| Task | pfSense / OPNsense FreeBSD shell |
|---|---|
| Interfaces | `ifconfig -a` |
| IPv4 routes | `netstat -rn -f inet` |
| IPv6 routes | `netstat -rn -f inet6` |
| ARP / NDP | `arp -an`, `ndp -an` |
| PF status | `pfctl -si` |
| Filter rules / NAT | `pfctl -sr`, `pfctl -sn` |
| States | `pfctl -ss` (sensitive) |
| Listening sockets | `sockstat -46l` |

See [UniFi](unifi.md), [EdgeOS](edgeos.md), [pfSense](pfsense.md), [OPNsense](opnsense.md), [Junos](juniper-junos.md) and [Python automation](python-network-automation.md) for platform boundaries and sources.

<a id="enterprise-and-host-cli-quick-reference"></a>
## ⌨️ Enterprise & Host CLI Quick Reference

| Platform | Version / status | Interfaces | Routes / policy |
|---|---|---|---|
| [FortiOS](fortios.md) | `get system status` | `get system interface` | `get router info routing-table all`; `show firewall policy` |
| [AOS-CX](aruba-aos-cx.md) | `show version` | `show interface brief` | `show ip route`; `show access-list` |
| [AOS-8](aruba-aos8.md) | `show version` | `show ap active` | `show ap database` (AP inventory, not routing) |
| [VyOS](vyos.md) | `show version` | `show interfaces` | `show ip route` |
| [NX-OS](cisco-nx-os.md) | `show version` | `show interface brief` | `show ip route` |
| [IOS XR](cisco-ios-xr.md) | `show version` | `show interfaces brief` | `show route` |
| [ASA](cisco-asa.md) | `show version` | `show interface ip brief` | `show route`; `show access-list` |
| [Linux](linux-networking.md) | `uname -a` | `ip -br addr` | `ip route show table all`; `nft list ruleset` |
| [Windows](windows-networking.md) | `Get-ComputerInfo` | `Get-NetIPConfiguration -Detailed` | `Get-NetRoute`; `Get-NetFirewallProfile` |
| [Arista EOS](arista-eos.md) | `show version` | `show interfaces status` | `show ip route`; `show ip access-lists` |
| [Dell OS10](dell-os10.md) | `show version` | `show interface status` | `show ip route` |
| [Cisco Business 350 / Catalyst 1300](cisco-business.md) | `show version` | `show interfaces status` | `show ip route`; `show access-lists` |
| [SONiC](sonic.md) | `show version` | `show interfaces status` | `show ip route`; `show acl table` |
| [TP-Link Omada](tp-link-omada.md) (switch) | `show system-info` | `show interface status` | `show ip route`; `show access-list bind` |
| [PAN-OS](palo-alto-pan-os.md) | `show system info` | `show interface all` | `show routing route`; `show running security-policy` |
| [Check Point Gaia](check-point-gaia.md) | `show version all` | `show interfaces all` | `show route`; `cpstat -f policy fw` (expert mode) |
| [SonicOS](sonicwall-sonicos.md) | `show version` | `show interfaces` | `show route-policies`; `show access-rules` |
| [Open vSwitch](open-vswitch.md) | `ovs-vsctl --version` | `ovs-vsctl show` | `ovs-ofctl dump-flows br0` (OpenFlow entries, not IP routes) |
| [Proxmox VE](proxmox-ve.md) | `pveversion -v` | `pvesh get /nodes/NODE/network` | `pve-firewall status` (firewall state; routes come from the [Linux](linux-networking.md) host) |
| [FRRouting](frrouting.md) | `show version` | `show interface brief` | `show ip route` |
| [OpenBSD](openbsd.md) | — | `ifconfig` | `route -n show -inet`; `pfctl -sr` |

<a id="change-control-reminders"></a>
## 🛡️ Change-Control Reminders

| Task (state-changing or sensitive) | OpenWrt | RouterOS | IOS/XE |
|---|---|---|---|
| Backup | `sysupgrade -b /tmp/lab-backup.tar.gz` | `/export file=lab-config` plus protected binary backup | Secure configuration copy to supported destination |
| Apply | Commit specific UCI package and reload relevant service | Immediate | Immediate running state |
| Persist | `uci commit PACKAGE` | Normally automatic | `copy running-config startup-config` |
| Roll back | Revert uncommitted edit or restore previous committed values | Safe Mode or documented restore | Supported configure replace or inverse change |

| Platform | Apply and persist | Recovery |
|---|---|---|
| UniFi | Supported controller UI/API | System/Network backup and approved inverse change |
| EdgeOS | Candidate commit, then save | Discard staged edits; documented restore for applied changes |
| pfSense / OPNsense | Supported appliance configuration workflow | Protected configuration backup and documented restore |
| Junos | Candidate commit; confirmed commit where appropriate | Rollback timer or selected prior configuration plus commit |

Do not execute a save, reload, reset, restore, package install, firewall modification or VLAN change without explicit scope, backups and recovery access. Config exports and logs may expose secrets. Verify with independent authorized endpoint tests, not counters alone.

Source and verification notes: see each platform guide. No live-device tests performed.

## 📎 See Also

- [OpenWrt CLI Instructions & Reference](openwrt.md)
- [MikroTik RouterOS v7 CLI Instructions & Reference](mikrotik-routeros.md)
- [Cisco IOS & IOS XE CLI Instructions & Reference](cisco-ios-xe.md)
- [Ubiquiti UniFi — Gateway & Device CLI Reference](unifi.md)
- [Ubiquiti EdgeRouter — EdgeOS CLI Reference](edgeos.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
