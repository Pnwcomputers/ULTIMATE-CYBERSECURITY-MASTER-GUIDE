# ⌨️ OpenWrt CLI Instructions & Reference

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

 [Library](README.md) · [Master Guide](../../README.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Give read-only commands and the UCI change process for OpenWrt.

Scope: OpenWrt 24.10/25.12, typical Linux/BusyBox shell, netifd, UCI and firewall4. Board, image, installed packages and interface names vary. Older firewall3/iptables and swconfig devices require their own references.

<a id="access-and-syntax"></a>
## 🔑 Access & Syntax

Connect from an approved management host with SSH, for example `ssh root@192.0.2.1` (documentation address; replace with the real management IP). OpenWrt commonly uses Dropbear. Verify the host key. Root is highly privileged; do not expose SSH on WAN. BusyBox applets can differ from GNU utilities; consult each command's help. Use Tab completion and quote shell arguments.

<a id="read-only-reference"></a>
## 📚 Read-Only Reference

| Command | Purpose |
|---|---|
| `ubus call system board` | Board and release information |
| `cat /etc/openwrt_release` | Distribution release |
| `uptime`, `free`, `df -h`, `top` | Health and storage |
| `ip link show`, `ip -s link` | Devices, link and interface counters |
| `ip addr show` | IPv4/IPv6 addresses |
| `ubus call network.interface dump` | netifd logical interfaces and status |
| `ifstatus lan`, `ifstatus wan` | Named logical interface status, if present |
| `ip route show`, `ip -6 route show` | Route tables |
| `ip neigh show`, `ip -6 neigh show` | ARP and IPv6 neighbors |
| `bridge link show`, `bridge vlan show`, `bridge fdb show` | Bridge, DSA VLANs and forwarding entries; bridge utility required |
| `iw dev` | Wireless interfaces, if iw installed |
| `iw dev wlan0 station dump` | Associated stations for an actual wireless interface |
| `cat /tmp/dhcp.leases` | dnsmasq leases when configured at default path |
| `logread`, `dmesg` | System and kernel logs |
| `uci show network`, `uci show firewall` | Configuration view; may contain private data |
| `uci changes` | Pending staged changes |
| `ubus list`, `ubus -v list network.interface` | Discover available bus objects and methods |
| `fw4 print`, `fw4 check` | Render firewall4 policy and check syntax |
| `nft list ruleset` | Active nftables rules and counters |
| `ping -c 3 192.0.2.2` | Active probe to an approved lab host |
| `nslookup example.com` | DNS lookup; generates traffic |

Logical names like lan/wan are not necessarily kernel device names. Review both configured and operational states; hardware offload may affect visibility. Check zone input/forward/output policies, forwarding pairs, NAT and rule order. Read-only commands can still expose sensitive data.

<a id="uci-change-lifecycle-lab-only"></a>
## 🧪 UCI Change Lifecycle (Lab Only)

UCI syntax is package.section.option. Named sections are preferable to anonymous indexes in automation. Run `uci show system` to confirm the first system section before using the example below. The example changes only the hostname on a disposable router; verify no concurrent edits.

```sh
uci get system.@system[0].hostname
uci set system.@system[0].hostname='lab-router'
uci changes system
# To discard the staged edit BEFORE commit:
uci revert system.@system[0].hostname
```

To keep an approved change instead, stage it again, review changes, run `uci commit system` and apply with `/etc/init.d/system reload` if supported by the image. Verify configuration and runtime separately. UCI revert does not undo an already committed change. Restore the recorded value or backup and apply the relevant service to roll back. Network reloads and firewall changes can disconnect management.

<a id="package-and-firmware-maintenance"></a>
## 🛠️ Package & Firmware Maintenance

| Task | 24.10 and older opkg images | 25.12 and newer apk images |
|---|---|---|
| Installed packages | `opkg list-installed` | `apk info` |
| Refresh indexes (writes local state) | `opkg update` | `apk update` |
| Install approved package (writes state) | `opkg install PACKAGE` | `apk add PACKAGE` |

Replace PACKAGE with an approved package name. Do not bulk-upgrade packages as a substitute for a supported firmware upgrade; kernel module ABI and image compatibility matter. Check official release notes, board support, available storage and image integrity. `sysupgrade -b /tmp/lab-backup.tar.gz` creates a configuration backup; copy it securely off-device and verify it. It is not a complete firmware or disk image. `sysupgrade -l` lists files included. Firmware flashing, restore and factory reset require device-specific instructions, physical recovery access and approval.

<a id="official-references"></a>
## 📚 References

- [OpenWrt user guide](https://openwrt.org/docs/guide-user/start)
- [UCI command implementation](https://git.openwrt.org/project/uci/tree/cli.c)
- [ubus command reference](https://git.openwrt.org/web/tree/docs/ubus.txt)
- [Firewall4 implementation](https://lxr.openwrt.org/source/firewall4/root/sbin/fw4)
- [Firewall configuration](https://openwrt.org/docs/guide-user/firewall/firewall_configuration)
- [25.12 release announcement](https://lists.openwrt.org/pipermail/openwrt-announce/2026-March/000081.html)
- [Official firmware downloads](https://downloads.openwrt.org/)
- [Sysupgrade](https://openwrt.org/docs/guide-user/installation/generic.sysupgrade)

Documentation checked 2026-12-11; some wiki pages blocked direct retrieval, so upstream source and release announcement were used where possible. Commands have not been executed against a router.

<a id="see-also"></a>
## 📎 See Also

- [RouterSploit: Embedded Device Security & Controlled Router Assessments](../../Tradecraft/routersploit-guide.md)
- [MikroTik RouterOS v7 CLI Instructions & Reference](./mikrotik-routeros.md)
- [Linux Networking — iproute2, nftables and Namespaces](./linux-networking.md)
- [OPNsense — CLI, PF and API Reference](./opnsense.md)
- [Network Device CLI — Cross-Vendor Field Cheat Sheet](./cheat-sheet.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
