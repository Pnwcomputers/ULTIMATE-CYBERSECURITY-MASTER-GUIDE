# 🐧 Linux Networking — iproute2, nftables & Namespaces

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Linux hosts.

Scope: Linux hosts with iproute2 and optional nftables, systemd-resolved, NetworkManager and ethtool; installed utilities vary. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `uname -a` | Kernel name, release and architecture |
| `ip -br link` | Link summary |
| `ip -br addr` | Address summary |
| `ip -s link` | Interface counters |
| `ip route show table all` | IPv4 and IPv6 routes across tables (add `-4` for IPv4 only) |
| `ip -6 route show table all` | IPv6 routes |
| `ip rule show` | IPv4 routing policy |
| `ip neigh show` | Neighbor cache |
| `bridge vlan show` | Bridge VLAN membership |
| `bridge fdb show` | Bridge forwarding table |
| `ss -lntup` | Listening sockets; process data may require privilege |
| `nft list ruleset` | Active nftables rules; requires appropriate privileges |
| `ip netns list` | Named network namespaces |
| `resolvectl status` | Resolver state if systemd-resolved is used |
| `nmcli device status` | NetworkManager devices if installed |
| `ethtool eth0` | Example device link characteristics |

<a id="persistence-and-isolated-lab"></a>
## 🧪 Persistence & Isolated Lab

ip commands modify runtime kernel state; persistent configuration may belong to NetworkManager, systemd-networkd, Netplan or another manager. nft rules also require a supported persistence mechanism. Do not modify a remote management interface without out-of-band access.

On a disposable Linux VM, this local-only namespace exercise creates no external link:

```sh
sudo ip netns add pnwc-lab
sudo ip netns exec pnwc-lab ip link set lo up
sudo ip netns exec pnwc-lab ip -br addr
sudo ip netns exec pnwc-lab ping -c 2 127.0.0.1
sudo ip netns delete pnwc-lab
```

Verify the namespace name is unused first. These commands change lab state; if interrupted, remove only the namespace created for the exercise after checking its processes. A network namespace is not a complete security sandbox.

<a id="references"></a>
## 📚 References

- [iproute2 ip(8)](https://man7.org/linux/man-pages/man8/ip.8.html)
- [ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html)
- [bridge(8)](https://man7.org/linux/man-pages/man8/bridge.8.html)
- [nftables manual](https://netfilter.org/projects/nftables/manpage.html)

<a id="see-also"></a>
## 📎 See Also

- [OpenWrt CLI Instructions & Reference](./openwrt.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
