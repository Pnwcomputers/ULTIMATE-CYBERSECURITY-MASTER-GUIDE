# ⌨️ Proxmox VE Networking CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the Proxmox VE 9.3 administration guide chapters on host networking, SDN, firewall and cluster management. Commands were read in that documentation and were not executed on hosts. Standard Linux tools are covered on the [Linux networking](linux-networking.md) page.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for networking on Proxmox VE hosts.

Scope: networking on a Proxmox VE host or cluster: bridges, VLANs, bonds, the Proxmox firewall, SDN and Corosync. Guest-level security and monitoring are covered in [Proxmox security monitoring & visibility](../../Homelab/proxmox-security-monitoring-visibility.md).

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `pveversion -v` | Versions of Proxmox packages and the running kernel |
| `pvesh get /nodes` | Nodes in the cluster and their status |
| `pvesh get /nodes/NODE/network` | Network interfaces and bridges as the API sees them |
| `pvesh get /cluster/sdn/vnets` | SDN virtual networks |
| `pvecm status` | Cluster quorum, votes and membership as seen locally |
| `pvecm nodes` | Cluster node list |
| `systemctl status corosync` | Corosync service state |
| `journalctl -b -u corosync` | Corosync log since boot |
| `bridge -compressvlans vlan show` | VLANs on each bridge port |
| `bridge fdb show` | Forwarding database of all bridges |
| `diff -y /etc/network/interfaces /etc/network/interfaces.new` | Staged network changes compared with the active file |
| `pve-firewall status` | Firewall state; also compiles the rules and prints configuration warnings |
| `pve-firewall compile` | Compiles and prints the ruleset without applying it |
| `pve-firewall localnet` | The local network the firewall treats as management |
| `iptables-save` | Generated rules with the iptables-based firewall |
| `nft list ruleset` | Generated rules with the nftables-based `proxmox-firewall` |
| `systemctl status proxmox-firewall` | State of the nftables firewall service |
| `cat /etc/pve/.members` | Cluster members as the cluster filesystem sees them |

`pvesh` exposes the whole API from the shell, runs as root, and accepts `--output-format json`. The SDN and network paths above were confirmed in the API schema; their output was not examined.

Configuration files to read, not edit, during a review:

| File | Holds |
|---|---|
| `/etc/network/interfaces` | Active host network configuration |
| `/etc/network/interfaces.new` | Changes staged from the web interface or API |
| `/etc/pve/firewall/cluster.fw` | Datacenter firewall rules, groups and the global enable switch |
| `/etc/pve/nodes/NODE/host.fw` | Host firewall rules |
| `/etc/pve/firewall/VMID.fw` | Guest firewall rules |
| `/etc/pve/sdn/` | SDN zones, virtual networks and subnets |
| `/etc/pve/corosync.conf` | Cluster communication settings |

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

Host networking has a staging step. Changes made in the web interface or API are written to `/etc/network/interfaces.new`. "Apply Configuration" moves that file into place and reloads the network live with ifupdown2. If the node reboots first, the staged file is activated at boot. After a manual edit of `/etc/network/interfaces`, `ifreload -a` applies it.

SDN changes are recorded as pending and take effect when applied from the SDN panel.

`/etc/pve` is a cluster filesystem replicated to every node. It becomes read-only on a node that has lost quorum, which is why firewall and guest configuration cannot be edited on an isolated node.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. The documentation warns that a wrong network configuration may render a node inaccessible; have console or out-of-band access before applying anything.

| Command or Action | Effect |
|---|---|
| `ifreload -a`, or "Apply Configuration" | Applies host network configuration live |
| `ifdown vmbr0` then `ifup vmbr0` | Discouraged: interrupts all guest traffic on the bridge and does not reconnect guests |
| `pve-firewall stop` | Removes all Proxmox firewall rules and leaves the host unprotected |
| Setting `enable: 1` in `cluster.fw` | Turns on the firewall for all hosts; traffic is blocked by default apart from a few management exceptions |
| `pvecm expected 1` | Forces quorum on a partitioned node |
| `pvecm delnode NODE` | Removes a node from the cluster |
| Saving `/etc/pve/corosync.conf` | Takes effect immediately across the cluster |
| `systemctl restart corosync` | Restarts cluster communication |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- Before applying, inspect the staged file with the `diff` above. The API's revert operation on the node's network path, which is the "Revert" button in the web interface, discards staged changes.
- SDN has a rollback for pending changes.
- Copy `/etc/pve/corosync.conf` to a backup name before replacing it, and always increment `config_version`.
- The cluster filesystem's database is `/var/lib/pve-cluster/config.db`; include it in host backups.

<a id="automation"></a>
## 🤖 Automation

The REST API is at `https://HOST:8006/api2/json/` and is defined by a JSON schema. Use an API token with an auditor role for read-only collection, never the root password. `pvesh get` gives the same data from a shell on the node.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- A host address on a VLAN sub-interface of a port that is also in a bridge which is not VLAN-aware stops working when a guest on that VLAN starts, and needs a reboot to recover.
- `balance-alb` and `balance-tlb` bonds should not be placed under a guest bridge.
- Enabling or disabling the nftables-based `proxmox-firewall` requires every running guest to be restarted.
- SDN needs `source /etc/network/interfaces.d/*` at the end of `/etc/network/interfaces`. SDN generates `/etc/frr/frr.conf`; local additions belong in `/etc/frr/frr.conf.local`.
- The guest firewall filters at the bridge. A guest NIC with the firewall option off is not filtered, whatever the rules say.

<a id="not-verified"></a>
## ⚠️ Not Verified

- Output formats of the `pvesh` network and SDN paths.
- `ifquery`, `corosync-cfgtool` and `pvereport` usage, which did not appear in the pages read.

<a id="references"></a>
## 📚 References

- [Host system administration: network configuration](https://pve.proxmox.com/pve-docs/chapter-sysadmin.html)
- [Software-defined network](https://pve.proxmox.com/pve-docs/chapter-pvesdn.html)
- [Proxmox VE firewall](https://pve.proxmox.com/pve-docs/chapter-pve-firewall.html)
- [pve-firewall(8)](https://pve.proxmox.com/pve-docs/pve-firewall.8.html)
- [Cluster manager](https://pve.proxmox.com/pve-docs/chapter-pvecm.html)
- [pvesh(1)](https://pve.proxmox.com/pve-docs/pvesh.1.html)
- [Proxmox cluster file system](https://pve.proxmox.com/pve-docs/chapter-pmxcfs.html)
- [Proxmox VE API](https://pve.proxmox.com/wiki/Proxmox_VE_API)
- [Roadmap & release history](https://pve.proxmox.com/wiki/Roadmap)

<a id="see-also"></a>
## 📎 See Also

- [Proxmox security monitoring & visibility](../../Homelab/proxmox-security-monitoring-visibility.md)
- [Proxmox VM honeynet](../../IncidentResponse/HoneyPot/proxmox-vm-honeynet.md)
- [Open vSwitch](open-vswitch.md) · [FRRouting](frrouting.md) · [Linux networking](linux-networking.md)
- [VLAN playbook](troubleshooting/vlan.md) · [Connectivity playbook](troubleshooting/connectivity.md)
- [Virtual machines](../virtualmachines.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
