# ⌨️ Open vSwitch CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the Open vSwitch 4.0 manual pages and FAQ (3.7 is the long-term support series). Most `ovs-appctl` lines below are composed from command names listed in the `ovs-vswitchd(8)` manual, not copied from worked examples, and nothing was executed. Confirm with `ovs-appctl list-commands` on the installed version.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Open vSwitch.

Scope: Open vSwitch on a Linux host, including hosts where a hypervisor or SDN controller manages it. When OVN, OpenStack or another controller owns the bridge, inspect only; manual changes will be overwritten or will break the controller's view.

<a id="which-tool-talks-to-what"></a>
## 🛠️ Which Tool Talks To What

| Tool | Talks To | Use It For |
|---|---|---|
| `ovs-vsctl` | The configuration database (`ovsdb-server`) | Bridges, ports, interfaces, VLAN tags, controllers |
| `ovs-ofctl` | A bridge's OpenFlow tables | Flow entries and per-port OpenFlow statistics |
| `ovs-appctl` | The running `ovs-vswitchd` daemon | Learned MACs, bonds, LACP, datapath flows, tracing |
| `ovs-dpctl` | The kernel datapath directly | Rarely needed; the documentation says to prefer `ovs-vsctl` and `ovs-appctl dpctl/...` while `ovs-vswitchd` is running |

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `ovs-vsctl --version` | Tool version |
| `ovs-appctl version` | Running daemon version |
| `ovs-vsctl show` | Bridges, ports, interfaces, VLAN tags and errors at a glance |
| `ovs-vsctl list-br` | Bridge names |
| `ovs-vsctl list-ports br0` | Ports on a bridge |
| `ovs-vsctl port-to-br vnet0` | Which bridge a port belongs to |
| `ovs-vsctl get-fail-mode br0` | What the bridge does when its controller is unreachable |
| `ovs-vsctl get-controller br0` | Configured OpenFlow controller |
| `ovs-vsctl list Port vnet0` | One port record, including `tag` and `trunks` |
| `ovs-vsctl list Interface vnet0` | One interface record, including `mtu`, `ofport` and any `error` text |
| `ovs-vsctl -- --columns=name,ofport list Interface` | Interface name to OpenFlow port number map |
| `ovs-ofctl show br0` | OpenFlow ports and their state |
| `ovs-ofctl dump-ports br0` | Per-port packet, byte, drop and error counters |
| `ovs-ofctl dump-flows br0` | OpenFlow flow entries with hit counters |
| `ovs-appctl fdb/show br0` | Learned MAC addresses by port and VLAN |
| `ovs-appctl bond/show` | Bond members and state |
| `ovs-appctl lacp/show` | LACP actor and partner information |
| `ovs-appctl dpif/show` | Datapaths and their ports |
| `ovs-appctl dpctl/dump-flows` | Datapath (kernel cache) flows, which show what recent traffic actually did |
| `ovs-appctl dpctl/dump-conntrack` | Connection-tracking entries |
| `ovs-appctl stp/show` | Spanning-tree state where STP is enabled on a bridge |
| `ovs-appctl rstp/show` | Rapid spanning-tree state where RSTP is enabled |
| `ovs-appctl ofproto/trace br0 in_port=1,dl_vlan=10` | Walks a described packet through the flow tables without sending anything |
| `ovs-appctl list-commands` | Every command this daemon supports |

Logs are in `/var/log/openvswitch/ovs-vswitchd.log` on Debian and Red Hat packaging. A mismatch between the database and what the switch is doing usually has its explanation there.

`ovs-vsctl get Interface IFACE ofport` returning `-1` means the interface could not be created.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

The database holds the desired state. `ovs-vsctl` applies all the commands in one invocation as a single atomic transaction, then waits for `ovs-vswitchd` to reconfigure. Changes persist across restarts because they are in the database; there is no separate save step.

- `ovs-vsctl --dry-run` runs a command without modifying the database.
- `ovs-appctl` changes, such as choosing the active bond member, are runtime-only and are lost on restart.
- OpenFlow entries added with `ovs-ofctl` live in the daemon, not the database. They vanish on restart unless a controller or script reinstalls them.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. `ovs-vsctl add-port` with the NIC that carries the host's own address cuts the host off the network.

| Command | Effect |
|---|---|
| `ovs-vsctl add-port br0 eth0` | Moves a NIC into the bridge; an address configured on that NIC stops working |
| `ovs-vsctl del-br br0` | Deletes the bridge and all its ports |
| `ovs-vsctl emer-reset` | Removes controllers, managers, mirrors, fail mode and monitoring configuration |
| `ovs-ofctl del-flows br0` | With no match argument, deletes every flow on the bridge |
| `ovs-appctl fdb/flush` | Flushes learned MAC addresses |
| `ovs-appctl dpctl/flush-conntrack` | Drops connection-tracking state and with it established connections |
| `ovsdb-client restore` | Replaces the entire database |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `ovsdb-client backup > ovs-backup.db` takes a consistent snapshot of the database. Copying the database file is also documented as safe for standalone databases.
- `ovsdb-client restore` replaces all data, and row UUIDs change. Anything that referenced the old UUIDs needs re-creating.
- Save `ovs-ofctl dump-flows br0` output before touching flows; it is the only record of manually installed entries.

<a id="automation"></a>
## 🤖 Automation

- `ovs-vsctl --format=json` and `ovs-appctl --format=json` give structured output. Commands without JSON support return their text wrapped in a JSON document.
- The database speaks OVSDB JSON-RPC (RFC 7047), which is what controllers use.
- Version 4.0 changed `fdb/show` JSON to be keyed by bridge name. Pin parsers to a version.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- A physical port in a bridge should not have an IP address. Put the address on the bridge's internal port.
- Two NICs to the same upstream switch in one bridge, without a bond, create a loop.
- `ovs-vsctl` hangs if `ovs-vswitchd` is not running, unless `--no-wait` is given.
- The FAQ states that iptables rules are not useful on ports attached to an OVS bridge. Filter with OpenFlow, the hypervisor's firewall, or upstream.
- Datapath flows are a cache. An empty `dpctl/dump-flows` means no recent traffic, not no forwarding.
- Releases since 2.15 say "member" where older ones said "slave" in bond and LACP commands.

<a id="not-verified"></a>
## ⚠️ Not Verified

- Exact argument forms of the `ovs-appctl` commands on versions before 4.0.
- OVN, DPDK and hardware-offload behavior.

<a id="references"></a>
## 📚 References

- [ovs-vsctl(8)](https://www.openvswitch.org/support/dist-docs/ovs-vsctl.8.txt)
- [ovs-ofctl(8)](https://www.openvswitch.org/support/dist-docs/ovs-ofctl.8.txt)
- [ovs-vswitchd(8)](https://www.openvswitch.org/support/dist-docs/ovs-vswitchd.8.txt)
- [ovs-appctl(8)](https://docs.openvswitch.org/en/latest/ref/ovs-appctl.8/)
- [ovsdb-client(1)](https://www.openvswitch.org/support/dist-docs/ovsdb-client.1.txt)
- [FAQ: common configuration issues](https://docs.openvswitch.org/en/latest/faq/issues/)
- [FAQ: using OpenFlow](https://docs.openvswitch.org/en/latest/faq/openflow/)
- [Releases](https://docs.openvswitch.org/en/latest/faq/releases/)

<a id="see-also"></a>
## 📎 See Also

- [Proxmox VE](proxmox-ve.md), which can use Open vSwitch bridges, and [Linux networking](linux-networking.md)
- [VLAN playbook](troubleshooting/vlan.md) · [Connectivity playbook](troubleshooting/connectivity.md)
- [Practice labs](labs/README.md), where Mininet builds Open vSwitch topologies

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
