# ⌨️ SONiC CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the community SONiC command reference and configuration guide on GitHub (master branch; release branches 202505 to 202611 existed at review time). Commands were not executed on switches. Vendor distributions of SONiC add, remove and rename commands; check the vendor's own guide.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for SONiC switches.

Scope: community SONiC (Software for Open Networking in the Cloud) on a supported switch or in a virtual switch image. SONiC is Linux with containers; routing is [FRRouting](frrouting.md).

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

`show` commands do not need root.

| Command | Purpose |
|---|---|
| `show version` | SONiC version, platform and container images |
| `show platform summary` | Hardware platform and ASIC |
| `show interfaces status` | Link state, speed, MTU and type for every port |
| `show interfaces counters` | Port packet and error counters |
| `show interfaces errors` | Per-port error details |
| `show interfaces description` | Port descriptions |
| `show interfaces transceiver presence Ethernet0` | Whether an optic is present |
| `show ip interfaces` | IPv4 interface addresses |
| `show ipv6 interfaces` | IPv6 interface addresses |
| `show ip route` | IPv4 routes; add `vrf NAME` |
| `show ipv6 route` | IPv6 routes |
| `show arp` | ARP table |
| `show ndp` | IPv6 neighbor table |
| `show vlan brief` | VLANs, members and tagging |
| `show vlan config` | VLAN configuration as stored |
| `show mac` | Forwarding database; `-v VLAN` and `-p PORT` filter it |
| `show lldp table` | LLDP neighbors, one line each |
| `show lldp neighbors` | LLDP neighbors in detail |
| `show interfaces portchannel` | Port channels and member state |
| `show ip bgp summary` | IPv4 BGP peers |
| `show ipv6 bgp summary` | IPv6 BGP peers |
| `show acl table` | ACL tables and bindings |
| `show acl rule` | ACL rules |
| `show logging --lines 50` | Recent syslog |
| `show system-health summary` | Service and hardware health |
| `show reboot-cause` | Why the switch last restarted |
| `show feature status` | Which containers are enabled |
| `show runningconfiguration all` | Running configuration as JSON (sensitive) |
| `vtysh` | Enters the FRRouting shell for protocol detail |

The command reference documents `show ip bgp summary`; it does not list `show bgp summary`.

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

| Store | Role |
|---|---|
| ConfigDB (a Redis database) | The running configuration and single source of truth |
| `/etc/sonic/config_db.json` | The startup configuration, loaded into ConfigDB at boot |

`config` commands require root and change ConfigDB at once. Nothing writes ConfigDB back to the file automatically: without `sudo config save -y`, the change is gone after a reboot.

Two commands load a file, and they are not interchangeable:

| Command | Behavior |
|---|---|
| `sudo config load FILE` | Applies the file on top of the running configuration without clearing it |
| `sudo config reload FILE` | Clears the configuration, stops and restarts services, then loads the file. Traffic and SSH sessions are interrupted; the documentation recommends running it from the console |

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. `config reload` and `config load_minigraph` restart the dataplane services.

| Command | Effect |
|---|---|
| `sudo config save -y` | Overwrites `/etc/sonic/config_db.json` |
| `sudo config load FILE` | Merges a JSON file into the running configuration |
| `sudo config reload` | Clears and reloads the configuration, restarting services |
| `sudo config load_minigraph` | Regenerates configuration from `minigraph.xml` and restarts services |
| `sudo config interface shutdown Ethernet0` | Administratively shuts a port |
| `sudo config bgp shutdown all` | Shuts every BGP session |
| `sonic-clear fdb all` | Flushes the forwarding database |
| `sudo warm-reboot` | Restarts the control plane |

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `sudo config save -y /etc/sonic/config-backup.json` writes a copy without touching the startup file. A file saved under another name is used at boot only if it is copied to `/etc/sonic/config_db.json`.
- The Generic Config Update design documents `config checkpoint NAME`, `config rollback NAME` and `config apply-patch FILE`, each with `--dry-run`. They are described in a design document and are not in the command reference, so confirm they exist on the installed image before planning around them.

<a id="automation"></a>
## 🤖 Automation

- `show runningconfiguration all` and `/etc/sonic/config_db.json` are JSON, which makes offline comparison straightforward. See [configuration management](configuration-management.md).
- The management framework design describes REST/RESTCONF and gNMI servers; availability depends on the image and enabled features.
- Read routing state through `vtysh -c` with the `json` keyword as described on the [FRRouting page](frrouting.md).

<a id="pitfalls"></a>
## 🚫 Pitfalls

- Unsaved ConfigDB changes disappear at reboot, and nothing warns that the running and saved states differ.
- How FRRouting configuration is managed depends on `docker_routing_config_mode`. In the default mode the FRR files are generated from ConfigDB, and edits made in `vtysh` can be overwritten.
- The community command reference has no spanning-tree or multi-chassis LAG commands. Vendor distributions that add them use their own syntax.
- Interface names are `Ethernet0`, `Ethernet4` and so on, and numbering depends on the platform's lane mapping, not on front-panel labels. Use `show interfaces status` and its alias column.

<a id="not-verified"></a>
## ⚠️ Not Verified

- Dell Enterprise SONiC and other vendor distributions.
- `config replace`, `fast-reboot`, and spanning-tree or MCLAG show commands.
- The command reference still describes itself as covering SONiC 201904 although it has later revisions; individual commands may differ on current release branches.

<a id="references"></a>
## 📚 References

- [SONiC command reference](https://github.com/sonic-net/sonic-utilities/blob/master/doc/Command-Reference.md)
- [SONiC configuration guide](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/doc/Configuration.md)
- [Generic config update & rollback design](https://github.com/sonic-net/SONiC/blob/master/doc/config-generic-update-rollback/SONiC_Generic_Config_Update_and_Rollback_Design.md)
- [Management framework design](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/Management%20Framework.md)
- [sonic-gnmi](https://github.com/sonic-net/sonic-gnmi)
- [Release branches](https://github.com/sonic-net/sonic-buildimage/branches)

<a id="see-also"></a>
## 📎 See Also

- [FRRouting](frrouting.md) · [Linux networking](linux-networking.md)
- [Routing playbook](troubleshooting/routing.md) · [VLAN playbook](troubleshooting/vlan.md)
- [Practice labs](labs/README.md), where Containerlab can run a SONiC virtual switch image

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
