# ⌨️ Check Point Gaia CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-11_

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet) · [Commands That Change State](#️-commands-that-change-state)

> [!NOTE]
> Documentation review of the R82 Gaia Administration Guide and R82 CLI Reference Guide, with a spot check of R81.20. Commands were read in those documents and were not executed on gateways. R82.10 and R82.20 guides were not opened. A second pass on 2026-12-12 used search-engine extracts of the vendor's guides and community site because the vendor site could not be opened directly.

[Network CLI library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Troubleshooting playbooks](troubleshooting/README.md) · [Protocol library](protocols/README.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for Check Point gateways and management servers running Gaia.

Scope: Check Point Security Gateways and Management Servers running Gaia. Security policy is authored on the Management Server and installed on gateways; the gateway CLI shows what is enforced and does not edit the rulebase.

<a id="two-shells"></a>
## ⌨️ Two Shells

| Shell | Entered With | Used For |
|---|---|---|
| Gaia Clish | Default at login | Operating-system configuration: interfaces, routes, users, backups |
| Expert mode | `expert` | Linux shell and Check Point commands such as `fw`, `fwaccel`, `cphaprob`, `cpview` |

Check Point describes Expert mode as protection against mistakes, not a security feature. Where a setting has a Clish command, running the Linux equivalent in Expert mode is not supported. A Clish command can be run from Expert mode with `clish -c "show version all"`.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

Gaia Clish:

| Command | Purpose |
|---|---|
| `show version all` | Gaia version, build and kernel |
| `show uptime` | Time since boot |
| `show interfaces all` | Interface settings and state |
| `show bonding groups` | Bond interfaces and members |
| `show arp dynamic all` | Learned ARP entries |
| `show neighbor dynamic-table` | IPv6 neighbor entries |
| `show route` | Routing table |
| `show route static all` | Configured static routes |
| `show ipv6 route static all` | Configured IPv6 static routes |
| `show ospf neighbors` | OSPF neighbors |
| `show configuration` | Gaia configuration as commands (sensitive) |
| `show config-state` | Whether there are unsaved changes |
| `show config-lock` | Whether the configuration lock is enabled |
| `show snapshots` | System snapshots |
| `show backups` | Stored backups |
| `show cluster state` | Cluster member states |

Expert mode:

| Command | Purpose |
|---|---|
| `cpstat -f policy fw` | Installed policy name, install time and counters. The guide marks `fw stat` as outdated |
| `fw ctl pstat` | Kernel memory, connection and NAT statistics |
| `fw getifs` | Interfaces the firewall kernel is attached to |
| `fw ctl conntab` | Connections table, simplified |
| `fw tab -t connections -s` | Size and peak of the connections table, without listing entries |
| `fwaccel stat` | SecureXL acceleration status |
| `fwaccel stats` | Acceleration statistics |
| `fw ctl multik stat` | CoreXL firewall instances and their load |
| `cphaprob state` | Cluster state, the Expert-mode form of `show cluster state` |
| `cphaprob -a if` | Cluster interface state |
| `cphaprob syncstat` | State synchronization statistics |
| `cpwd_admin list` | Check Point processes monitored by the watchdog |
| `cplic print` | Installed licenses |
| `vpn tu tlist` | VPN tunnels |
| `cpview` | Interactive live view of CPU, memory, traffic and blades |

<a id="configuration-model--change-control"></a>
## 🛡️ Configuration Model & Change Control

Clish changes apply to the running system immediately. They survive a reboot only after `save config`. Scalable Platforms save automatically.

Only one administrator holds the read/write configuration lock at a time. The lock times out after 300 seconds by default; that is separate from the Clish inactivity timeout that ends an idle session. `lock database override` takes the lock from whoever holds it, and that administrator is not notified.

Security policy changes follow a different path: edit on the Management Server, publish, then install policy on the gateway.

<a id="commands-that-change-state"></a>
## ⌨️ Commands That Change State

> [!CAUTION]
> None of these belongs in a read-only review. `fw unloadlocal` leaves the gateway passing no traffic.

| Command | Effect |
|---|---|
| `fw unloadlocal` | Removes the installed policy; the guide states this prevents all traffic from passing |
| `cpstop` | Stops all Check Point processes |
| `cphastop` | Stops clustering on this member |
| `fwaccel off` | Disables SecureXL; documented for use only when Check Point Support asks |
| `clusterXL_admin down` | Forces this cluster member down and causes a failover |
| `lock database override` | Takes the configuration lock from another administrator |
| `save config` | Makes Clish changes persistent |
| `set backup restore ...`, `set snapshot-onetime revert ...` | Overwrites configuration or the whole system image. The snapshot form shown is R82 syntax; earlier releases differ |
| `fw ctl zdebug + drop` | Turns on kernel debugging to print drop reasons, then resets the debug flags when stopped. It can load a busy gateway; treat it as an approved, short diagnostic |
| `fw tab -t TABLE -x` | Deletes the contents of a kernel table |
| `reboot`, `halt` | Restarts or powers off |

<a id="capturing-with-fw-monitor"></a>
## 🚨 Capturing With fw Monitor

`fw monitor` captures inside the firewall's inspection chain, which shows whether a packet was accepted, translated or dropped between interfaces. The R82 guide adds cautions:

- It shows traffic accelerated by SecureXL, but INSPECT filter expressions given with `-e` or `-f` match only traffic that is not accelerated. Filters given with `-F` apply to accelerated and non-accelerated traffic alike.
- `-p all` puts a very high load on the CPU.
- Only one instance can run at a time; this comes from a support article, not the CLI guide.
- Write output under `/var/log/`, and remove captures when finished. They are sensitive.

A capture is an active diagnostic on a production gateway. Get approval, bound it tightly, and prefer `cpview`, logs and counters first.

<a id="backup--rollback"></a>
## ♻️ Backup & Rollback

- `add backup local` creates a Gaia backup; `show backups` lists them. Copy backups off the appliance.
- Snapshots capture the whole system image. Export them, and do not rename an exported snapshot file, because a renamed image cannot be reverted to.
- `save configuration NAME` writes the Gaia configuration as a script that can be reviewed and compared offline.
- After reverting a gateway snapshot, plan to reinstall policy from the Management Server.

<a id="automation"></a>
## 🤖 Automation

- The Management API and its `mgmt_cli` client work against the Management Server and are the supported way to read rulebases and objects.
- The Gaia API covers operating-system settings and can be reached through the Management Server as a proxy. The proxy needs the Run One Time Script permission, which is far more than a read-only role, and it is not supported for Scalable Platform Security Groups.
- Use a read-only API administrator for collection.

<a id="pitfalls"></a>
## 🚫 Pitfalls

- Forgetting `save config` loses Clish changes at the next reboot. `show config-state` tells you.
- A zero or missing counter can mean the traffic is accelerated and bypassing the path you are looking at. Check `fwaccel stat` before concluding a rule is unused.
- The rulebase and NAT rules are not displayed by a gateway `show` command; read them on the Management Server.

<a id="not-verified"></a>
## ⚠️ Not Verified

- `cphaprob stat` as a literal command (the documented syntax is `cphaprob state`).
- `fw ctl zdebug` does not appear in the R82 CLI Reference. Its description here comes from the R82 kernel-debug documentation and the vendor's community site.
- The `-s` and `-x` options of `fw tab` are long-standing and were not re-read on 2026-12-12; only the command's summary line was seen.
- The default length of the Clish inactivity timeout.
- Options to `show route` and displaying the rulebase from the gateway.

<a id="references"></a>
## 📚 References

- [R82 Gaia Administration Guide](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/CP_R82_Gaia_AdminGuide.pdf)
- [R82 CLI Reference Guide](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_CLI_ReferenceGuide/CP_R82_CLI_ReferenceGuide.pdf)
- [Gaia Clish & Expert mode](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/Content/Topics-GAG/Gaia-Clish-Expert-Mode.htm)
- [Configuration lock](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/Content/Topics-GAG/Gaia-Clish-Configuration-Lock.htm)
- [fw monitor](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_CLI_ReferenceGuide/Content/Topics-CLIG/FWG/fw-monitor.htm)
- [fw commands](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_CLI_ReferenceGuide/Content/Topics-CLIG/FWG/fw.htm)
- [Kernel debug module fw](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityGateway_Guide/Content/Topics-FWG/Kernel-Debug/Module-fw.htm)
- [fwaccel stat](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_PerformanceTuning_AdminGuide/Content/Topics-PTG/CLI/fwaccel-stat.htm)
- [Support life cycle policy](https://www.checkpoint.com/support-services/support-life-cycle-policy/)

<a id="see-also"></a>
## 📎 See Also

- [NAT playbook](troubleshooting/nat.md) · [VPN playbook](troubleshooting/vpn.md) · [Performance playbook](troubleshooting/performance.md)
- [Palo Alto PAN-OS](palo-alto-pan-os.md) and [FortiOS](fortios.md) for comparable firewalls
- [Linux networking](linux-networking.md) for the tools available in Expert mode

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
