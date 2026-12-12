# Network Device CLI Reference & Cheat Sheets

Reviewed: 2026-12-11. Vendor-documentation review; no live device execution.

[Documentation](../README.md) · [Programming](../../Programming/README.md) · [CLI Automation](../../Data-Engineering/CLI-Programming/README.md) · [Master Guide](../../README.md)

## Platform guides

| Platform | Detailed instructions | Scope |
|---|---|---|
| OpenWrt | [OpenWrt CLI](openwrt.md) | BusyBox, UCI, ubus, firewall4; 24.10 and 25.12 package differences |
| MikroTik | [RouterOS CLI](mikrotik-routeros.md) | RouterOS v7 routers and switches, not SwOS |
| Cisco | [Cisco IOS and IOS XE CLI](cisco-ios-xe.md) | IOS-style routers and Catalyst switches; feature availability varies |
| Ubiquiti UniFi | [UniFi CLI](unifi.md) | Cloud Gateway, adopted devices, official API |
| Ubiquiti EdgeRouter | [EdgeOS CLI](edgeos.md) | Operational and candidate modes |
| Netgate pfSense | [pfSense CLI](pfsense.md) | CE/Plus, FreeBSD and PF |
| OPNsense | [OPNsense CLI](opnsense.md) | PF, configd, API |
| Juniper | [Junos CLI](juniper-junos.md) | Junos routers, switches and SRX |
| Automation | [Python network automation](python-network-automation.md) | Netmiko, NAPALM, Ansible and Nornir |
| Fortinet | [Reference](fortios.md) | FortiGate VDOMs and policy |
| Aruba AOS-CX | [Reference](aruba-aos-cx.md) | Switching and checkpoints |
| Aruba AOS-8 | [Reference](aruba-aos8.md) | Wireless controller diagnostics |
| VyOS | [Reference](vyos.md) | Candidate routing and firewall configuration |
| Cisco NX-OS | [Reference](cisco-nx-os.md) | Nexus switching and checkpoints |
| Cisco IOS XR | [Reference](cisco-ios-xr.md) | Router candidate transactions |
| Cisco ASA | [Reference](cisco-asa.md) | Security appliance inspection |
| Linux | [Reference](linux-networking.md) | iproute2, nftables and namespaces |
| Windows | [Reference](windows-networking.md) | PowerShell and CMD |
| Configuration management | [Reference](configuration-management.md) | NetBox, Oxidized, RANCID and drift |
| Offline automation lab | [Reference](automation-labs.md) | Python snapshot comparison and tests |
| All platforms | [Cross-vendor cheat sheet](cheat-sheet.md) | Fast task-to-command lookup |

## Safe operational workflow

1. Obtain authorization, identify device model, firmware, management access and network role.
2. Collect read-only state: interface status, routes, neighbor tables, VLAN membership, policies and logs.
3. Compare intended topology with actual forwarding and policy. A VLAN is not a firewall.
4. Before writing, obtain a secure backup, local or out-of-band access, approved change window and rehearsed recovery plan.
5. Make one small change, validate management reachability and allowed/denied flows from authorized test hosts, then record the change and persist if appropriate.
6. If validation fails, restore the known-good state; verify again. Do not clear counters or logs before capturing evidence.

| Platform | Configuration semantics |
|---|---|
| OpenWrt | UCI edits are staged; commit writes to disk, service reload applies relevant settings. Some files and runtime settings are outside UCI. |
| RouterOS | Changes normally apply and persist immediately. Safe Mode can undo eligible changes on abnormal disconnect; it is not a universal transaction. |
| Cisco IOS/XE | Configuration commands change running state immediately; saving copies running to startup configuration. Replacing or merging configuration are distinct operations. |
| UniFi | Controller/application is authoritative; use supported UI/API and backups. |
| EdgeOS | Candidate changes require commit to apply, then save to persist. |
| pfSense / OPNsense | Appliance configuration generates PF and services; use supported UI/API where available. |
| Junos | Candidate changes activate on commit; confirmed commit can roll back on timeout. |

| FortiOS | Save mode and VDOM/HA context determine change behavior. |
| AOS-CX / NX-OS | Running changes and explicit save; platform checkpoints where supported. |
| AOS-8 | Hierarchical management node and inherited settings; use supported management workflows. |
| VyOS | Candidate commit and explicit save; confirmed commit recovery varies. |
| IOS XR | Candidate commit activates configuration; commit history and confirmed commit. |
| ASA | Running changes and write memory; FTD has a separate controller. |
| Linux / Windows | Runtime and persistent settings depend on the OS manager or policy source. |

Use SSH with verified host keys, least-privilege accounts, and management VLAN/VPN access. Serial settings depend on hardware; check the vendor manual. Avoid Telnet. Configurations, serial numbers, logs, DHCP leases, VPN details and packet captures may contain secrets or customer identifiers; keep them encrypted and redact before publishing.

## Troubleshooting sequence

    Physical link -> VLAN / bridge -> IP / ARP / IPv6 neighbor
                  -> routing -> firewall / ACL / NAT -> DNS / application

Check both directions. Counters may not represent hardware-offloaded, FastTrack or otherwise bypassed paths. An empty neighbor table or zero rule hits is not proof that a device is absent or a policy works.

## Automation

Use a known inventory of approved targets. OpenWrt: SSH plus ubus JSON; RouterOS: authenticated API/REST where supported or SSH; IOS XE: NETCONF/RESTCONF with supported YANG models or SSH. Prefer structured output, pinned dependencies, verified host keys and read-only commands. Never interpolate untrusted values into device CLI. Record device version, timestamp, command, exit/transport errors, output completeness and redacted results. A failed or unsupported command means unknown state, not a clean audit. Test changes in a disposable lab, not a production fleet.

See [Python network automation](python-network-automation.md) for a dry-run-first example, [configuration management](configuration-management.md) for inventory and drift, and [offline automation lab](automation-labs.md) for executable exercises.

## Practice labs

Use disposable pfSense or OPNsense VMs, a licensed/supported Junos virtual lab, an approved spare UniFi or EdgeRouter device, an OpenWrt VM, MikroTik CHR (license and features vary) and Cisco Modeling Labs or Packet Tracer (simulator coverage varies). Build an isolated two-client topology with separate management access. Record initial state, introduce a benign description change, verify it, revert it; then test VLAN membership, routing and approved firewall policy in separate exercises. Never connect an unreviewed lab image to production.

## Related reading

- [Network segmentation, VLANs and ACLs](../network-segmentation-dmz-acl-vlan.md)
- [Network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md)
- [Network TAPs and SPAN](../network-taps-and-packet-visibility.md)
- [Wireshark cheat sheet](../wireshark-cheatsheet.md)
- [General CLI field reference](../devhints-cli-field-reference.md)
- [Development environments](../../Programming/development-environment.md)
- [CLI programming and automation](../../Data-Engineering/CLI-Programming/README.md)
- [MITM detection and prevention](../mitm-detection-prevention.md)
