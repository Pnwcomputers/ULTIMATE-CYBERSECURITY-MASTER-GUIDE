# 🦈 Wireshark Advanced Capture & Protocol Reference

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Core Protocol Filters](#️-core-protocol-filters) · [Port-Based Filters](#-port-based-filters) · [IP & Subnet Filters](#-ip--subnet-filters) · [TCP Flag & State Filters](#-tcp-flag--state-filters) · [Security & Threat Detection Filters](#️-security--threat-detection-filters) · [Noise Reduction Filters](#-noise-reduction-filters)

> [!IMPORTANT]
> **Canonical filter library:** [Wireshark Master Filter List](./wireshark-master-filters.md) · [Field Cheat Sheet](./wireshark-cheatsheet.md) · [133-entry validated filter catalog](./wireshark-filter-catalog.tsv). This existing page remains the **advanced capture/hardware reference**. The examples below contain explanatory comments inside some fenced blocks; paste only the actual filter expression, **not** a comment or a complete block. Filter matches do not prove that an attack occurred. Verify remote capture commands and hardware features before use.

**Section index:** [Technical Documentation](README.md)

## 🎯 Purpose

Comprehensive Wireshark display and capture filter reference for network analysis, security operations, threat hunting, and protocol-specific capture (Bluetooth/BLE, Zigbee, WiFi, remote SSH streaming).

## ⚙️ Function

Organized by filter type: core protocol filters, port-based filters, IP/subnet filters, TCP flag and state analysis, security/threat detection patterns, noise reduction, remote SSH-to-Wireshark streaming, BLE/Bluetooth capture, Zigbee, MikroTik RouterOS sniffer, OpenWRT/tcpdump, and ready-to-paste starter filter sets for common scenarios.

## 🏆 Goal

Serve as a field reference for copy-paste-ready Wireshark filters during live network analysis, security assessments, and lab exercises - reducing time spent looking up syntax during active captures.

## 📋 When To Use

- Live packet analysis during penetration tests or incident response
- Analyzing brute-force/exfiltration traffic from tools like Bjorn (blue-team detection)
- Capturing and inspecting BLE, Bluetooth, or Zigbee traffic alongside hardware tools
- Setting up remote captures from routers (MikroTik, OpenWRT) via SSH
- Building Suricata/Zeek detection rules from real Wireshark captures

<div align="center">

**Complete Wireshark display and capture filter reference for network analysis and security operations**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Documentation](https://img.shields.io/badge/Documentation-Wireshark%20Filters-blue?style=for-the-badge)
![Network Analysis](https://img.shields.io/badge/Category-Network%20Analysis-green?style=for-the-badge)
![Security Operations](https://img.shields.io/badge/Use-Security%20Operations-orange?style=for-the-badge)

</div>

## 📑 Table Of Contents

- [Overview](#-overview)
- [Integrated Defensive Workflows: Wireless, DNS, MITM, VLANs & LAN TAPs](#️-integrated-defensive-workflows-wireless-dns-mitm-vlans--lan-taps)
- [Capture Visibility & Filter Order](#-capture-visibility--filter-order)
- [Capture Methods](#-capture-methods)
- [Core Protocol Filters](#️-core-protocol-filters)
- [Port-Based Filters](#-port-based-filters)
- [IP & Subnet Filters](#-ip--subnet-filters)
- [TCP Flag & State Filters](#-tcp-flag--state-filters)
- [Security & Threat Detection Filters](#️-security--threat-detection-filters)
- [Noise Reduction Filters](#-noise-reduction-filters)
- [Remote Capture Via SSH](#️-remote-capture-via-ssh)
- [BLE & Bluetooth Capture](#-ble--bluetooth-capture)
- [Zigbee Capture](#️-zigbee-capture)
- [MikroTik RouterOS Sniffer](#-mikrotik-routeros-sniffer)
- [OpenWrt & tcpdump Reference](#-openwrt--tcpdump-reference)
- [Minimum Starter Filter Sets](#-minimum-starter-filter-sets)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Document Info](#-document-info)
- [Best Practices Summary](#-best-practices-summary)
- [See Also](#-see-also)

## 🧭 Overview

This document provides a **comprehensive Wireshark filter reference** compiled from real-world network analysis, security assessments, and homelab operations. It covers display filters, capture filters, remote streaming, and protocol-specific analysis for wireless, Bluetooth, and IoT traffic.

**What You'll Find Here:**
- 📡 Core protocol and port-based display filters
- 🔍 IP, subnet, and TCP flag filters
- 🛡️ Security and threat detection filters
- 📉 Noise reduction for cleaner captures
- 🖥️ Remote SSH-to-Wireshark live streaming
- 📶 BLE/Bluetooth and Zigbee capture setup
- 🔧 MikroTik RouterOS and OpenWRT sniffer configs
- ⚡ Ready-to-paste minimum starter filter sets

---

### Focused Wi-Fi Deauthentication Analysis

For a protocol-level explanation of legitimate 802.11 disconnects versus forged deauthentication/disassociation, PMF, monitor-mode requirements, and passive detection filters, see the [Wi-Fi Deauthentication Detection Guide](./wifi-deauthentication-detection.md). An Ethernet or managed-mode capture typically cannot show raw 802.11 management frames.

<a id="integrated-defensive-workflows-wireless-dns-mitm-vlans--lan-taps"></a>
## 🛡️ Integrated Defensive Workflows: Wireless, DNS, MITM, VLANs & LAN TAPs

**Case-oriented companion:** [Wireshark Defensive Investigations](./wireshark-defensive-investigations.md) unifies the capture source, expected evidence, display filters, false positives and corrective controls. Use this page for advanced capture syntax and the [Master Filter List](./wireshark-master-filters.md) for the canonical filter library.

| Investigation | Wireshark Evidence | Guide |
|---|---|---|
| Deauth, disassociation & rogue AP | `wlan.fc.type_subtype == 0x0c`, beacons, channel and AP event log | [Deauth Detection](./wifi-deauthentication-detection.md) |
| Suspected Pwnagotchi/Evil-M5 behavior | SSID/BSSID security changes, AP logs and management frames | [Counter-Surveillance](./counter-surveillance-wireless-threats.md) |
| MITM / rogue gateway, DHCP or IPv6 RA | `arp`, `dhcp or bootp`, `icmpv6.type == 134` | [MITM Detection & Prevention](./mitm-detection-prevention.md) |
| DNS hijack and secure DNS | `dns`, `tcp.port == 853 or udp.port == 853` plus endpoint logs | [Secure DNS](./dns-hijacking-secure-dns.md) |
| VLAN/DMZ/ACL test | `vlan.id == 20`, owned positive/negative flows and firewall logs | [Segmentation & VLANs](./network-segmentation-dmz-acl-vlan.md) |
| Copper/fiber link visibility | Both directions, dropped frames, TAP/SPAN metadata | [Network TAPs & SPAN](./network-taps-and-packet-visibility.md) |
| Bluetooth LE packet capture | Nordic/TI/compatible RF PCAP vs BlueZ HCI trace | [Passive/Active BLE Sniffing](./bluetooth-passive-scanning-sniffing.md) |

**Do not equate filter hits with security verdicts.** Wired TAP/SPAN feeds do not yield arbitrary 802.11 management frames, BlueZ HCI is not over-the-air BLE capture, DoH does not expose plaintext DNS payload, and an unmanaged switch does not automatically mirror neighboring ports.

### Correlating IDS & Asset Inventory

A [unified Wazuh/Snort/nzyme/NetAlertX detection stack](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) produces **different types of evidence**. Snort requires a packet feed from an actual monitor source, nzyme uses compatible RF hardware, NetAlertX uses asset discovery and Wazuh receives normalized endpoint/sensor logs. A raw Wireshark capture should be retained and hashed where authorized, with explicit source/channel/VLAN and event timestamp. The [NetAlertX guide](./netalertx-device-discovery-monitoring.md) and [device-inventory comparison](./network-device-discovery-comparison.md) explain why a newly observed MAC address is not proof of an intruder.

<a id="capture-visibility--filter-order"></a>
## 🚨 Capture Visibility & Filter Order

![Wireshark process distinguishing interface or TAP capture visibility, optional capture filters, saved packet evidence, non-destructive display filters and analyst interpretation](../assets/diagrams/wireshark-capture-display-boundaries.svg)

*Conceptual capture sequence.* Capture filters determine which packets are **retained**; display filters change which already-captured packets are **shown**. Neither expands visibility beyond the selected interface, and a filter hit alone is not evidence of malicious activity.

## 📂 Capture Methods

Before filtering, choose the right capture mode for your scenario. The [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) documents capture options and hardware-dependent monitor-mode support. A TAP or SPAN only supplies the traffic selected at its configured observation point; see the [LAN TAP and SPAN guide](./network-taps-and-packet-visibility.md) for placement and capacity tradeoffs.

| Method | Use Case | Notes |
|--------|----------|-------|
| **Promiscuous mode** | Receive frames delivered to this interface | On a switched LAN, this does not make the switch send neighboring unicast traffic to your port |
| **Monitor mode** | Capture raw 802.11 frames when supported | Hardware, driver, and OS support vary; capture is channel-specific and may disconnect normal Wi-Fi service |
| **Port mirroring / SPAN** | Mirror configured switch traffic to a monitoring interface | Coverage depends on switch configuration; oversubscription or platform limits can drop packets |
| **Network TAP** | Copy traffic crossing one selected physical link | A TAP does not reveal paths outside that link; inline installation can interrupt service, and output/aggregation capacity must match expected traffic |
| **Remote SSH capture** | Live stream from router or remote device into Wireshark | See [Remote Capture](#️-remote-capture-via-ssh) section |

> ✅ **Tip:** Select promiscuous mode for a wired interface when needed, but remember that it cannot expose switched traffic the port never receives. For raw 802.11 frames, use monitor mode only when the adapter, driver, and OS support it; the capture remains limited to the tuned channel.

## 🗂️ Core Protocol Filters

These are Wireshark **display filters** - enter them in the filter bar after a capture is running or loaded.

### Transport Layer

```wireshark
tcp                    # All TCP traffic
udp                    # All UDP traffic
icmp                   # ICMP (ping, traceroute)
arp                    # ARP (address resolution, network mapping)
```

### Application Layer

```wireshark
dns                    # DNS queries and responses
dhcp                   # DHCPv4 traffic (legacy versions may use bootp)
http                   # HTTP (cleartext web traffic)
tls                    # TLS handshakes/records; application data is encrypted unless appropriate session secrets are supplied
ftp                    # FTP control channel
ftp-data               # FTP data transfer
smb || smb2            # SMB / Windows file sharing
ssh                    # SSH (filtered by protocol field)
```

### Wireless & IoT

```wireshark
wlan                   # 802.11 WiFi frames
eapol                  # EAP over LAN frames; may include WPA key-management exchanges
btle                   # Bluetooth Low Energy
btatt                  # BLE GATT operations (IoT attribute reads/writes)
smp                    # BLE Security Manager (pairing events)
wpan                   # 802.15.4 / Zigbee frames
zbee_nwk               # Zigbee network layer
zbee_zcl               # Zigbee cluster library (application layer)
```

## 🔌 Port-Based Filters

```wireshark
# Single port (either direction)
tcp.port == 443

# Multiple ports
tcp.port == 80 || tcp.port == 443

# Destination port only
tcp.dstport == 8080

# Source port only
tcp.srcport == 443

# Port range
(tcp.srcport >= 8000 && tcp.srcport <= 9000) || (tcp.dstport >= 8000 && tcp.dstport <= 9000)
```

### Common Port Reference

| Port | Protocol | Filter |
|------|----------|--------|
| 22 | SSH | `tcp.port == 22` |
| 25 | SMTP | `tcp.port == 25` |
| 53 | DNS | `udp.port == 53 \|\| tcp.port == 53` |
| 67/68 | DHCP | `dhcp` |
| 80 | HTTP | `http` |
| 110 | POP3 | `tcp.port == 110` |
| 143 | IMAP | `tcp.port == 143` |
| 443 | HTTPS | `tls` |
| 445 | SMB | `smb \|\| smb2` |
| 993 | IMAPS | `tcp.port == 993` |
| 995 | POP3S | `tcp.port == 995` |
| 3389 | RDP | `tcp.port == 3389` |
| 8291 | MikroTik Winbox | `tcp.port == 8291` |

## 🌐 IP & Subnet Filters

```wireshark
# Traffic from a specific source
ip.src == 192.168.1.100

# Traffic to a specific destination
ip.dst == 192.168.1.1

# Traffic to OR from an IP (either direction)
ip.addr == 192.168.1.100

# Entire subnet (CIDR)
ip.src == 192.168.1.0/24

# Exclude an IP from results
!(ip.addr == 192.168.1.1)

# Traffic between two specific hosts
ip.addr == 192.168.1.10 && ip.addr == 192.168.1.20

# Sources not inside three RFC1918 ranges (still includes loopback, link-local, multicast, etc.)
!(ip.src == 10.0.0.0/8) && !(ip.src == 172.16.0.0/12) && !(ip.src == 192.168.0.0/16)
```

## 🚩 TCP Flag & State Filters

```wireshark
# SYN only - connection initiations
tcp.flags.syn == 1 && tcp.flags.ack == 0

# SYN-ACK - handshake responses
tcp.flags.syn == 1 && tcp.flags.ack == 1

# RST - connection resets / failures
tcp.flags.reset == 1

# FIN - connection teardowns
tcp.flags.fin == 1

# PSH+ACK - push flag set (does not guarantee useful application payload)
tcp.flags.push == 1 && tcp.flags.ack == 1

# Retransmissions - packet loss / congestion indicator
tcp.analysis.retransmission

# Duplicate ACKs
tcp.analysis.duplicate_ack

# Zero window - receiver buffer full (performance issue)
tcp.analysis.zero_window
```

## 🛡️ Security & Threat Detection Filters

```wireshark
# TCP SYN without ACK - often a routine handshake; rate/context needed for scan triage
tcp.flags.syn == 1 && tcp.flags.ack == 0

# TCP resets - ordinary refusals and tear-downs also produce these
tcp.flags.reset == 1

# Large frames - common for ordinary data transfer, not evidence of exfiltration
frame.len > 1400

# Fragmented IP packets - possible evasion technique
ip.flags.mf == 1 || ip.frag_offset > 0

# Broadcast traffic - network discovery or flood
eth.dst == ff:ff:ff:ff:ff:ff

# ICMP echo request - normal ping and monitoring traffic
icmp.type == 8

# Decoded DNS over an unusual port (not a general tunneling detector)
dns && !(udp.port == 53) && !(tcp.port == 53)

# Decoded HTTP on a non-default port (common in legitimate services)
http && !(tcp.port == 80)

# Decoded TLS on non-default port (common in legitimate services)
tls && !(tcp.port == 443) && !(tcp.port == 8443)

# All ARP replies - independently validate claimed sender; not proof of spoofing
arp.opcode == 2

# Long DNS query names - weak heuristic; legitimate names may be long
dns.qry.name.len > 50
```

## 🔇 Noise Reduction Filters

Use these to strip background chatter and focus on relevant traffic.

```wireshark
# Exclude ARP and ICMP (noisy on busy LANs)
!(arp || icmp)

# Exclude Ethernet broadcast only (multicast is a separate category)
!(eth.dst == ff:ff:ff:ff:ff:ff)

# Exclude DHCPv4 noise
!(dhcp)

# Exclude LLMNR, mDNS, SSDP (Windows/IoT background noise)
!(udp.port == 5355 || udp.port == 5353 || udp.port == 1900)

# Exclude Spanning Tree Protocol
!(stp)

# Exclude NetBIOS Name Service
!(nbns)

# Show only your subnet's outbound internet traffic
ip.src == 192.168.1.0/24 && !(ip.dst == 192.168.1.0/24)

# Clean view - application traffic only, no management noise
(tcp || udp) && !(dhcp || nbns || ssdp || mdns || stp || arp)
```

## 🖥️ Remote Capture Via SSH

> [!WARNING]
> Redirected SSH PCAP streams must stay **byte-for-byte binary**, and remote shell startup messages can corrupt them. **PowerShell 7.4+** has different native-command byte-stream behavior than Windows PowerShell 5.1; do not rely on a legacy PowerShell text pipeline for binary PCAP capture. Prefer supported extcap/SSH remote capture, or collect with tcpdump on the sensor and transfer the file as a binary artifact. Pin the interface, exclude only *appropriate* management traffic, and limit duration and file size.

Stream live captures from a remote device directly into your local Wireshark instance.

### Basic SSH Streaming

```bash
# Linux/macOS - stream from a remote Linux device
ssh root@192.168.1.1 "tcpdump -i eth0 -U -s0 -c 1000 -w -" | wireshark -k -i -

# OpenWRT / GL.iNet router
ssh root@192.168.8.1 "tcpdump -i br-lan -U -s0 -c 1000 -w -" | wireshark -k -i -

# Apply a capture filter at source to reduce bandwidth
ssh root@192.168.1.1 "tcpdump -i eth0 -U -s0 -c 1000 -w - 'tcp port 80 or tcp port 443'" | wireshark -k -i -
```

### Windows

Use [PowerShell 7.4 or later](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines?view=powershell-7.4#using-native-commands-in-the-pipeline) for a native binary pipeline. Keep SSH diagnostics on stderr and use an explicitly authorized sensor account that can read the selected interface.

```powershell
# PowerShell 7.4+; substitute the authorized sensor account, host and interface.
ssh.exe capture-user@192.0.2.10 "tcpdump -i eth0 -U -s0 -c 1000 -w -" | & 'C:\Program Files\Wireshark\Wireshark.exe' -k -i -
```

### Save To File Instead

```bash
# Save a bounded remote capture locally (maximum about 30 MiB total; collect only in authorized scope)
ssh root@192.168.1.1 "timeout 300 tcpdump -i eth0 -s0 -C 10 -W 3 -w /tmp/capture.pcap"
scp root@192.168.1.1:/tmp/capture.pcap* /tmp/
```

> ✅ **Note:** `-U` flushes each packet immediately (required for live streaming). `-s0` captures the full packet without truncation.

## 📶 BLE & Bluetooth Capture

### Hardware Setup

| Hardware | Firmware / Software | Wireshark Integration |
|----------|---------------------|-----------------------|
| **nRF52840 Dongle** | Nordic nRF Sniffer firmware | Install nRF Sniffer for Wireshark plugin |
| **Ubertooth One** | Default (ubertooth-btle) | Pipe to pcap or use as live interface |

```bash
# Ubertooth - capture to pcap file, open in Wireshark after
ubertooth-btle -f -c /tmp/ble.pcap

# Ubertooth - live stream into Wireshark via a FIFO
# (add /tmp/pipe as a pipe interface in Wireshark and start the capture first;
#  map DLT 147 to btle under Preferences → Protocols → DLT_USER if prompted)
mkfifo /tmp/pipe
ubertooth-btle -f -c /tmp/pipe
```

### BLE Display Filters

```wireshark
# All BLE advertising packets
btle.advertising_header

# Filter by BLE device address (BD_ADDR)
btle.advertising_address == aa:bb:cc:dd:ee:ff

# BLE connection data events only
btle.data_header

# BLE pairing / security events
smp

# GATT read/write operations (IoT device interaction)
btatt

# HCI layer (host controller interface)
bthci_cmd || bthci_evt
```

## 🕸️ Zigbee Capture

### Hardware & Capture Tools

```bash
# KillerBee - capture on Zigbee channel 15
zbdump -c 15 -w /tmp/zigbee.pcap

# Scan for active Zigbee PANs
zbstumbler

# Replay a capture (active transmission - owned, isolated lab only)
zbreplay -c 15 -r /tmp/zigbee.pcap
```

### Zigbee Display Filters

```wireshark
# 802.15.4 / Zigbee base frames
wpan

# Zigbee network layer
zbee_nwk

# Zigbee application / cluster library
zbee_zcl

# Filter by Zigbee PAN ID
wpan.dst_pan == 0x1234
```

> ✅ **Tip:** Go to **Analyze → Decode As → IEEE 802.15.4** to decode Zigbee frames. Add your Zigbee network (and link) key under **Edit → Preferences → Protocols → ZigBee → Pre-configured Keys** (the IEEE 802.15.4 Decryption Keys table is for MAC-layer security such as Thread).

## 🔧 MikroTik RouterOS Sniffer

RouterOS has a built-in packet sniffer with its own syntax, separate from Wireshark display filters.

### Basic Sniffer Control

```routeros
# Configure and start the sniffer
/tool sniffer set filter-ip-protocol=tcp,udp,icmp filter-port=53,80,443,22 streaming-enabled=yes
/tool sniffer start

# View captured packets
/tool sniffer packet print

# Stop sniffer
/tool sniffer stop
```

### Protocol & Interface Filters

```routeros
# Web traffic only
/tool sniffer set filter-ip-protocol=tcp filter-port=80,443

# DNS only
/tool sniffer set filter-ip-protocol=udp filter-port=53

# SSH and management ports
/tool sniffer set filter-ip-protocol=tcp filter-port=22,23,8291

# Scope to a specific interface
/tool sniffer set filter-interface=ether1

# Scope to a specific subnet
/tool sniffer set filter-ip-address=192.168.1.0/24
```

### Firewall Logging Rules

> [!CAUTION]
> `add` puts a rule at the **bottom** of the list, below any drop rule, so a logging rule there may never match. Use `place-before=0` to put it first. Turn on [Safe Mode](https://manual.mikrotik.com/docs/getting-started/configuration-management/#work-safely-with-safe-mode) and save a backup before you change the `input` chain, because a wrong rule can lock you out.

```routeros
# Log HTTP/HTTPS (passthrough - does not block)
/ip firewall filter add chain=forward protocol=tcp dst-port=80,443 action=passthrough log=yes

# Log DNS queries
/ip firewall filter add chain=forward protocol=udp dst-port=53 action=passthrough log=yes

# Log SSH attempts
/ip firewall filter add chain=input protocol=tcp dst-port=22 action=passthrough log=yes

# Drop and log invalid state connections
/ip firewall filter add chain=input connection-state=invalid action=drop log=yes

# SYN flood basic protection: connections within the limit go back to your normal input rules; the rest are dropped.
# Do not use action=accept for the limit: on the input chain it would open the router's own services to the internet.
/ip firewall filter add chain=syn-limit limit=25,5:packet action=return
/ip firewall filter add chain=syn-limit action=drop log=yes
/ip firewall filter add chain=input protocol=tcp connection-state=new action=jump jump-target=syn-limit place-before=0

# View firewall log
/log print where topics~"firewall"
```

### Additional Monitoring Tools

```routeros
# Real-time interface traffic monitor
/tool torch interface=ether1

# Active connection tracking
/ip firewall connection print

# Interface bandwidth stats
/interface monitor-traffic interface=ether1

# Save the current log buffer to a file (writes traffic-log.txt)
/log print file=traffic-log
```

## 📋 OpenWrt & tcpdump Reference

```bash
# Basic capture to file
tcpdump -i eth0 -w /tmp/capture.pcap

# Capture with BPF filter (web traffic only)
tcpdump -i eth0 -w /tmp/web.pcap 'tcp port 80 or tcp port 443'

# DNS queries live
tcpdump -i eth0 -n udp port 53

# Live display, no file write, limit to 100 packets
tcpdump -i eth0 -n -c 100

# Read a saved .pcap
tcpdump -r /tmp/capture.pcap

# Filter a saved .pcap by host
tcpdump -r /tmp/capture.pcap host 10.0.1.100

# Count packets by source
tcpdump -r /tmp/capture.pcap -n | awk '{print $3}' | sort | uniq -c | sort -rn

# Stream live to Wireshark on your PC
ssh root@192.168.8.1 "tcpdump -i br-lan -U -s0 -w -" | wireshark -k -i -
```

## ⚡ Minimum Starter Filter Sets

Ready-to-paste filters for common scenarios.

| Scenario | Filter |
|----------|--------|
| **General troubleshooting** | `tcp \|\| udp.port == 53` |
| **Threat hunting** | `tcp.flags.syn == 1 \|\| tcp.flags.reset == 1 \|\| icmp \|\| dns` |
| **Isolate one device** | `ip.addr == 192.0.2.10` |
| **Reduce noise** | `!(arp \|\| icmp \|\| stp \|\| bootp \|\| mdns \|\| ssdp \|\| nbns)` |
| **Outbound internet only** | `ip.src == 192.168.1.0/24 && !(ip.dst == 192.168.0.0/16 \|\| ip.dst == 10.0.0.0/8 \|\| ip.dst == 172.16.0.0/12)` |
| **WPA handshake capture** | `eapol` |
| **BLE security assessment** | `btle \|\| smp \|\| btatt` |

## ⚠️ Security & Legal Disclaimer

### 🔴 Critical: Authorized Use Only

```text
⚠️ IMPORTANT: AUTHORIZED USE ONLY ⚠️

This documentation is provided for:

✅ AUTHORIZED USES:
   • Network troubleshooting and diagnostics on networks you own/administer
   • Authorized security assessments with written permission
   • Educational use in isolated lab environments
   • Wireless analysis on networks you own or have explicit authorization
   • Security research within legal and ethical boundaries
   • CTF competitions and authorized practice environments
   • Professional penetration testing with signed scope agreements

🚫 STRICTLY PROHIBITED:
   • Capturing or analyzing traffic on networks you do not own or manage
   • Intercepting communications without authorization
   • Cracking WiFi passwords on unauthorized networks
   • Using BLE/Zigbee capture against devices you do not own
   • Any activity violating the Computer Fraud and Abuse Act (CFAA)
   • Any activity violating the Wiretap Act (18 U.S.C. § 2511)
```

### Wireless & Packet Capture Legal Context

The legal treatment of packet capture depends on the communication, whether it is public or encrypted, the operator's role and consent, the purpose and scope of collection, and applicable federal and state law. Under [18 U.S.C. § 2511](https://uscode.house.gov/us/usc/t18/s2511/), intentional interception, disclosure, or use of communications can be prohibited, but the statute also contains consent, provider, publicly accessible communication, and specified radio-communication exceptions. The fact that a tool can capture a packet does not by itself establish whether capture is lawful.

The Wiretap Act is part of the Electronic Communications Privacy Act (ECPA), not a separate additional penalty scheme. Certain offenses under § 2511(1) carry a maximum of five years; that is not a blanket penalty for every packet capture. The [Computer Fraud and Abuse Act](https://uscode.house.gov/us/usc/t18/s1030/) and state laws may also apply depending on access, conduct, and jurisdiction, with penalties varying by offense.

For assessments, use written authorization and a defined scope as professional safeguards. Confirm that the authorization covers the interfaces, networks, time window, data types, storage, and disclosure plan. Authorization from a network owner may not resolve every issue involving third-party communications or other applicable law.

### Risk Mitigation

```text
✅ Mitigation Strategies:

Authorization:
• Always obtain written authorization before any capture
• Document scope, interfaces, and time windows
• Maintain authorization records for all client work

Technical Controls:
• Capture in isolated lab environments whenever possible
• Apply capture filters at source to minimize unintended data collection
• Delete captures containing sensitive data when no longer needed

Professional Standards:
• Follow ethical guidelines and responsible disclosure practices
• Maintain professional liability insurance for client work
• Document all activities thoroughly
• Consult legal counsel when uncertain about scope
```

## 🤝 Contributing

We welcome contributions from security professionals, researchers, and practitioners.

### Contribution Guidelines

**To Submit Additions or Corrections:**
1. Fork the repository
2. Add or update filters with tested examples
3. Include a brief description of use case and context
4. Submit a pull request with a clear description

**Documentation Standards:**

```markdown
# [Filter Category]

## Overview
Brief description of what these filters are for

## Filters
Tested filter syntax with inline comments

## Use Cases
Authorized scenarios where these filters apply

## Notes
Tips, caveats, hardware requirements
```

**All Contributions Must Include:**
- ✅ Tested filter syntax
- ✅ Clear use case description
- ✅ Authorization requirements noted where applicable
- ✅ Hardware or plugin dependencies documented

## 📚 Resources

### Wireshark Documentation

- **Wireshark Display Filter Reference**: https://www.wireshark.org/docs/dfref/
- **Wireshark Capture Filters (BPF)**: https://wiki.wireshark.org/CaptureFilters
- **Wireshark Wiki**: https://wiki.wireshark.org/
- [nRF Sniffer hardware and Wireshark integration](./bluetooth-passive-scanning-sniffing.md#capturing-raw-ble-with-dedicated-hardware)

### Protocol & Tool References

- **Ubertooth One**: https://github.com/greatscottgadgets/ubertooth
- **KillerBee (Zigbee)**: https://github.com/riverloopsec/killerbee
- **MikroTik Sniffer Docs**: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/packet-sniffer/

### Legal Resources

- **US-CERT**: https://www.cisa.gov/
- **CFAA Guidance**: https://www.justice.gov/jm/jm-9-48000-computer-fraud
- **EFF Legal Guide**: https://www.eff.org/issues/coders/reverse-engineering-faq

### Internal Links

- [🏠 Main Repository](../README.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)
- [🔍 OSINT Resources](../OSINT/README.md)
- [✅ Security Checklists](../Checklists/README.md)

## 📊 Document Info

```text
📁 Document:     wireshark.md
📖 Category:     Network Security / Packet Analysis
🔄 Last Reviewed: November 2026
👥 Maintained by: Pacific Northwest Computers (PNWC)
📝 Status:       Active
```

## 🎓 Best Practices Summary

### Always Remember

**Legal Requirements:**
- ✅ Written authorization before any capture on non-owned networks
- ✅ Compliance with CFAA, Wiretap Act, and local laws
- ✅ Responsible handling and deletion of captured data
- ✅ Proper scope documentation for client engagements

**Technical Safety:**
- ✅ Apply capture filters at source to reduce data collection footprint
- ✅ Use isolated lab or VM environments for analysis
- ✅ Delete pcap files containing sensitive data after analysis
- ✅ Never store captures containing credentials or PII unnecessarily

**Professional Ethics:**
- ✅ Act with integrity and transparency
- ✅ Protect confidential information discovered during captures
- ✅ Report vulnerabilities responsibly
- ✅ Follow industry standards and responsible disclosure

---

<div align="center">

<a id="related-files"></a>
## 📎 See Also

- [hcxtoolshashcat.md](hcxtoolshashcat.md) - hcxpcapngtool for converting WiFi captures to Hashcat format; Wireshark for verifying the EAPOL frames
- [Aircrack-ng_Commands.md](Aircrack-ng_Commands.md) - Aircrack-ng captures the .cap files that Wireshark can open and analyze
- [bjorn_pi.md](bjorn_pi.md) - Bjorn's brute-force and exfiltration traffic is exactly what Wireshark blue-team exercises analyze
- [evil_m5.md](evil_m5.md) - Evil-M5 EAPOL/deauth detection exercises benefit from parallel Wireshark verification
- [python.md](python.md) - Python Scapy scripts generate traffic that Wireshark can inspect and validate
- [../Mobile/mobile_pentest_sop.md](../Mobile/mobile_pentest_sop.md) - Mobile pentest SOP (Wardriving and BadUSB MITM captures analyzed in Wireshark/KeX)
- [../Mobile/OnePlus_A6003/Nethunter_SOP.md](../Mobile/OnePlus_A6003/Nethunter_SOP.md) - NetHunter KeX section runs Wireshark GUI on the phone over VNC
- [Network-CLI/protocols/README.md](Network-CLI/protocols/README.md) - Protocol library with packet diagrams and per-protocol display filters
- [Network-CLI/printables/README.md](Network-CLI/printables/README.md) - Printable US Letter Wireshark display-filter sheet
- [Threat Hunting](../IncidentResponse/threat-hunting.md): hunts that packet evidence can support

---

**🦈 Use Wireshark Responsibly: Always Obtain Authorization Before Capturing Traffic**

*Legal, ethical, and authorized use only.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **Capture only within a clearly authorized scope; interception laws and exceptions depend on the facts and jurisdiction.** ⚠️

⚠️ **Some Wiretap Act offenses carry up to five years; this is not a blanket penalty for packet capture.** ⚠️

⚠️ **For assessments, written authorization and a documented capture scope are strong professional safeguards.** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
