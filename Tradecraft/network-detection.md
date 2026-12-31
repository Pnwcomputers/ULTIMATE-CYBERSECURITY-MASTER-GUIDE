# 🚨 Network Detection & Packet Analysis - Deep Dive

## 🎯 Purpose

Network-based threat detection deep-dive - covering packet capture, Zeek/Suricata deployment, protocol anomaly detection, C2 traffic signatures, lateral movement network indicators, encrypted traffic analysis, and network forensics methodology.

**Integrated observability:** [Wazuh + Snort 3 + nzyme + Kismet + NetAlertX](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) separates wired packet signatures, wireless management frames, endpoint logs and device-presence changes. Place monitoring interfaces correctly with [LAN TAPs, SPAN & packet mirrors](../Documentation/network-taps-and-packet-visibility.md), validate with [Wireshark's cross-domain playbook](../Documentation/wireshark-defensive-investigations.md), and treat [NetAlertX](../Documentation/netalertx-device-discovery-monitoring.md) as asset inventory—not a passive packet recorder.

## ⚙️ Function

Covers: sensor placement strategy, tcpdump/tshark/Wireshark workflow, Zeek log analysis (conn.log, dns.log, ssl.log, JA3/JA3S), Suricata rule writing, DNS/HTTP/TLS anomaly detection, C2 beacon detection, lateral movement network patterns, and PCAP forensics at scale.

## 🏆 Goal

Enable blue team practitioners to build an effective network detection stack, write actionable detection rules, and perform network forensics investigation on captured traffic.

## 📋 When To Use

- Deploying Zeek + Suricata in a SOC or homelab NSM stack
- Writing Suricata rules or Zeek scripts for specific threat detection
- Investigating suspicious network traffic during an incident
- Baselining network behavior before a purple team exercise

> **Scope:** Network-based threat detection, packet capture and analysis, protocol anomaly detection, IDS/IPS tuning, traffic baselining, and network forensics methodology.

✅ **Related offensive-side checklists:** [Lateral Movement](../Checklists/Lateral-Movement.md) · [Command and Control](../Checklists/command-and-control.md)

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Detection Architecture](#️-detection-architecture)
- [Packet Capture Fundamentals](#-packet-capture-fundamentals)
  - [tcpdump Essentials](#tcpdump-essentials)
- [Wireshark Analysis](#-wireshark-analysis)
- [Zeek (Bro) For Detection](#-zeek-bro-for-detection)
- [Suricata IDS/IPS](#-suricata-idsips)
- [Protocol Anomaly Detection](#-protocol-anomaly-detection)
- [C2 Traffic Detection](#️-c2-traffic-detection)
- [Lateral Movement Detection](#️-lateral-movement-detection)
- [DNS-Based Detection](#-dns-based-detection)
- [Encrypted Traffic Analysis](#-encrypted-traffic-analysis)
- [Network Forensics](#-network-forensics)
- [Baselining & Anomaly Detection](#-baselining--anomaly-detection)
- [Windows-Native Network Detection Tools](#-windows-native-network-detection-tools)
- [References](#-references)
- [See Also](#-see-also)

<a id="detection-architecture"></a>
## 🏗️ Detection Architecture

![Network monitoring diagram distinguishing edge, DMZ and east-west capture points, source packet evidence, Zeek/Suricata event processing and SIEM review](../assets/diagrams/network-detection-sensor-coverage-and-evidence.svg)

*Conceptual visibility model.* A [managed switch SPAN configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/span.html) or a properly installed physical TAP is necessary to observe selected unrelated switched traffic. Compare [Zeek's logging architecture](https://docs.zeek.org/en/current/tutorial/logs.html) with [Suricata EVE JSON output](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html): an event log, an IDS alert and a PCAP are distinct evidence products. Test actual capture scope, packet drops and alert delivery before declaring coverage.

### Sensor Placement

**Capture methods:**

| Method | Pros | Cons |
|---|---|---|
| SPAN/mirror port | No inline risk, flexible | Can drop packets at high throughput |
| Network TAP | Hardware observation of a defined inline link | Physical installation, speed/duplex and sensor capacity matter; not universally lossless |
| Inline IPS | Active blocking possible | Single point of failure risk |
| Agent-based (EDR) | Per-host visibility | Coverage gaps on unmanaged devices |
| NetFlow/IPFIX | Low overhead, scalable | No payload - metadata only |

### NSM Stack Components

Separate raw captures, Zeek protocol logs, Suricata detection events and indexed SIEM alerts. A detector can miss traffic because its tap, mirror feed or interface never saw the packet.

```text
Raw Packets → [Capture] → [Parser/Decoder] → [Detection Engine] → [Alert/Log]
                                │
                                └──► [PCAP Storage for Forensics]
                                └──► [Flow Records for Trending]
                                └──► [Protocol Logs (Zeek)]
```

For output differences and version-dependent field availability, see the [official Zeek log catalog](https://docs.zeek.org/en/current/reference/logs/index.html). JA3/JA3S require appropriate version/package configuration and are not guaranteed default fields in every Zeek install. Packet metadata such as TLS SNI may also be absent or encrypted.

Common stacks:
- **Security Onion** - Zeek + Suricata + Elasticsearch + Kibana (full NSM)
- **Zeek + ELK** - Custom deployment
- **Arkime (Moloch)** - Full packet capture + search
- **ntopng** - Flow analysis and visualization

<a id="packet-capture-fundamentals"></a>
## 🌐 Packet Capture Fundamentals

### tcpdump Essentials

```bash
# Capture on interface, write to file
tcpdump -i eth0 -w capture.pcap

# Live display: timestamps, verbose decode, numeric addresses/ports (no DNS lookups)
tcpdump -i eth0 -tttt -vv -n

# Save packets for later analysis; packet timestamps are stored in the pcap
tcpdump -i eth0 -w capture.pcap

# Capture specific host
tcpdump -i eth0 host 192.168.1.100 -w host.pcap

# Capture specific port
tcpdump -i eth0 port 443 -w tls.pcap

# Capture subnet
tcpdump -i eth0 net 192.168.1.0/24

# Capture traffic between two hosts
tcpdump -i eth0 host 192.168.1.10 and host 192.168.1.20

# Capture non-standard ports (suspicious outbound)
tcpdump -i eth0 'tcp and not port 80 and not port 443 and not port 22' -w suspicious.pcap

# Capture by TCP flags
tcpdump -i eth0 'tcp[tcpflags] & tcp-syn != 0'   # SYN packets
tcpdump -i eth0 'tcp[tcpflags] == tcp-rst'        # RST only

# Capture DNS
tcpdump -i eth0 port 53 -nn

# Rotate by 100MB of recorded file size; tcpdump appends numeric suffixes
# (e.g. capture.pcap, capture.pcap1). Set retention separately.
tcpdump -i eth0 -C 100 -w capture.pcap

# Read and filter existing PCAP
tcpdump -r capture.pcap -n 'host 192.168.1.100 and port 443'
```

### tshark (CLI Wireshark)

```bash
# Display summary of packets
tshark -r capture.pcap

# Follow TCP stream
tshark -r capture.pcap -q -z follow,tcp,ascii,0

# Extract HTTP hosts
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri

# Extract DNS queries
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn

# Extract TLS SNI
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name

# Export objects (HTTP files)
tshark -r capture.pcap --export-objects http,/tmp/extracted/

# Statistics: conversations
tshark -r capture.pcap -q -z conv,tcp

# Statistics: protocol hierarchy
tshark -r capture.pcap -q -z io,phs

# Filter and convert
tshark -r large.pcap -Y "ip.addr == 10.0.0.1" -w filtered.pcap
```

<a id="wireshark-analysis"></a>
## 🌐 Wireshark Analysis

### Essential Display Filters

```
# Basic host/port
ip.addr == 192.168.1.100
ip.src == 192.168.1.100
tcp.port == 4444
udp.port == 53

# TCP flags
tcp.flags.syn == 1 && tcp.flags.ack == 0   # SYN scan detection
tcp.flags.reset == 1                         # Connection resets
tcp.flags == 0x002                           # SYN only

# HTTP
http.request.method == "POST"
http.response.code == 200
http.host contains "suspicious"
http.user_agent contains "curl"

# DNS
dns.qry.name contains "evil"
dns.qry.type == 16                           # TXT records
dns.resp.len > 200                           # Unusually large DNS responses (DNS tunnel)

# TLS
tls.handshake.type == 1                      # ClientHello
tls.handshake.extensions_server_name contains "evil"
!tls && tcp.port == 443                      # Non-TLS on 443 (suspicious)

# SMB
smb2.cmd == 5                                # SMB2 Create (file open/create)
smb2.filename contains ".exe"

# Kerberos
kerberos.msg_type == 10                      # AS-REQ
kerberos.msg_type == 12                      # TGS-REQ (Kerberoasting) - RFC 4120 type 12, not 30

# ICMP tunneling indicators
icmp && frame.len > 100                      # Unusually large ICMP (tunnel)

# Long connections (C2 beacons)
tcp.time_relative > 300 && tcp.len < 100     # Long idle connection with small data
```

### Wireshark Analysis Workflow

```text
1. Protocol Hierarchy Statistics
   Statistics → Protocol Hierarchy
   → Identify unexpected protocols (IRC, Tor, non-standard high ports)

2. Conversations
   Statistics → Conversations → TCP/UDP/IP
   → Sort by bytes: find data exfiltration candidates
   → Sort by duration: find long-lived C2 connections

3. Endpoints
   Statistics → Endpoints
   → Identify unexpected external IPs

4. Follow TCP/UDP Stream
   Right-click packet → Follow → TCP Stream
   → Read full session content

5. Expert Info
   Analyze → Expert Information
   → Find anomalies: malformed packets, retransmissions, unusual sequences

6. IO Graph
   Statistics → IO Graph
   → Visualize traffic patterns, identify beacon timing
```

<a id="zeek-bro-for-detection"></a>
## 🚨 Zeek (Bro) For Detection

Zeek generates high-fidelity protocol logs from network traffic - far more useful than raw PCAPs for detection at scale.

### Key Log Files

| Log | Contents |
|---|---|
| `conn.log` | All connections: src/dst IP, port, bytes, duration, state |
| `dns.log` | DNS queries and responses |
| `http.log` | HTTP requests: method, host, URI, user-agent, response code |
| `ssl.log` | TLS metadata: SNI, issuer, JA3/JA3S fingerprints |
| `files.log` | Files transferred: MD5/SHA1/SHA256, MIME type |
| `x509.log` | Certificate details |
| `smtp.log` | Email metadata |
| `notice.log` | Zeek-generated alerts |
| `weird.log` | Protocol anomalies |
| `analyzer.log` | Protocol mismatches and analyzer errors (replaced `dpd.log` in Zeek 8) |

### Zeek Log Analysis With zeek-cut

```bash
# Extract columns from Zeek logs
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto orig_bytes resp_bytes duration

# Find long-duration, low-byte connections (C2 heartbeat)
cat conn.log | zeek-cut duration orig_bytes resp_bytes id.orig_h id.resp_h id.resp_p \
  | awk '$1 > 300 && $2 < 1000 {print}' | sort -rn

# Find connections to new/rare IPs
cat conn.log | zeek-cut id.resp_h | sort | uniq -c | sort -n | head -20

# DNS: find high-volume query sources
cat dns.log | zeek-cut id.orig_h query | sort | uniq -c | sort -rn | head -20

# DNS: find long domain names (DGA or DNS tunnel)
cat dns.log | zeek-cut query | awk 'length($0) > 50' | sort | uniq

# HTTP: find non-browser user agents
cat http.log | zeek-cut id.orig_h user_agent uri | grep -v "Mozilla" | head -20

# TLS: extract JA3 fingerprints (ja3/ja3s fields require the optional JA3 Zeek package; not in default ssl.log)
cat ssl.log | zeek-cut id.orig_h id.resp_h server_name ja3 ja3s | head -20

# Files: find executables downloaded
cat files.log | zeek-cut mime_type sha256 filename id.orig_h id.resp_h \
  | grep -i "application/x-dosexec\|application/x-executable"
```

### Zeek Detection Scripts

```zeek
# Custom notice types must be declared before use (Notice::Weird is not a notice type)
redef enum Notice::Type += { Possible_C2_Beacon, External_DNS };

# Detect long-duration, low-data connections (C2 beacon indicator)
event connection_state_remove(c: connection) {
    if (c$duration > 5 min && c$orig$size < 10000 && c$resp$size < 10000) {
        NOTICE([$note=Possible_C2_Beacon,
                $msg=fmt("Possible C2 beacon: %s -> %s:%s duration=%s",
                    c$id$orig_h, c$id$resp_h, c$id$resp_p, c$duration),
                $conn=c]);
    }
}

# Detect DNS sent to external resolvers on standard port 53.
# Maintain Site::local_nets for the organization's approved resolver ranges.
event new_connection(c: connection) {
    if (c$id$resp_p == 53/tcp || c$id$resp_p == 53/udp) {
        if (c$id$resp_h !in Site::local_nets) {
            NOTICE([$note=External_DNS,
                    $msg=fmt("DNS to external server: %s", c$id$resp_h),
                    $conn=c]);
        }
    }
}
```

### JA3 / JA3S Fingerprinting

JA3 fingerprints TLS ClientHello; JA3S fingerprints the ServerHello. Useful for identifying malware families regardless of C2 IP/domain rotation.

```bash
# Extract JA3 from PCAP
ja3 -a capture.pcap

# Look up known malicious JA3 hashes
# https://sslbl.abuse.ch/ja3-fingerprints/
# https://github.com/salesforce/ja3

# Example from the abuse.ch SSLBL JA3 list (ja3_fingerprints.csv, last updated 2021-08-03):
# 51c64c77e60f3980eea90869b68c58a8 - listed as Dridex
# JA3 values depend on the client OS and TLS library, collide with benign software,
# and that list has not been updated since 2021. Validate any hash against current
# threat intel before treating a match as a malware-family attribution.

# Search in Zeek ssl.log
cat ssl.log | zeek-cut ja3 id.orig_h server_name | grep "51c64c77e60f3980eea90869b68c58a8"
```

<a id="suricata-idsips"></a>
## 🚨 Suricata IDS/IPS

### Rule Structure

```
action proto src_ip src_port direction dst_ip dst_port (options)

# Example rules (each line but the last needs a trailing \ or Suricata rejects the rule):

# Detect Cobalt Strike default stager request
alert http $HOME_NET any -> $EXTERNAL_NET any ( \
    msg:"CS Default Stager URI"; \
    flow:established,to_server; \
    http.uri; \
    content:"/ca"; \
    depth:3; \
    http.user_agent; \
    content:"Mozilla/5.0 (compatible\; MSIE 9.0\; Windows NT 6.1\; WOW64\; Trident/5.0\; BOIE9\;ENUS)"; \
    classtype:trojan-activity; \
    sid:9000001; \
    rev:1; \
)

# Detect a query using one of these uncommon suffixes; this does not inspect TXT records or response size.
alert dns any any -> any any ( \
    msg:"DNS Query for Listed Uncommon Suffix - Investigate"; \
    dns.query; \
    pcre:"/\.(onion|bit|bazar|coin|lib|emc|cyb|fur|bbs|geek)$/i"; \
    classtype:policy-violation; \
    sid:9000002; \
    rev:1; \
)

# Detect PowerShell download cradle
alert http $HOME_NET any -> $EXTERNAL_NET any ( \
    msg:"PowerShell Download Cradle"; \
    flow:established,to_server; \
    http.user_agent; \
    content:"PowerShell"; \
    nocase; \
    classtype:trojan-activity; \
    sid:9000003; \
    rev:1; \
)
```

### Rule Management

```bash
# Update Suricata rules
suricata-update

# List available rule sources
suricata-update list-sources

# Enable specific sources
suricata-update enable-source et/open        # Emerging Threats (free)
suricata-update enable-source et/pro         # Emerging Threats Pro
suricata-update enable-source abuse.ch/sslbl-blacklist # abuse.ch SSL Blacklist

# Test rules against PCAP
suricata -r capture.pcap -l /tmp/logs/ -c /etc/suricata/suricata.yaml

# Test configuration and rule syntax (--engine-analysis reports rule/engine analysis, it is not the syntax test)
suricata -T -c /etc/suricata/suricata.yaml
```

### Performance Tuning

```yaml
# /etc/suricata/suricata.yaml key settings

# Set home network
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]"

# Threading
# Suricata 8 uses a dictionary format for cpu-affinity; the older list format
# (- management-cpu-set:) is still accepted (see the Suricata 8 upgrade notes)
threading:
  set-cpu-affinity: yes
  cpu-affinity:
    management-cpu-set:
      cpu: [0]
    worker-cpu-set:
      cpu: ["all"]

# AF-Packet (high-performance capture)
af-packet:
  - interface: eth0
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    ring-size: 200000
```

<a id="protocol-anomaly-detection"></a>
## 🚨 Protocol Anomaly Detection

### HTTP Anomalies

```bash
# Non-standard user agents
cat http.log | zeek-cut user_agent | sort | uniq -c | sort -rn
# Alert: curl, python-requests, Go-http-client, empty UA

# Unusually large POST bodies (data staging/exfil)
cat http.log | zeek-cut method request_body_len id.orig_h uri \
  | awk '$1 == "POST" && $2 > 1000000 {print}'

# HTTP on ports other than 80/8080
cat conn.log | zeek-cut service id.resp_p id.orig_h id.resp_h \
  | awk '$1 == "http" && $2 != 80 && $2 != 8080 {print}'

# Beacon-like regular intervals
# Analyze conn.log with Python to detect low standard deviation in intervals
python3 analyze_beacon.py   # script below reads ./conn.log; edit its jitter threshold (0.15) in code
```

### SMB Anomalies

```bash
# SMB lateral movement indicators
# Zeek smb_files.log
cat smb_files.log | zeek-cut id.orig_h id.resp_h name action \
  | grep -i "\.exe\|\.dll\|\.ps1\|\.bat"

# SMB tree connects (share mappings) per source - a spray/enumeration lead, not login results
cat smb_mapping.log | zeek-cut id.orig_h id.resp_h path \
  | sort | uniq -c | sort -rn

# Admin share access
cat smb_mapping.log | zeek-cut path | grep -i "admin\$\|c\$\|ipc\$"
```

### Kerberos Anomalies

```bash
# Kerberoasting: TGS-REQ for RC4-encrypted service tickets
# Look for encryption type 23 (RC4-HMAC) in TGS-REQ
cat kerberos.log | zeek-cut id.orig_h request_type cipher service \
  | awk '$2 == "TGS" && $3 == "rc4-hmac" {print}'

# Review domain-controller Event 4768 records with Pre-Authentication Type 0.
# Type 0 means the TGT request used no pre-authentication; verify the account setting
# and context before treating it as an AS-REP Roasting exposure.
# KDC_ERR_PREAUTH_REQUIRED means the KDC requires additional pre-authentication;
# it is not evidence that an account permits requests without pre-authentication.

# Golden Ticket: Kerberos ticket with unusually long validity
# Detect via Windows Event ID 4769 + ticket options analysis
```

<a id="c2-traffic-detection"></a>
## ⚔️ C2 Traffic Detection

### Beacon Interval Analysis

```python
#!/usr/bin/env python3
"""
Detect beaconing behavior from Zeek conn.log
Looks for connections with low jitter (consistent interval)
"""
import sys
from collections import defaultdict
import statistics

connections = defaultdict(list)

with open('conn.log') as f:
    for line in f:
        if line.startswith('#'):
            continue
        fields = line.strip().split('\t')
        if len(fields) < 6:
            continue
        ts, src, dst, dport = float(fields[0]), fields[2], fields[4], fields[5]
        key = (src, dst, dport)
        connections[key].append(ts)

# Analyze intervals
for (src, dst, dport), timestamps in connections.items():
    if len(timestamps) < 10:  # Need enough data points
        continue
    
    timestamps.sort()
    intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
    
    mean_interval = statistics.mean(intervals)
    stdev_interval = statistics.stdev(intervals) if len(intervals) > 1 else 0
    jitter_ratio = stdev_interval / mean_interval if mean_interval > 0 else 0
    
    # Low jitter + regular interval = potential beacon
    if jitter_ratio < 0.15 and 30 < mean_interval < 3600 and len(timestamps) > 15:
        print(f"[BEACON?] {src} -> {dst}:{dport} | "
              f"interval={mean_interval:.1f}s | jitter={jitter_ratio:.3f} | "
              f"count={len(timestamps)}")
```

### Domain Generation Algorithm (DGA) Detection

```python
#!/usr/bin/env python3
"""
Simple DGA domain detection using entropy and n-gram analysis
"""
import math
from collections import Counter

def calculate_entropy(domain):
    """Shannon entropy of domain string"""
    if not domain:
        return 0
    counter = Counter(domain)
    length = len(domain)
    return -sum((count/length) * math.log2(count/length) 
                for count in counter.values())

def is_dga_candidate(domain):
    """Heuristic DGA detection"""
    parts = domain.split('.')
    if len(parts) < 2:
        return False
    
    label = parts[0]  # Check leftmost label
    
    # DGA indicators:
    # 1. High entropy (random-looking)
    entropy = calculate_entropy(label)
    if entropy > 3.5:
        return True
    
    # 2. Unusual length (DGA often 10-25 chars)
    if 10 <= len(label) <= 25:
        # 3. High consonant ratio
        consonants = sum(1 for c in label.lower() if c in 'bcdfghjklmnpqrstvwxyz')
        if consonants / len(label) > 0.7:
            return True
    
    return False

# Process Zeek DNS log
with open('dns.log') as f:
    for line in f:
        if line.startswith('#'):
            continue
        fields = line.strip().split('\t')
        if len(fields) < 10:
            print(f"[skip] malformed Zeek DNS row: expected at least 10 columns, got {len(fields)}")
            continue
        query = fields[9]
        if query == "-":
            continue
        if is_dga_candidate(query):
            print(f"[DGA?] {query}")
```

<a id="lateral-movement-detection"></a>
## ⚔️ Lateral Movement Detection

### Network Indicators

```bash
# Detect port scanning (many connections to many ports)
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p conn_state \
  | awk '$4 == "REJ" || $4 == "S0"' \
  | awk '{print $1" "$2}' | sort | uniq -c | sort -rn | head -20

# Detect SMB spread (one host connecting to many via SMB)
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p \
  | awk '$3 == 445' \
  | awk '{print $1" "$2}' | sort -u \
  | awk '{print $1}' | sort | uniq -c | sort -rn

# WMI lateral movement (DCOM port 135 + dynamic high ports)
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service \
  | awk '$3 == 135 || ($3 > 49152 && $4 == "dce_rpc")'
```

### Windows Event Log Correlation

```powershell
# Review NTLM network logons; these events do not prove pass-the-hash.
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-24)}
foreach ($event in $events) {
    [xml]$xml = $event.ToXml()
    $fields = @{}
    foreach ($item in @($xml.Event.EventData.Data)) {
        $fields[[string]$item.Name] = [string]$item.InnerText
    }
    if ($fields.LogonType -eq '3' -and
        $fields.AuthenticationPackageName -eq 'NTLM') {
        [pscustomobject]@{
            Time         = $event.TimeCreated
            SourceIP     = $fields.IpAddress
            Workstation  = $fields.WorkstationName
            TargetUser   = $fields.TargetUserName
            LogonProcess = $fields.LogonProcessName
        }
    }
}

# Review service-install events; event 7045 is not specific to PsExec.
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddHours(-24)} |
    Select-Object TimeCreated, Message
```

<a id="dns-based-detection"></a>
## 🚨 DNS-Based Detection

### DNS Tunneling Detection

DNS tunneling encodes data in DNS queries/responses to exfiltrate data or establish C2 over DNS.

```bash
# High-frequency queries to single domain (tunnel indicator)
cat dns.log | zeek-cut query id.orig_h \
  | awk '{print $2" "$1}' | sort | uniq -c \
  | awk '{print $1" "$2" "$3}' | sort -rn | head -20

# Long subdomain labels (data encoded in subdomain)
cat dns.log | zeek-cut query \
  | awk -F. '{if(length($1) > 30) print}' | sort | uniq

# High entropy subdomains (random-looking = encoded data)
cat dns.log | zeek-cut query | python3 -c "
import sys, math
from collections import Counter

for line in sys.stdin:
    domain = line.strip()
    sub = domain.split('.')[0]
    if len(sub) < 8:
        continue
    counts = Counter(sub)
    entropy = -sum((v/len(sub)) * math.log2(v/len(sub)) for v in counts.values())
    if entropy > 3.8:
        print(f'{entropy:.2f} {domain}')
"

# DNS query type distribution anomalies
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -rn
# Alert: unusually high NULL, TXT, or MX query counts
```

### DNS RPZ (Blocking At Resolver)

```bash
# Configure Response Policy Zone in Unbound/BIND
# Block known malicious domains via threat intel feed

# Unbound RPZ integration
# /etc/unbound/unbound.conf
server:
    # RPZ is ignored unless the respip module is loaded first
    module-config: "respip validator iterator"
rpz:
    name: "rpz.local"
    zonefile: "/etc/unbound/rpz.zone"
    rpz-log: yes

# Generate RPZ zone from Abuse.ch feed
# Download to a temporary file, so a failed download cannot empty the zone you are using
sudo cp -a /etc/unbound/rpz.zone /etc/unbound/rpz.zone.bak 2>/dev/null
curl -fsS https://urlhaus.abuse.ch/downloads/rpz/ -o /tmp/rpz.zone && test -s /tmp/rpz.zone \
  && sudo install -m 644 /tmp/rpz.zone /etc/unbound/rpz.zone \
  && sudo unbound-checkconf && sudo unbound-control reload
```

<a id="encrypted-traffic-analysis"></a>
## 🔐 Encrypted Traffic Analysis

Even without decryption, encrypted traffic metadata reveals a lot.

### TLS Metadata Analysis

```bash
# Certificate validity - self-signed or very short validity (C2 indicator)
# Current Zeek x509.log uses "fingerprint" (older releases logged "id"); fields are tab-separated
cat x509.log | zeek-cut fingerprint certificate.subject certificate.issuer certificate.not_valid_after \
  | awk -F'\t' '$2 == $3 {print "[SELF-SIGNED]", $1, $2}'

# Certificates issued minutes/hours ago (fresh C2 infra)
cat x509.log | zeek-cut certificate.not_valid_before fingerprint \
  | sort | tail -n 20

# Look for C2-typical certificate patterns
# C2 certs often have:
#   - Generic CN (mail.microsoft.com, update.windows.com - lookalikes)
#   - Issued by Let's Encrypt to newly registered domain
#   - Short validity (90 day LE certs are normal, but combined with other IOCs...)
# ssl.log omits issuer unless SSL::log_include_server_certificate_subject_issuer=T is set
cat ssl.log | zeek-cut id.resp_h server_name issuer \
  | grep "Let's Encrypt" | head -20
```

### Traffic Volume Fingerprinting

```bash
# Even without payload, packet sizes reveal protocol
# SSH: 64-1500 byte packets in regular patterns
# HTTPS: variable, bursty
# C2 beacon: small consistent check-ins, larger response bursts

# Extract packet size distribution per flow
tshark -r capture.pcap -T fields -e ip.src -e ip.dst -e tcp.dstport -e frame.len \
  | awk '{print $1"->"$2":"$3, $4}' | sort
```

<a id="network-forensics"></a>
## 🌐 Network Forensics

### Incident Response Packet Capture

```bash
# Capture traffic from suspected compromised host
tcpdump -i eth0 host SUSPECT_IP -w /evidence/suspect_$(date +%Y%m%d_%H%M%S).pcap

# Capture all traffic (ring buffer - last 10GB retained)
tcpdump -i eth0 -C 1000 -W 10 -w /evidence/ring_capture.pcap   # strftime names apply only with -G

# Extract all files from HTTP traffic
tcpflow -r capture.pcap -o /evidence/extracted/ -e http   # scanner name is "http"

# Reconstruct TCP sessions
tcpflow -r capture.pcap -o /evidence/sessions/ 'host SUSPECT_IP'
```

### PCAP Analysis Workflow (Incident)

```
1. Frame overview
   tshark -r capture.pcap -q -z io,phs

2. Identify all communicating hosts
   tshark -r capture.pcap -q -z conv,ip | sort -k1 -rn | head -30

3. Extract all DNS queries
   tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort -u

4. Extract all HTTP hosts + URIs
   tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri

5. Extract all TLS SNI
   tshark -r capture.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.extensions_server_name | sort -u

6. Identify data exfiltration candidates
   # Adds up bytes per direction and lists anything over 1 MB. (-z conv,tcp prints sizes like "2005 kB", which awk cannot compare.)
   tshark -r capture.pcap -T fields -e ip.src -e ip.dst -e frame.len \
     | awk '{b[$1" -> "$2]+=$3} END {for (k in b) if (b[k] > 1000000) print b[k], k}' | sort -rn

7. Extract files
   tshark -r capture.pcap --export-objects http,/tmp/files/
   tshark -r capture.pcap --export-objects smb,/tmp/smb_files/

8. Hash extracted files
   sha256sum /tmp/files/* | tee /evidence/file_hashes.txt

9. Submit hashes to VirusTotal
   while read hash file; do vt file $hash; done < /evidence/file_hashes.txt
```

### Arkime (Full PCAP Search)

```bash
# Arkime provides indexed full-packet search at scale

# Search queries in Arkime UI:
ip.src == 192.168.1.100
http.uri == "/malicious/path"
tls.ja3 == "51c64c77e60f3980eea90869b68c58a8"
host.dns == "evil.domain.com"
port.dst == 4444

# Export PCAP from Arkime for specific session
# Via API (Arkime's viewer API uses HTTP digest auth; see https://arkime.com/api)
curl --digest -u USER "http://arkime:8005/api/sessions/pcap/session.pcap?date=-1&ids=SESSIONID" -o session.pcap
```

<a id="baselining--anomaly-detection"></a>
## 🚨 Baselining & Anomaly Detection

### Establish Normal Behavior

```bash
# Baseline: which external IPs does each internal host talk to?
cat conn.log | zeek-cut id.orig_h id.resp_h \
  | awk '!($2 ~ /^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/)' \
  | sort | uniq > baseline_external_connections.txt

# Baseline: normal ports in use
cat conn.log | zeek-cut id.resp_p service | sort | uniq -c | sort -rn > baseline_ports.txt

# Baseline: DNS resolvers used
cat dns.log | zeek-cut id.resp_h | sort | uniq -c | sort -rn
# Alert on non-standard resolvers (8.8.8.8 from internal hosts = DNS bypass)

# Baseline: normal process network connections (via EDR telemetry)
# Look for new/unusual processes making network connections
```

### Statistical Anomaly Detection

```python
#!/usr/bin/env python3
"""
Flag hosts with connection counts outside 3 standard deviations
from the daily baseline
"""
import statistics
from collections import Counter

# Load today's connection counts per source IP
with open('conn.log') as f:
    src_ips = [line.split('\t')[2] for line in f if not line.startswith('#')]

today_counts = Counter(src_ips)

# Compare against baseline (load from database or previous period)
# baseline_mean and baseline_stdev would come from historical data
baseline_mean = 500
baseline_stdev = 150
threshold = baseline_mean + (3 * baseline_stdev)

for ip, count in today_counts.most_common():
    if count > threshold:
        print(f"[ANOMALY] {ip}: {count} connections (threshold: {threshold:.0f})")
```

<a id="windows-native-network-detection-tools"></a>
## 🚨 Windows-Native Network Detection Tools

The sections above are Linux/NSM-stack heavy. This section covers the native Windows toolset - what you use when you're on a Windows endpoint or domain without a full Security Onion deployment.

### Netsh - Built-in Packet Capture

`netsh trace` is a built-in Windows packet-capture mechanism that writes `.etl` files. Convert the output to pcapng before opening it in Wireshark, and retain the original ETL when packet-drop or component-path details matter.

```powershell
# Start a capture - no third-party tools needed
netsh trace start capture=yes tracefile=C:\Temp\capture.etl maxsize=500 overwrite=yes

# Capture filtered to specific IP
netsh trace start capture=yes IPv4.Address=192.168.1.100 tracefile=C:\Temp\host_capture.etl

# Capture on specific interface
netsh trace start capture=yes CaptureInterface="Ethernet" tracefile=C:\Temp\eth_capture.etl

# Stop capture
netsh trace stop

# Convert .etl to .pcap for Wireshark analysis
# Method 1: etl2pcapng (Microsoft tool)
etl2pcapng.exe capture.etl capture.pcapng

# Method 2: pktmon (Windows 10 2004+ built-in)
pktmon start --capture --file-name C:\Temp\pktmon.etl
pktmon stop
pktmon etl2pcap C:\Temp\pktmon.etl --out C:\Temp\capture.pcapng
```

### pktmon - Windows Packet Monitor

`pktmon` is built into Windows 10 (2004+) and Windows Server 2019+. More capable than netsh trace for live filtering.

```powershell
# List network components (adapters, switches, filters)
pktmon list

# Capture all traffic
pktmon start --capture

# Filter to specific port (e.g., catch C2 on unusual port)
pktmon filter add -p 4444
pktmon filter add -p 8080
pktmon start --capture

# Filter to specific IP
pktmon filter add -i 192.168.1.100
pktmon start --capture

# Real-time display (like tcpdump on Windows)
pktmon start --capture --pkt-size 0 --log-mode real-time

# Stop and convert
pktmon stop
pktmon etl2pcap pktmon.etl --out capture.pcapng
pktmon etl2txt pktmon.etl          # Human-readable text output

# Show current filters
pktmon filter list

# Clear filters
pktmon filter remove
```

### TCPView - Live Connection Monitoring

Sysinternals TCPView shows all active TCP/UDP connections with the owning process - essential for spotting C2 beacons in real time.

```powershell
# Install via winget
winget install Microsoft.Sysinternals.TCPView

# Or download directly from Sysinternals Live
\\live.sysinternals.com\tools\tcpview.exe

# What to look for:
# - Processes making unexpected outbound connections
# - ESTABLISHED connections to unusual ports (4444, 8080, 8443, etc.)
# - Processes with LISTEN on unexpected ports (backdoor listener)
# - svchost.exe connecting to non-Microsoft IPs
# - Short-lived connections at regular intervals (beacon pattern)
```

### Defender For Endpoint - Network Telemetry (KQL)

Microsoft Defender for Endpoint captures network events per-process. Hunt via the Advanced Hunting console in the M365 Defender portal.

```kusto
// Review unusual-port activity; connection records need corroboration with alerts and endpoint context.
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemotePort !in (80, 443, 53, 8080, 8443)
| where InitiatingProcessFileName !in~ ("svchost.exe", "lsass.exe", "services.exe")
| summarize count(), RemotePorts=make_set(RemotePort) by
    DeviceName, InitiatingProcessFileName, RemoteIP
| where count_ > 5
| order by count_ desc

// Hunt for recurring connections; a timing pattern is only a review lead.
DeviceNetworkEvents
| where Timestamp > ago(1h) and ActionType == "ConnectionSuccess"
| summarize
    ConnectionCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort
| extend DurationSeconds = datetime_diff('second', LastSeen, FirstSeen)
| where ConnectionCount > 10 and DurationSeconds > 300
| extend ConnectionsPerMinute = ConnectionCount * 60.0 / DurationSeconds
| where ConnectionsPerMinute between (0.5 .. 5.0)
| order by ConnectionCount desc

// Find DNS queries to high-entropy / DGA-like domains
DeviceEvents
| where ActionType == "DnsQueryResponse"
| extend DnsQuery = tostring(AdditionalFields.DnsQueryString)
| where strlen(DnsQuery) > 30
| where DnsQuery !contains "microsoft" and DnsQuery !contains "windows"
| summarize QueryCount=count() by DeviceName, DnsQuery, InitiatingProcessFileName
| order by QueryCount desc

// Correlate endpoint events on device, process identity, and a narrow time window.
let injections = DeviceEvents
| where ActionType == "CreateRemoteThreadApiCall"
| project DeviceName, InitiatingProcessId, InitiatingProcessCreationTime,
          InjectionTime = Timestamp, InitiatingProcessFileName;
let connections = DeviceNetworkEvents
| where RemotePort !in (80, 443)
| project DeviceName, InitiatingProcessId, InitiatingProcessCreationTime,
          ConnectionTime = Timestamp, RemoteIP, RemotePort;
injections
| join kind=inner connections on DeviceName, InitiatingProcessId,
                                      InitiatingProcessCreationTime
| where abs(datetime_diff('second', ConnectionTime, InjectionTime)) <= 300
| project InjectionTime, DeviceName, InitiatingProcessFileName,
          RemoteIP, RemotePort
```

### Windows Firewall Logging

Windows Firewall can record allowed connections and dropped packets for profiles with logging enabled. Check the active profile, log location, rotation and configured connection categories first.

```powershell
Get-NetFirewallProfile |
    Select-Object Name, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes
```

Use the log's `#Fields:` header to interpret the actual record layout. Compare connection direction, process context, host role and timeline before treating an allowed or dropped entry as suspicious. See [Microsoft's firewall logging guidance](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-firewall/configure-the-windows-firewall-log).

### NetworkMiner (Windows/Linux) - PCAP File Analysis

NetworkMiner reconstructs sessions from PCAP files and extracts files, credentials, and hostnames. Runs on Windows natively; also works on Linux via Mono.

```powershell
# Windows - download from https://www.netresec.com/?page=NetworkMiner
# Open PCAP file → automatically:
#   - Reconstructs TCP sessions
#   - Extracts transferred files (HTTP downloads, SMB transfers)
#   - Identifies hosts by OS fingerprint
#   - Extracts credentials from cleartext protocols
#   - Lists all DNS queries and responses

# Linux install (via Mono)
sudo apt install mono-complete
wget https://www.netresec.com/?download=NetworkMiner -O NetworkMiner.zip
unzip NetworkMiner.zip
mono NetworkMiner.exe
```

### Event Tracing For Windows (ETW) - Direct Consumer

Beyond what EDRs collect, you can subscribe to ETW providers directly for custom detection pipelines on Windows.

```powershell
# List all available ETW providers
logman query providers | Select-String "Network|DNS|Firewall|TCP"   # .NET regex alternation is | not \|

# Key providers for network detection:
# Microsoft-Windows-TCPIP                    - TCP/IP stack events
# Microsoft-Windows-DNS-Client               - DNS query/response events
# Microsoft-Windows-Windows Firewall With Advanced Security - FW events
# Microsoft-Windows-WebIO                    - WinHTTP/WinInet requests
# Microsoft-Windows-WinRM                    - WinRM lateral movement
# Microsoft-Windows-SMBClient/Operational    - SMB client activity
# Microsoft-Windows-SMBServer/Operational    - SMB server activity

# Enable DNS debug log (captures all DNS queries on the system)
# On DNS Server role:
Set-DnsServerDiagnostics -All $true
# Log location: C:\Windows\System32\dns\dns.log

# Enable DNS client event log (all clients)
wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true

# Read DNS client events
Get-WinEvent -LogName "Microsoft-Windows-DNS-Client/Operational" |
    Select-Object TimeCreated,
        @{n='Query';e={$_.Properties[0].Value}},
        @{n='Result';e={$_.Properties[2].Value}} |
    Where-Object { $_.Query -ne "" } |
    Sort-Object TimeCreated -Descending |
    Format-Table -AutoSize
```

### Sysmon Network Events

Sysmon Event ID 3 can record configured TCP/UDP connections with process context. It is disabled by default, and coverage depends on the installed version and configuration.

```xml
<!-- Sysmon config for network event capture -->
<!-- Add to your sysmon config XML under EventFiltering -->

<!-- Event 3: Network connections. Validate the resulting coverage and filter semantics. -->
<NetworkConnect onmatch="exclude">
    <!-- This excludes only the matching image AND destination-port combination. -->
    <Image condition="is">C:\Windows\System32\svchost.exe</Image>
    <DestinationPort condition="is">443</DestinationPort>
    <!-- Add your own exclusions for known-good apps -->
</NetworkConnect>

<!-- Event 22: enable and tune DNS query collection for the required coverage. -->
<DnsQuery onmatch="include">
    <QueryName condition="contains">.</QueryName>  <!-- dotted names only; single-label queries are not included -->
</DnsQuery>
```

```powershell
# Parse named EventData fields; numeric property positions vary by event schema/version.
$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=3]]"
foreach ($event in $events) {
    [xml]$xml = $event.ToXml()
    $fields = @{}
    foreach ($item in @($xml.Event.EventData.Data)) {
        $fields[[string]$item.Name] = [string]$item.InnerText
    }
    [pscustomobject]@{
        Time            = $event.TimeCreated
        Process         = $fields.Image
        SourceIP        = $fields.SourceIp
        DestinationIP   = $fields.DestinationIp
        DestinationPort = $fields.DestinationPort
    }
}

# Hunt Sysmon DNS events using the documented field names.
$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=22]]"
foreach ($event in $events) {
    [xml]$xml = $event.ToXml()
    $fields = @{}
    foreach ($item in @($xml.Event.EventData.Data)) {
        $fields[[string]$item.Name] = [string]$item.InnerText
    }
    if ($fields.QueryName.Length -gt 40) {
        [pscustomobject]@{
            Time    = $event.TimeCreated
            Process = $fields.Image
            Query   = $fields.QueryName
            Result  = $fields.QueryResults
        }
    }
}
```

### Tool Platform Summary

| Tool | Windows | Linux | Best For |
|---|---|---|---|
| **Wireshark** | ✅ GUI installer | ✅ `apt install wireshark` | Interactive PCAP analysis |
| **tshark** | ✅ bundled with Wireshark | ✅ `apt install tshark` | CLI PCAP analysis, scripting |
| **tcpdump** | ❌ (use pktmon) | ✅ native | Live capture, scripting |
| **pktmon** | ✅ built-in (Win10 2004+) | ❌ | Windows live capture, no install |
| **netsh trace** | ✅ built-in | ❌ | Windows capture, always available |
| **NetworkMiner** | ✅ native | ✅ via Mono | PCAP session reconstruction |
| **TCPView** | ✅ Sysinternals | ❌ (use ss/netstat) | Live connection monitoring |
| **Zeek** | ✅ (limited) | ✅ primary platform | Protocol log generation |
| **Suricata** | ✅ installer | ✅ `apt install suricata` | IDS/IPS rules engine |
| **Security Onion** | ❌ | ✅ dedicated distro | Full NSM stack |
| **Arkime** | ❌ | ✅ Linux server | Full packet search at scale |
| **ntopng** | ✅ installer | ✅ packages available | Flow analysis dashboard |
| **ja3** | ✅ Python/pip | ✅ Python/pip | TLS fingerprinting |

<a id="references"></a>
## 📚 References

- [Security Onion Documentation](https://docs.securityonion.net/)
- [Zeek Documentation](https://docs.zeek.org/)
- [Suricata Documentation](https://docs.suricata.io/en/latest/)
- [Emerging Threats Rules](https://rules.emergingthreats.net/)
- [NIST SP 800-86 — Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [Arkime (Moloch)](https://arkime.com/)
- [JA3 Fingerprints Database](https://sslbl.abuse.ch/ja3-fingerprints/)
- [MITRE ATT&CK: Exfiltration Over C2](https://attack.mitre.org/tactics/TA0010/)
- [Wireshark Display Filter Reference](https://www.wireshark.org/docs/dfref/)
- [pktmon Documentation (Microsoft)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon)
- [Microsoft — Event 4768 and Kerberos pre-authentication types](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [Sysmon Network Events - SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Microsoft Defender for Endpoint Advanced Hunting](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/advanced-hunting-overview)
- [etl2pcapng](https://github.com/microsoft/etl2pcapng)

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Tradecraft section index
- [c2-frameworks.md](c2-frameworks.md) - C2 framework traffic signatures to detect
- [active-directory.md](active-directory.md) - AD lateral movement patterns visible at network layer
- [../Documentation/wireshark.md](../Documentation/wireshark.md) - Wireshark deep-dive reference
- [../IncidentResponse/network_intrusion.md](../IncidentResponse/network_intrusion.md) - Network intrusion response procedures
- [VoIP Checklist](../Checklists/voip-checklist.md)
- [Security Onion](../IncidentResponse/IDS%26IPS/security-onion.md): platform that runs Suricata and Zeek together

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
