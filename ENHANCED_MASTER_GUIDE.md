# ENHANCED CYBERSECURITY MASTER GUIDE

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Access or testing outside your
> authorization may violate applicable law, contracts, or policy; legal rules
> depend on jurisdiction and circumstances. Obtain written authorization and
> stay within the documented scope. See [LEGAL.md](LEGAL.md).

## Incorporating PNWC Internal Knowledge Base & Guides + 70+ Professional Books

*This enhanced guide combines:*
- ✅ Over 70+ Professional Cybersecurity Books
- ✅ Pacific NW Computers' Knowledge Base (20-Years First Hand Experience)
- ✅ Custom Scripts & Tools
- ✅ Playbooks & Operational Procedures
- ✅ Real-World Attack Case Studies

---

**Additional current research and lab references:** [Curated Github security ecosystems](Documentation/awesome-hacking-collections-integration.md) · [Proxmox IDS packet visibility](Homelab/proxmox-security-monitoring-visibility.md).

**Featured PNWC Field Project:** [Cyberdeck Public Reference](Cyberdeck/README.md) · [Complete Documentation Index](DOCUMENTATION_INDEX.md). Explore [hardware and network topology](Cyberdeck/docs/ARCHITECTURE.md), [field methods](Cyberdeck/docs/ASSESSMENT_WORKFLOW.md) and [current feature limitations](Cyberdeck/docs/HARDWARE_AND_STATUS.md). This is distinct from the private operator console.


# TABLE OF CONTENTS - ENHANCED EDITION

**[OPERATIONAL SECURITY & SETUP](#part-2-operational-security--setup)**

1. [OPSEC Fundamentals](#opsec-fundamentals)
2. [Virtual Machine Setup](#virtual-machine-setup)
3. [Hardware & Device Arsenal](#hardware--device-arsenal)
4. [Anonymity & Privacy Protection](#anonymity--privacy-protection)

**[OSINT MASTERY](#osint-mastery)**

> [!NOTE]
> **Canonical reference:** the dedicated, maintained OSINT section is
> [OSINT/](OSINT/README.md) (tools catalog, cheat sheet, per-platform guides,
> investigator playbook). Keep major OSINT updates there; this is an embedded
> summary.

5. [Comprehensive OSINT Resources](#comprehensive-osint-resources)
6. [OSINT Virtual Machines](#osint-vm-setup)
7. [OSINT Tools & Software](#part-3-osint-tools--software)
8. [People Search & Identity Tracing](#people-search--identity-tracing)
9. [Username & Email OSINT](#username-osint)
10. [Phone Number Investigation](#phone-number-investigation)
11. [Geolocation & Mapping](#geolocation--mapping)
12. [Image & Metadata Analysis](#image--metadata-analysis)

**[REAL-WORLD ATTACK CASE STUDIES](#real-world-attack-case-studies)**

13. [Stuxnet Analysis](#stuxnet-analysis)
14. [WannaCry Breakdown](#wannacry-breakdown)
15. [EternalBlue Exploitation](#eternalblue-exploitation)
16. [SolarWinds Attack](#solarwinds-attack)
17. [Carbanak APT Campaign](#carbanak-apt-campaign)
18. [NotPetya Ransomware](#notpetya-ransomware)
19. [Edward Snowden Revelations](#edward-snowden-revelations)

**[TEAM PLAYBOOKS](#team-playbooks)**

20. [Purple Team Playbook (Simple)](#purple-team-playbook-simple)
21. [Purple Team Playbook (Detailed)](#purple-team-playbook-detailed)
22. [Blue Team Playbook (Generic)](#blue-team-playbook-generic)
23. [Blue Team Playbook (Detailed)](#blue-team-playbook-detailed)
24. [Detection Rule Pipelines](#detection-rule-pipelines)
25. [SIEM Ingestion](#siem-ingestion)

**[CUSTOM SCRIPTS & AUTOMATION](#custom-scripts--automation)**

26. [Black Hat Bash Lab Build](#black-hat-bash-lab-build)
27. [Network Automation Scripts](#network-automation-scripts)
28. [System Administration Scripts](#system-administration-scripts)
29. [Python Security Toolkits](#python-security-toolkits)
30. [PowerShell Security Tools](#powershell-security-tools)

**[Current operational workflows (November 2026)](#current-operational-module-map-november-2026)**

**[OPERATIONAL TRADECRAFT](#part-6-operational-tradecraft)**

31. [Tradecraft Overview & Index](#tradecraft-overview)
32. [C2 Frameworks - Cobalt Strike, Sliver, Havoc](#c2-frameworks)
33. [AV/EDR Evasion - Recognition & Defense](#avedr-evasion---recognition--defense)
34. [Living Off the Land - LOLBins & LOLBAs](#living-off-the-land---lolbins--lolbas)
35. [OSINT & Threat Intelligence](#osint--threat-intelligence)
36. [Network Detection & Packet Analysis](#network-detection--packet-analysis)
37. [Active Directory - Attacks & Defense](#active-directory---attacks--defense)
38. [Analysis Environments (FLARE VM / REMnux)](#analysis-environments)
---

## 🎯 Purpose
Everything in [ultimate_cybersecurity_master_guide.md](ultimate_cybersecurity_master_guide.md) plus PNWC's 20-years-first-hand operational knowledge layered in - OPSEC procedures, OSINT investigation tradecraft, real-world attack case studies, field-tested playbooks, and custom automation scripts that come from actual engagements rather than published books.

## ⚙️ Function
6 parts: Operational Security & Setup (OPSEC, VMs, anonymity), OSINT Mastery (people search, username/email/phone investigation, geolocation, metadata analysis), Real-World Attack Case Studies (Stuxnet through Snowden), Team Playbooks (Purple/Blue Team, detection pipelines, SIEM), Custom Scripts & Automation, and Operational Tradecraft (which links out to the dedicated [Tradecraft/](Tradecraft/README.md) folder for C2/evasion/LOLBins/AD-attack depth). Differs from [ultimate_cybersecurity_master_guide.md](ultimate_cybersecurity_master_guide.md) by adding the operational/field layer on top of the book-derived lifecycle content; differs from [SPECIALIZED_TOPICS_GUIDE.md](SPECIALIZED_TOPICS_GUIDE.md), which covers emerging technical domains (AI, hardware, SDR, space) rather than operational tradecraft.

## 🏆 Goal
A reader can run a full OSINT investigation, execute an OPSEC-compliant engagement, and reference real incident case studies for lessons learned - all grounded in field-tested procedure, not just textbook theory.

## 📋 When to Use
When you need PNWC's actual operational procedure (not just book theory) for OPSEC, OSINT, playbooks, or case-study analysis, or as the bridge between the foundational master guide and the dedicated Tradecraft/ folder.


## Current Operational Module Map (November 2026)

The chapters below preserve the original PNWC operational knowledge. The live repository now has additional, dedicated procedures that should be used **instead of copying older commands out of this long-form overview**. The paths below join the scope, fieldwork, telemetry, evidence, and reporting stages while leaving each technical procedure in its maintained home.

| Engagement stage | Maintained guides and checkpoints |
| --- | --- |
| Portable Cyberdeck field platform | [PNWC Cyberdeck reference](Cyberdeck/README.md) → [GL.iNet/MikroTik architecture](Cyberdeck/docs/ARCHITECTURE.md) → [assessment workflow](Cyberdeck/docs/ASSESSMENT_WORKFLOW.md) → [evidence guidance](Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md). No production automation is claimed. |
| 1. Authorization and preflight | Start with the [network and wireless audit playbook](PlayBooks/NetworkAuditPlayBook.md), [security assessment checklists](Checklists/README.md), and [legal-use terms](LEGAL.md). Record customer written permission, assets, dates, excluded systems, stop conditions, contacts, and reporting obligations **before** active testing. |
| 2. Workstation and operator safety | Select an environment via [OPSEC](OPSEC/README.md), [Tails](OPSEC/tails-usb-setup-guide.md), [Whonix/Kicksecure](OPSEC/whonix-kicksecure-usb-guide.md), and [portable uConsole setup](uConsole/README.md). Keep customer data and credentials separated by engagement. |
| 3. OSINT and initial exposure review | Follow the [OSINT investigator playbook](OSINT/Playbook/README.md), [Tsurugi OSINT](OSINT/TSURUGI_LINUX_OSINT_GUIDE.md), and [domain/IP reconnaissance reference](OSINT/scripts/Domain_IP_Recon.md). Preserve provenance and account for permissible collection. |
| 4. Field network and wireless survey | Use the [wardriving index](Wardriving/README.md), [SigRoam and Scout Lite](Wardriving/sigroam-scout-lite.md), [ESP32 Marauder](Wardriving/esp32-marauder.md), [Kismet survey reference](Wardriving/kismet.md), and [collection/retention rules](Wardriving/data-handling.md). Surveys must remain within agreed boundaries. |
| 5. Packet analysis and intrusion telemetry | Begin with [Wireshark validated filters](Documentation/wireshark-master-filters.md), [IDS/IPS comparison](IncidentResponse/IDS%26IPS/readme.md), [Kismet + Wazuh deauthentication lab](IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md), [nzyme + Wazuh](IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md), and [Wazuh SIEM](IncidentResponse/SIEM/wazuh.md). Validate sensor visibility and alert false positives. |
| 6. Lab deception and detection exercises | Deploy only in an isolated, authorized test segment: [honeypot overview](IncidentResponse/HoneyPot/readme.md), [Raspberry Pi lab](IncidentResponse/HoneyPot/raspberry-pi-honeypot-lab.md), [ESP32-S3 option](IncidentResponse/HoneyPot/esp32-s3-honeypots.md), [Proxmox honeynet](IncidentResponse/HoneyPot/proxmox-vm-honeynet.md), and [Wazuh integration](IncidentResponse/HoneyPot/wazuh-honeypot-integration.md). |
| 7. Incident response and forensics | Correlate logs with the [incident response index](IncidentResponse/README.md) and [forensic handling guide](IncidentResponse/Digital-Forensics/README.md); use [Tsurugi Bento portable DFIR](IncidentResponse/Digital-Forensics/tsurugi-bento-portable-dfir-guide.md), [REMnux malware analysis](ReverseEngineering/remnux-malware-analysis-guide.md), and [Volatility memory reference](IncidentResponse/Digital-Forensics/Memory/volatility_cheatsheet.md) as applicable. |
| 8. Findings, remediation, and delivery | Tie evidence to business impact with [team playbooks](PlayBooks/README.md), [hardening checklists](Checklists/README.md), [compliance frameworks](Compliance/README.md), and [data-pipeline observability](Data-Engineering/Phase3/pipeline_observability.md). Verify each finding before reporting and include clear retest criteria. |

### Privacy, Authentication and Retention During Client Work

These references fill gaps between an engagement's collection and handoff phases: [FIDO2/passkeys and recovery-key policy](Cryptography/security-keys-passkeys.md), [SoloKeys](Cryptography/solokeys-guide.md), [encrypted storage](Cryptography/encrypted-storage.md), and the [PhantomDrive **research-only** guide](Cryptography/phantomdrive-guide.md). Security keys authenticate identities; they do not automatically encrypt an arbitrary drive.

For sensitive sources and seized or lost devices, use the [journalist/source-protection overview](OPSEC/press-freedom/README.md), [device/network protection](OPSEC/press-freedom/device-network-protection.md), [data retention and removal](OPSEC/press-freedom/data-retention-removal.md), and [duress and seizure planning](OPSEC/press-freedom/duress-seizure-response.md). Protect lawful evidence and respect preservation requirements; do not promise guaranteed deletion or resistance to coercion.

**Maintenance note (November 2, 2026):** The paths above have been checked against the current repository. These are navigation and workflow updates, **not** a claim that every historical tool command, provider tier, or OS version embedded elsewhere in this large guide was retested.

# PART 2: OPERATIONAL SECURITY & SETUP

## OPSEC Fundamentals

### OPSEC: Choose Controls From the Threat Model

Security controls depend on the assessment scope, information sensitivity, operational
constraints, and the threats being addressed. Authorization and scope come first;
network routing or identity separation never creates permission.

```mermaid
flowchart TD
    A[Define purpose and written authorization] --> B{Is the target and activity in scope?}
    B -->|No or unclear| C[Stop and clarify scope]
    B -->|Yes| D[Identify sensitive data, evidence, and retention duties]
    D --> E[Assess threats, policy, and jurisdiction]
    E --> F[Choose proportionate host, VM, network, and account controls]
    F --> G[Verify isolation, routing, access, and logging]
    G --> H[Conduct the scoped work and preserve required records]
    H --> I[Review results and clean up temporary data under retention rules]
```

**Control selection**

- Use a dedicated VM or device when it supports isolation, repeatability, or recovery.
  Bare-metal work may be appropriate for hardware testing or when virtualization changes
  the behavior under test; document the reason and safeguards.
- Use a VPN, Tor, proxy, or third-party network only when permitted and appropriate to
  the scope. A VPN provider's no-logging claim is not independently guaranteed; public
  networks can expose users to additional risks and may violate organizational policy.
- Tor protects traffic from applications configured to use it; it does not route all
  host traffic or guarantee anonymity. Keep identity and account separation tied to a
  defined threat model.
- Snapshots, encrypted storage, and restricted accounts can reduce some risks, but
  they do not erase host, network, provider, or target-side records.

**Before work**

- [ ] Confirm written authorization, targets, allowed methods, timing, and contacts.
- [ ] Identify evidence handling, privacy, and retention requirements.
- [ ] Select the environment and network controls required by the threat model.
- [ ] Verify isolation, routing, account separation, and logging before use.

**After work**

- [ ] Preserve required evidence and engagement records.
- [ ] Remove temporary data only when permitted by retention and preservation duties.
- [ ] Record cleanup performed and any remaining data or access.
- [ ] Revoke temporary credentials or access that are no longer required.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Virtual Machine Setup

### Recommended Operating Systems (From Your Notion)

#### For Offensive Security:

- **Kali Linux** - Primary offensive OS
  Official download page (always current release, checksums, mirrors): https://www.kali.org/get-kali/

- **BlackArch** - Alternative with 2800+ tools, based on Arch Linux
  Official downloads page (Full/Slim/Netinstall ISO, OVA, mirrors, checksums): https://blackarch.org/downloads.html

- **Parrot Security OS** - Lightweight alternative to Kali
  Official download page: https://parrotsec.org/download/

#### For OSINT Investigations:

- **Buscador (IntelTechniques OSINT VM)** — archived, not a current maintained OSINT platform.
  IntelTechniques states that its VM guide was discontinued in 2024. Do not treat an
  old image as a secure current workstation; verify its provenance and update or
  replace the operating system and tools before any use. Prefer a currently supported
  OS and install only the tools needed for the investigation.
  Current publisher information: [IntelTechniques books and resources](https://inteltechniques.com/books).

- **Trace Labs OSINT VM**
  Official GitHub Releases (OVA downloads + SHA256 checksums): https://github.com/tracelabs/tlosint-vm/releases

#### For General Purpose:
- **Debian** - Stable, security-focused
- **Ubuntu LTS** - User-friendly, well-supported
- **Tails** - For maximum anonymity
- **Whonix** - Workstation traffic through its separate Gateway and Tor; host applications are outside this routing. See [deployment guidance](OPSEC/whonix-kicksecure-usb-guide.md).

### Pimp My Kali Script

```bash
#!/bin/bash
# Enhanced Kali Linux setup script
# Run as root (e.g. sudo bash setup.sh); apt commands below assume root.

echo "[*] Updating system..."
apt update && apt upgrade -y
apt dist-upgrade -y

echo "[*] Installing essential tools..."
# Package names checked against kali-rolling (November 2026). There is no `covenant` package;
# Kali ships Covenant only as the Kaboxer-based `covenant-kbx` (install separately if needed).
# CrackMapExec is archived upstream; NetExec (`nxc`) is its maintained successor.
# Kali's `bloodhound` package is BloodHound CE.
apt install -y \
    git curl wget \
    python3-pip \
    python3-venv \
    golang \
    docker.io \
    virtualenv \
    terminator \
    tmux \
    vim \
    burpsuite \
    metasploit-framework \
    nmap \
    wireshark \
    john \
    hashcat \
    hydra \
    sqlmap \
    nikto \
    dirb \
    gobuster \
    wfuzz \
    ffuf \
    amass \
    subfinder \
    nuclei \
    bloodhound \
    neo4j \
    netexec \
    evil-winrm \
    responder \
    impacket-scripts \
    powershell-empire \
    chisel \
    ligolo-ng

echo "[*] Installing Python tools..."
# Kali marks the system Python as externally managed. Keep these
# independently installed Python tools in an isolated virtual environment.
python3 -m venv "$HOME/.venvs/kali-tools"
. "$HOME/.venvs/kali-tools/bin/activate"
python -m pip install --upgrade pip
python -m pip install \
    impacket \
    ldap3 \
    pwntools \
    ropper \
    keystone-engine \
    unicorn \
    capstone \
    scapy \
    requests \
    beautifulsoup4 \
    selenium
deactivate

echo "[*] Installing Go tools..."
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest

echo "[*] Setting up directories..."
mkdir -p ~/tools
mkdir -p ~/wordlists
mkdir -p ~/engagements
mkdir -p ~/scripts

echo "[*] Downloading wordlists..."
cd ~/wordlists
wget https://github.com/danielmiessler/SecLists/archive/master.zip
unzip master.zip
rm master.zip

echo "[*] Installing custom tools..."
cd ~/tools

# Install LinPEAS and WinPEAS
git clone https://github.com/peass-ng/PEASS-ng.git

# Install PowerSploit (archived upstream; no longer maintained)
git clone https://github.com/PowerShellMafia/PowerSploit.git

# Install Nishang
git clone https://github.com/samratashok/nishang.git

# privilege-escalation-awesome-scripts (linPEAS/winPEAS) is now part of PEASS-ng, cloned above

# Install PayloadsAllTheThings
git clone https://github.com/swisskyrepo/PayloadsAllTheThings.git

echo "[*] Configuring Metasploit..."
msfdb init
systemctl enable postgresql
systemctl start postgresql

echo "[*] Configuring VIM..."
cat > ~/.vimrc << 'VIMRC'
syntax on
set number
set tabstop=4
set shiftwidth=4
set expandtab
set autoindent
VIMRC

echo "[*] Configuring Bash aliases..."
cat >> ~/.bashrc << 'ALIASES'

# Custom aliases
alias ll='ls -alh'
alias update='sudo apt update && sudo apt upgrade -y'
alias ports='netstat -tulanp'
alias myip='curl ifconfig.me'
alias serve='python3 -m http.server 8000'

# Pentesting shortcuts
alias nse='ls /usr/share/nmap/scripts/'
alias web='cd ~/engagements/web'
alias network='cd ~/engagements/network'
alias ad='cd ~/engagements/activedirectory'
ALIASES

echo "[*] Installing Oh My Zsh..."
sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)"

echo "[+] Kali setup complete!"
echo "[+] Reboot recommended"
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Hardware & Device Arsenal

### Essential Hardware (From Your Notion)

#### All-In-One (AIO) Devices
```
FlipperZero
├── RFID/NFC cloning
├── Sub-GHz radio
├── IR transmitter
├── BadUSB
├── GPIO for hardware hacking
└── U2F authentication

WiFi Pineapple (Hak5)
├── Rogue AP creation
├── Man-in-the-middle
├── Credential harvesting
├── Deauth attacks
└── Network reconnaissance
```

#### Network Devices
- **WiFi Pineapple** - Rogue access point
- **LAN Turtle** - Network implant
- **Packet Squirrel** - Packet capture device
- **Shark Jack** - Network reconnaissance
- **ThrowingStars** - LAN tap

#### RF Devices
- **HackRF One** - Software Defined Radio
- **RTL-SDR** - Cheap SDR receiver
- **Ubertooth One** - Bluetooth sniffing
- **YardStick One** - Sub-GHz transceiver
- **Proxmark3** - RFID/NFC research

#### USB Devices
- **Rubber Ducky** - Keystroke injection
- **Bash Bunny** - Multi-function attack tool
- **O.MG Cable** - Malicious USB cable
- **USB Killer** - Hardware destruction device

#### WiFi & Network Devices
- **Alfa AWUS036ACH** - High-power WiFi adapter
- **TP-Link TL-WN722N** - Monitor mode WiFi (hardware v1 / Atheros AR9271 only; v2 and v3 use a Realtek chipset with different driver support)
- **Panda PAU09** - Budget WiFi adapter

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Anonymity & Privacy Protection

### VPN Setup (No-Logging Providers)

#### Recommended VPNs:
1. **Mullvad VPN**
   - Anonymous signup (no email required)
   - Accept cryptocurrency
   - Open source clients
   - No logs policy

```bash
# Install Mullvad on Debian/Ubuntu from Mullvad's signed apt repository
# (see https://mullvad.net/en/download/vpn/linux for the current instructions)
sudo curl -fsSLo /usr/share/keyrings/mullvad-keyring.asc https://repository.mullvad.net/deb/mullvad-keyring.asc
echo "deb [signed-by=/usr/share/keyrings/mullvad-keyring.asc arch=$( dpkg --print-architecture )] https://repository.mullvad.net/deb/stable stable main" | sudo tee /etc/apt/sources.list.d/mullvad.list
sudo apt update && sudo apt install mullvad-vpn

# Connect
mullvad connect

# Check status
mullvad status
```

2. **ProtonVPN**
   - Based in Switzerland
   - Secure Core servers
   - Free tier available

3. **IVPN**
   - Anonymous accounts
   - Multi-hop connections
   - Open source

### Tor Setup

```bash
# Install Tor
apt install tor torbrowser-launcher

# Configure Tor system-wide
cat >> /etc/tor/torrc << 'TORRC'
SOCKSPort 9050
ControlPort 9051
CookieAuthentication 1
TORRC

# Start Tor service
systemctl start tor
systemctl enable tor

# Use proxychains with Tor. The default /etc/proxychains4.conf already ends with
# "socks4 127.0.0.1 9050" under strict_chain; appending a second entry would chain
# through Tor twice. Switch the existing entry to SOCKS5 instead:
sed -i 's/^socks4[[:space:]]\+127\.0\.0\.1[[:space:]]\+9050/socks5 127.0.0.1 9050/' /etc/proxychains4.conf

# Test
proxychains4 curl https://check.torproject.org/api/ip
```

### MAC Address Randomization

```bash
#!/bin/bash
# Randomize MAC address

INTERFACE="wlan0"  # Change to your interface

# Take interface down
ip link set dev $INTERFACE down

# Generate random MAC. The first octet is fixed to 02 (locally administered, unicast);
# a fully random first octet can set the multicast bit, which the kernel rejects.
NEW_MAC=$(printf '02:%s' "$(openssl rand -hex 5 | sed 's/\(..\)/\1:/g; s/:$//')")

# Set new MAC
ip link set dev $INTERFACE address $NEW_MAC

# Bring interface up
ip link set dev $INTERFACE up

echo "[+] MAC address changed to: $NEW_MAC"
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

# OSINT MASTERY

## Comprehensive OSINT Resources

### OSINT Methodology (From Your Notion)

```
Phase 1: Requirement Definition
└── What information do we need?
    ├── Person identification
    ├── Infrastructure mapping
    ├── Organizational structure
    └── Digital footprint

Phase 2: Collection
└── Passive information gathering
    ├── Search engines
    ├── Social media
    ├── Public records
    └── Domain/IP intelligence

Phase 3: Processing
└── Organize and structure data
    ├── Timeline creation
    ├── Relationship mapping
    ├── Data validation
    └── Pattern identification

Phase 4: Analysis
└── Extract meaningful intelligence
    ├── Link analysis
    ├── Geospatial analysis
    ├── Network analysis
    └── Behavioral patterns

Phase 5: Dissemination
└── Present findings
    ├── Executive summary
    ├── Detailed report
    ├── Visual diagrams (Maltego)
    └── Actionable intelligence
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## OSINT VM Setup

```bash
#!/bin/bash
# Automated OSINT VM Setup
# Run as root (e.g. sudo bash setup.sh); apt commands below assume root.

echo "[*] Installing OSINT tools..."

# Base tools
apt install -y \
    python3-pip \
    git \
    tor \
    torbrowser-launcher \
    libimage-exiftool-perl \
    ffmpeg \
    tesseract-ocr \
    httrack \
    whois \
    dnsutils \
    curl \
    wget

# Python OSINT tools (on Kali/Debian, use pipx or a virtual environment: the system
# Python is externally managed). theHarvester and PhoneInfoga should NOT be installed from
# PyPI: `theHarvester` there is a stale 0.0.1 upload from 2019 and `phoneinfoga` is an
# unrelated project. On Kali use `apt install theharvester`, and install PhoneInfoga
# (a Go tool) from its GitHub releases.
# twint is omitted because it no longer works (see GLOSSARY).
pip3 install \
    sherlock-project \
    holehe \
    h8mail \
    toutatis \
    ghunt \
    socialscan \
    maigret \
    instaloader

# Maltego, SpiderFoot, Recon-ng and Photon are packaged in Kali; prefer the packages
# there. On other distributions, download Maltego from https://www.maltego.com/downloads/
# and install the others from source inside a virtual environment (PEP 668).
apt install -y maltego spiderfoot recon-ng photon

# Source install example (non-Kali), isolated in a venv:
# git clone https://github.com/smicallef/spiderfoot.git && cd spiderfoot
# python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# OSRFramework: last PyPI release 0.20.5 (2021) and its GitHub repository is no
# longer available; treat it as unmaintained. Kali still packages it (osrframework).

# Install subfinder
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Install Amass (v5 module path; Kali also packages it: apt install amass)
go install -v github.com/owasp-amass/amass/v5/cmd/amass@latest

echo "[+] OSINT VM setup complete!"
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## PART 3: OSINT Tools & Software

### Essential OSINT Tools

#### Search Engines & Aggregators
```bash
# Google Dorking
site:example.test filetype:pdf
site:example.test intitle:"index of"
site:example.test inurl:admin

# Shodan
shodan search "org:Company Name"
shodan search "hostname:domain.com"

# Censys
# Search via censys.io web interface
```

#### Domain & IP Intelligence
```bash
# Whois lookup
whois domain.com

# DNS enumeration
dig domain.com ANY
host -t mx domain.com
nslookup domain.com

# Subdomain enumeration
subfinder -d domain.com
amass enum -d domain.com
```

#### Social Media Intelligence
```bash
# Sherlock - username search across platforms
sherlock username

# Maigret - enhanced username search
maigret username

# Twint - Twitter OSINT (NOTE: archived/non-functional since X's 2023 API lockdown)
twint -u username --timeline

# Instagram loader
instaloader profile username
```
---
> 📁 **Extended Reference:** [OSINT & Threat Intelligence Tradecraft](Tradecraft/osint-threat-intel.md)
>
> Covers the full OSINT methodology cycle, Maltego/SpiderFoot/Recon-ng on Windows and Linux,
> Shodan/Censys CLI, amass, trufflehog, dnstwist, MISP/OpenCTI threat intel platforms,
> IOC lifecycle and STIX/TAXII, dark web monitoring, and investigator OPSEC architecture.
> Includes platform-by-platform install commands for every major tool.
 
---

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## People Search & Identity Tracing

### Primary Resources (From Your Notion):

```python
#!/usr/bin/env python3
# people_search.py - Automated people search

import requests
from bs4 import BeautifulSoup
import json

SEARCH_ENGINES = {
    'pipl': 'https://pipl.com',
    'spokeo': 'https://www.spokeo.com',
    'truepeoplesearch': 'https://www.truepeoplesearch.com',
    'whitepages': 'https://www.whitepages.com',
    'fastpeoplesearch': 'https://www.fastpeoplesearch.com',
}

def search_person(name, location=None):
    """Search for person across multiple databases"""
    results = {}
    
    for engine, url in SEARCH_ENGINES.items():
        print(f"[*] Searching {engine}...")
        try:
            # Implement search logic per site
            # Note: Many sites require manual access or paid APIs
            results[engine] = search_engine(engine, name, location)
        except Exception as e:
            print(f"[-] Error with {engine}: {e}")
    
    return results

def generate_report(results, output_file='person_report.html'):
    """Generate HTML report of findings"""
    html = f"""
    <html>
    <head><title>Person Search Report</title></head>
    <body>
    <h1>Person Search Results</h1>
    <h2>Target: {results['name']}</h2>
    """
    
    for engine, data in results['searches'].items():
        html += f"<h3>{engine}</h3>"
        html += f"<pre>{json.dumps(data, indent=2)}</pre>"
    
    html += "</body></html>"
    
    with open(output_file, 'w') as f:
        f.write(html)
    
    print(f"[+] Report saved to {output_file}")

# Example usage
if __name__ == "__main__":
    target_name = "John Doe"
    target_location = "New York, NY"
    
    results = search_person(target_name, target_location)
    generate_report(results)
```

### People Search Websites
- **TruePeopleSearch** - Free people search
- **FastPeopleSearch** - Address and phone lookup
- **Spokeo** - Comprehensive people search
- **Whitepages** - Classic directory service
- **BeenVerified** - Background checks
- **Intelius** - Public records search

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Username OSINT

```bash
#!/bin/bash
# username_osint.sh - Search username across platforms

USERNAME=$1

if [ -z "$USERNAME" ]; then
    echo "Usage: $0 <username>"
    exit 1
fi

echo "[*] Searching for username: $USERNAME"

# Sherlock - username search (installed via pipx/pip as `sherlock-project`, or `apt install sherlock`)
echo "[*] Running Sherlock..."
sherlock "$USERNAME"

# WhatsMyName: the upstream project (archived November 2026) is a dataset (wmn-data.json) with no bundled CLI;
# use a tool or site that consumes that data (listed in the WhatsMyName README).

# Maigret
echo "[*] Running Maigret..."
maigret $USERNAME

# Social Searcher
echo "[*] Checking Social Searcher..."
curl "https://www.social-searcher.com/search-users/?q=$USERNAME"

# Namechk
echo "[*] Checking Namechk..."
curl "https://namechk.com/$USERNAME"

echo "[+] Username OSINT complete!"
```

### Email OSINT Tools

```bash
# H8mail - email breach search
h8mail -t target@example.com

# Holehe - check email on sites
holehe target@example.com

# theHarvester - email harvesting (current releases have no `google` source; see `theHarvester -h`)
theHarvester -d domain.com -b crtsh

# Hunter.io
# Web-based email finder
# hunter.io

# EmailRep
curl https://emailrep.io/target@example.com
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Phone Number Investigation

### Phone Number OSINT Tools

```bash
# PhoneInfoga
phoneinfoga scan -n +12345678900

# Truecaller (web-based)
# truecaller.com

# Manual carrier lookup
curl "https://free-lookup.net/phone-number/+12345678900"
```

### Phone Number Validators
```python
#!/usr/bin/env python3
# phone_validator.py

import phonenumbers
from phonenumbers import geocoder, carrier, timezone

def validate_phone(number):
    """Validate and get information about phone number"""
    try:
        parsed = phonenumbers.parse(number, None)
        
        print(f"Valid: {phonenumbers.is_valid_number(parsed)}")
        print(f"Possible: {phonenumbers.is_possible_number(parsed)}")
        print(f"Country: {geocoder.description_for_number(parsed, 'en')}")
        print(f"Carrier: {carrier.name_for_number(parsed, 'en')}")
        print(f"Timezone: {timezone.time_zones_for_number(parsed)}")
        print(f"Number Type: {phonenumbers.number_type(parsed)}")
        
    except phonenumbers.phonenumberutil.NumberParseException:
        print("Invalid phone number format")

# Example
validate_phone("+12345678900")
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Geolocation & Mapping

### Geolocation Tools

```bash
# IP geolocation
curl "https://ipinfo.io/8.8.8.8"

# GeoIP lookup
geoiplookup 8.8.8.8

# MaxMind GeoIP
# Download database from maxmind.com
```

### Mapping & Visualization
```python
#!/usr/bin/env python3
# geomap.py - Create map visualization

import folium
from geopy.geocoders import Nominatim

def create_map(locations, output_file='map.html'):
    """Create interactive map with markers"""
    
    # Initialize map
    m = folium.Map(location=[0, 0], zoom_start=2)
    
    geolocator = Nominatim(user_agent="osint_tool")
    
    for loc in locations:
        try:
            location = geolocator.geocode(loc['address'])
            if location:
                folium.Marker(
                    [location.latitude, location.longitude],
                    popup=loc['name'],
                    tooltip=loc['address']
                ).add_to(m)
        except:
            print(f"Could not geocode: {loc['address']}")
    
    m.save(output_file)
    print(f"[+] Map saved to {output_file}")

# Example usage
locations = [
    {'name': 'Target 1', 'address': 'New York, NY'},
    {'name': 'Target 2', 'address': 'Los Angeles, CA'},
]

create_map(locations)
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Image & Metadata Analysis

### Exif Data Extraction

```bash
# Extract EXIF data
exiftool image.jpg

# Extract GPS coordinates
exiftool -GPS* image.jpg

# Remove all metadata
exiftool -all= image.jpg

# Batch processing
exiftool -r -GPS* /path/to/images/
```

### Reverse Image Search

```bash
#!/bin/bash
# reverse_image_search.sh

IMAGE=$1

if [ -z "$IMAGE" ]; then
    echo "Usage: $0 <image_file>"
    exit 1
fi

echo "[*] Performing reverse image search..."

# Google Images
echo "[*] Google Images:"
echo "https://www.google.com/searchbyimage?image_url=$IMAGE"

# TinEye
echo "[*] TinEye:"
echo "https://tineye.com/search?url=$IMAGE"

# Yandex
echo "[*] Yandex:"
echo "https://yandex.com/images/search?rpt=imageview&url=$IMAGE"

# Bing
echo "[*] Bing:"
echo "https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIIDP&q=imgurl:$IMAGE"
```

### Image Forensics

```python
#!/usr/bin/env python3
# image_forensics.py

from PIL import Image
from PIL.ExifTags import TAGS
import hashlib

def analyze_image(image_path):
    """Extract forensic data from image"""
    
    img = Image.open(image_path)
    
    print(f"[*] Image: {image_path}")
    print(f"Format: {img.format}")
    print(f"Size: {img.size}")
    print(f"Mode: {img.mode}")
    
    # Calculate hashes
    with open(image_path, 'rb') as f:
        data = f.read()
        print(f"MD5: {hashlib.md5(data).hexdigest()}")
        print(f"SHA256: {hashlib.sha256(data).hexdigest()}")
    
    # Extract EXIF
    exif = img._getexif()
    if exif:
        print("\n[*] EXIF Data:")
        for tag_id, value in exif.items():
            tag = TAGS.get(tag_id, tag_id)
            print(f"{tag}: {value}")
    
    # Check for steganography indicators
    print("\n[*] Checking for anomalies...")
    # Add steganography detection logic here

# Example
analyze_image("suspicious_image.jpg")
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

# REAL-WORLD ATTACK CASE STUDIES

| Resource | Description |
|---|---|
| [Case Studies Index](./CaseStudies/README.md) | Historical incident references and hardware research, with links to related defensive guides |

## Stuxnet Analysis

![Windows propagation reaches an engineering host, then a matching PLC, where concealed code changes can affect physical equipment](./assets/diagrams/stuxnet-it-to-physical-process.svg)

*Original conceptual mechanism summary based on [Symantec's W32.Stuxnet Dossier, version 1.4, pages 2–3 and 36 onward](https://nsarchive.gwu.edu/sites/default/files/documents/2700124/Document-44.pdf), cross-checked against [MITRE ATT&CK's Stuxnet profile](https://attack.mitre.org/software/S0603/). Not every infected Windows host reached the industrial-payload stage. Removable-media propagation is documented; this summary does not establish the original ingress path into the target environment.*

### Overview
**Target:** Iranian nuclear facilities (specifically Natanz)  
**Year:** 2010 (discovered)  
**Type:** Nation-state cyberweapon  
**Attribution:** US & Israel (alleged)

### Attack Vector
1. **Propagation:** Removable media and network mechanisms; original target ingress is not established by this summary
2. **Exploitation:** Multiple Windows flaws supported propagation and privilege escalation
3. **Lateral Movement:** Network propagation
4. **Payload Delivery:** PLC (Programmable Logic Controller) manipulation

### Technical Details

```
Stuxnet Attack Chain:
├── Exploits Used (includes a previously patched flaw):
│   ├── MS10-046 (Shell LNK vulnerability)
│   ├── MS10-073 (Keyboard layout vulnerability)
│   ├── MS10-061 (Print Spooler vulnerability)
│   └── MS08-067 (Server Service vulnerability)
├── Targets:
│   ├── Siemens Step 7 software
│   └── Siemens S7-300/400 PLCs
└── Payload:
    ├── Rootkit for stealth
    ├── PLC code injection
    └── Centrifuge manipulation
```

### Key Techniques
```bash
# Stuxnet used multiple attack vectors:

# 1. LNK vulnerability as a documented propagation technique
# A crafted .lnk could trigger code execution when encountered; this does not prove it was the original target ingress

# 2. Rootkit for stealth
# Kernel-mode components hid Stuxnet files and related artifacts

# 3. PLC infection
# Modified Step 7 projects to inject malicious code

# 4. Process manipulation
# Target-specific PLC logic changed drive behavior while falsifying monitoring views
```

### Lessons Learned
- **Isolated networks still have transfer paths** - removable-media propagation is documented, but the original ingress route into the target environment is not established here
- **Target-specific payloads** - activation depended on matching industrial equipment and process conditions
- **Defense in depth** - Multiple layers of compromise required
- **Attribution is difficult** - Sophisticated nation-state operation

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## WannaCry Breakdown

![A worm spreads through reachable vulnerable SMBv1 hosts, while its ransomware payload encrypts files locally](./assets/diagrams/wannacry-worm-and-ransomware.svg)

*Original conceptual diagram based on [Microsoft's May 2017 analysis](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/). Read propagation and encryption as separate functions. The diagram omits variant-specific domain checks and does not establish the initial entry point of every outbreak.*

### Overview
**Target:** Global ransomware attack  
**Year:** May 2017  
**Impact:** 200,000+ computers, 150+ countries  
**Ransom:** $300-600 in Bitcoin  

### Attack Mechanism

```
WannaCry Kill Chain:
├── Propagation: EternalBlue (MS17-010)
├── Encryption: AES-128 & RSA-2048
├── Ransom Note: Multiple languages
└── Kill Switch: Hardcoded domain registration
```

### Technical Analysis

- **Worm propagation:** WannaCry used SMBv1 remote-code-execution flaws, including the vulnerability addressed by [Microsoft security bulletin MS17-010](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010), to reach vulnerable Windows systems over SMB. Network reachability and patch state shaped propagation.
- **Ransomware payload:** The malware encrypted files on infected systems and displayed a ransom demand. This payload is distinct from the worm's network-spread behavior.
- **Evidence limit:** These behaviors describe the campaign, not the initial entry point of every affected organization or every variant.

### Prevention & Mitigation

- Apply the security update appropriate to each supported Windows version and verify status using Microsoft's [MS17-010 guidance](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010). Unsupported systems require an approved replacement or isolation plan.
- Disable SMBv1 where it is not required, after checking dependencies and planning the required system restart.
- Restrict SMB traffic between network zones and from untrusted networks. Keep required file-sharing paths available; do not apply blanket port blocks without an impact review.
- Maintain tested, isolated backups and an incident-response process for suspected encryption or worm propagation.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## EternalBlue Exploitation

![The SMBv1 vulnerability, EternalBlue exploit, resulting code execution and chosen payload are distinct layers](./assets/diagrams/eternalblue-vulnerability-exploit-payload.svg)

*Original conceptual diagram based on [Microsoft's MS17-010 bulletin](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010) and [WannaCry analysis](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/). The bulletin covers multiple flaws. EternalBlue is an exploit, not the ransomware itself; port reachability alone does not prove exploitability.*

### Vulnerability Details
**CVE:** CVE-2017-0144  
**Affected:** Microsoft Windows SMBv1 server on the versions listed in the advisories  
**Type:** Remote code execution  
**CVSS:** 8.8 (High, CVSS 3.1 per [NIST NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0144))

### Defensive Exposure Review

- **Patch status:** Check the managed asset and update inventory against the exact operating-system versions and security updates in [Microsoft bulletin MS17-010](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010). Unsupported systems need an approved isolation or replacement plan.
- **Protocol exposure:** Confirm whether SMBv1 is required. Where it is not, follow Microsoft's [version-specific SMBv1 removal guidance](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3), including dependency review and any required restart.
- **Network boundaries:** Restrict SMB access to the segments and systems that need it. An open TCP port or an SMB negotiation response does not establish that a host is vulnerable or patched.
- **Evidence quality:** Use authenticated configuration and patch records as the primary verification. Any authorized vulnerability assessment should use a maintained tool and a defined scope; do not infer CVE status from a protocol banner alone.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## SolarWinds Attack

![A malicious Orion binary passes through legitimate signing and distribution; only selected environments receive follow-on attacker activity](./assets/diagrams/solarwinds-update-trust-and-follow-on.svg)

*Original conceptual diagram based on [CISA's AA20-352A advisory](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/2b1b32d) and [SolarWinds' investigation updates](https://www.solarwinds.com/blog/an-investigative-update-of-the-cyberattack). Delivery, backdoor communications, and interactive follow-on activity require separate evidence. A valid signature does not demonstrate harmless code, and receiving an affected update does not establish the same outcome for every organization.*

### Overview

**Target:** SolarWinds Orion software supply chain  
**Disclosure:** FireEye notified SolarWinds on December 12, 2020; the incident became public the following day  
**Attribution:** The U.S. government attributed the campaign to Russia's Foreign Intelligence Service (SVR); see CISA's advisory for scope and attribution context

### Attack Timeline

| Period | Evidence-based summary |
|---|---|
| September 2019 | SolarWinds later identified this as the earliest suspicious activity in its internal systems; it is not necessarily the first attacker access. |
| October 2019 | SolarWinds reported a test run of code insertion into Orion builds. |
| February 2020 | SolarWinds reported malicious code insertion into Orion builds began. |
| March–June 2020 | Trojanized Orion updates were released. |
| December 2020 | FireEye notified SolarWinds on December 12; FireEye and SolarWinds made public disclosures on December 13. |

### Attack Chain

- **Build compromise:** The attackers inserted SUNBURST into the Orion build process, outside the ordinary source-code repository workflow described by SolarWinds.
- **Signed distribution:** Affected updates were digitally signed and distributed through the vendor channel. The signature established the signing identity and file integrity after signing, not the safety of the build contents.
- **Delayed and selective activity:** CISA reported a 12–14 day delay before SUNBURST execution. The backdoor used DNS for command-and-control and selected victims for additional activity.
- **Different outcome by environment:** SolarWinds initially said up to 18,000 customers could potentially have been vulnerable, based on downloads of affected Orion versions. It later estimated that fewer than 100 customers were hacked through SUNBURST. These are different stages: a download does not establish installation or backdoor activation, and the vendor's estimate of customers hacked is not a count of all affected downloads.
- **Multiple initial-access paths:** CISA also documented initial-access vectors beyond Orion. Do not attribute every compromise associated with the broader campaign to SUNBURST alone.

### Detection & Response

- Use the affected-version list, indicators, and response steps in [CISA AA20-352A](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/2b1b32d) and the vendor's [security advisory](https://www.solarwinds.com/sa-overview/securityadvisory/faq). Confirm asset versions and update status from trusted inventory.
- The SHA-256 value `d0d626deb3f9484e649294a8dfa814c5568f846d5aa02d4cdad5d041a29d5600` was published for a known trojanized Orion installer. Treat it as one historical indicator, not a complete detector or a clearance test.
- Correlate DNS, proxy, endpoint, and identity telemetry with the exact indicators and time windows in the advisory. SUNBURST used subdomains under `avsvmcloud.com`; a domain match needs context, and the absence of a match does not prove a clean environment.

### Lessons Learned

- **Build integrity:** Protect and independently monitor source, build agents, signing keys, release pipelines, and artifact provenance.
- **Code signing:** A valid signature is necessary evidence about the signed artifact, not evidence that the build process was uncompromised.
- **Response scope:** Separate receipt of a vulnerable update from activation, follow-on access, and confirmed data access.
- **Attribution:** Preserve uncertainty and distinguish the U.S. government's attribution from technical indicators observed in a specific environment.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
## Carbanak APT Campaign

![Spear-phishing establishes access, observation reveals bank workflows, and lateral movement can enable financial fraud](./assets/diagrams/carbanak-intrusion-to-financial-fraud.svg)

*Original conceptual campaign summary based on [Kaspersky's 2015 investigation](https://securelist.com/the-great-bank-robbery-the-carbanak-apt/68732/). It connects technical intrusion with business-process abuse. Payment and ATM methods varied across cases; the boxes are not one measured timeline or a universal sequence.*

### Overview
**Target:** Financial institutions worldwide  
**Year:** 2013-2015 (primary activity)  
**Type:** Advanced Persistent Threat  
**Impact estimate:** Kaspersky's 2015 report described up to 100 targets and potential cumulative losses of up to $1 billion, based on information from victims and law enforcement. These were estimates, not a final audited total; the report identified affected institutions across several regions.

### Attack Methodology

```
Carbanak Attack Lifecycle:
├── Phase 1: Initial Compromise
│   ├── Spear-phishing emails
│   ├── Malicious Word/Excel documents
│   └── Reported Office exploits: CVE-2012-0158, CVE-2013-3906, CVE-2014-1761
├── Phase 2: Reconnaissance
│   ├── Video surveillance of employees
│   ├── Screenshot capture
│   └── Network mapping
├── Phase 3: Lateral Movement
│   ├── Mimikatz credential dumping
│   ├── PsExec for remote execution
│   └── RDP-based remote access, including concurrent sessions
├── Phase 4: Target Identification
│   ├── Locate administrators
│   ├── Find payment systems
│   └── Identify ATM controllers
└── Phase 5: Money Theft
    ├── ATM cash-out operations
    ├── SWIFT transaction manipulation
    └── Fraudulent transfers
```

### Technical Details

```bash
# Carbanak malware capabilities

# 1. Remote access trojan (RAT)
# Command and control server communication

# 2. Video recording
# Screen and webcam capture for reconnaissance

# 3. VNC-style remote control
# Full desktop access to compromised systems

# 4. File system access
# Upload/download files

# 5. Process manipulation
# Inject code into legitimate processes
```

### Defensive Tabletop Exercise

This scenario is a discussion exercise, not a runnable attack simulation. Use fictional event cards and synthetic records only. Do not create persistence, contact external hosts, inspect user histories, scan networks, collect credentials, or archive real data.

**Facilitator events:**

1. An endpoint alert reports a suspicious office-document launch.
2. A synthetic process event shows an unapproved scheduled-task change.
3. A mock network event reports unusual internal discovery behavior.
4. A simulated file-staging alert reports attempted access to a payment-system share.

**Responder tasks:**

- Identify the owner, scope, severity, and likely impact of each event.
- State which endpoint, identity, network, and file-access telemetry would confirm or disprove the hypothesis.
- Choose containment and evidence-preservation steps; do not access employee data or payment systems.
- Record recovery, credential-reset, communication, and lessons-learned decisions.

```mermaid
flowchart LR
    Event[Scenario card: suspicious activity] --> Triage[Confirm scope and business impact]
    Triage --> Preserve[Preserve synthetic evidence]
    Preserve --> Contain[Choose containment and escalation]
    Contain --> Recover[Plan recovery and credential review]
    Recover --> Improve[Record detection and process gaps]
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## NotPetya Ransomware

![A compromised update seeds infection; SMB exploitation and stolen-credential remote execution provide separate propagation routes](./assets/diagrams/notpetya-parallel-propagation-paths.svg)

*Original conceptual diagram based on [Mandiant's June 2017 analysis](https://cloud.google.com/blog/topics/threat-intelligence/petya-ransomware-spreading-via-eternalblue-exploit/) and [Microsoft's technical analysis](https://www.microsoft.com/en-us/security/blog/2017/06/27/new-ransomware-old-techniques-petya-adds-worm-capabilities/). The parallel routes matter: patching an SMB flaw does not remove credential-based movement. This is a summary, not an executable attack or recovery procedure.*

### Overview

**Target:** Ukraine was the primary initial impact; infections caused global collateral damage  
**Year:** June 2017  
**Type:** Destructive wiper disguised as ransomware  
**Impact:** Billions of dollars in estimated damage worldwide; the U.S. government described the damage as billions, while higher precise figures are estimates

### Technical Analysis

- **Initial infection:** Investigations identified a compromised update mechanism for the Ukrainian M.E.Doc accounting software as a campaign entry route.
- **Later propagation:** NotPetya used the EternalBlue and EternalRomance SMB exploits addressed by MS17-010, and also reused harvested credentials through WMI and PsExec. These were separate routes for lateral movement.
- **Destructive behavior:** The malware modified the Master Boot Record (MBR), encrypted the Master File Table (MFT), and rebooted the system. Microsoft reported that it lacked the normal victim-specific key registration needed for a dependable ransomware recovery service; treat affected systems as destructive incidents, not as systems recoverable by paying.
- **Recovery limits:** Forensic recovery may depend on disk and incident state and is not guaranteed. “Decryption impossible” is too broad; preserve affected media and use qualified incident-response support before attempting recovery.

### Key Differences from WannaCry

| Feature | WannaCry | NotPetya |
|---|---|---|
| Primary impact | Ransomware encryption and disruption | Destructive impact presented as ransomware |
| Initial entry | Not established for every affected organization | Compromised M.E.Doc update mechanism identified in the 2017 campaign |
| Propagation | SMBv1-based worm behavior; see [WannaCry analysis](#wannacry-breakdown) | SMB exploits plus stolen-credential WMI/PsExec routes |
| Response | Apply supported updates and follow current incident guidance | Isolate, preserve evidence, rebuild from trusted media, and restore verified backups |

### Impact and Defensive Analysis

NotPetya's boot and file-system changes disrupted system availability and impeded recovery. The diagram below is a conceptual response flow, not an implementation guide.

```mermaid
flowchart LR
    Execution[Untrusted code executes] --> Disk[Unexpected disk or boot-metadata changes]
    Disk --> Alert[Endpoint and storage telemetry]
    Alert --> Isolate[Isolate host and preserve evidence]
    Isolate --> Restore[Rebuild and restore verified backups]
    Restore --> Review[Review access, patching, and recovery gaps]
```

For a tabletop, use synthetic records only. Discuss detection of unexpected raw-disk access, boot-configuration changes, encryption behavior, and forced restarts. Do not write to physical disks or boot sectors.

### Detection & Response

- Treat historical file hashes and domains as time-bounded indicators, not a complete detector or a clearance test. Consult current vendor and government advisories for the environment under investigation.
- Correlate endpoint, authentication, SMB, WMI, PsExec, and update-service evidence to distinguish initial delivery from later movement.
- Preserve affected systems and logs, isolate confirmed incidents, and recover from known-good images and verified offline backups. Do not rely on ransom payment to restore data.
- Review credential exposure and restrict remote administration paths to approved systems and operators.

### Prevention Measures

- Apply the security update appropriate to each supported Windows version in [Microsoft bulletin MS17-010](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010).
- Disable SMBv1 where it is not required after checking dependencies and planning for any required restart; follow [Microsoft's version-specific guidance](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3).
- Restrict SMB, WMI, and remote-execution access to required management systems and segments.
- Maintain tested offline or immutable backups and a recovery plan that can operate if directory, deployment, or backup-management systems are affected.

### Sources

- [Mandiant — Petya-like malware campaign analysis](https://cloud.google.com/blog/topics/threat-intelligence/petya-ransomware-spreading-via-eternalblue-exploit/)
- [Microsoft — New ransomware, old techniques: Petya adds worm capabilities](https://www.microsoft.com/en-us/security/blog/2017/06/27/new-ransomware-old-techniques-petya-adds-worm-capabilities/)
- [Microsoft — Petya overview and destructive design](https://www.microsoft.com/en-us/security/blog/2018/02/05/overview-of-petya-a-rapid-cyberattack/)
- [The White House — Statement on the NotPetya attack](https://trumpwhitehouse.archives.gov/briefings-statements/statement-press-secretary-25/)

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
## Edward Snowden Revelations

![Historical PRISM provider delivery and upstream backbone collection are separate acquisition pathways](./assets/diagrams/snowden-prism-vs-upstream.svg)

*Original conceptual diagram of the [PCLOB's July 2014 Section 702 report, printed pages 32–35](https://www.intelligence.gov/assets/documents/702-documents/702-Report-2_OCR.pdf). PRISM involved compelled provider delivery associated with tasked selectors; upstream collection occurred as communications transited the backbone. The figure covers these historical pathways, not every disclosure or today's legal framework.*

### Overview

**Discloser:** Edward Snowden, an NSA contractor  
**Public disclosures began:** June 2013  
**Document count:** U.S. government estimates ranged as high as 1.7 million files; Snowden disputed that figure, and “accessed,” “removed,” and “published” are different counts. The exact number is uncertain.

### Programs and Collection Pathways

| Program or system | Evidence-based description |
|---|---|
| PRISM / Section 702 downstream | Government directives compelled participating providers to produce communications associated with tasked selectors. This was not unrestricted direct access to every provider server. |
| Upstream collection | A separate pathway acquired communications as they transited the communications backbone. The PCLOB report discusses distinct targeting and filtering rules; do not merge it with provider delivery. |
| XKEYSCORE | An intelligence analysis tool used to search and analyze collected data. Legal authority and safeguards depend on the collection and query context; the tool name does not establish a blanket “no warrant required” rule. |
| MUSCULAR | Contemporary reporting based on Snowden documents described NSA/GCHQ interception of traffic on private links between Google and Yahoo data centers. This is distinct from PRISM and is not accurately summarized as generic “undersea cable tapping.” |
| MYSTIC / RETRO | Contemporary reporting described a 30-day rolling call buffer in the Bahamas and a second country whose name The Intercept withheld. WikiLeaks later identified that country as Afghanistan; keep that identification attributed to WikiLeaks rather than presenting it as part of the original reporting. These were reported deployments, not a claim that every MYSTIC target had all calls recorded. |
| BULLRUN | A reported NSA effort to obtain access to encrypted communications through technical operations and other means. The disclosures do not establish that all modern encryption was broken or that every commercial product contained a backdoor. |

### Technical Capabilities and Evidence Limits

A leaked NSA ANT catalog, reported in 2013, described examples of hardware and software implants. A catalog listing documents capability or design; by itself, it does not prove that a particular implant was deployed against a named person or device.

The Snowden-era reporting on **Dual_EC_DRBG** raised a serious concern that its parameter choices could permit a trapdoor. NIST's later account describes the concern and the standards-process controversy. This should not be generalized into a claim that all NIST standards, TLS, or encrypted products were backdoored. Heartbleed was a separate OpenSSL implementation vulnerability, not itself a cryptographic standard or proof of a Snowden-era NSA capability.

The exact number and scope of files remain disputed. Treat official damage estimates, Snowden's account, and the set of documents journalists published as separate claims with different provenance.

### Privacy and Security Lessons

- End-to-end encryption can protect message content in transit, but it does not protect a compromised endpoint or hide all metadata.
- Minimize sensitive data collection and retention, and review what providers and devices can access.
- Use layered protections and evaluate implementations, key management, endpoints, and backups; a product label or an open-source license alone does not establish security.
- Preserve the legal and historical context of each program. A collection capability does not, by itself, explain its authorization, oversight, or use in every case.

### Sources

- [PCLOB — July 2014 Section 702 report](https://www.intelligence.gov/assets/documents/702-documents/702-Report-2_OCR.pdf), including PRISM and upstream collection.
- [PCLOB — 2023 Section 702 report](https://documents.pclob.gov/prod/Documents/OversightReport/8ca320e5-01d3-4d6a-8106-3384aad6ff31/2023%20PCLOB%20702%20Report%20-%20Nov%2017%202023%20-%201446.pdf), describing current terminology for downstream and upstream pathways.
- [PCLOB — April 2026 Section 702 staff report](https://documents.pclob.gov/prod/Documents/OversightReport/315fe19c-07f3-4cc6-986a-ff199ce5b616/Unclassified%20PCLOB%20702%20Report%202026.pdf), updating developments since 2023, including changes under the 2024 RISAA; it is current context, not a source for the 2013 historical claims.
- [PCLOB — XKEYSCORE oversight reports](https://www.pclob.gov/Oversight).
- [The Washington Post — MUSCULAR data-center-link reporting](https://www.washingtonpost.com/world/national-security/nsa-infiltrates-links-to-yahoo-google-data-centers-worldwide-snowden-documents-say/2013/10/30/e51d661e-4166-11e3-8b74-d89d714ca4dd_story.html).
- [The Washington Post — MYSTIC and RETRO reporting](https://www.washingtonpost.com/world/national-security/nsa-surveillance-program-reaches-into-the-past-to-retrieve-replay-phone-calls/2014/03/18/226d2646-ade9-11e3-a49e-76adc9210f19_story.html).
- [The Washington Post — later reporting that WikiLeaks identified the initially unnamed MYSTIC country as Afghanistan](https://www.washingtonpost.com/world/national-security/top-spy-bemoans-loss-of-key-intelligence-program/2015/09/09/a214bda4-5717-11e5-abe9-27d53f250b11_story.html).
- [NIST — Cryptographic standards and the Dual_EC_DRBG controversy](https://csrc.nist.gov/nist-cyber-history/cryptography/chapter).
- [DIA Director — 1.7 million document estimate](https://www.dia.mil/Articles/Speeches-and-Testimonies/Article/567078/dia-director-flynn-unauthorized-disclosures-have-caused-grave-damage-to-our-nat/).

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
# TEAM PLAYBOOKS

## Purple Team Playbook (Simple)

### Purple Team Overview

**Purpose:** Combine red-team simulation and blue-team monitoring to improve defensive controls.

**Objectives:**
1. Validate detection and response within an agreed scope.
2. Improve defensive measures.
3. Share evidence and assumptions between teams.
4. Measure coverage, alert quality, and response time.

### Simple Purple Team Exercise

Use a tabletop card or a preapproved benign event in an isolated lab. Do not scan production systems or unspecified targets.

| Role | Exercise task |
|---|---|
| Red | Present a synthetic “unexpected port-scan behavior” event, or generate a preapproved benign signal inside the contained lab. Record the scope and stop condition. |
| Blue | Check which approved telemetry would observe the event, whether the expected alert appears, and what evidence supports the conclusion. |
| Purple | Compare the observed result with the exercise objective, document gaps, and agree on a detection or process change. |

The record below is **fictional training data**, not a scan result or network event:

```text
event_time=2026-01-01T12:00:00Z
event_type=synthetic-port-scan-alert
source_ip=198.51.100.25
destination_ip=192.0.2.10
rule_id=LAB-PORT-SCAN-001
```

```mermaid
flowchart LR
    Scope[Agree scope, owner, and stop conditions] --> Signal[Use a synthetic card or preapproved lab signal]
    Signal --> Observe[Review approved telemetry and expected alert]
    Observe --> Debrief[Compare evidence with objectives]
    Debrief --> Improve[Record control changes and owners]
    Improve --> Cleanup[Remove temporary lab state and close out]
```

### Purple Team Meeting Agenda

```text
1. Pre-Exercise (30 min)
   - Define scope and exclusions
   - Set objectives, owners, and stop conditions
   - Agree on synthetic or preapproved lab inputs
   - Confirm telemetry and evidence handling

2. Execution (2–3 hours)
   - Red team supplies the approved signal or tabletop card
   - Blue team monitors and responds within scope
   - Record evidence, timestamps, and limitations

3. Debrief (1 hour)
   - Review detection effectiveness and missed evidence
   - Identify gaps and assign improvements
   - Confirm cleanup and closeout

4. Follow-up (1 week)
   - Verify the agreed defensive changes
   - Update playbooks
   - Schedule the next scoped exercise
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
## Purple Team Playbook (Detailed)

### Comprehensive Purple Team Framework

This maturity scale is an **illustrative planning aid**, not an industry certification or standardized assessment.

| Level | Practice |
|---|---|
| 1 — Ad hoc | Exercises are occasional and lessons are not consistently recorded. |
| 2 — Defined | Scope, roles, objectives, and cleanup are documented. |
| 3 — Measured | Teams track detection coverage, evidence quality, and response decisions. |
| 4 — Integrated | Exercise findings inform engineering, operations, and incident-response improvements. |
| 5 — Adaptive | Teams regularly reassess priorities and verify that completed changes work as intended. |

### Detailed Exercise Template

Use this template for a tabletop or a contained simulation that produces **synthetic telemetry only**. Do not send real phishing messages, execute credential-dumping or evasion tools, collect credentials, or access production systems as part of this example.

```yaml
exercise:
  name: "Synthetic identity-alert review"
  date: "YYYY-MM-DD"
  facilitator: "assigned exercise owner"
  environment: "tabletop or isolated lab"
  objectives:
    - "Confirm which approved telemetry records the synthetic event"
    - "Evaluate alert routing and triage decisions"
  scope:
    in_scope: "synthetic event data and designated monitoring workspace"
    out_of_scope:
      - "production identities and endpoints"
      - "real messages, credentials, or customer data"
      - "external networks"
    stop_conditions:
      - "any real account or endpoint is affected"
      - "the event reaches an out-of-scope system"
  scenarios:
    - id: "PT-SIM-01"
      behavior_reference: "T1566.001 — simulated attachment-delivery alert"
      input: "fabricated email-security event; no email is sent and no payload exists"
      expected_evidence:
        - "event appears in the approved telemetry source"
        - "alert includes source, time, and disposition"
    - id: "PT-SIM-02"
      behavior_reference: "T1003.001 — simulated credential-access alert"
      input: "fabricated endpoint event; no process accesses LSASS and no credentials are collected"
      expected_evidence:
        - "alert routes to the intended queue"
        - "triage notes distinguish simulation from a real compromise"
  response_discussion:
    - "Which evidence would be needed before declaring a real incident?"
    - "Who can authorize containment of a real endpoint?"
    - "How will synthetic records and temporary lab state be removed?"
  metrics:
    - "time from synthetic event to alert"
    - "expected telemetry present or missing"
    - "triage accuracy and false-positive handling"
  deliverables:
    - "scope and event record"
    - "detection gaps and evidence limitations"
    - "approved improvement owners and due dates"
    - "cleanup confirmation"
```

### Exercise Lifecycle

```mermaid
flowchart LR
    Scope[Approve scope, owners, and stop conditions] --> Plan[Map a behavior to expected evidence]
    Plan --> Simulate[Create synthetic event or tabletop card]
    Simulate --> Observe[Review telemetry and alert routing]
    Observe --> Debrief[Record evidence, gaps, and decisions]
    Debrief --> Improve[Assign defensive improvements]
    Improve --> Cleanup[Remove temporary data and close out]
```

The diagram is a planning flow. It does not prescribe executing the mapped behavior.

### MITRE ATT&CK Mapping

Use ATT&CK IDs to label the behavior being evaluated, then name the telemetry and expected defensive evidence. A mapping is a taxonomy reference, not authorization to run a test.

| Behavior reference | Safe exercise input | Defensive evidence to review |
|---|---|---|
| [T1566.001 — Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | Synthetic email-gateway event; no message or attachment is sent | Mail-security disposition, alert route, analyst classification |
| [T1003.001 — LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) | Synthetic endpoint alert; no memory access or credential collection | EDR event fields, escalation and containment decision |
| [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Mock process event in a tabletop record | Script logging availability, rule coverage, triage notes |
| [T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | Synthetic authentication and remote-session events | Identity, endpoint, and network evidence correlation |

Do not use this playbook to execute phishing, AMSI bypass, process injection, credential dumping, Kerberoasting, or command-and-control tests. The [Tradecraft reference](Tradecraft/README.md) is for defensive study; any hands-on assessment needs its own explicit authorization, technical scope, containment, and cleanup plan.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
## Blue Team Playbook (Generic)

### Blue Team Fundamentals

A blue team monitors security signals, validates suspected incidents, coordinates authorized response, and improves controls. Follow the organization's escalation paths and incident-response plan.

### Daily Operations Review

Use the team's approved dashboards, evidence sources, and review schedule. These checks are a review guide, not a script that assumes a particular SIEM, log format, operating system, or patch-management tool.

| Area | Review | Escalate when |
|---|---|---|
| SIEM and detection | Prioritized alerts, open investigations, data-source health, and missed/late ingestion | A high-priority alert is untriaged, expected data is absent, or a rule behaves unexpectedly |
| Identity and network | Privileged sign-ins, authentication failures, remote access, and unusual cross-zone traffic | Activity conflicts with approved access or cannot be explained by the owner |
| Endpoint and vulnerability | Endpoint-protection health, high-priority exposure, and patch status from managed inventory | A critical control is disabled or a high-risk exposure lacks an owner and plan |
| Backup and recovery | Last successful backup, isolation/immutability status, and recovery-test results | A required recovery point is missing or a backup control is unhealthy |
| Change and service health | Approved configuration changes, critical service availability, and monitoring gaps | A change is unowned, unexpected, or affects incident-response readiness |

### Incident Response Quick Reference

Use the organization's current incident plan and authority matrix. NIST SP 800-61 Rev. 3 integrates incident response with CSF 2.0 risk management; CISA's playbook provides an operational sequence for preparation, detection and analysis, containment, eradication and recovery, and post-incident work.

```mermaid
flowchart TD
    Review[Review approved security signals] --> Validate[Validate source, scope, and business impact]
    Validate --> Decision{Meets incident criteria?}
    Decision -->|No| Track[Document and route routine follow-up]
    Decision -->|Yes| Declare[Escalate and activate the incident plan]
    Declare --> Preserve[Preserve evidence and coordinate authorized response]
    Preserve --> Contain[Contain with approved owners and impact review]
    Contain --> Eradicate[Remove persistence and address root cause]
    Eradicate --> Recover[Restore from verified sources and monitor]
    Recover --> Learn[Record lessons, owners, and follow-up]
    Track --> Review
    Learn --> Review
```

Containment and recovery can disrupt services. Use preapproved actions and the incident lead's authority; preserve evidence and coordinate business owners before changes when circumstances allow.

### Response References

- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf)

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---
## Blue Team Playbook (Detailed)

### Advanced Detection Strategies

#### Behavioral Analytics

Behavioral analytics can prioritize review, but an anomaly score is not proof of compromise. Use approved telemetry and a documented baseline, then corroborate alerts with context.

| Review question | Useful evidence | Limitation |
|---|---|---|
| Is a sign-in unusual for this identity? | Time, device, authentication method, expected role, and recent change context | A new location or time can be legitimate; do not block solely on a model score |
| Is the baseline representative? | Defined training period, known maintenance windows, and coverage gaps | Drift, sparse data, and a changed workforce can make old baselines misleading |
| Can an analyst explain the alert? | Source records, rule/model version, threshold, and disposition | An alert without supporting fields cannot be reliably reproduced or audited |
| Is sensitive data protected? | Approved access, retention period, and data-minimization controls | Security telemetry can contain personal or confidential information |

#### Threat Hunting Procedures

Start with a written hypothesis, a named owner, an approved data set, and a time window. Use the organization's maintained query tools; avoid broad, unbounded host searches or access to personal data. A hunt produces a lead for validation, not a verdict.

```mermaid
flowchart LR
    Hypothesis[State a testable defensive hypothesis] --> Scope[Approve data sources, assets, time window, and exclusions]
    Scope --> Query[Review authorized telemetry]
    Query --> Validate[Corroborate hits and check benign explanations]
    Validate --> Decision{Evidence supports escalation?}
    Decision -->|Yes| Escalate[Use the incident plan and preserve evidence]
    Decision -->|No| Record[Record limitations and close the hunt]
    Escalate --> Improve[Update detections and assign follow-up]
    Record --> Improve
```

Examples of defensive hypotheses include an unexpected privileged sign-in, an unusual remote-administration session, or a security control changing outside an approved maintenance window. Define the expected evidence and benign explanations before querying. Escalate through the approved incident path; do not attempt containment or credential changes without the appropriate authority.

### Security Metrics Dashboard

Choose a fixed population, time range, and timestamp source before comparing periods. Define the terms locally; “MTTR” can mean response, repair, resolution, or recovery in different organizations.

| Metric | Example definition | Interpretation guardrail |
|---|---|---|
| Mean time to detect | Validated detection time minus earliest evidenced event time | Incomplete logging can make the start time uncertain; report the data source and coverage |
| Time to acknowledge | First qualified analyst acknowledgment minus alert creation time | Measures queue handling, not whether the alert was correctly handled |
| Time to contain | Approved containment completion minus incident declaration time | Include approval delays and business-impact constraints |
| Alert precision | Confirmed true positives ÷ (confirmed true positives + confirmed false positives) | Use only adjudicated alerts; this is not recall/sensitivity |
| Test detection coverage | In-scope synthetic cases detected ÷ in-scope synthetic cases performed | State which cases were run and which data sources were available; this is not proof against all attacks |
| Vulnerability remediation time | Verified remediation time minus validated finding time | Report by severity, asset cohort, and exception status |

### Blue Team Detection References

- [Network Detection & Packet Analysis](Tradecraft/network-detection.md) — network telemetry and protocol analysis.
- [AV/EDR Evasion — Detection & Defense](Tradecraft/av-edr-evasion.md) — defensive indicators and endpoint evidence.
- [Active Directory — Attacks & Defense](Tradecraft/active-directory.md) — identity and directory-service detections.
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — incident response within CSF 2.0 risk management.

---
## Detection Rule Pipelines

A detection rule is a hypothesis about observable behavior, not proof that an event is malicious. The examples below are starting points for controlled validation. They are not production-ready rules and should not trigger automatic containment without a reviewed response process.

### Rule development lifecycle

```mermaid
flowchart LR
    A[Define behavior and scope] --> B[Confirm telemetry and fields]
    B --> C[Write a candidate rule]
    C --> D[Test with synthetic positive and benign events]
    D --> E[Review coverage and false positives]
    E --> F{Approved by rule owner?}
    F -->|No| C
    F -->|Yes| G[Deploy at monitored severity]
    G --> H[Measure outcomes and tune]
    H --> C
```

### Candidate Sigma rule

This illustrative Sigma rule looks for process-creation events whose image or command line mentions Mimikatz-related names or command strings. Those strings can also occur in documentation, security products, or authorized testing; the rule can miss renamed or modified tools. Treat the rule as `experimental` until it has been parsed, mapped to the local event schema, and tested against representative benign and synthetic events. Sigma's status field communicates rule maturity; it does not certify a rule for your environment. Do not deploy this example as an automatic containment trigger.

```yaml
title: Possible Mimikatz-Related Process Activity
id: 8f190a3c-966d-4ea7-b697-15c765dfd7bf
status: experimental
description: >
  Identifies selected process names or command-line strings associated with
  Mimikatz. A match is an investigation lead, not proof of credential theft.
references:
  - https://attack.mitre.org/software/S0002/
author: Detection engineering example
date: 2026-11-20
modified: 2026-11-20
tags:
  - attack.credential_access
  - attack.t1003.001
logsource:
  category: process_creation
  product: windows
detection:
  # Fields inside one selection are ANDed, so the image name and the PE
  # OriginalFileName are separate selections (a renamed but unmodified binary keeps its
  # PE OriginalFileName, so it can still match the second selection).
  # mimilib.dll is a DLL, not a process image; detect it with image_load telemetry instead.
  selection_image:
    Image|endswith: '\\mimikatz.exe'
  selection_original_name:
    OriginalFileName: 'mimikatz.exe'
  selection_command:
    CommandLine|contains:
      - 'sekurlsa::'
      - 'lsadump::'
      - 'kerberos::'
  condition: 1 of selection_*
falsepositives:
  - Authorized security testing
  - Documentation, script content, or security tooling that includes these strings
level: high
```

Before using a rule, validate its syntax with the selected Sigma tooling and backend, confirm that the backend fields match collected telemetry, then test representative synthetic matches and benign lookalikes in a non-production environment. Record expected results, observed results, tuning changes, owner, and deployment date. Reassess after telemetry or application changes.

| Validation case | Expected review |
| --- | --- |
| Synthetic process event with a listed image name | Candidate match; verify field mapping and event coverage |
| Benign event whose command line contains a listed string as text | Review for a likely false positive |
| Authorized security test | Confirm approved scope and expected alert handling |
| Modified or recompiled tool (renamed-only copies may still match `OriginalFileName`) | Expected gap for this string-based example; use broader behavior-based telemetry |

References: [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), [Sigma rule basics](https://sigmahq.io/docs/basics/rules.html), and [MITRE ATT&CK: Mimikatz](https://attack.mitre.org/software/S0002/).

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## SIEM Ingestion

This is a vendor-neutral design guide, not a deployable Elastic Stack configuration. Collector options and field names depend on product versions, enabled auditing, and local policy. Select one documented route for each data source and validate the complete route in a test environment before rollout.

### Ingestion flow

```mermaid
flowchart LR
    W[Windows event channels] --> C[Approved collectors]
    L[Linux audit and service logs] --> C
    N[Network and security controls] --> C
    E[EDR and cloud audit feeds] --> C
    C --> T[Encrypted transport and buffering]
    T --> P[Parse and normalize]
    P --> Q[Validate timestamps, fields, source, and host]
    Q --> S[SIEM storage with access and retention controls]
    S --> D[Detection rules and analyst review]
    D --> R[Incident response]
    Q -. rejected or malformed .-> X[Quarantine and pipeline health alerts]
```

### Choose sources by use case

| Source | Useful telemetry | Planning notes |
| --- | --- | --- |
| Windows Security and PowerShell channels | Authentication, account/group changes, process creation, and script activity where auditing is enabled | Confirm audit policy, channel access, event volume, and retention. Event IDs alone do not guarantee useful coverage. |
| Sysmon | Configured process, network, file, registry, and image-load events | Sysmon coverage depends on its installed version and configuration; avoid silently dropping event types needed by detections. |
| Linux authentication, audit, and service logs | Logins, privilege changes, process or service events, and application activity | Paths and formats vary by distribution and service. Prefer structured sources where available and document rotation behavior. |
| Firewall, DNS, proxy, and IDS/IPS | Connection metadata, name lookups, web requests, and network alerts | Record sensor location, clock source, address translation context, and data retention. Do not treat an alert as a confirmed compromise. |
| EDR and cloud audit feeds | Endpoint activity and control-plane/API actions | Use scoped read-only collection credentials, vendor-supported integrations, and explicit tenant/account coverage. |

### Design and validation controls

1. **Choose and document one route per source.** A collector may send directly to the SIEM or through a broker/processor. Do not configure both routes for the same events unless duplication is intentional and measured.
2. **Preserve event time and ingestion time separately.** Normalize the event's original timestamp to the SIEM's expected field, retain the collector's arrival time separately, and monitor clock skew and parse failures.
3. **Normalize only after preserving useful source context.** Record source product/channel, host identity, event identifier, and parser/version. Keep enough original event data to investigate parsing or mapping errors, subject to privacy and retention policy.
4. **Protect data in transit and at rest.** Use TLS with certificate verification, least-privilege service identities, managed secrets, and role-based access. Never put working passwords or API keys in examples, source control, or event fields.
5. **Plan for failure and volume.** Set queue and retention limits, monitor collector lag/drops/retries, and decide how backpressure and unavailable destinations are handled. Alert when a source stops reporting.
6. **Validate safely before deployment.** Use vendor configuration validators and representative synthetic events. Confirm expected parsing, field mapping, timestamps, duplicate behavior, permissions, and rollback steps before enabling broad collection.

The earlier sample files combined different collection routes and incomplete parsing assumptions, so they have been removed rather than presented as ready-to-run configuration. In particular, Filebeat's legacy `log` input is deprecated and disabled by default in version 9; use the current `filestream` guidance for supported deployments. Consult the vendor documentation for the installed versions: [Winlogbeat event log configuration](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options), [Filebeat migration to filestream](https://www.elastic.co/docs/reference/beats/filebeat/migrate-to-filestream), [Logstash date filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-date), and [securing Logstash connections and secrets](https://www.elastic.co/docs/reference/logstash/secure-connection).

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

# CUSTOM SCRIPTS & AUTOMATION

## Black Hat Bash Lab Build

This section describes a lab layout, not an installation script. The previous shell block changed host networking, enabled forwarding, added a NAT rule, downloaded unverified files, and started vulnerable guests with default credentials and an unspecified VNC listener. Those actions did not establish the “isolated” environment claimed by the generated lab README.

### Isolation-first topology

```mermaid
flowchart TB
    subgraph HOST["Dedicated, patched virtualization host"]
        M[Host management and local console]
        V[Private virtual switch<br/>no physical uplink or forwarding]
        A[Analyst workstation VM]
        T1[Deliberately vulnerable target VM]
        T2[Additional target VM]
        A <--> V
        T1 <--> V
        T2 <--> V
        M -. managed through host-only console .-> A
        M -. managed through host-only console .-> T1
    end
    X[Home, work, and public networks]:::outside
    V -.-|No route or bridge| X
    classDef outside fill:#f3f4f6,stroke:#6b7280,color:#111827
```

The virtual switch should have no bridge to a physical adapter and no NAT or routed egress when the exercise does not require it. NAT still permits guest-initiated traffic beyond the lab; it should not be described as offline isolation. A hypervisor's “isolated” network mode may still permit guest-to-host communication, so verify the exact host and guest reachability for the chosen platform and version. See the [libvirt network model](https://www.libvirt.org/formatnetwork.html).

### Before starting vulnerable guests

- Use a dedicated, patched host or a disposable environment. Do not run deliberately vulnerable guests on a work, household, or production network.
- Keep the lab network disconnected from physical interfaces. Verify that guests cannot reach the LAN or internet and that untrusted networks cannot reach the guests.
- Disable shared folders, clipboard sharing, USB passthrough, and other host/guest integrations unless a specific exercise needs them.
- Keep management interfaces and graphical consoles on the host or a separately protected management network. Check the actual listen address and access controls rather than relying on a console default; consult the [libvirt domain display settings](https://www.libvirt.org/formatdomain.html).
- Obtain virtual-machine images from the project or publisher, verify available signatures or checksums, and record image/version provenance. Take a clean snapshot before each exercise and revert or discard the guest afterward.
- Use synthetic accounts and credentials only. Never reuse personal or organization passwords in a vulnerable guest; treat any intentional default credentials as confined to the lab.
- Keep an inventory of guests, image versions, network settings, owner, exercise scope, and cleanup date.

DVWA is intentionally vulnerable. Its maintainers warn against placing it on an internet-facing server and recommend a virtual machine for controlled use; their current setup guidance also uses a loopback-only port binding as the safe default for local container access. Follow the [official DVWA README](https://github.com/digininja/DVWA/blob/master/README.md) and [current compose file](https://github.com/digininja/DVWA/blob/master/compose.yml) for the version you choose, and verify that published services remain limited to the intended lab.

## Network Automation Scripts

### Automated Network Mapping

A network map should distinguish **observed inventory** from **verified connectivity**. This subsection is a review workflow, not a scanner. Any active discovery must have written authorization, an explicit target list, an approved time window, rate limits, and an owner for handling service impact.

```mermaid
flowchart LR
    A[Authoritative sources<br/>IPAM, CMDB, cloud and network configs] --> N[Normalize asset identity<br/>and timestamps]
    B[Approved scan results<br/>with scope and provenance] --> N
    N --> E[Separate observed facts<br/>from inferred relationships]
    E --> H[Analyst verifies paths<br/>against routing and firewall policy]
    H --> M[Reviewed map and inventory]
    M --> P[Protect, share, and expire outputs]
```

| Data shown in a map | Evidence to record | Interpretation |
| --- | --- | --- |
| Asset and address | Source system, interface or asset ID, observation time, owner | Addresses can change or be reused; avoid identifying a host from IP alone. |
| Service and port | Transport protocol, observed state, source, timestamp, scan scope | A port number alone does not prove which application is running. Version probes actively contact services and results can be incomplete. |
| Operating-system estimate | Tool/version, evidence source, confidence or match quality | Fingerprinting is an estimate. Validate important decisions with endpoint inventory or an administrator. |
| Network path or relationship | Routing, VLAN/subnet, firewall rule, cloud security-group, or switch evidence | Hosts sharing a subnet or service do not by themselves prove communication or a direct connection. |
| Unknown or conflicting data | Conflicting sources, stale observations, missing fields | Preserve uncertainty and send conflicts for review rather than silently choosing a value. |

The previous Python example scanned an arbitrary /24, then ran service/version and OS probes against every responsive host. It had no authorization or scope check. Its relationship logic treated any pair in the same assumed /24 and any pair sharing a port number as connected; neither inference establishes a path. It also discarded protocol when storing ports and suppressed all OS-identification exceptions. Nmap documents that service/version detection interrogates ports and that OS detection can return near-matches when there is no exact fingerprint. See [Nmap host discovery](https://nmap.org/book/man-host-discovery.html), [service and version detection](https://nmap.org/book/man-version-detection.html), and [OS detection and its limitations](https://nmap.org/book/man-os-detection.html).

Before sharing a generated inventory or diagram, remove credentials, sensitive hostnames, public addresses where unnecessary, and personal data. Store exports in an access-controlled location, record the collection date and source, and set a retention period.

## System Administration Scripts

### Automated System Hardening

There is no safe, universal hardening script for every Linux host. The previous root-level script changed package state, firewall policy, SSH access, PAM, IPv6, kernel parameters, file permissions, and audit rules without validating the distribution version, existing policy, recovery access, or rollback. It then wrote a report claiming every change succeeded. Do not treat those commands or that report as an applied or verified baseline.

Use an approved, platform-specific configuration checklist and apply changes in a controlled sequence:

```mermaid
flowchart LR
    A[Identify OS, version, role, and owner] --> B[Select approved platform baseline]
    B --> C[Back up config and confirm recovery access]
    C --> D[Apply one change group in staging]
    D --> E[Validate service, access, and security behavior]
    E --> F{Evidence meets acceptance criteria?}
    F -->|No| G[Rollback and investigate]
    F -->|Yes| H[Deploy through change control]
    H --> I[Monitor drift, logs, and service health]
    I --> J[Review baseline after updates or role changes]
```

| Change area | Review before changing | Verify after change |
| --- | --- | --- |
| Updates | Supported OS release, maintenance window, package source, application compatibility, and recovery plan | Installed versions, reboot requirements, service health, and vulnerability-management status |
| Firewall | All approved inbound and outbound flows, management port/source, IPv4 and IPv6 policy, and console access | Rules loaded, required services reachable from approved sources, and denied traffic logged as intended |
| SSH and remote access | Supported authentication methods, effective configuration including included files and match blocks, break-glass access, and client compatibility | Parse/validate configuration using the installed OpenSSH tooling, keep an existing session open while testing a second session, then confirm service health |
| Accounts and PAM | Distribution-supported modules and policy, service accounts, automation, identity provider, and lockout/recovery process | Authentication, privilege elevation, recovery access, and audit events using test accounts |
| Services and file permissions | Package ownership, actual service unit names, dependencies, and vendor defaults | Required services start; permissions match the selected baseline and applications still function |
| Kernel and network settings | Host role, routing, containers, VPNs, IPv6 dependencies, and workload requirements | Networking, name resolution, monitoring, and application behavior remain correct |
| Audit and logging | Required event coverage, kernel/architecture support, storage capacity, privacy, and retention | Rules load without errors, expected test events are recorded, and forwarding/retention work |

**Operational safeguards**

- Prefer a current checklist from the [NIST National Checklist Program](https://csrc.nist.gov/pubs/sp/800/70/r5/final) or the operating-system vendor. Tailor it to the host's purpose and document accepted deviations.
- Back up the current configuration and confirm out-of-band recovery before changing firewall, SSH, authentication, or routing settings. Avoid changing several access controls at once.
- Use supported configuration mechanisms for the specific distribution. Do not blindly append PAM/sysctl/audit entries or rewrite files with broad text substitutions; duplicate or misplaced directives can change behavior unexpectedly.
- Do not disable IPv6 solely because it is unused in one part of the environment. Confirm that the host, applications, monitoring, and network controls have no IPv6 dependency.
- Use the installed platform's own validation tools and staged changes. Ubuntu's [OpenSSH guidance](https://ubuntu.com/server/docs/how-to/security/openssh-server/) warns that an SSH configuration error can lock out a remote administrator; its [firewall guide](https://ubuntu.com/server/docs/firewalls/) documents UFW behavior. The [upstream firewalld configuration](https://github.com/firewalld/firewalld/blob/main/config/firewalld.conf) selects nftables by default. Verify your installed distribution's version and active settings before applying changes.
- A report must list the actual host/version, baseline revision, changed settings, validation evidence, exceptions, and rollback status. Generate it from verified results, not from intended actions.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## Python Security Toolkits

### Complete Security Toolkit

The former Python example bundled active port scanning, service probing, web requests, DNS queries, packet capture, and password-hash guessing without a target-scope gate or consistent rate limits. Its simple checks could also mislabel results: an HTTP 200 response does not establish a vulnerability, an error-page mention of “SQL” does not prove injection, and digest length cannot identify arbitrary password-hash formats. The HTML report inserted untrusted values without escaping and overwrote its output path by default.

Use an assessment workflow that makes authorization, collection, evidence review, and data handling explicit:

```mermaid
flowchart LR
    A[Written authorization<br/>assets, methods, window] --> B[Select approved tool<br/>and bounded settings]
    B --> C[Use staging or<br/>in-scope systems only]
    C --> D[Collect minimum<br/>necessary evidence]
    D --> E[Validate findings<br/>and record limitations]
    E --> F[Redact sensitive data]
    F --> G[Access-controlled report<br/>with retention date]
```

| Activity | What the simple example gets wrong | Safer review practice |
| --- | --- | --- |
| Port and service inventory | Starts connections to a caller-supplied host and launches one thread per requested port, with no scope control or concurrency limit. | Use an approved inventory source or organization-approved scanner with a fixed target list, rate limits, a maintenance window, and an identified contact. |
| Web application testing | Probes common paths and sends SQL-like input to a URL; response codes or keywords alone are not reliable vulnerability evidence. | Use a staging application or explicitly authorized target, define allowed test cases and stop conditions, and follow the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/). |
| Password-hash review | Guesses the algorithm from string length and tests fast MD5, SHA-1, or SHA-256 digests as if they represented general password storage. | Avoid collecting real credentials or hashes in a general-purpose toolkit. For an authorized audit, use approved identity-system reporting and handle any legacy hash data as highly sensitive. OWASP explains why password storage should use salted, adaptive algorithms such as Argon2id, bcrypt, or PBKDF2 in its [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). |
| Packet capture | Captures packets to a fixed filename, with no filtering, consent model, or explicit handling of partial captures and sensitive contents. | Capture only on an authorized interface, for an approved purpose and limited duration; restrict access, minimize captured data, and securely dispose of it under the evidence-retention policy. |
| Reporting | Writes unescaped tool output into HTML, may overwrite an existing report, and omits several collected result types. | Escape untrusted content, create output safely, redact sensitive values, include source/time/scope and limitations, and protect reports with access controls and a retention date. |

NIST's [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) describes planning, conducting, analyzing, and reporting technical security assessments. Tool output is evidence to validate, not a verdict by itself. Keep this repository's examples non-invasive; select maintained tooling through the organization's approved process and follow the written scope and rules of engagement.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

## PowerShell Security Tools

### PowerShell Security Toolkit

This subsection should support local, read-only Windows inventory and carefully governed assessment work. The previous script mixed local inventory with active TCP probing, service requests, DNS enumeration, broad registry traversal, and a remote credential test. It did not enforce target scope or safe handling, and its HTML report interpolated host- and process-derived values without encoding them.

```mermaid
flowchart LR
    A[Define authorization<br/>and collection purpose] --> B[Collect approved local<br/>or managed inventory]
    B --> C[Record source, time,<br/>host, and tool version]
    C --> D[Review coverage and<br/>validate anomalies]
    D --> E[Remove secrets and<br/>unneeded personal data]
    E --> F[Create access-controlled<br/>report and retention date]
    A -. remote assessment .-> G[Explicit target list,<br/>approved method, window]
    G --> H[Managed remoting with<br/>least privilege and audit]
    H --> C
```

| Capability | Issue in the previous script | Review guidance |
| --- | --- | --- |
| TCP port checks | Attempts connections to a caller-supplied host and port list with no scope gate, stop condition, or rate control. | Prefer managed asset/service inventory. Use active checks only against an approved target list and under written rules of engagement. |
| Service banner requests | Sends an HTTP request to any selected TCP port, although many services do not speak HTTP; it may hang or return no useful banner. | Record the tool, protocol, observation time, and uncertainty. Do not treat a banner as a verified product/version without corroboration. |
| DNS collection | Queries a supplied domain and suppresses errors, making missing records indistinguishable from failures. | Record the authorized domain scope, resolver, time, and query outcome; handle returned records as potentially sensitive. |
| Network connections, users, services, and software | Collects detailed endpoint and user inventory that can expose personal or sensitive operational information. | Collect only the fields required for the stated purpose; limit access and retention, and label the source and timestamp. |
| Registry search | Recursively traverses broad hives, hides access errors, and applies a string match to entire returned objects instead of a defined set of values. | Define the exact keys and value types needed, document permission gaps, and avoid collecting unrelated registry contents. |
| Credential testing | Accepts a plaintext password parameter and opens a remote PowerShell session. Credentials may be exposed through caller history or logs; remote session creation also requires explicit authorization and appropriate permissions. | Remove password-testing from a general inventory toolkit. For managed administration, use approved identity and remoting controls, least privilege, and audited access. See Microsoft's [PowerShell remoting security guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security). |
| HTML reporting | Inserts host, service, and connection values into HTML without output encoding and overwrites the destination file. | Encode untrusted output, protect report files, avoid overwriting evidence, redact unnecessary identifiers, and state collection scope and limitations. |

For a real assessment, define the systems, permitted methods, time window, contacts, stop conditions, data handling, and reporting process before collection. NIST's [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) provides a planning-to-reporting model. This example is documentation only: no remote session, scan, DNS query, or host inventory is performed here.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

---

---
 
# PART 6: OPERATIONAL TRADECRAFT
 
---
 
## Tradecraft Overview
 
Operational tradecraft references covering C2, evasion, living-off-the-land, OSINT, network detection, and Active Directory. Use the defensive material to understand behavior, evidence, and mitigations. Any active testing must have written authorization, a defined target scope, and agreed rules of engagement; the presence of a tool or technique in this index is not authorization to use it.
 
### File Index
 
| File | What's Inside | Primary Use |
|---|---|---|
| [c2-frameworks.md](Tradecraft/c2-frameworks.md) | Cobalt Strike, Sliver, Havoc, malleable C2, redirectors, OpSec, JA3/YARA detection | Red/Blue |
| [av-edr-evasion.md](Tradecraft/av-edr-evasion.md) | Static evasion, AMSI/ETW bypass recognition, API hooks, syscalls, injection, sleep obfuscation, FLARE VM/REMnux/Volatility | Blue/Purple |
| [lolbins-lolbas.md](Tradecraft/lolbins-lolbas.md) | certutil, mshta, regsvr32, wmic, comsvcs.dll, xfreerdp - execution, download, lateral movement, persistence, cred access | Red/Blue |
| [osint-threat-intel.md](Tradecraft/osint-threat-intel.md) | OSINT methodology, Maltego, SpiderFoot, Shodan, amass, trufflehog, MISP, OpenCTI, IOC lifecycle, investigator OPSEC | OSINT/CTI |
| [network-detection.md](Tradecraft/network-detection.md) | Zeek, Suricata, Wireshark, pktmon, Defender for Endpoint KQL, C2 beacon detection, DNS tunneling, network forensics | Blue/NSM |
| [active-directory.md](Tradecraft/active-directory.md) | BloodHound, PowerView, Rubeus, Mimikatz, Impacket, Kerberos attacks, domain persistence, Sigma rules, hardening | Red/Blue |
 
### MITRE ATT&CK Coverage

The diagram maps the tactics named in this section to the reference files where their defensive context appears. It is an index, not a complete ATT&CK coverage claim.

```mermaid
flowchart LR
    R[TA0043 Reconnaissance] --> O[OSINT and threat intelligence]
    C[TA0011 Command and Control] --> C2[C2 frameworks]
    C --> N[Network detection]
    D[TA0005 Defense Evasion] --> E[AV/EDR recognition]
    D --> L[Living-off-the-land]
    X[TA0002 Execution] --> L
    M[TA0008 Lateral Movement] --> L
    M --> AD[Active Directory]
    CA[TA0006 Credential Access] --> AD
    CA --> L
    P[TA0004 Privilege Escalation] --> AD
    PE[TA0003 Persistence] --> AD
    PE --> L
    EX[TA0010 Exfiltration] --> N
```

[Return to Table of Contents](#table-of-contents---enhanced-edition)
 
---
 
## C2 Frameworks

*Related reference: [Tradecraft/c2-frameworks.md](Tradecraft/c2-frameworks.md). This overview is written for detection and response. Framework names and traffic patterns are leads for investigation, not proof of compromise.*

Command and control (C2) traffic can use common application protocols. A useful investigation links endpoint process context with network observations and the organization's normal traffic. Do not rely on a single port, timing pattern, certificate age, or TLS fingerprint.

### Defensive monitoring flow

```mermaid
flowchart LR
    E[Endpoint process<br/>and parent process] --> N[Correlate with<br/>network telemetry]
    D[DNS, proxy, firewall,<br/>and flow records] --> N
    T[TLS metadata and<br/>destination context] --> N
    N --> B[Compare with asset,<br/>application, and time baseline]
    B --> A[Analyst validates<br/>multiple signals]
    A --> R[Document, contain,<br/>or close per response plan]
```

### Signals to investigate

| Signal | Why it can help | Limitation |
| --- | --- | --- |
| Network activity from an unusual process or parent-child chain | Connects a network event to the process and user that generated it | Software updates, scripts, and management agents may be expected in some roles |
| Repeated outbound connections or beacon-like timing | A time-series pattern can reveal recurring communication | Scheduled jobs, monitoring, and retries can also be periodic; variable intervals can reduce obvious regularity |
| Unusual protocol, destination, port, or outbound volume for that asset | Deviations from the host's normal role can help prioritize review | Common protocols and ports are widely used by benign applications; use local baselines and asset context |
| DNS and TLS metadata, including fingerprints where available | Adds destination and client-stack context without treating encrypted contents as visible | TLS fingerprints can be shared by unrelated applications and change with libraries, versions, and operating systems; validate with other evidence |

MITRE ATT&CK's [Application Layer Protocol technique](https://attack.mitre.org/techniques/T1071/) recommends looking at suspicious protocol use together with process context, outbound volume, ports, and beacon-like intervals. The previous fixed JA3 value is removed: a fingerprint is not a stable, unique identifier for a particular framework or implant. Research on [JA3 fingerprint reliability](https://www.fit.vut.cz/research/publication-file/12307/matousek-2021-OnReliability.pdf) documents that fingerprints can be shared across applications and change across versions and operating systems.

### Detection-rule notes

The previous YAML was not a valid self-contained Sigma rule. It mixed a single-event detection with aggregation and a made-up `aggregate: stddev(interval)` field. Sigma correlations are defined separately from single-event rules, and backend support for grouping and time windows must be checked. See the [Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html).

Build correlation in the SIEM or supported Sigma workflow using the fields that actually exist in your telemetry. Test against a representative benign baseline, record the selected time window and grouping fields, and tune before alerting. Treat results as investigative leads; do not automatically block or isolate based only on a timing match.


[Return to Table of Contents](#table-of-contents---enhanced-edition)
 
---
 
## AV/EDR Evasion - Recognition & Defense

*Related reference: [Tradecraft/av-edr-evasion.md](Tradecraft/av-edr-evasion.md). This overview focuses on defensive interpretation and safe analysis.*

An isolated alert or memory pattern does not prove an evasion attempt. Validate telemetry coverage, correlate events by process identity and time, and compare the behavior with the host's role and expected software.

### Defensive analysis workflow

```mermaid
flowchart LR
    A[Confirm authorization<br/>and sample provenance] --> I[Use a disposable,<br/>isolated analysis VM]
    I --> H[Record hashes and<br/>baseline VM state]
    H --> C[Collect configured<br/>endpoint and network telemetry]
    C --> T[Build a process and<br/>event timeline]
    T --> V[Compare with known-good<br/>software and host role]
    V --> R[Document evidence,<br/>uncertainty, and next steps]
    R --> S[Revert or dispose of<br/>the analysis VM]
```

### Telemetry and interpretation

| Evidence | What it can show | Limitations |
| --- | --- | --- |
| PowerShell Script Block Logging (Windows PowerShell event 4104) | Script block content processed by PowerShell when the relevant policy and provider are configured | Logging can be disabled or incomplete, and logged scripts may contain sensitive data. Protect and restrict access to these records. |
| AMSI integration | An application submitted content for scanning and received a status plus an AMSI scan result | Microsoft documents `AmsiScanBuffer` as returning an `HRESULT` while the scan verdict is returned separately through an `AMSI_RESULT` output parameter. An error code is not a “clean” verdict. |
| Sysmon process events | Event 8 records CreateRemoteThread, Event 10 records ProcessAccess, and Event 25 records detected process-tampering behavior | Events are observational and configuration/version dependent. Process access and executable memory can also occur in debuggers, accessibility tools, security products, and just-in-time runtimes. Correlate with process identity, image, signature, timestamps, and expected host role. |
| Memory and module observations | Unexpected executable memory, altered image state, or unusual module provenance can support an investigation | A single memory permission or byte pattern is not enough to establish injection or tampering. Preserve the acquisition context and validate with multiple sources. |

The former example incorrectly labeled the return value `0x80070057` from `AmsiScanBuffer` as a “clean” result. Microsoft documents that function as returning an HRESULT; the actual scan result is written through its separate output parameter. The prior string list and byte-level examples also risked treating context-dependent indicators as proof, so they have been replaced with evidence-quality guidance. See [AmsiScanBuffer](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer), [PowerShell script-block logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows), and [Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).

### Analysis environments

Use a disposable VM with a snapshot, restricted host/guest sharing, and network access disabled unless a documented exercise requires controlled egress. Do not install a malware-analysis toolkit on a daily-use host or disable host protections to make an exercise work.

- [Mandiant FLARE-VM](https://github.com/mandiant/flare-vm) is designed for installation in a virtual machine. Review its current official requirements and installation steps before use.
- [REMnux documentation](https://docs.remnux.org/) describes its analysis distribution and supported installation paths. Follow its current integrity-validation and installation instructions.

Analysis artifacts and logs can contain malicious content, credentials, or personal data. Store them with access controls, record provenance and hashes, redact reports, and follow the organization's retention process.


## Living Off the Land - LOLBins & LOLBAs

Living-off-the-land binaries and scripts are legitimate operating-system or administrative tools that can be misused for unexpected behavior. They are not all present on every Windows device, and a valid signature does not mean an execution is expected or approved. Review process context, user role, host purpose, and policy before treating a match as malicious.

### Defensive detection workflow

```mermaid
flowchart LR
    P[Process creation and<br/>script telemetry] --> C[Correlate signer,<br/>parent, user, and host role]
    W[WMI and system<br/>administration events] --> C
    D[Driver inventory and<br/>device-control events] --> C
    N[DNS, proxy, and<br/>network connections] --> C
    C --> B[Compare with approved<br/>software and behavior baseline]
    B --> A[Analyst validates<br/>the full event chain]
    A --> R[Apply scoped policy,<br/>investigate, or close]
```

| Activity area | Investigation focus | Important caveat |
| --- | --- | --- |
| Unexpected use of built-in utilities | Process lineage, user and host role, command-line context, file signer, and related network events | A binary name or signature alone does not show intent. Administrative and software-management tools can produce similar activity. |
| WMI and legacy command-line tools | Parent/child processes, WMI operational events, remote-management context, and source account | WMIC is deprecated and has been removed from Windows 11 24H2 and later; WMI itself remains supported. Validate coverage against the operating-system version. |
| Credential-access indicators | Process access to protected credential processes and unusual registry, backup, or snapshot activity | These events may also come from security, backup, recovery, and administration products. Validate against approved software and correlate multiple signals. |
| Vulnerable signed drivers | Driver inventory, signer/version, installation source, policy status, and related security events | A valid signature identifies signing provenance; it does not establish that a driver is safe or approved. Use an organization-maintained block/allow policy. |

### Attack Surface Reduction planning

The previous PowerShell snippet described ASR rule 3b576869-a4ec-4529-8536-b80a7769e899 as blocking downloaded JavaScript/VBScript content. Microsoft's current reference says this rule blocks Office applications from creating executable content. The separate rule for JavaScript or VBScript launching downloaded executable content is d3e037e1-3eb8-44c8-a917-57927947596d.

| Rule ID | Microsoft rule description |
| --- | --- |
| d4f940ab-401b-4efc-aadc-ad5f3c50688a | Block Office applications from creating child processes |
| 3b576869-a4ec-4529-8536-b80a7769e899 | Block Office applications from creating executable content |
| d3e037e1-3eb8-44c8-a917-57927947596d | Block JavaScript or VBScript from launching downloaded executable content |
| d1e49aac-8f56-4280-b9ba-993a6d77406c | Block process creations originating from PSExec and WMI commands |

These controls can disrupt legitimate workflows. Review the [ASR rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference), assess prerequisites and exclusions, begin in audit mode on a representative pilot group, review audit events, and deploy through the organization's managed policy process with a rollback plan. Do not enable a broad set of rules on endpoints without measuring application impact.

Microsoft's [AppLocker and App Control overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview) explains that policy can evaluate signer, file metadata, path, and process context. See also Microsoft's [WMIC lifecycle guidance](https://learn.microsoft.com/en-us/windows/desktop/wmisdk/wmic) and [ASR rules overview](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview).


## OSINT & Threat Intelligence
 
*Full reference: [Tradecraft/osint-threat-intel.md](Tradecraft/osint-threat-intel.md)*
 
### OSINT Methodology Cycle
 
Use a defined question and approved scope to guide collection. A source that is public can still log a query, expose an investigator's interest, or contain personal information.
 
```mermaid
flowchart LR
    Q[Define intelligence question<br/>and authorized scope] --> C[Choose sources and<br/>collection method]
    C --> P[Record provenance,<br/>time, and limitations]
    P --> A[Analyze and corroborate<br/>independent evidence]
    A --> D[Disseminate with handling<br/>and confidence labels]
    D --> F[Review usefulness,<br/>retention, and gaps]
    F --> Q
```
 
### Collection method and tool categories
 
Classify how a source is accessed before collecting. “Passive” usually means no direct request to the target service; it does not mean invisible to the search provider or free of privacy, terms-of-service, or data-handling concerns.
 
| Collection type | Examples | Boundary to record |
| --- | --- | --- |
| Third-party and public records | Search engines, certificate-transparency indexes, public filings, published threat reports | Query providers may log searched names, domains, or IPs; record source and retrieval time. |
| Public-source reputation and inventory | VirusTotal, GreyNoise, Shodan, Censys, OTX | Data may be delayed, incomplete, or submitted by other parties. Check sharing terms before uploading an artifact or identifier. |
| Organization-owned exposure review | Approved company domains, repositories, cloud accounts, and brand-monitoring feeds | Confirm ownership and scope; treat exposed credentials as a security incident and never test them. |
| Direct interaction | DNS brute force, zone-transfer attempts, web crawling, SMTP checks, port scans | These can contact target infrastructure. Require explicit written scope, rate limits, and stop conditions first. |
 
Tools such as Amass, Subfinder, TruffleHog, and dnstwist have different modes and data sources. Review the selected command, configuration, and provider behavior for the specific run; a tool name alone does not make a collection passive or authorized.
 
### Threat Intelligence Platforms
 
| Platform | Typical role | Handling note |
| --- | --- | --- |
| VirusTotal, OTX, AbuseIPDB, GreyNoise, Shodan | External reputation or observation sources | Validate recency, coverage, and disclosure terms before submitting sensitive data. |
| MISP, OpenCTI | Internal curation, relationship analysis, and sharing workflows | Apply access controls, source markings, sharing rules, and retention policy. |
 
### IOC Lifecycle
 
An indicator is a lead, not a verdict. Keep provenance and confidence with each item; correlate it with local telemetry before taking action.
 
```mermaid
flowchart LR
    I[Receive indicator<br/>with source and timestamp] --> V[Validate syntax,<br/>context, and recency]
    V --> E[Enrich and compare<br/>independent sources]
    E --> T{Enough confidence<br/>and local relevance?}
    T -->|No| H[Keep as a labeled<br/>investigative lead]
    T -->|Yes| D[Create scoped detection<br/>or response proposal]
    D --> A[Owner review, testing,<br/>and change approval]
    A --> M[Monitor outcomes,<br/>false positives, and expiry]
    M --> R[Revalidate or retire]
```
 
Record source reliability, confidence, first/last seen, context, potential false positives, sharing restrictions, and an expiry or review date. A reputation match by itself does not establish compromise or actor attribution. NIST's [SP 800-150, Guide to Cyber Threat Information Sharing](https://csrc.nist.gov/pubs/sp/800/150/final) covers scoping, source selection, sharing rules, and effective use of cyber threat information.
 
[Return to Table of Contents](#table-of-contents---enhanced-edition)
 
---
 
## Network Detection & Packet Analysis
 
*Full reference: [Tradecraft/network-detection.md](Tradecraft/network-detection.md)*
 
Network monitoring produces leads that need context. Capture or analyze only traffic you are authorized to handle, define a time and storage limit, and protect packet captures and logs as potentially sensitive evidence.
 
```mermaid
flowchart LR
    S[Authorized sensor or<br/>approved capture] --> C[Preserve time, scope,<br/>filters, and provenance]
    C --> P[Parse into protocol<br/>and endpoint records]
    P --> X[Correlate with endpoint,<br/>identity, DNS, and asset context]
    X --> H[Analyst reviews competing<br/>benign explanations]
    H --> R[Document finding,<br/>confidence, and retention]
```
 
### NSM Stack - Linux
 
Zeek and Suricata provide complementary network telemetry. Zeek logs are metadata, not a complete view of encrypted application content; available fields depend on protocol visibility and configuration.
 
| Zeek log | Common use | Limitation |
| --- | --- | --- |
| `conn.log` | Connection endpoints, bytes, duration, and state | Sensor placement, loss, and asymmetric traffic affect coverage. |
| `dns.log` | Observed DNS queries and responses | Encrypted DNS or traffic outside the sensor may be absent. |
| `http.log` | Visible HTTP metadata | HTTPS content is not decoded as HTTP without authorized decryption. |
| `ssl.log` | TLS version, negotiated parameters, server name, and certificate details when observed | JA3/JA3S fields require compatible packages/configuration; fingerprints are not unique identifiers. |
| `files.log` | File observations and analysis metadata | A log entry does not mean file content was extracted to disk; extraction must be configured. |
 
For setup and fields, use the official [Zeek documentation](https://docs.zeek.org/en/current/reference/logs/index.html) and [Suricata documentation](https://docs.suricata.io/). `zeek -r capture.pcap` and `suricata -r capture.pcap -l /tmp/logs/` are offline examples for an approved capture; update and validate rules against the installed version and local policy before using them operationally.
 
### Packet Capture - Windows (No Install Required)
 
```powershell
# Example only: capture a bounded, authorized diagnostic window.
pktmon start --capture --file-name C:\Temp\capture.etl
pktmon stop
# ETL conversion produces pcapng; preserve the ETL original as well.
pktmon etl2pcap C:\Temp\capture.etl --out C:\Temp\capture.pcapng
 
# netsh trace also supports bounded ETW/network diagnostics.
netsh trace start capture=yes tracefile=C:\Temp\capture.etl maxsize=500
netsh trace stop
# Microsoft documents pktmon and conversion options:
# https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon
```
 
Pktmon is an in-box cross-component diagnostic tool. Its pcapng conversion can discard packet-drop and component-path context, so retain the original ETL when those details matter. Capture files can contain credentials, personal data, and internal hostnames; restrict access, encrypt storage, and follow retention rules. See Microsoft's [pktmon conversion notes](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon-pcapng-support).
 
### C2 Beacon Detection
 
The following pseudocode illustrates one timing heuristic over connection timestamps. Regularity alone is not proof of command-and-control; scheduled tasks, monitoring agents, software updates, and load balancers can look similar. Validate the time range, event count, process identity, destinations, and host role before escalating.
 
```python
import statistics
from collections import defaultdict
 
connections = defaultdict(list)
# Populate with approved Zeek conn.log timestamps grouped by
# (source, destination, destination_port).
 
for (src, dst, dport), timestamps in connections.items():
    if len(timestamps) < 10:
        continue
    timestamps.sort()
    intervals = [
        timestamps[i + 1] - timestamps[i]
        for i in range(len(timestamps) - 1)
    ]
    mean_i = statistics.mean(intervals)
    if mean_i <= 0:
        continue
    stdev_i = statistics.stdev(intervals) if len(intervals) > 1 else 0
    jitter = stdev_i / mean_i
 
    if jitter < 0.15 and 30 < mean_i < 3600 and len(timestamps) > 15:
        print(f"[REVIEW] {src} -> {dst}:{dport} "
              f"interval={mean_i:.1f}s jitter={jitter:.3f}")
```
 
### Defender for Endpoint KQL - Key Queries
 
This example calculates a coarse connection-rate candidate and guards against a zero-duration division. It is a triage aid, not a beacon verdict. Microsoft notes that `ConnectionSuccess` can appear even when a later network-protection decision blocks the application request, so correlate with alerts and other telemetry.
 
```kusto
DeviceNetworkEvents
| where Timestamp > ago(1h) and ActionType == "ConnectionSuccess"
| summarize Count=count(), First=min(Timestamp), Last=max(Timestamp)
    by DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort
| extend DurationSec = datetime_diff('second', Last, First)
| where Count > 10 and DurationSec > 0
| extend ConnPerMin = Count * 60.0 / DurationSec
| where ConnPerMin between (0.5 .. 5.0)
```
 
A long DNS label is not an entropy calculation and does not establish tunneling. Use length only as one review signal, then inspect query patterns, resolver context, process lineage, volume, and approved application behavior.
 
### Detection Priorities
 
| Signal | Evidence to correlate | Caveat |
| --- | --- | --- |
| Process access to LSASS (Sysmon Event 10) | Process signer, user, host role, access rights, and related alerts | Security, backup, and support tools can access protected processes. |
| Remote thread creation (Sysmon Event 8) | Source/target process lineage and endpoint detections | A single event does not establish malicious injection. |
| Repeated outbound connections | Process, destination history, timing, DNS, proxy, and asset role | Regular traffic also comes from legitimate automation and keepalives. |
| Unusual DNS TXT volume or response size | Client process, resolver, domain history, and baseline | TXT records and large responses have legitimate uses. |
| Recently observed domains or unusual certificates | Registration and certificate context, destination, process, and threat-intel provenance | Age and self-signing are triage signals, not verdicts. |
 
[Return to Table of Contents](#table-of-contents---enhanced-edition)
 
---
 
## Active Directory - Attacks & Defense
 
*Full reference: [Tradecraft/active-directory.md](Tradecraft/active-directory.md)*
 
This overview maps common identity attack paths to defensive control points. The stages are illustrative; environments differ, and a single event or tool result does not establish compromise.
 
```mermaid
flowchart LR
    I[Initial access or<br/>exposed workstation] --> L[Local admin or<br/>credential exposure]
    L --> C[Reusable credentials,<br/>service account, or session]
    C --> A[Excessive rights or<br/>unsafe delegation]
    A --> D[Domain-level privileges]
    D --> R[Replication and<br/>ticket-signing risk]
    P1[Privileged access workstations<br/>and separate admin accounts] -. reduce .-> L
    P2[Managed service accounts,<br/>least privilege, and tiering] -. reduce .-> A
    P3[Replication-right review,<br/>monitoring, and recovery plan] -. detect / contain .-> R
```
 
### Assessment and Investigation
 
Use approved directory and endpoint assessment methods to inventory privileged users, service accounts, delegated access, replication rights, interactive logons, and changes to protected groups. Collection scope matters: directory graph exports and endpoint telemetry can expose sensitive identity relationships. Store them with access controls and a retention period.
 
| Review area | Defensive questions |
| --- | --- |
| Privileged identities | Are administrative accounts separate from daily-use accounts? Which hosts may they sign in to? |
| Service identities | Are service accounts managed, narrowly scoped, and free of unnecessary interactive logon rights? |
| Delegation and ACLs | Which principals can change sensitive objects, group membership, service configuration, or replication permissions? |
| Credential exposure | Are privileged sign-ins isolated from lower-trust devices, and are credential protections supported and monitored? |
| Recovery | Are domain-controller backups and forest-recovery procedures current and periodically validated? |
 
### Key Detection Events
 
These events are review pivots, not one-to-one attack labels. Validate audit policy, event fields, domain-controller coverage, normal administration, and platform version before using them as detections.
 
| Event or signal | Investigation focus | Caveat |
| --- | --- | --- |
| 4769 with RC4 encryption (0x17) | Unusual service-ticket volume, requesting account, target service, and baseline | RC4 use may be legacy or policy-driven; the event alone does not establish Kerberoasting. |
| 4768 with pre-authentication type 0 | Requests for accounts configured without Kerberos pre-authentication | Confirm account settings and DC audit coverage; do not infer intent from one request. |
| 4662 with replication rights on a domain naming context | Subject account, source host, granted rights, and whether the source is an approved domain controller | Legitimate directory replication and authorized backup products can produce related activity. |
| 4624 network logons using NTLM | Source/destination relationship, account, process, and NTLM policy context | NTLM network logons do not prove pass-the-hash; correlate with other host evidence. |
| 7045 service installation and 5136 directory changes | Initiating process, actor, target object, change window, and approved change record | Both events have legitimate administrative uses; tune to known management systems and sensitive objects. |
 
### Hardening Checklist
 
Apply identity controls in stages and validate impact for the organization's Windows Server versions, authentication dependencies, and recovery procedures.
 
| Control | Defensive use | Rollout consideration |
| --- | --- | --- |
| Separate privileged identities and hardened admin workstations | Reduce credential exposure and constrain where high-privilege accounts sign in | Inventory dependencies and emergency access before enforcing tier boundaries. |
| LSA protection and Credential Guard | Protect eligible credential material and LSASS from unsupported access | Check hardware/OS prerequisites, audit compatibility, and verify deployment state. |
| Protected Users group | Apply restrictive authentication behavior to eligible privileged users | Test every account and workload first; Microsoft warns that supported authentication changes can interrupt access. |
| Windows LAPS and managed service accounts | Rotate local administrator passwords and reduce static service-account secrets | Use current supported deployment guidance and restrict who can read managed passwords. |
| Review delegation, group membership, and replication rights | Remove unnecessary paths to privileged control and domain replication | Record approved exceptions and alert on sensitive changes. |
| Forest recovery and krbtgt procedures | Recover from domain-level credential compromise | Follow Microsoft's recovery guide; resetting the password twice requires healthy replication and a wait based on configured ticket lifetimes (10 hours is the default minimum interval in the documented default configuration). Do not use an archived script as a substitute for the current runbook. |
 
Useful primary references: Microsoft's [Protected Users group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group), [additional LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection), and [krbtgt forest-recovery procedure](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password).
 
**Assessment tools:** [BloodHound](https://github.com/SpecterOps/BloodHound), [PingCastle](https://www.pingcastle.com/), and [Purple Knight](https://www.semperis.com/purple-knight/) can help organize findings. Review each tool's current collection behavior, permissions, data handling, and intended assessment scope before deployment.
 
[Return to Table of Contents](#table-of-contents---enhanced-edition)
 
---
 
## Analysis Environments
 
*Full reference: [Tradecraft/av-edr-evasion.md - Analysis Environments & Tooling Reference](Tradecraft/av-edr-evasion.md#analysis-environments--tooling-reference)*
 
### Windows - FLARE VM (Mandiant)

Use FLARE-VM only in a disposable Windows virtual machine. The project changes its package list and requirements over time; follow the current [official FLARE-VM README](https://github.com/mandiant/flare-vm) and installer instructions rather than copying commands from an older guide. Take a clean snapshot before installation and keep the analysis VM isolated from production and personal networks.

The installed tool set depends on the current configuration and package availability. Use the repository's current configuration as the source of truth; older tool names or package lists should not be treated as guaranteed to install.

### Linux - REMnux

REMnux is an Ubuntu-based malware-analysis distribution. Its current documentation supports x86/amd64 and specifies the supported Ubuntu release. For a lab, the prebuilt [virtual appliance](https://docs.remnux.org/install-distro/get-virtual-appliance) is the simplest route. For a from-scratch install, follow the [official installation steps](https://docs.remnux.org/install-distro/install-from-scratch), including comparing the installer’s SHA-256 value with the value published in those instructions before running it. Do not rely on an unverified download or a comment that says verification was performed.

**Tooling note:** Installed analysis tools and package names change. Check the chosen distribution's current requirements and project documentation, and record the image version and source.

### Cross-Platform Tool Reference

Prefer current project documentation and supported package sources over copied installation commands. Platform support and command names can change; the table is a starting point for research, not an installation recipe.

| Tool or format | Typical context | Reference and handling note |
|---|---|---|
| Ghidra | Cross-platform reverse engineering | [Official installation guide](https://github.com/NationalSecurityAgency/ghidra/blob/master/InstallationGuide.html); verify the release requirements before installation. |
| Volatility 3 | Memory forensics on supported Python platforms | [Official documentation](https://volatility3.readthedocs.io/en/latest/); use plugins appropriate to the image and record acquisition context. |
| YARA | Cross-platform pattern matching | [Official documentation](https://yara.readthedocs.io/); a rule match is a lead, not a malware verdict. |
| Wireshark | Packet analysis on Windows, Linux, and macOS | [Official documentation](https://www.wireshark.org/docs/); captures may contain credentials and personal data. |
| Zeek and Suricata | Network monitoring and offline analysis | Use the [Zeek](https://docs.zeek.org/) and [Suricata](https://docs.suricata.io/) docs for supported platforms and configuration. |
| Sigma | Portable detection-rule format and backend conversion | Use current [Sigma documentation](https://sigmahq.io/docs/) and [pySigma](https://github.com/SigmaHQ/pySigma). The older sigmac toolchain is legacy; backend support must be checked. |
| NetExec (nxc) | Authorized Windows and Active Directory assessment | NetExec is the maintained continuation of CrackMapExec; see its [project repository](https://github.com/Pennyw0rth/NetExec) and [Kali package information](https://www.kali.org/tools/netexec/). Use only within written scope. |
| Hashcat | Approved password-storage audits | Use the [official documentation](https://hashcat.net/wiki/) and an approved, controlled dataset; never test real user credentials outside an authorized audit. |
| Impacket | Windows protocol research and assessment | Use the [project documentation](https://github.com/fortra/impacket); tools can make active network requests and require explicit authorization. |

### Quick Environment Selection

- Static analysis of a Windows sample: use a disposable FLARE-VM image and consult current Mandiant setup guidance.
- Static analysis of Linux or Windows artifacts: use a maintained REMnux appliance or another approved analysis environment; verify platform compatibility first.
- Memory forensics: use Volatility 3 with the correct symbols and acquisition context.
- Dynamic sample analysis: use a maintained sandbox only in a disposable, isolated environment, following that project's current containment and handling guidance.
- Network evidence: use Wireshark, Zeek, or Suricata against an authorized capture or sensor feed.

[Return to Table of Contents](#table-of-contents---enhanced-edition)

**END OF ENHANCED CYBERSECURITY MASTER GUIDE**

*This comprehensive enhanced guide includes:*
- ✅ OPSEC fundamentals
- ✅ VM setup procedures
- ✅ Hardware arsenal
- ✅ Complete OSINT methodology
- ✅ Real-world attack case studies
- ✅ Team playbooks (Purple/Blue)
- ✅ Custom automation scripts
- ✅ Detection rules & SIEM ingestion

*November 2026: Current module links are checked; older embedded commands and external references require per-tool verification before use.*

## Related Files
- [README.md](README.md) - Repo index and navigation
- [ultimate_cybersecurity_master_guide.md](ultimate_cybersecurity_master_guide.md) - Foundational guide this enhances
- [SPECIALIZED_TOPICS_GUIDE.md](SPECIALIZED_TOPICS_GUIDE.md) - Third guide: specialized/emerging domains
- [START_HERE.md](START_HERE.md) - Navigation guide for the series

---
[⬅️ Back to Master Index](README.md) | [🎯 Role Navigation](START_HERE.md) | [Legal Notice](LEGAL.md)
