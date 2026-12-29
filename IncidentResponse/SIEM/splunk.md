# 🔷 Splunk SIEM Deployment Guide

**⚡ Jump to:** [Part 12: Troubleshooting](#-part-12-troubleshooting) · [Quick Reference](#-quick-reference)

**Section index:** [SIEM Deployment Guides](README.md)

## 🎯 Purpose

Splunk SIEM deployment guide - covering installation, index configuration, Universal Forwarder deployment, SPL search queries, dashboards, and detection rule development for Splunk Free (500MB/day) and Enterprise.

## ⚙️ Function

Covers: Splunk indexer/search head installation, Universal Forwarder setup for Windows/Linux, index and sourcetype configuration, SPL query writing (stats, eval, transaction, lookup), Splunk Security Essentials app, saved searches, alerts, and BOSS of the SOC training data.

## 🏆 Goal

Deploy Splunk as a SIEM for security monitoring, with Universal Forwarders on endpoints feeding centralized log analysis and SPL-based detection rules.

## 📋 When To Use

- Setting up Splunk for a homelab SOC or security training environment
- Writing SPL queries to hunt for specific attacker behaviors
- Building Splunk dashboards for security operations
- Preparing for Splunk Power User or SIEM analyst certification

**Splunk** provides commercial log aggregation, search and security analytics. Splunk Enterprise's vendor-documented Free license allows up to **500 MB/day**, while the standard Enterprise Trial is **60 days with a 500 MB/day trial indexing allowance** unless a customer-specific agreement specifies otherwise. Free and trial capabilities and availability are version/license-dependent; consult the [current Splunk license guide](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.6/configure-splunk-licenses/about-splunk-free) and [license types](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/types-of-splunk-enterprise-licenses).

This guide covers deploying Splunk Enterprise, configuring inputs, installing the Universal Forwarder on endpoints, and setting up security monitoring.

## 📑 Table Of Contents

- [Splunk Editions Comparison](#-splunk-editions-comparison)
- [Prerequisites](#-prerequisites)
- [Part 1: Server Preparation](#️-part-1-server-preparation)
- [Part 2: Splunk Enterprise Installation](#-part-2-splunk-enterprise-installation)
- [Part 3: Firewall Configuration](#-part-3-firewall-configuration)
- [Part 4: Configure Data Inputs](#-part-4-configure-data-inputs)
- [Part 5: Create Indexes](#-part-5-create-indexes)
- [Part 6: Windows Universal Forwarder Deployment](#️-part-6-windows-universal-forwarder-deployment)
- [Part 7: Linux Universal Forwarder Deployment](#-part-7-linux-universal-forwarder-deployment)
- [Part 8: Essential Splunk Apps](#-part-8-essential-splunk-apps)
- [Part 9: Splunk Search (SPL) Basics](#-part-9-splunk-search-spl-basics)
- [Part 10: Alerting (Enterprise Only)](#-part-10-alerting-enterprise-only)
- [Part 11: Data Retention Management](#-part-11-data-retention-management)
- [Part 12: Troubleshooting](#-part-12-troubleshooting)
- [Part 13: Security Hardening](#️-part-13-security-hardening)
- [Part 14: Additional Resources](#-part-14-additional-resources)
- [Quick Reference](#-quick-reference)
- [See Also](#-see-also)

## 🎯 Splunk Editions Comparison

| Feature | Splunk Free | Enterprise Trial | Enterprise |
|---------|-------------|------------------|------------|
| Daily Index Volume | 500 MB/day | Generally 500 MB/day for standard 60-day trial; check assigned license | Licensed ingest allowance |
| Duration | Perpetual | 60 days | Licensed |
| Alerting | ❌ | ✅ | ✅ |
| User Authentication | ❌ | ✅ | ✅ |
| Clustering | ❌ | ✅ | ✅ |
| Apps/Add-ons | Limited | ✅ | ✅ |
| Support | Community | Trial | Licensed |

> **Licensing caution:** The Free license lacks scheduled alerting and authentication controls required for many SOC scenarios, so do not present it as a production monitoring solution. Test the current edition's restrictions before relying on alerts or multi-user access.

## 🧰 Prerequisites

### Server Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | Ubuntu 20.04/22.04, RHEL 8/9 | Ubuntu 22.04 LTS |
| RAM | 4 GB | 8 GB+ |
| CPU | 2 vCPUs | 4 vCPUs |
| Storage | 50 GB | 200 GB+ SSD |

### Network Requirements

| Port | Purpose |
|------|---------|
| 8000 | Splunk Web UI |
| 8089 | Splunk Management/REST API |
| 9997 | Forwarder receiving (indexer) |
| 8088 | HTTP Event Collector (HEC) |
| 514 | Syslog (if configured) |

### Account Requirements

Create a free Splunk account at [splunk.com](https://www.splunk.com/) to download software.

## 🛠️ Part 1: Server Preparation

### Step 1.1: Update System

```bash
sudo apt update && sudo apt upgrade -y
```

<a id="step-12-configure-system-limits-and-transparent-huge-pages"></a>
### Step 1.2: Configure System Limits & Transparent Huge Pages

For the systemd-managed `Splunkd` service created in Step 2.5, configure
limits on the service itself. PAM's `/etc/security/limits.conf` does not set
limits for a systemd service. **Wait until Step 2.5 has created the service
before applying this drop-in.**

Run `sudo systemctl edit Splunkd` and add:

```ini
[Service]
LimitNOFILE=64000
LimitNPROC=16000
```

Then reload systemd and restart Splunk:

```bash
sudo systemctl daemon-reload
sudo systemctl restart Splunkd
```

Splunk recommends disabling Transparent Huge Pages (THP) on hosts that run
Splunk, unless another application on the same host requires it. To disable
THP immediately when the kernel exposes these controls:

```bash
sudo sh -c 'for f in /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag; do
  [ ! -w "$f" ] || echo never > "$f"
done'
```

For persistence across reboots, use a systemd unit rather than assuming
`/etc/rc.local` is enabled. Create
`/usr/local/sbin/disable-thp-for-splunk`:

```sh
#!/bin/sh
for path in /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag; do
    if [ -w "$path" ]; then
        printf '%s' never > "$path"
    fi
done
```

Make the script executable, then create
`/etc/systemd/system/disable-thp-for-splunk.service`:

```ini
[Unit]
Description=Disable Transparent Huge Pages for Splunk
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/disable-thp-for-splunk
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

Enable it and verify both THP controls after reboot:

```bash
sudo chmod 0755 /usr/local/sbin/disable-thp-for-splunk
sudo systemctl daemon-reload
sudo systemctl enable --now disable-thp-for-splunk.service
cat /sys/kernel/mm/transparent_hugepage/enabled
cat /sys/kernel/mm/transparent_hugepage/defrag
```

Review Splunk's [system requirements](https://help.splunk.com/en?resourceId=Splunk_Installation_Systemrequirements)
for systemd resource limits and its [THP performance guidance](https://help.splunk.com/en/splunk-enterprise/release-notes-and-updates/release-notes/10.0/known-issues-for-this-release/transparent-huge-memory-pages-and-splunk-performance).

### Step 1.3: Create Splunk User

```bash
# Create dedicated user
sudo useradd -m -s /bin/bash splunk

# Create installation directory
sudo mkdir -p /opt/splunk
sudo chown splunk:splunk /opt/splunk
```

## 🚀 Part 2: Splunk Enterprise Installation

### Method 1: Manual Installation (Recommended)

#### Step 2.1: Download Splunk

1. Go to [splunk.com/download](https://www.splunk.com/en_us/download/splunk-enterprise.html)
2. Select **Linux** → **.deb** (for Ubuntu) or **.rpm** (for RHEL)
3. Download the package

Or via wget - **do not hardcode a version number**. Splunk removes old release binaries from its CDN once superseded, so a pinned URL like `.../releases/9.2.0/...` 404s within a release cycle or two (confirmed: this exact URL is dead). Get the current link from [splunk.com/download/splunk-enterprise.html](https://www.splunk.com/en_us/download/splunk-enterprise.html) (right-click the download button to copy it), then:

```bash
cd /tmp
wget -O splunk.deb "<PASTE-DIRECT-DOWNLOAD-URL-FROM-SPLUNK-WEBSITE>"
```

#### Step 2.2: Install Splunk

**Debian/Ubuntu:**

```bash
sudo dpkg -i /tmp/splunk-*.deb
```

**RHEL/CentOS:**

```bash
sudo rpm -i /tmp/splunk-*.rpm
```

#### Step 2.3: Set Ownership

```bash
sudo chown -R splunk:splunk /opt/splunk
```

<a id="step-24-initial-start-and-configuration"></a>
#### Step 2.4: Initial Start & Configuration

```bash
# Start Splunk and accept license
sudo -u splunk /opt/splunk/bin/splunk start --accept-license

# You'll be prompted to create admin credentials
# Username: admin
# Password: <your-strong-password>
```

#### Step 2.5: Enable Boot Start

```bash
# Stop splunkd first; enable boot-start refuses to run while Splunk is running
sudo -u splunk /opt/splunk/bin/splunk stop

# Enable systemd service
sudo /opt/splunk/bin/splunk enable boot-start -systemd-managed 1 -user splunk -group splunk

# Start under systemd and verify service
sudo systemctl start Splunkd
sudo systemctl status Splunkd
```

### Method 2: Docker Installation

**Isolated localhost-only lab example (not a production template).** Before running Docker Compose, select and review a supported, explicit Splunk Docker image tag from the [official Splunk Docker images](https://hub.docker.com/r/splunk/splunk/tags); do not rely on an implicit `latest` update. Put `SPLUNK_TAG=YOUR_VERIFIED_TAG` in a private `.env` file, replacing the placeholder with the actual supported tag after checking release notes. Generate a separate unique `SPLUNK_PASSWORD` (at least eight characters) without writing it to terminal history:

```bash
(umask 077; python3 -c "import secrets; print('SPLUNK_PASSWORD=' + secrets.token_urlsafe(24))" > .env)
# Add SPLUNK_TAG=<verified image tag> to .env, then protect and never commit it.
chmod 600 .env
```

Compose refuses to start if either required value is missing. **This local example cannot be used for remote forwarders or browsers without a separate, reviewed TLS/network configuration.**

Create `docker-compose.yml`:

```yaml
services:
  splunk:
    image: splunk/splunk:${SPLUNK_TAG:?Set vetted SPLUNK_TAG in .env}
    container_name: splunk
    environment:
      - SPLUNK_START_ARGS=--accept-license
      # Required by 10.x splunk/splunk images (per the Docker Hub image page)
      - SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com
      - SPLUNK_PASSWORD=${SPLUNK_PASSWORD:?Set SPLUNK_PASSWORD in .env}
      - SPLUNK_LICENSE_URI=Free
    ports:
      # Loopback-only educational lab. No remote clients, management or ingest
      # can reach these published ports until separately designed and approved.
      - "127.0.0.1:8000:8000"
      - "127.0.0.1:8089:8089"
      - "127.0.0.1:9997:9997"
      - "127.0.0.1:8088:8088"
      - "127.0.0.1:514:514/udp"
    volumes:
      - splunk-var:/opt/splunk/var
      - splunk-etc:/opt/splunk/etc
    restart: unless-stopped

volumes:
  splunk-var:
  splunk-etc:
```

Start the container:

```bash
docker compose up -d
docker compose logs -f
```

### Step 2.6: Access Splunk Web

On the **Docker host only**, open `http://127.0.0.1:8000` for this isolated lab. Because plaintext HTTP is used here, do not put credentials on an untrusted network, forward the port to the internet, or use this URL remotely. For remote management, enable supported Splunk Web TLS with a trusted certificate and use a restricted management path (for example, a reviewed VPN or SSH tunnel). See [Splunk Web HTTPS configuration](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/9.2/secure-communications-between-splunk-web-and-your-browser/turn-on-https-encryption-for-splunk-web-using-the-web.conf-configuration-file) and [Docker Compose port binding behavior](https://docs.docker.com/reference/compose-file/services/).

This demonstration binds all listed host ports to loopback. If you need real forwarders, syslog or HEC clients, design **separate** limited ingress with source-IP restrictions, TLS, explicit credentials and data-retention controls before changing any bind addresses.

## 🔥 Part 3: Firewall Configuration

**Default: no inbound rules are needed for the localhost-only Docker example.** Do not apply blanket allow rules to TCP 8000/8089/9997/8088 or UDP 514. Publishing Docker ports on all interfaces can bypass assumptions about host firewalls.

For an approved **non-lab** deployment, create a narrowly scoped ingress plan and validate it with a separate authorized client. On a host with UFW, a scoped forwarder rule can look like this **only after substituting an actual approved source**:

```bash
# Example documentation address: replace 192.0.2.20 with an approved forwarder IP.
# Apply only after changing the Docker binding and enabling supported TLS.
sudo ufw allow from 192.0.2.20 to any port 9997 proto tcp comment "Approved Splunk forwarder"
sudo ufw status numbered
```

For firewalld, use an appropriate source-restricted zone or rich rule instead of broad `--add-port` on the public zone. Splunk Web (8000) and management (8089) should normally stay on a restricted administration path; HEC (8088) requires authenticated HTTPS and explicit clients, and syslog (514) needs its own trusted-source and encryption plan. Do not assume firewall changes alone override Docker-published port behavior.

## 📥 Part 4: Configure Data Inputs

![Splunk log data flow from endpoint Universal Forwarders to receiving/indexing and a separate or combined search/alert tier, with readback evidence checks](../../assets/diagrams/splunk-forwarder-indexer-search-head-data-flow.svg)

*Conceptual Splunk Enterprise data path.* [Splunk's Universal Forwarder guide](https://help.splunk.com/en/splunk-cloud-platform/forward-and-process-data/ingest-actions/process-data-with-forwarders/the-universal-forwarder) confirms that a Universal Forwarder does **not** index or search events. [Splunk's distributed indexer guide](https://help.splunk.com/en/splunk-enterprise/administer/manage-indexers-and-indexer-clusters/10.4/indexing-overview/indexers-in-a-distributed-deployment) distinguishes index storage/search execution from search-head coordination; a single-node lab may combine roles. Validate forwarding, parsing, indexing, searching and alerting independently.

### Step 4.1: Enable Receiving (For Forwarders)

1. Navigate to **Settings → Forwarding and receiving**
2. Click **Configure receiving**
3. Click **New Receiving Port**
4. Enter port: `9997`
5. Click **Save**

Or via CLI:

```bash
# Use interactive authentication; avoid placing passwords in shell arguments/history.
sudo -u splunk /opt/splunk/bin/splunk enable listen 9997
```

### Step 4.2: Configure Syslog Input

**Via Web UI:**

1. Navigate to **Settings → Data inputs**
2. Click **UDP** → **New Local UDP**
3. Port: `514`
4. Source type: `syslog`
5. Index: `main` (or create a dedicated index)
6. Click **Next** → **Review** → **Submit**

**Via inputs.conf:**

> **Privileged port note:** Splunk installed above runs as the non-root `splunk` user, and Linux does not let an unprivileged process bind ports below 1024 (such as 514) without extra capability. Use a port of 1024 or higher, or a dedicated syslog receiver (for example rsyslog or Splunk Connect for Syslog) that writes files for Splunk to monitor.

Create `/opt/splunk/etc/system/local/inputs.conf`:

```ini
[udp://514]
connection_host = dns
sourcetype = syslog
index = main

[tcp://514]
connection_host = dns
sourcetype = syslog
index = main
```

Restart Splunk:

```bash
sudo systemctl restart Splunkd
```

### Step 4.3: Enable HTTP Event Collector (HEC)

HEC allows applications to send data via HTTP/HTTPS.

1. Navigate to **Settings → Data inputs**
2. Click **HTTP Event Collector**
3. Click **Global Settings**
4. Set **All Tokens** to **Enabled**
5. Click **Save**
6. Click **New Token**
7. Name: `default-hec-token`
8. Click **Next** → Select indexes → **Review** → **Submit**
9. Copy the generated token

## 📊 Part 5: Create Indexes

Organize your data with dedicated indexes.

### Via Web UI

1. Navigate to **Settings → Indexes**
2. Click **New Index**
3. Configure:
   - Index Name: `windows`
   - Max Size: `50 GB`
   - Retention: `30 days`
4. Click **Save**

For an indexer cluster, distribute index configuration through the cluster manager by
editing the cluster's index configuration; Splunk does not let you create a cluster
index from Splunk Web or the CLI. See
[Splunk's indexer-cluster index instructions](https://help.splunk.com/en/splunk-enterprise/administer/manage-indexers-and-indexer-clusters/10.6/manage-indexes/create-custom-indexes).

Create these recommended indexes:

| Index Name | Purpose |
|------------|---------|
| `windows` | Windows Event Logs |
| `linux` | Linux system logs |
| `network` | Firewall, switch, router logs |
| `sysmon` | Sysmon events |
| `dns` | DNS query logs |
| `web` | Web server access logs |

### Via CLI

On a standalone indexer, run each command as the Splunk service account. When
authentication is required, omit `-auth` so Splunk prompts for credentials.
Avoid putting passwords in command arguments, scripts, or shell history.

```bash
sudo -u splunk /opt/splunk/bin/splunk add index windows -maxDataSize auto_high_volume
sudo -u splunk /opt/splunk/bin/splunk add index linux
sudo -u splunk /opt/splunk/bin/splunk add index network
sudo -u splunk /opt/splunk/bin/splunk add index sysmon
```

For details, see Splunk's [index creation guide](https://help.splunk.com/en/data-management/manage-splunk-enterprise-indexers/10.6/manage-indexes/create-custom-indexes)
and [CLI authentication reference](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/administer-splunk-enterprise-with-the-command-line-interface-cli/get-help-with-the-cli).

## 🖥️ Part 6: Windows Universal Forwarder Deployment

The Splunk Universal Forwarder (UF) is a lightweight agent that ships logs to Splunk.

<a id="step-61-download-and-verify-the-universal-forwarder"></a>
### Step 6.1: Download & Verify The Universal Forwarder

Download the current Windows MSI from Splunk's
[Universal Forwarder download page](https://www.splunk.com/en_us/download/universal-forwarder.html).
Use the page's **direct MSI URL**, not the page URL itself (which returns HTML),
and compare the downloaded package's SHA-512 hash with the value published by
Splunk before installing.

```powershell
$ufMsi = Join-Path $env:TEMP 'splunkforwarder.msi'
$ufMsiUrl = '<PASTE-CURRENT-WINDOWS-MSI-DIRECT-URL-FROM-SPLUNK>'
Invoke-WebRequest -Uri $ufMsiUrl -OutFile $ufMsi
Get-FileHash -LiteralPath $ufMsi -Algorithm SHA512
```

Stop if the hash does not match Splunk's published value for that exact package.

<a id="step-62-install-and-configure"></a>
### Step 6.2: Install & Configure

For an interactive install, run the verified MSI and follow the setup wizard.
Create a unique forwarder administrator credential and configure the approved
receiving indexer and event-log inputs.

```powershell
$install = Start-Process -FilePath $ufMsi -Wait -PassThru
if ($install.ExitCode -ne 0) {
    throw "Universal Forwarder installer exited with code $($install.ExitCode)"
}
```

For unattended deployment, follow Splunk's
[Windows Universal Forwarder installation reference](https://help.splunk.com/en/data-management/forward-data/universal-forwarder-manual/10.6/install-the-universal-forwarder/install-a-windows-universal-forwarder)
for the selected release. MSI password properties are passed on the installer
command line and can be exposed to local process inspection; use an approved
deployment system and protect the credential rather than pasting it into an
interactive shell or storing it in a script.
### Step 6.3: Configure Inputs

Create `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:

```ini
# ==================== Windows Event Logs ====================

[WinEventLog://Security]
disabled = 0
index = windows
sourcetype = WinEventLog:Security

[WinEventLog://System]
disabled = 0
index = windows
sourcetype = WinEventLog:System

[WinEventLog://Application]
disabled = 0
index = windows
sourcetype = WinEventLog:Application

# ==================== Sysmon Events ====================

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
renderXml = true

# ==================== PowerShell Logging ====================

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = windows
sourcetype = WinEventLog:PowerShell

[WinEventLog://Windows PowerShell]
disabled = 0
index = windows
sourcetype = WinEventLog:PowerShell

# ==================== Windows Defender ====================

[WinEventLog://Microsoft-Windows-Windows Defender/Operational]
disabled = 0
index = windows
sourcetype = WinEventLog:Defender
```

> **Sourcetype note:** Splunk Add-on for Windows 5.0.0+ uses the generic `WinEventLog`/`XmlWinEventLog` sourcetypes and renames legacy `WinEventLog:Security`-style sourcetypes at search time; the channel stays in `source` (for example `source="WinEventLog:Security"`). The searches below therefore filter on `source`. See [Sourcetypes for the Splunk Add-on for Windows](https://docs.splunk.com/Documentation/WindowsAddOn/latest/User/SourcetypesandCIMdatamodelinfo).

### Step 6.4: Configure Outputs

Create `C:\Program Files\SplunkUniversalForwarder\etc\system\local\outputs.conf`:

```ini
[tcpout]
defaultGroup = splunk-indexers

[tcpout:splunk-indexers]
server = <SPLUNK-SERVER-IP>:9997

[tcpout-server://<SPLUNK-SERVER-IP>:9997]
```

### Step 6.5: Restart Forwarder

```powershell
# Restart service
Restart-Service SplunkForwarder

# Verify status
Get-Service SplunkForwarder
```

## 🐧 Part 7: Linux Universal Forwarder Deployment

<a id="step-71-download-and-install"></a>
### Step 7.1: Download & Install

Get the current package URL from [splunk.com/download/universal-forwarder](https://www.splunk.com/en_us/download/universal-forwarder.html) - the 9.2.0 URLs previously here are dead (Splunk purges old release binaries).

**Debian/Ubuntu:**

```bash
# Download (check website for current version)
wget -O /tmp/splunkforwarder.deb "<PASTE-DIRECT-DOWNLOAD-URL-FROM-SPLUNK-WEBSITE>"

# Install
sudo dpkg -i /tmp/splunkforwarder.deb
```

**RHEL/CentOS:**

```bash
wget -O /tmp/splunkforwarder.rpm "<PASTE-DIRECT-DOWNLOAD-URL-FROM-SPLUNK-WEBSITE>"

sudo rpm -i /tmp/splunkforwarder.rpm
```

### Step 7.2: Configure Forwarder

On first start, follow the prompt to create the forwarder's local administrator
credentials. For CLI commands that require authentication, omit `-auth` and
enter the credentials when Splunk prompts; avoid putting passwords in commands,
scripts, or shell history.

```bash
# Accept license and complete first-start setup
sudo /opt/splunkforwarder/bin/splunk start --accept-license

# Add forward server
sudo /opt/splunkforwarder/bin/splunk add forward-server <SPLUNK-SERVER-IP>:9997

# Add monitored files
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/syslog -index linux -sourcetype syslog
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/auth.log -index linux -sourcetype linux_secure
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/audit/audit.log -index linux -sourcetype linux_audit
```

### Step 7.3: Configure Via Files

Create `/opt/splunkforwarder/etc/system/local/inputs.conf`:

```ini
[monitor:///var/log/syslog]
disabled = false
index = linux
sourcetype = syslog

[monitor:///var/log/auth.log]
disabled = false
index = linux
sourcetype = linux_secure

[monitor:///var/log/secure]
disabled = false
index = linux
sourcetype = linux_secure

[monitor:///var/log/audit/audit.log]
disabled = false
index = linux
sourcetype = linux_audit

[monitor:///var/log/messages]
disabled = false
index = linux
sourcetype = syslog
```

Create `/opt/splunkforwarder/etc/system/local/outputs.conf`:

```ini
[tcpout]
defaultGroup = splunk-indexers

[tcpout:splunk-indexers]
server = <SPLUNK-SERVER-IP>:9997
```

### Step 7.4: Enable Boot Start

```bash
# Current UF Linux packages create a least-privileged `splunkfwd` user (shown in
# Splunk's 9.1+ UF docs); the `splunk` account from Step 1.3 exists only on the server.
# Stop the forwarder started as root in Step 7.2 before changing ownership/boot-start
sudo /opt/splunkforwarder/bin/splunk stop
sudo chown -R splunkfwd:splunkfwd /opt/splunkforwarder
sudo /opt/splunkforwarder/bin/splunk enable boot-start -systemd-managed 1 -user splunkfwd -group splunkfwd
sudo systemctl start SplunkForwarder
sudo systemctl status SplunkForwarder
```

## 🔎 Part 8: Essential Splunk Apps

### Install Apps From Splunkbase

1. Navigate to **Apps → Find More Apps**
2. Search for the app
3. Click **Install**
4. Enter your Splunk.com credentials

### Recommended Security Apps

| App | Purpose | Link |
|-----|---------|------|
| **Splunk Security Essentials** | Pre-built security detections | [Splunkbase](https://splunkbase.splunk.com/app/3435) |
| **Sysmon Add-on** | Parse Sysmon events | [Splunkbase](https://splunkbase.splunk.com/app/5709) |
| **Windows Add-on** | Parse Windows events | [Splunkbase](https://splunkbase.splunk.com/app/742) |
| **Linux Add-on** | Parse Linux events | [Splunkbase](https://splunkbase.splunk.com/app/833) |
| **MITRE ATT&CK App** | Map detections to ATT&CK | [Splunkbase](https://splunkbase.splunk.com/app/4617) |
| **SA-Investigator** | Investigation workspace | [Splunkbase](https://splunkbase.splunk.com/app/3749) |

### Install Via CLI

Download the app package from Splunkbase first. When the CLI requires
authentication, omit `-auth` and enter credentials at the prompt; do not put a
password in the command, a script, or shell history.

```bash
sudo -u splunk /opt/splunk/bin/splunk install app /path/to/app.tgz
sudo systemctl restart Splunkd
```

## 📊 Part 9: Splunk Search (SPL) Basics

### Search Processing Language (SPL)

#### Basic Search Structure

```spl
index=<index> sourcetype=<sourcetype> <search_terms>
| <command1>
| <command2>
| <command3>
```

#### Time Modifiers

```spl
earliest=-24h latest=now
earliest=-7d@d latest=@d
earliest=01/01/2024:00:00:00 latest=01/31/2024:23:59:59
```

### Security-Focused Searches

#### Failed Windows Logins

```spl
index=windows source="WinEventLog:Security" EventCode=4625
| stats count by Account_Name, Source_Network_Address
| sort -count
| head 20
```

#### Successful Logins From Unusual Locations

```spl
index=windows source="WinEventLog:Security" EventCode=4624 Logon_Type=10
| stats count by Account_Name, Source_Network_Address
| sort -count
```

#### Sysmon Process Creation

```spl
index=sysmon EventCode=1
| table _time, Computer, User, Image, CommandLine, ParentImage
| sort -_time
```

#### Encoded PowerShell Detection

```spl
index=sysmon EventCode=1 Image="*powershell.exe"
| where match(CommandLine, "(?i)(-enc|-encodedcommand|frombase64string)")
| table _time, Computer, User, CommandLine
```

#### Network Connections To External IPs

```spl
index=sysmon EventCode=3 
| where NOT cidrmatch("10.0.0.0/8", DestinationIp) AND NOT cidrmatch("192.168.0.0/16", DestinationIp) AND NOT cidrmatch("172.16.0.0/12", DestinationIp)
| stats count by Image, DestinationIp, DestinationPort
| sort -count
```

#### LSASS Access (Credential Dumping)

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| table _time, Computer, SourceImage, SourceUser, GrantedAccess
```

#### New Service Installation

```spl
index=windows source="WinEventLog:System" EventCode=7045
| table _time, ComputerName, Service_Name, Service_File_Name, Service_Type
```

#### Registry Run Key Modifications

```spl
index=sysmon EventCode=13 TargetObject="*CurrentVersion\\Run*"
| table _time, Computer, User, Image, TargetObject, Details
```

### Dashboard Searches

#### Top Talkers By Event Count

```spl
index=* earliest=-24h
| stats count by host
| sort -count
| head 10
```

#### Events Over Time

```spl
index=windows earliest=-7d
| timechart span=1h count by EventCode
```

#### Authentication Summary

```spl
index=windows source="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| eval Status=if(EventCode=4624, "Success", "Failure")
| stats count by Status, Account_Name
| sort -count
```

## 🚨 Part 10: Alerting (Enterprise Only)

### Create A Basic Alert

1. Run a search that returns results you want to alert on
2. Click **Save As → Alert**
3. Configure:
   - Title: `Multiple Failed Logins`
   - Permissions: `Private` or `Shared in App`
   - Alert type: `Scheduled` or `Real-time`
   - Trigger condition: `Number of Results > 5`
   - Trigger Actions: Email, Webhook, Run Script

### Example Alert: Brute Force Detection

**Search:**
```spl
index=windows source="WinEventLog:Security" EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count > 10
```

**Schedule:** Every 15 minutes

**Trigger:** When number of results > 0

### Example Alert: Suspicious Process

**Search:**
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(mimikatz|procdump|psexec|cobalt)")
| table _time, Computer, User, Image, CommandLine
```

**Schedule:** Real-time

**Trigger:** When number of results > 0

## 🔄 Part 11: Data Retention Management

### Configure Index Retention

Edit `/opt/splunk/etc/system/local/indexes.conf`:

```ini
[windows]
homePath = $SPLUNK_DB/windows/db
coldPath = $SPLUNK_DB/windows/colddb
thawedPath = $SPLUNK_DB/windows/thaweddb
maxDataSize = auto_high_volume
maxTotalDataSizeMB = 50000
# 30 days (Splunk .conf files do not support inline comments)
frozenTimePeriodInSecs = 2592000

[linux]
homePath = $SPLUNK_DB/linux/db
coldPath = $SPLUNK_DB/linux/colddb
thawedPath = $SPLUNK_DB/linux/thaweddb
maxTotalDataSizeMB = 20000
# 30 days
frozenTimePeriodInSecs = 2592000

[sysmon]
homePath = $SPLUNK_DB/sysmon/db
coldPath = $SPLUNK_DB/sysmon/colddb
thawedPath = $SPLUNK_DB/sysmon/thaweddb
maxTotalDataSizeMB = 100000
# 90 days
frozenTimePeriodInSecs = 7776000
```

### Monitor Index Usage

```spl
| dbinspect index=* 
| stats sum(sizeOnDiskMB) as "Size (MB)" by index
| sort -"Size (MB)"
```

## ❗ Part 12: Troubleshooting

### Splunk Won't Start

**Check logs:**
```bash
tail -f /opt/splunk/var/log/splunk/splunkd.log
```

**Common issues:**

| Error | Solution |
|-------|----------|
| `Splunk has not been started` | Run `/opt/splunk/bin/splunk start` |
| `License violation` | Check license usage, reduce indexing |
| `Port already in use` | Change ports in web.conf/server.conf |
| `Insufficient disk space` | Free space or adjust retention |

### Forwarder Not Sending Data

**Check forwarder status:**
```bash
/opt/splunkforwarder/bin/splunk list forward-server
```

On Windows, use PowerShell:

```powershell
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

**Test connectivity:**
```bash
# From forwarder to indexer
nc -zv <SPLUNK-IP> 9997
telnet <SPLUNK-IP> 9997
```

**Check forwarder logs:**
```bash
# Linux
tail -f /opt/splunkforwarder/var/log/splunk/splunkd.log

# Windows
Get-Content "C:\Program Files\SplunkUniversalForwarder\var\log\splunk\splunkd.log" -Tail 50
```

### No Data In Search

1. **Verify time range:** Adjust the time picker
2. **Check index:** Ensure you're searching the correct index
3. **Verify data input:** Settings → Data inputs → check status
4. **Check forwarder:** Run `| metadata type=hosts` to see reporting hosts

### License Exceeded (Free Tier)

Check daily indexing volume (SPL does not treat `#` as a comment; use triple-backtick comments inside SPL if needed):

```spl
index=_internal source=*license_usage.log type=Usage
| timechart span=1d sum(b) as bytes
| eval GB=round(bytes/1024/1024/1024, 2)
```

**Solutions:**
- Filter unnecessary events at the forwarder level
- Reduce log verbosity on sources
- Upgrade to Enterprise Trial/License

## 🛡️ Part 13: Security Hardening

### Configure Splunk Web TLS

For an isolated lab, setting `enableSplunkWebSSL = true` enables HTTPS with
Splunk's default certificate. Splunk warns that the default certificates do
not meet security standards, so browsers and clients cannot use them to verify
the server's identity. Do not use that default-certificate setup for a
networked deployment.

For a networked deployment, use a certificate issued by a CA trusted by the
browsers that will connect. The certificate must identify the hostname used in
the browser URL; protect the matching private key. Configure
`/opt/splunk/etc/system/local/web.conf` with the certificate and key paths:

```ini
[settings]
httpport = 8443
enableSplunkWebSSL = true
privKeyPath = /opt/splunk/etc/auth/mycerts/splunkWebPrivateKey.pem
serverCert = /opt/splunk/etc/auth/mycerts/splunkWebCertificate.pem
```

Use PEM-formatted X.509 certificates and a matching private key. Restart
Splunk after changing the configuration. Follow Splunk's
[Splunk Web TLS certificate guide](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.6/secure-splunk-platform-communications-with-transport-layer-security-certificates/configure-splunk-web-to-use-tls-certificates)
for the selected release.

### Configure Authentication

**LDAP Integration:**

1. Navigate to **Settings → Authentication Methods**
2. Select **LDAP**
3. Configure LDAP server settings
4. Map LDAP groups to Splunk roles

**SAML Integration:**

1. Navigate to **Settings → Authentication Methods**
2. Select **SAML**
3. Upload IdP metadata
4. Configure attribute mapping

### Review The Audit Trail

Splunk Enterprise records audit events in the `_audit` index and in
`$SPLUNK_HOME/var/log/splunk/audit.log`. The `privateKey` and `publicKey`
settings shown in older versions of this guide are not valid `audit.conf`
settings; keep the default audit behavior unless a specific, documented audit
configuration is needed.

Review recent event volume with:

```spl
index=_audit earliest=-24h
| stats count by sourcetype
| sort -count
```

Restrict access to the audit index and retain or forward these records according
to your organization's logging policy. See Splunk's
[auditing activities guide](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.6/audit-activity-in-splunk-enterprise/auditing-activities-in-a-splunk-platform-instance)
and [audit.conf reference](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configuration-file-reference/10.6.0-configuration-file-reference/audit.conf).

## 📚 Part 14: Additional Resources

### Documentation

- [Splunk product documentation](https://help.splunk.com/)
- [Splunk Enterprise 10.4 SPL reference for tstats](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.4/search-commands/tstats)
- [Splunk Security Essentials app listing](https://splunkbase.splunk.com/app/3435)

### Community & Training

- [Splunk Community](https://community.splunk.com/)
- [Splunk Education](https://www.splunk.com/en_us/training.html) (the former Splunk Fundamentals courses are retired; browse the current free courses here)
- [Boss of the SOC (BOTS)](https://www.splunk.com/en_us/blog/tag/boss-of-the-soc.html) (Practice datasets)

### Detection Content

- [Splunk Security Content](https://github.com/splunk/security_content)
- [Sigma Rules](https://github.com/SigmaHQ/sigma) (convertible to SPL)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

<a id="️-quick-reference"></a>
## ⚡ Quick Reference

### Service Commands

| OS | Start | Stop | Restart | Status |
|----|-------|------|---------|--------|
| Linux (Splunk) | `systemctl start Splunkd` | `systemctl stop Splunkd` | `systemctl restart Splunkd` | `systemctl status Splunkd` |
| Linux (Forwarder) | `systemctl start SplunkForwarder` | `systemctl stop SplunkForwarder` | `systemctl restart SplunkForwarder` | `systemctl status SplunkForwarder` |
| Windows (Forwarder) | `Start-Service SplunkForwarder` | `Stop-Service SplunkForwarder` | `Restart-Service SplunkForwarder` | `Get-Service SplunkForwarder` |

### CLI Commands

| Command | Purpose |
|---------|---------|
| `splunk start` | Start Splunk |
| `splunk stop` | Stop Splunk |
| `splunk restart` | Restart Splunk |
| `splunk status` | Check status |
| `splunk add monitor <path>` | Add file monitoring |
| `splunk add forward-server <ip:port>` | Add forward server |
| `splunk list forward-server` | List forward servers |
| `splunk btool inputs list` | Debug inputs configuration |

### File Locations

| Component | Path |
|-----------|------|
| Splunk Home | `/opt/splunk/` |
| Forwarder Home | `/opt/splunkforwarder/` (Linux) or `C:\Program Files\SplunkUniversalForwarder\` (Windows) |
| Local Config | `$SPLUNK_HOME/etc/system/local/` |
| Apps | `$SPLUNK_HOME/etc/apps/` |
| Logs | `$SPLUNK_HOME/var/log/splunk/` |
| Data | `$SPLUNK_HOME/var/lib/splunk/` |

### Common SPL Commands

| Command | Purpose | Example |
|---------|---------|---------|
| `stats` | Calculate statistics | `stats count by host` |
| `table` | Format output as table | `table _time, host, message` |
| `sort` | Sort results | `sort -count` (descending) |
| `head` | Return first N results | `head 10` |
| `timechart` | Time-based chart | `timechart span=1h count` |
| `where` | Filter with expressions | `where count > 10` |
| `eval` | Create/modify fields | `eval GB=bytes/1024/1024/1024` |
| `rex` | Extract with regex | `rex field=message "user=(?<user>\w+)"` |
| `dedup` | Remove duplicates | `dedup host, user` |
| `transaction` | Group related events | `transaction host maxspan=5m` |

---

*Part of the Incident Response & Log Aggregation Branch*

<a id="related-files"></a>
## 📎 See Also

- [../README.md](../README.md) - IncidentResponse section index
- [elk_stack.md](elk_stack.md) - Open-source ELK Stack alternative
- [graylog.md](graylog.md) - Lighter-weight SIEM alternative
- [wazuh.md](wazuh.md) - Wazuh SIEM with native Splunk integration
- [../Endpoint-Visibility/Windows/sysmon.md](../Endpoint-Visibility/Windows/sysmon.md) - Primary Windows log source

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
