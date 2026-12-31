# 🔎 Osquery Deployment Guide

_Last reviewed: 2026-11-24_

**⚡ Jump to:** [Part 9: Troubleshooting](#-part-9-troubleshooting) · [Quick Reference](#-quick-reference)

**Section index:** [Endpoint Visibility (Edr / Telemetry)](../README.md)

## 🎯 Purpose

Osquery deployment and query guide - covering installation, configuration, and SQL-based queries for Linux endpoint visibility, threat hunting, and security monitoring.

## ⚙️ Function

Covers: osquery installation (Linux/macOS/Windows), osqueryd configuration (scheduled queries, FIM, logger configuration), essential tables (processes, users, listening_ports, file, hash, shell_history, authorized_keys), osquery packs, threat hunting queries, and fleet management with osquery.

## 🏆 Goal

Deploy osquery as a host-based security monitoring tool that enables SQL-based querying of system state for incident response triage, threat hunting, and compliance monitoring.

## 📋 When To Use

- Setting up host-based monitoring on Linux servers for SOC visibility
- Writing osquery queries to hunt for specific attacker behaviors
- Triage: querying a suspected compromised host for IOCs
- Building a scheduled query pack for continuous compliance monitoring

**Osquery** is an open-source tool originally developed at Facebook, now hosted by the Linux Foundation, that exposes operating system information as a relational database. Using SQL queries, you can interrogate endpoints to gather security-relevant data about processes, users, network connections, file changes, and more. A local osquery instance exposes supported endpoint tables; fleet-wide query scheduling and collection require their own configured management infrastructure.

This guide covers osquery on Windows and Linux. Package availability and table support vary by release and platform; validate each query against the installed build before scheduling it.

## 📑 Table Of Contents

- [Why Osquery?](#-why-osquery)
- [Prerequisites](#-prerequisites)
- [Part 1: Installation](#️-part-1-installation)
- [Part 2: Interactive Mode (osqueryi)](#️-part-2-interactive-mode-osqueryi)
- [Part 3: Daemon Configuration (osqueryd)](#️-part-3-daemon-configuration-osqueryd)
- [Part 4: Start The Daemon](#-part-4-start-the-daemon)
- [Part 5: Forward Logs To SIEM](#-part-5-forward-logs-to-siem)
- [Part 6: Enterprise Deployment](#-part-6-enterprise-deployment)
- [Part 7: Threat Hunting Queries](#-part-7-threat-hunting-queries)
- [Part 8: Osquery Tables Reference](#-part-8-osquery-tables-reference)
- [Part 9: Troubleshooting](#-part-9-troubleshooting)
- [Part 10: Security Hardening](#️-part-10-security-hardening)
- [Part 11: Additional Resources](#-part-11-additional-resources)
- [Quick Reference](#-quick-reference)
- [See Also](#-see-also)

## 🎯 Why Osquery?

![osquery telemetry architecture showing interactive osqueryi snapshots separately from osqueryd scheduled differential or snapshot results and optional SIEM forwarding](../../../assets/diagrams/osquery-interactive-scheduled-siem-flow.svg)

*Conceptual architecture.* The [official osquery logging reference](https://osquery.readthedocs.io/en/stable/deployment/logging/) differentiates scheduled-query result logs, snapshot results and status logs. [osquery's documented interactive mode](https://github.com/osquery/osquery/blob/master/docs/wiki/introduction/using-osqueryi.md) performs on-demand reads rather than automatically enabling a monitoring schedule. Queries are sampled observations unless a separately configured event mechanism and collection pipeline covers the activity.

| Feature | Benefit |
|---------|---------|
| **SQL Interface** | Query system state using familiar SQL syntax |
| **Cross-Platform** | Windows, Linux, macOS support |
| **Resource Tuning** | Performance varies with selected tables, query cost, schedule frequency and event subscriptions; benchmark on representative hosts |
| **Scheduled Queries** | Periodically report selected table results; short-lived behavior can occur between polls |
| **Fleet Management** | Manage thousands of endpoints centrally |
| **Extensible** | Custom tables and extensions |

### What Can Osquery Monitor?

| Category | Examples |
|----------|----------|
| **Processes** | Running processes, command lines, parent/child relationships |
| **Users** | Logged-in users, user accounts, group memberships |
| **Network** | Open ports, active connections, listening services |
| **Files** | File integrity, hashes, permissions |
| **Hardware** | USB devices, PCI devices, disk encryption |
| **Configuration** | Startup items, scheduled tasks, services |
| **Containers** | Docker containers, images, volumes |

## 🧰 Prerequisites

### Supported Operating Systems

osquery publishes packages and binaries by release. Supported OS versions, distributions, architectures, and installation methods can change between releases. Use the [official Linux installation guide](https://osquery.readthedocs.io/en/stable/installation/install-linux/), [Windows installation guide](https://osquery.readthedocs.io/en/stable/installation/install-windows/), and the selected release's assets before deployment; the examples below are not a compatibility guarantee.

### System Requirements

There is no universal resource minimum for every deployment. Query cost, event subscriptions, monitored paths, logging volume, retention, and endpoint workload all affect resource use. Start with a small schedule, measure on representative hosts, and tune before broad deployment.

## 🛠️ Part 1: Installation

### Linux Installation

Follow the current [official Linux installation instructions](https://osquery.readthedocs.io/en/stable/installation/install-linux/) for the target distribution and package manager. The project publishes release packages for supported systems; verify the selected release, architecture, repository signing setup, and distribution before installing. Avoid copying repository-key commands from older guides.

### Windows Installation

The osquery project recommends [Chocolatey or the latest official binaries](https://osquery.readthedocs.io/en/stable/installation/install-windows/). Use the current release rather than a version-pinned installer copied from an older guide.

For a host that should run the `osqueryd` Windows service, install through Chocolatey with the documented service parameter:

```powershell
choco install osquery --yes --params="/InstallService"
```

For an interactive-only installation, follow the current Windows guide and omit service setup. For a manually downloaded binary, use the current [official releases](https://github.com/osquery/osquery/releases) and verify its integrity before installation.

### Verify Installation

```bash
osqueryi --version
```

On Windows, use PowerShell:

```powershell
& "C:\Program Files\osquery\osqueryi.exe" --version
```

## 🖥️ Part 2: Interactive Mode (osqueryi)

Osqueryi is the interactive shell for ad-hoc queries.

### Start Interactive Shell

```bash
sudo osqueryi
```

On Windows, use PowerShell with the permissions required by the selected tables:

```powershell
& "C:\Program Files\osquery\osqueryi.exe"
```

### Basic Commands

```sql
-- List available tables
.tables

-- Get table schema
.schema processes

-- Show help
.help

-- Exit
.exit
```

### Essential Security Queries

#### Running Processes

```sql
-- All running processes
SELECT pid, name, path, cmdline, uid, gid 
FROM processes;

-- Processes with network connections
SELECT DISTINCT p.name, p.path, p.cmdline 
FROM processes p
JOIN process_open_sockets pos ON p.pid = pos.pid;

-- Processes running from temp directories
SELECT pid, name, path, cmdline 
FROM processes 
WHERE path LIKE '/tmp/%' 
   OR path LIKE '/var/tmp/%'
   OR path LIKE '%\Temp\%'
   OR path LIKE '%\AppData\Local\Temp\%';

-- Processes with suspicious names (common malware)
SELECT pid, name, path, cmdline 
FROM processes 
WHERE name IN ('nc', 'ncat', 'netcat', 'nmap', 'mimikatz', 'pwdump');
```

#### Network Connections

```sql
-- All listening ports
SELECT DISTINCT l.port, l.address, l.protocol, p.name, p.path
FROM listening_ports l
JOIN processes p ON l.pid = p.pid
ORDER BY l.port;

-- Established connections
SELECT s.pid, p.name, s.local_address, s.local_port, 
       s.remote_address, s.remote_port, s.state
FROM process_open_sockets s
JOIN processes p ON s.pid = p.pid
WHERE s.state = 'ESTABLISHED'
ORDER BY p.name;

-- Remote socket endpoints for triage (this does not classify public vs. private IP ranges)
SELECT s.pid, p.name, s.remote_address, s.remote_port
FROM process_open_sockets s
JOIN processes p ON s.pid = p.pid
WHERE s.remote_address NOT IN ('', '0.0.0.0', '::');
```

<a id="user-and-authentication"></a>
#### User & Authentication

```sql
-- Logged in users
SELECT * FROM logged_in_users;

-- Local user accounts
SELECT uid, gid, username, description, directory, shell 
FROM users;

-- Users in sudo/admin groups (Linux)
SELECT u.username, g.groupname
FROM users u
JOIN user_groups ug ON u.uid = ug.uid
JOIN groups g ON ug.gid = g.gid
WHERE g.groupname IN ('sudo', 'wheel', 'admin');

-- Windows local admins (user_groups holds only uid/gid; join groups for the name)
SELECT u.username, g.groupname
FROM users u
JOIN user_groups ug ON u.uid = ug.uid
JOIN groups g ON ug.gid = g.gid
WHERE g.groupname = 'Administrators';

-- User accounts above a locally chosen UID baseline (UID is not an account-creation timestamp)
SELECT uid, gid, username, description, directory, shell
FROM users
WHERE uid > 1000
ORDER BY uid;
```

#### Persistence Mechanisms

```sql
-- Startup items (Linux)
SELECT name, path, args, source 
FROM startup_items;

-- Cron jobs (Linux)
SELECT * FROM crontab;

-- Systemd units (Linux)
SELECT id, description, load_state, active_state, sub_state, fragment_path 
FROM systemd_units 
WHERE active_state = 'active';

-- Scheduled tasks (Windows)
SELECT name, action, path, enabled, last_run_time, next_run_time 
FROM scheduled_tasks 
WHERE enabled = 1;

-- Windows services
SELECT name, display_name, path, start_type, status 
FROM services 
WHERE start_type = 'AUTO_START';

-- Autoruns (Windows)
SELECT name, path, source 
FROM autoexec;
```

#### File System

```sql
-- SUID binaries (Linux - potential privilege escalation)
SELECT path, username, groupname, permissions
FROM suid_bin;

-- Entries in /etc whose octal mode (e.g. '0644') grants other-write (Linux; review file and directory types)
SELECT path, mode
FROM file
WHERE path LIKE '/etc/%'
  AND substr(mode, 4, 1) IN ('2', '3', '6', '7');

-- Recently modified files
SELECT path, mtime, size 
FROM file 
WHERE path LIKE '/tmp/%' 
  AND mtime > (strftime('%s', 'now') - 3600);

-- Files with suspicious extensions (Windows)
SELECT path, filename, size, mtime 
FROM file 
WHERE path LIKE 'C:\Users\%\Downloads\%'
  AND (filename LIKE '%.exe' 
    OR filename LIKE '%.dll' 
    OR filename LIKE '%.ps1' 
    OR filename LIKE '%.bat');
```

#### Browser Artifacts

Tables that hold per-user data (`chrome_extensions`, `firefox_addons`, `shell_history`, `authorized_keys`, `known_hosts`) return only the account osquery runs as unless you join `users`, as below.

```sql
-- Chrome extensions
SELECT * FROM users CROSS JOIN chrome_extensions USING (uid);

-- Firefox addons
SELECT * FROM users CROSS JOIN firefox_addons USING (uid);

-- Browser history: osquery does not expose a chrome_visits table.
-- Chrome history is stored in SQLite at:
--   Linux:   ~/.config/google-chrome/Default/History
--   macOS:   ~/Library/Application Support/Google/Chrome/Default/History
--   Windows: %LOCALAPPDATA%\Google\Chrome\User Data\Default\History
-- Use direct SQLite access or an EDR/forensic tool to query it.
```

## ⚙️ Part 3: Daemon Configuration (osqueryd)

Osqueryd runs as a service, executing scheduled queries and logging results.

### Step 3.1: Create Configuration Directory

```bash
# Linux
sudo mkdir -p /etc/osquery
sudo mkdir -p /var/log/osquery

# Windows (created during installation)
# C:\Program Files\osquery\
```

### Step 3.2: Create Main Configuration

The following is a Linux-oriented example for `/etc/osquery/osquery.conf`; its Linux paths and logger settings must not be copied unchanged to Windows. The filesystem configuration path is platform-specific. Check the [official configuration guide](https://osquery.readthedocs.io/en/stable/deployment/configuration/) and the installed build's flags before adapting it:

```json
{
  "options": {
    "config_plugin": "filesystem",
    "logger_plugin": "filesystem",
    "logger_path": "/var/log/osquery",
    "disable_logging": "false",
    "log_result_events": "true",
    "schedule_splay_percent": "10",
    "pidfile": "/var/run/osquery/osqueryd.pidfile",
    "events_expiry": "3600",
    "database_path": "/var/osquery/osquery.db",
    "verbose": "false",
    "worker_threads": "2",
    "enable_monitor": "true",
    "disable_events": "false",
    "schedule_default_interval": "3600"
  },

  "schedule": {
    "system_info": {
      "query": "SELECT hostname, cpu_type, cpu_brand, physical_memory FROM system_info;",
      "interval": 3600
    },
    "processes": {
      "query": "SELECT pid, name, path, cmdline, cwd, uid, gid, on_disk FROM processes;",
      "interval": 300
    },
    "listening_ports": {
      "query": "SELECT DISTINCT l.port, l.protocol, l.address, p.pid, p.name, p.path FROM listening_ports l JOIN processes p ON l.pid = p.pid;",
      "interval": 300
    },
    "open_sockets": {
      "query": "SELECT pid, remote_address, remote_port, local_address, local_port FROM process_open_sockets WHERE remote_address != '' AND remote_address != '0.0.0.0' AND remote_address != '::';",
      "interval": 60
    },
    "logged_in_users": {
      "query": "SELECT * FROM logged_in_users;",
      "interval": 300
    },
    "crontab": {
      "query": "SELECT * FROM crontab;",
      "interval": 3600,
      "platform": "posix"
    },
    "scheduled_tasks": {
      "query": "SELECT name, action, path, enabled FROM scheduled_tasks WHERE enabled = 1;",
      "interval": 3600,
      "platform": "windows"
    },
    "startup_items": {
      "query": "SELECT * FROM startup_items;",
      "interval": 3600
    },
    "shell_history": {
      "query": "SELECT * FROM users CROSS JOIN shell_history USING (uid);",
      "interval": 900,
      "platform": "posix"
    }
  },

  "decorators": {
    "load": [
      "SELECT uuid AS host_uuid FROM system_info;",
      "SELECT hostname AS hostname FROM system_info;"
    ]
  },

  "packs": {
    "security-pack": "/etc/osquery/packs/security.conf"
  }
}
```

### Step 3.3: Create Security Query Pack

Create `/etc/osquery/packs/security.conf`. This is an illustrative starting point, not a cross-platform drop-in: tables and event publishers vary by operating system and release. The process/socket event examples below target Linux; use the matching audit/BPF configuration there. Modern macOS process events use EndpointSecurity tables, while Windows has different event sources. Split or tag queries for the platforms you deploy and enable the required event sources; osquery event tables are disabled by default. See the official [event flags](https://osquery.readthedocs.io/en/stable/installation/cli-flags/) and [process auditing](https://osquery.readthedocs.io/en/stable/deployment/process-auditing/) guidance.

```json
{
  "platform": "all",
  "queries": {
    
    "process_events": {
      "query": "SELECT * FROM process_events;",
      "interval": 60,
      "description": "Linux process execution events",
      "platform": "linux"
    },

    "socket_events": {
      "query": "SELECT action, pid, path, remote_address, remote_port, local_address, local_port, time FROM socket_events WHERE action = 'connect';",
      "interval": 60,
      "description": "Linux socket connection events",
      "platform": "linux"
    },

    "file_events": {
      "query": "SELECT target_path, category, action, md5, sha256, time FROM file_events;",
      "interval": 60,
      "description": "File integrity monitoring events",
      "platform": "linux,darwin"
    },

    "user_events": {
      "query": "SELECT * FROM user_events;",
      "interval": 60,
      "description": "Linux user login/logout events",
      "platform": "linux"
    },

    "suid_bin_changes": {
      "query": "SELECT path, username, groupname, permissions FROM suid_bin;",
      "interval": 3600,
      "description": "SUID binaries",
      "platform": "posix"
    },

    "kernel_modules": {
      "query": "SELECT name, size, used_by, status FROM kernel_modules;",
      "interval": 3600,
      "description": "Loaded kernel modules",
      "platform": "linux"
    },

    "windows_services_change": {
      "query": "SELECT name, display_name, path, start_type, status FROM services;",
      "interval": 300,
      "description": "Windows services",
      "platform": "windows"
    },

    "usb_devices": {
      "query": "SELECT * FROM usb_devices;",
      "interval": 300,
      "description": "Connected USB devices",
      "platform": "posix"
    },

    "browser_extensions": {
      "query": "SELECT * FROM users CROSS JOIN chrome_extensions USING (uid);",
      "interval": 3600,
      "description": "Chrome browser extensions"
    },

    "authorized_keys": {
      "query": "SELECT * FROM users CROSS JOIN authorized_keys USING (uid);",
      "interval": 3600,
      "description": "SSH authorized keys",
      "platform": "posix"
    },

    "known_hosts": {
      "query": "SELECT * FROM users CROSS JOIN known_hosts USING (uid);",
      "interval": 3600,
      "description": "SSH known hosts",
      "platform": "posix"
    },

    "iptables": {
      "query": "SELECT * FROM iptables;",
      "interval": 3600,
      "description": "Iptables rules",
      "platform": "linux"
    },

    "dns_resolvers": {
      "query": "SELECT * FROM dns_resolvers;",
      "interval": 3600,
      "description": "DNS resolver configuration",
      "platform": "posix"
    },

    "etc_hosts": {
      "query": "SELECT * FROM etc_hosts;",
      "interval": 3600,
      "description": "Hosts file entries"
    }
  }
}
```

### Step 3.4: Configure File Integrity Monitoring (FIM)

This is a Linux `file_events` example. FIM events are disabled by default: enable `--disable_events=false` and `--enable_file_events=true` for the daemon, then schedule a query against `file_events`. Merge the entries below into the existing top-level JSON object; do not paste a second JSON object into the same file. Keep existing schedule entries and merge the new query into the `schedule` map. Windows uses `ntfs_journal_events` with its own publisher flag, and macOS has different event-source requirements. Check the official [FIM guide](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/) before enabling event collection.

```json
{
  "schedule": {
    "linux_file_fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": [
      "/etc/%%"
    ],
    "binaries": [
      "/usr/bin/%%",
      "/usr/sbin/%%",
      "/bin/%%",
      "/sbin/%%"
    ],
    "sensitive": [
      "/etc/passwd",
      "/etc/shadow",
      "/etc/sudoers",
      "/etc/ssh/sshd_config"
    ],
    "cron": [
      "/etc/cron.d/%%",
      "/var/spool/cron/crontabs/%%"
    ],
    "tmp": [
      "/tmp/%%",
      "/var/tmp/%%"
    ]
  },
  "exclude_paths": {
    "etc": [
      "/etc/mtab",
      "/etc/resolv.conf"
    ]
  }
}
```

`file_accesses` is separate from file-integrity events; enable it only when access auditing is specifically required. On Linux it can produce substantial event volume and performance overhead. This FIM example intentionally does not enable it.

## 🚀 Part 4: Start The Daemon

### Linux

```bash
# Enable and start osqueryd
sudo systemctl enable osqueryd
sudo systemctl start osqueryd

# Check status
sudo systemctl status osqueryd

# View logs
sudo tail -f /var/log/osquery/osqueryd.results.log
```

### Windows

```powershell
# Start service
Start-Service osqueryd

# Set to automatic start
Set-Service osqueryd -StartupType Automatic

# Check status
Get-Service osqueryd
```

### Verify Daemon Is Running

```bash
# Check if daemon is generating logs
tail /var/log/osquery/osqueryd.results.log

# Sample output (JSON format)
# {"name":"processes","hostIdentifier":"hostname","calendarTime":"Mon Jan 15 12:00:00 2024 UTC","unixTime":1705320000,"epoch":0,"counter":0,"numerics":false,"columns":{"cmdline":"/usr/sbin/sshd -D","name":"sshd","path":"/usr/sbin/sshd","pid":"1234"},"action":"added"}
```

## 📤 Part 5: Forward Logs To SIEM

### Option 1: Filebeat

Install Filebeat and configure `/etc/filebeat/filebeat.yml`. This uses the `filestream` input; the older `log` input is deprecated since Filebeat 7.16 and disabled in 9.0 (see the [Elastic log input documentation](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-log)):

```yaml
filebeat.inputs:
  - type: filestream
    id: osquery-results
    enabled: true
    paths:
      - /var/log/osquery/osqueryd.results.log
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
    fields:
      log_type: osquery
    fields_under_root: true

output.logstash:
  hosts: ["<SIEM-IP>:5044"]
```

### Option 2: Rsyslog

Configure osquery to log to syslog. Update `osquery.conf`:

```json
{
  "options": {
    "logger_plugin": "syslog",
    "logger_syslog_facility": "19"
  }
}
```

Then forward via rsyslog:

```bash
# /etc/rsyslog.d/60-osquery.conf
local3.* @@<SIEM-IP>:514
```

### Option 3: Wazuh Integration

Wazuh can read osquery logs directly. Add to `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
    <log_format>json</log_format>
    <location>/var/log/osquery/osqueryd.results.log</location>
</localfile>
```

### Option 4: Fleetdm (Fleet Management)

For managing multiple endpoints, consider [Fleet](https://fleetdm.com/):

```bash
# Fleet provides centralized osquery management
# https://fleetdm.com/docs/deploying/introduction
```

## 🏢 Part 6: Enterprise Deployment

### Windows Deployment Via GPO

#### Create Deployment Package

1. Download MSI from osquery.io
2. Create a network share: `\\fileserver\osquery$`
3. Copy MSI and configuration files

#### GPO Software Installation

1. Open Group Policy Management
2. Create new GPO: `Osquery Deployment`
3. Navigate to: **Computer Configuration → Policies → Software Settings → Software Installation**
4. Right-click → **New → Package**
5. Browse to MSI on network share
6. Select **Assigned**

#### Deploy Configuration Via GPO

Use GPO Preferences to copy config files:

1. **Computer Configuration → Preferences → Windows Settings → Files**
2. Add source: `\\fileserver\osquery$\osquery.conf`
3. Add destination: `C:\Program Files\osquery\osquery.conf`

### Linux Deployment Via Ansible

Create `deploy_osquery.yml`:

```yaml
---
- name: Deploy Osquery
  hosts: all
  become: yes
  
  tasks:
    - name: Create apt keyring directory (Debian)
      file:
        path: /etc/apt/keyrings
        state: directory
        mode: '0755'
      when: ansible_os_family == "Debian"

    - name: Download osquery repository signing key (Debian)
      get_url:
        url: https://pkg.osquery.io/deb/pubkey.gpg
        dest: /etc/apt/keyrings/osquery.asc
        mode: '0644'
      when: ansible_os_family == "Debian"

    - name: Add osquery repository (Debian)
      apt_repository:
        repo: 'deb [arch=amd64 signed-by=/etc/apt/keyrings/osquery.asc] https://pkg.osquery.io/deb deb main'
        state: present
      when: ansible_os_family == "Debian"

    - name: Install osquery
      package:
        name: osquery
        state: present

    - name: Deploy osquery configuration
      copy:
        src: files/osquery.conf
        dest: /etc/osquery/osquery.conf
        owner: root
        group: root
        mode: '0644'
      notify: Restart osqueryd

    - name: Deploy security pack
      copy:
        src: files/packs/security.conf
        dest: /etc/osquery/packs/security.conf
        owner: root
        group: root
        mode: '0644'
      notify: Restart osqueryd

    - name: Enable and start osqueryd
      service:
        name: osqueryd
        state: started
        enabled: yes

  handlers:
    - name: Restart osqueryd
      service:
        name: osqueryd
        state: restarted
```

Run deployment:

```bash
ansible-playbook -i inventory.ini deploy_osquery.yml
```

## 🔍 Part 7: Threat Hunting Queries

### Detect Persistence

```sql
-- Scheduled tasks that ran in the last day (Windows; the table has no creation-time column)
SELECT name, action, path, enabled, last_run_time
FROM scheduled_tasks
WHERE last_run_time > (strftime('%s', 'now') - 86400);

-- Suspicious startup items
SELECT * FROM startup_items 
WHERE path LIKE '%powershell%' 
   OR path LIKE '%cmd%' 
   OR path LIKE '%wscript%'
   OR path LIKE '%cscript%';

-- New cron jobs (Linux)
SELECT * FROM crontab 
WHERE command LIKE '%curl%' 
   OR command LIKE '%wget%' 
   OR command LIKE '%nc %'
   OR command LIKE '%/dev/tcp%';

-- Suspicious systemd services
SELECT id, fragment_path 
FROM systemd_units 
WHERE fragment_path LIKE '/tmp/%' 
   OR fragment_path LIKE '/var/tmp/%'
   OR fragment_path LIKE '/dev/shm/%';
```

### Detect Credential Access

```sql
-- Processes currently holding selected sensitive paths open (Linux snapshot; not historical file-access auditing)
SELECT p.name, p.path, p.cmdline, pof.path AS file_open
FROM processes p
JOIN process_open_files pof ON p.pid = pof.pid
WHERE pof.path IN ('/etc/shadow', '/etc/passwd', '/etc/sudoers');

-- LSASS process presence only (this does not detect another process accessing LSASS)
SELECT pid, name, path, cmdline
FROM processes
WHERE name = 'lsass.exe';

-- Mimikatz indicators
SELECT * FROM processes 
WHERE cmdline LIKE '%sekurlsa%' 
   OR cmdline LIKE '%kerberos::list%'
   OR cmdline LIKE '%lsadump%'
   OR name LIKE '%mimikatz%';
```

### Detect Lateral Movement

```sql
-- Sessions with a recorded client host (Windows type values are WTS states such as 'active'/'disconnected', not 'remote')
SELECT * FROM logged_in_users
WHERE host != '';

-- SSH connections (Linux)
SELECT * FROM logged_in_users 
WHERE tty LIKE 'pts%';

-- New SSH authorized keys
SELECT * FROM users CROSS JOIN authorized_keys USING (uid);

-- PsExec-like activity
SELECT * FROM processes 
WHERE name IN ('psexec.exe', 'psexesvc.exe', 'paexec.exe', 'winexesvc.exe')
   OR cmdline LIKE '%\admin$%'
   OR cmdline LIKE '%\c$%';
```

### Detect Exfiltration

```sql
-- Remote socket endpoints on common transfer ports (not a traffic-volume or exfiltration detector)
SELECT s.pid, p.name, p.path, s.remote_address, s.remote_port
FROM process_open_sockets s
JOIN processes p ON s.pid = p.pid
WHERE s.remote_address NOT LIKE '127.%'
  AND s.remote_address NOT LIKE '10.%'
  AND s.remote_address NOT LIKE '192.168.%'
  AND s.remote_port IN (21, 22, 80, 443, 8080, 8443);

-- DNS tunneling indicators
SELECT * FROM processes 
WHERE cmdline LIKE '%dns%tunnel%'
   OR cmdline LIKE '%iodine%'
   OR cmdline LIKE '%dnscat%';

-- Cloud storage processes
SELECT * FROM processes 
WHERE name IN ('dropbox', 'onedrive', 'googledrive', 'megasync', 'rclone');
```

<a id="detect-defense-evasion"></a>

### Detect Defense Evasion (Stealth & Defense Impairment)

```sql
-- Processes with deleted binaries
SELECT pid, name, path, cmdline 
FROM processes 
WHERE on_disk = 0;

-- Hidden files in temp (Linux)
SELECT path, filename, size, mtime 
FROM file 
WHERE (path LIKE '/tmp/.%' OR path LIKE '/var/tmp/.%')
  AND type = 'regular';

-- Files in /tmp where mtime predates ctime (a review lead, not proof of timestomping)
SELECT path, mtime, ctime
FROM file
WHERE path LIKE '/tmp/%'
  AND mtime < ctime;

-- Disabled security products (Windows)
SELECT name, display_name, status, start_type 
FROM services 
WHERE (name LIKE '%defender%' 
    OR name LIKE '%symantec%' 
    OR name LIKE '%mcafee%'
    OR name LIKE '%crowdstrike%')
  AND status != 'RUNNING';
```

## 📊 Part 8: Osquery Tables Reference

### Process Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `processes` | Running processes | All |
| `process_events` | Process execution events | Linux; macOS 10.15 and older |
| `bpf_process_events` | BPF process events | Linux (kernel 4.18+) |
| `es_process_events` | EndpointSecurity process events | macOS 10.15+ |
| `process_open_files` | Files opened by processes | Linux/macOS |
| `process_open_sockets` | Network sockets | All |
| `process_memory_map` | Process memory regions | All |

### Network Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `listening_ports` | Listening network ports | All |
| `socket_events` | Audit/OpenBSM socket events | Linux; macOS 10.15 and older |
| `bpf_socket_events` | BPF socket events | Linux (kernel 4.18+) |
| `interface_addresses` | Network interface IPs | All |
| `routes` | Routing table | All |
| `arp_cache` | ARP cache | All |
| `dns_resolvers` | DNS configuration | Linux/macOS |

### User Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `users` | Local user accounts | All |
| `groups` | Local groups | All |
| `user_groups` | User-group memberships | All |
| `logged_in_users` | Currently logged in users | All |
| `last` | Login history | Linux/macOS |
| `user_events` | User login/logout events | Linux |

### File System Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `file` | File metadata | All |
| `file_events` | File-change events (event source and flag required) | Linux/macOS |
| `ntfs_journal_events` | NTFS journal file events (event publisher and flag required) | Windows |
| `hash` | File hashes | All |
| `suid_bin` | SUID binaries | Linux/macOS |
| `authorized_keys` | SSH authorized keys | Linux/macOS |

### Persistence Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `startup_items` | Startup programs | All |
| `crontab` | Cron jobs | Linux/macOS |
| `scheduled_tasks` | Scheduled tasks | Windows |
| `services` | Windows services | Windows |
| `systemd_units` | Systemd services | Linux |
| `launchd` | Launch daemons | macOS |

### System Tables

| Table | Description | Platform |
|-------|-------------|----------|
| `system_info` | System information | All |
| `os_version` | OS version details | All |
| `kernel_info` | Kernel information | All |
| `kernel_modules` | Loaded kernel modules | Linux |
| `drivers` | Loaded drivers | Windows |
| `uptime` | System uptime | All |

## ❗ Part 9: Troubleshooting

### Osquery Won't Start

```bash
# Check configuration syntax
osqueryd --config_check --config_path /etc/osquery/osquery.conf

# Run in foreground with verbose output
sudo osqueryd --verbose --config_path /etc/osquery/osquery.conf --disable_watchdog

# Check logs
sudo journalctl -u osqueryd -f
```

### High Resource Usage

Reduce query frequency in `osquery.conf`:

```json
{
  "options": {
    "worker_threads": "1",
    "schedule_default_interval": "7200"
  }
}
```

```bash
# Identify expensive queries
# Check /var/log/osquery/osqueryd.INFO for timing info
```

### Queries Not Returning Data

```bash
sudo osqueryi --config_path /etc/osquery/osquery.conf
```

Use `.schema processes` at the osquery prompt to inspect an example table. Replace `processes` with your query's table. Then inspect osquery's event publishers and build information:

```sql
SELECT * FROM osquery_events;
SELECT * FROM osquery_info;
```

### Permission Denied Errors

```bash
# Ensure osqueryd runs as root
ps aux | grep osquery

# Check file permissions
ls -la /etc/osquery/
ls -la /var/log/osquery/
ls -la /var/osquery/
```

## 🛡️ Part 10: Security Hardening

### Protect Configuration Files

```bash
# Linux
sudo chown root:root /etc/osquery/osquery.conf
sudo chmod 600 /etc/osquery/osquery.conf

# Restrict osquery database
sudo chmod 700 /var/osquery/
```

### Enable TLS For Fleet

This example is for a standalone `osqueryd` client using Fleet's osquery TLS endpoints. It includes the enrollment, configuration, and logging endpoint paths required by the TLS plugins. Fleet-managed `fleetd` deployments should use Fleet's current package and agent configuration; do not duplicate these connection flags in a second local setup.

Store the enrollment secret in a root-readable file and provide the CA certificate or full trusted certificate chain required by your Fleet TLS setup. Confirm that the TLS certificate matches the hostname.

```json
{
  "options": {
    "tls_hostname": "fleet.example.com",
    "tls_server_certs": "/etc/osquery/fleet-ca.pem",
    "enroll_secret_path": "/etc/osquery/enroll_secret",
    "enroll_tls_endpoint": "/api/osquery/enroll",
    "config_plugin": "tls",
    "config_tls_endpoint": "/api/osquery/config",
    "logger_plugin": "tls",
    "logger_tls_endpoint": "/api/osquery/log"
  }
}
```

Fleet endpoint paths and certificate handling depend on the server/proxy deployment. Follow the current [osquery remote settings guide](https://osquery.readthedocs.io/en/stable/deployment/remote/) and [Fleet agent deployment documentation](https://fleetdm.com/docs/configuration/agent-configuration) for the selected management mode.

### Audit Osquery Access

```bash
# Monitor osquery binary execution
# Add to audit rules:
-w /usr/bin/osqueryi -p x -k osquery_interactive
-w /usr/bin/osqueryd -p x -k osquery_daemon
```

## 📚 Part 11: Additional Resources

### Documentation

- [Osquery Documentation](https://osquery.readthedocs.io/)
- [Osquery Schema (Fleet tables reference)](https://fleetdm.com/tables)
- [Osquery GitHub](https://github.com/osquery/osquery)

### Query Packs

- [Osquery Packs](https://github.com/osquery/osquery/tree/master/packs)
- [Palantir osquery-configuration](https://github.com/palantir/osquery-configuration)
- [Chainguard osquery-defense-kit](https://github.com/chainguard-dev/osquery-defense-kit)

### Fleet Management

- [Fleet (FleetDM)](https://fleetdm.com/)
- [Fleet on GitHub](https://github.com/fleetdm/fleet) *(the old `kolide/fleet` repo is archived)*

### Community

- [Osquery community resources and Slack links](https://github.com/osquery/osquery#information-and-resources)
- [Osquery GitHub Discussions](https://github.com/osquery/osquery/issues)

<a id="️-quick-reference"></a>
## ⚡ Quick Reference

### Commands

| Command | Purpose |
|---------|---------|
| `osqueryi` | Interactive SQL shell |
| `osqueryd` | Run as daemon |
| `osqueryd --config_check` | Validate configuration |
| `osqueryctl start` | Start daemon (alternative) |

### Interactive Shell Commands

| Command | Purpose |
|---------|---------|
| `.tables` | List all tables |
| `.schema <table>` | Show table schema |
| `.mode line` | Line output format |
| `.mode pretty` | Pretty output format |
| `.help` | Show help |
| `.exit` | Exit shell |

### Configuration Locations

| OS | Configuration | Logs | Database |
|----|--------------|------|----------|
| Linux | `/etc/osquery/osquery.conf` | `/var/log/osquery/` | `/var/osquery/` |
| Windows | `C:\Program Files\osquery\osquery.conf` | `C:\Program Files\osquery\log\` | `C:\Program Files\osquery\osquery.db` |
| macOS | `/var/osquery/osquery.conf` | `/var/log/osquery/` | `/var/osquery/` |

### Service Commands

| OS | Start | Stop | Status |
|----|-------|------|--------|
| Linux | `systemctl start osqueryd` | `systemctl stop osqueryd` | `systemctl status osqueryd` |
| Windows | `Start-Service osqueryd` | `Stop-Service osqueryd` | `Get-Service osqueryd` |
| macOS | `sudo osqueryctl start` | `sudo osqueryctl stop` | `sudo osqueryctl status` |

### Common Security Tables

| Table | Use Case |
|-------|----------|
| `processes` | Running processes |
| `listening_ports` | Open ports |
| `process_open_sockets` | Network connections |
| `logged_in_users` | Active sessions |
| `crontab` / `scheduled_tasks` | Persistence |
| `startup_items` | Autoruns |
| `file_events` | File integrity |
| `users` | Account enumeration |

---

*Part of the Incident Response & Log Aggregation Branch*

<a id="related-files"></a>
## 📎 See Also

- [../../README.md](../../README.md) - IncidentResponse section index
- [auditd_syslog.md](auditd_syslog.md) - Kernel-level auditing to pair with osquery
- [../Windows/sysmon.md](../Windows/sysmon.md) - Windows equivalent endpoint visibility
- [../../SIEM/wazuh.md](../../SIEM/wazuh.md) - Wazuh can ingest osquery results
- [Threat Hunting](../../threat-hunting.md): hunts that osquery results can support

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
