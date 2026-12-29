# 🐻 Bjorn: An Autonomous Network-Service Attacker On The Raspberry Pi

**⚡ Jump to:** [10. Troubleshooting](#-10-troubleshooting) · [Appendix C; Pre-Flight Compliance Checklist (Bjorn-Specific)](#️-appendix-c-pre-flight-compliance-checklist-bjorn-specific)

[Portable Device Checkouts](./portable-device-checkouts.md#other-listed-platforms) · [SD Card Data & Resources](./portable-device-sd-data.md)

## 🎯 Purpose

Technical guide for Bjorn - an open-source autonomous network attacker running as a Python daemon on a Raspberry Pi that performs network discovery, vulnerability scanning, brute-force authentication attacks, and file/data exfiltration against network services (SSH, SMB, FTP, RDP, Telnet, SQL).

## ⚙️ Function

Covers hardware requirements (Pi Zero W/Zero 2 W + Waveshare 2.13" e-Paper HAT), automated installation via `install_bjorn.sh`, scope configuration, and deep-dives on each attack module: host discovery, nmap NSE vulnerability scanning, per-service brute-force connectors, file/SQL stealers, and the zombie catalog for persistent credential reuse. Includes a 7-exercise closed-lab playbook (using Metasploitable2/3), blue-team detection and prevention table, bill of materials, and strict compliance checklists.

## 🏆 Goal

Enable security professionals to evaluate network-service authentication strength, account lockout policies, and exfiltration detection capabilities in an isolated lab - and to write Suricata/Zeek detection rules from real attack traffic.

## 📋 When To Use

- **Closed lab only** - against Metasploitable2/3, DVWA, or purpose-built vulnerable VMs
- Evaluating SSH/SMB/FTP/RDP/SQL authentication strength and account lockout policy impact
- Teaching the consequences of weak credentials and poor network segmentation
- Building NIDS detection rules against brute-force and exfiltration patterns
- Under signed ROE that explicitly authorizes brute-force and data exfiltration

> **Reader prerequisites.** [Bjorn](https://github.com/infinition/Bjorn) is a fundamentally different category of tool from others that we have covered. Where Evil-M5 and Bruce operate at the wireless protocol layer (Wi-Fi frames, Bluetooth advertisements, sub-GHz RF, NFC, IR), Bjorn operates at the **network service layer**; SSH, SMB, FTP, RDP, Telnet, and SQL; and performs actual authentication attacks and data exfiltration against discovered hosts. Working knowledge of basic Linux administration, network scanning fundamentals (nmap, port scanning, service enumeration), and the host-side service stack on enterprise networks is assumed. Critically, the **legal exposure** for running Bjorn is meaningfully larger than for the previous two tools; the Computer Fraud and Abuse Act and the Stored Communications Act both apply directly to its core operations.

## 📑 Table Of Contents

- [1. What Bjorn Is & How It Differs](#-1-what-bjorn-is--how-it-differs)
- [2. Legal & Regulatory Framework; Read This Twice](#️-2-legal--regulatory-framework-read-this-twice)
- [3. The Hardware](#-3-the-hardware)
- [4. The Software, In Brief](#-4-the-software-in-brief)
- [5. Installation](#-5-installation)
- [6. The Operational Model](#-6-the-operational-model)
- [7. Module Deep-Dives](#-7-module-deep-dives)
- [8. Playbook; Closed-Lab Exercises Only](#️-8-playbook-closed-lab-exercises-only)
- [Service-Layer Countermeasures, Segmentation & Wireshark Correlation](#️-service-layer-countermeasures-segmentation--wireshark-correlation)
- [9. Blue Team; Defenses Against Bjorn](#-9-blue-team-defenses-against-bjorn)
- [10. Troubleshooting](#-10-troubleshooting)
- [11. Appendix A; Bjorn vs Bruce vs Evil-M5: When To Use Which](#-11-appendix-a-bjorn-vs-bruce-vs-evil-m5-when-to-use-which)
- [Appendix B; Bill Of Materials (Bjorn Build)](#️-appendix-b-bill-of-materials-bjorn-build)
- [Appendix C; Pre-Flight Compliance Checklist (Bjorn-Specific)](#️-appendix-c-pre-flight-compliance-checklist-bjorn-specific)
- [Appendix D; Adjacent Tools & Forks](#️-appendix-d-adjacent-tools--forks)
- [Appendix E; Further Reading & Resources](#-appendix-e-further-reading--resources)
- [See Also](#-see-also)

<a id="1-what-bjorn-is-and-how-it-differs"></a>
## 🔄 1. What Bjorn Is & How It Differs

[Bjorn](https://github.com/infinition/Bjorn) is an open-source autonomous network attacker created by the developer "infinition," distributed under the **MIT license** at `github.com/infinition/Bjorn`. It runs as a Python daemon on a Raspberry Pi with an attached **2.13-inch Waveshare e-Paper HAT** that gives the device a "Tamagotchi-like" character: a small cartoon Viking named Bjorn whose live commentary, mood, and growth statistics scroll across the e-Paper screen as Bjorn methodically scans, attacks, and exfiltrates from whatever network it's plugged into.

The Pi runs continuously, and Bjorn's heuristic orchestrator works through a sequenced attack pipeline:

1. **Discover** alive hosts on the local network.
2. **Enumerate** open ports and identify services.
3. **Vulnerability-scan** discovered services with nmap NSE.
4. **Brute-force** authentication on SSH, SMB, FTP, RDP, Telnet, and SQL services.
5. **Exfiltrate** files and data from any service it successfully authenticates to.
6. **Catalog** compromised hosts as "zombies" and revisit them for further extraction.
7. **Persist** all discoveries in a local Network Knowledge Base (netkb) for cross-session continuity.

The first stable release, **Bjorn v1.0.0**, shipped on December 2, 2025. As of this writing it sits at roughly 5.9k GitHub stars and an active community on Discord (`discord.com/invite/B3ZH9taVfT`) and Reddit (`r/Bjorn_CyberViking`). The codebase is ~77% Python with the remainder split between web UI assets and shell scripts.

The fundamental contrast with the previous two chapters:

| Dimension | Evil-M5Project | Bruce | Bjorn |
|---|---|---|---|
| Platform | ESP32 (Cardputer) | ESP32 (Cardputer, Lilygo, M5, etc.) | Raspberry Pi (Zero W, Zero 2 W, 3, 4) |
| Form factor | Handheld | Handheld | "Drop-and-leave" embedded |
| Operator interaction | Constant (menu-driven) | Constant (menu-driven) | Minimal (autonomous after launch) |
| Attack surface | Wi-Fi L2 | Wi-Fi + BLE + Sub-GHz + NFC + IR + FM | Network services (L4-L7) |
| Primary technique | Captive portals, deauth, KARMA | Multi-radio: portal, deauth, RF replay, NFC clone | Brute-force + data exfiltration |
| Scope priority | Keep radio tests within approved bands and targets | Confirm accessory, firmware and transmission scope | Name targets, services, credentials, data access and lockout stop conditions |
| Operating model | Operator-triggered menu actions | Operator-triggered multi-radio actions | Configured orchestration; runtime, actions and supervision depend on release and setup |

These platforms differ in what they do and how they operate. The remaining sections describe Bjorn's behavior, scope controls and defensive implications.

<a id="2-legal-and-regulatory-framework-read-this-twice"></a>
## ⚖️ 2. Legal & Regulatory Framework; Read This Twice

**Source review: November 24, 2026.** This chapter is a technical guide, not a
legal opinion. Whether a law applies depends on the specific conduct, the
authorization, statutory elements, jurisdiction and other facts. A tool's
name, an account lockout, or an unsuccessful login does not by itself establish
a crime or a particular penalty.

Bjorn can discover hosts, attempt authentication, access files and produce
service impact. Use it only in an isolated lab or under a written rules of
engagement (ROE) that explicitly identifies the targets, services, accounts,
permitted actions, time window, lockout limits, stop conditions, data-handling
requirements and cleanup. Permission for vulnerability scanning should not be
treated as permission for credential attempts or file retrieval. Use synthetic
accounts and data unless the ROE specifically authorizes a controlled
alternative.

### 2.1 Official U.S. References

These statutes contain distinct provisions and requirements; the links are
starting points for review, not a determination that any particular Bjorn
operation violates them.

| Reference | General subject | Reading boundary |
|---|---|---|
| [18 U.S.C. § 1030 (CFAA)](https://uscode.house.gov/us/usc/119-134/t18/s1030/) | Several offenses involving unauthorized computer access, fraud, and damage | The elements and penalties differ by subsection; the tool's operation alone does not decide whether an offense occurred. |
| [18 U.S.C. § 2701 (Stored Communications Act)](https://uscode.house.gov/us/usc/119-134/t18/s2701/) | Certain unauthorized access to facilities through which electronic communication services are provided | A file transfer or protocol name alone does not establish that the statute applies. |
| [18 U.S.C. § 2511 (Wiretap Act)](https://uscode.house.gov/us/usc/119-134/t18/s2511/) | Certain intentional interceptions, disclosures or uses of wire or electronic communications, subject to statutory limits and exceptions | A network scan or packet capture is not automatically a Wiretap Act violation; assess the actual collection, authorization and applicable exceptions. |
| [DOJ CFAA charging policy](https://www.justice.gov/jm/jm-9-48000-computer-fraud) | Department of Justice policy for federal CFAA charging decisions | This is prosecutorial guidance, not a substitute for the statute or legal advice. |

State and local laws, privacy rules, contracts, client policies and radio
regulations may also apply. Obtain qualified counsel for engagement-specific
legal advice; do not infer an outcome from this guide.

### 2.2 Scope Controls For An Autonomous Tool

Before a lab or engagement, confirm that the selected Bjorn release and
configuration will stay inside the approved scope. In particular:

- Name the authorized subnets, hosts and services; constrain discovery to
  those targets and verify the resulting list before active testing.
- Explicitly authorize each credential-testing method, account set, attempt
  limit and lockout threshold.
- Define whether file access is permitted, which synthetic files may be read,
  where results may be written, and when artifacts must be deleted.
- Set a short time window, assign an operator to monitor activity, and define
  a stop condition for unexpected hosts, lockouts or service impact.
- Keep the web interface and output artifacts restricted; they may contain
  credentials or other sensitive data.

If the actual behavior or target set cannot be confirmed, stop and use a
purpose-built isolated lab. A written ROE is an operational safeguard; it does
not itself guarantee that every action is lawful.

### 2.3 Autonomous Behavior Is A Safety Concern

Bjorn is designed to run an orchestration pipeline, but the actual actions
depend on its installed release, configuration, enabled connectors, discovered
hosts and operator controls. Do not assume that launching it against a network
means it will stay within one host or one service. Validate the configuration
in an isolated lab, monitor the run, and stop it if the observed target set or
activity differs from the approved plan.

Appendix C lists the guide's conservative pre-flight controls.

<a id="3-the-hardware"></a>
## 🔌 3. The Hardware

### 3.1 Compatible Raspberry Pi Models

Bjorn is officially developed and tested on the **Raspberry Pi Zero W** running 32-bit Raspberry Pi OS Lite. Community feedback confirms the **Raspberry Pi Zero 2 W** works correctly with 64-bit Raspberry Pi OS Lite, despite not being a target platform of the original developer. The Pi 3 and Pi 4 work but defeat the small-form-factor "drop-and-leave" premise that makes Bjorn interesting in the first place.

| Pi model | RAM | Bjorn-validated | Practical use case |
|---|---|---|---|
| Pi Zero W (BCM2835, single-core 1 GHz) | 512 MB | ✓ (32-bit OS) | Smallest, cheapest, slowest. Tight power budget. |
| Pi Zero 2 W (BCM2710A1, quad-core 1 GHz) | 512 MB | ✓ (64-bit OS, community-verified) | **Recommended.** Same footprint as Zero W, ~5× CPU. |
| Pi 3 / 3B+ | 1 GB | ✓ (works fine) | Larger; useful for bench testing |
| Pi 4 | 2-8 GB | ✓ (works fine) | Overkill for Bjorn alone; useful for combined-tool builds |

For a portable build that fits in a pocket, attaches to a USB battery, and runs for many hours on a single charge: the Pi Zero 2 W is the right choice in nearly every case.

### 3.2 The Display: Waveshare 2.13" E-Paper HAT

The character display is the visible identity of Bjorn. The Waveshare 2.13-inch e-Paper HAT is a black-and-white GPIO-attached display (Waveshare also sells separate three-colour 2.13" (B)/(C) models, which are not Bjorn's tested HATs) that draws essentially zero power between refreshes; ideal for a battery-powered drop device that updates its readout every minute or two.

Bjorn's developer explicitly tested **v2 and v4** of the HAT and confirms they work. **v1 and v3** are documented as "should work but unverified"; the SPI command set is similar enough that they likely render correctly, but you may encounter the partial-refresh quirks that distinguish each Waveshare revision.

The HAT mounts to the Pi's 40-pin GPIO header. No soldering required; it plugs in. Communication is over SPI with a few additional GPIO control lines for busy/reset/data-command.

<a id="33-optional-and-recommended-accessories"></a>
### 3.3 Optional & Recommended Accessories

- **microSD card, Class 10, 16 GB minimum.** Bjorn writes a lot during a run (scan results, captured files, SQL dumps), and slow cards bottleneck the orchestrator. Industrial-grade (Sandisk High Endurance, Samsung PRO Endurance) is worth the small premium if you're deploying continuously; Bjorn's logging is write-heavy and consumer-grade cards will fail in months.
- **PiSugar 2 or PiSugar 3.** Battery HAT for the Pi Zero/Zero 2 form factor with integrated charging and runtime estimation. Turns Bjorn into a true drop-and-walk-away device with 6-12 hours of runtime depending on activity.
- **Compact 3D-printed enclosure.** Community designs are abundant; printable from your Bambu X1C in a few hours. Make sure the e-Paper viewport is cut for the HAT's exposed display area. To design or adapt one, see the [CAD & 3D Printing guide](../CAD/README.md) and [Mockups & Fit Checks](../CAD/OpenSCAD/03-mockups-and-fit-checks.md).
- **microSD reader on the operator workstation.** You'll be writing the SD image, troubleshooting boot issues, and occasionally pulling logs off-device. A spare SD card pre-flashed with a known-good Bjorn build is useful for fast recovery.

### 3.4 A Note On Wi-Fi Adapters

Bjorn does not require an external Wi-Fi adapter; the Pi Zero W and Zero 2 W both ship with on-board 2.4 GHz 802.11n. This is sufficient for joining a target network and operating Bjorn over that interface. The on-board chipset does not, however, reliably support **monitor mode**, which means Bjorn cannot do Wi-Fi-layer attacks the way Evil-M5 or Bruce can. If you want monitor-mode capability alongside Bjorn's network-service attacks, you would add a USB Wi-Fi adapter with a chipset like the Realtek RTL8812AU or Atheros AR9271; but that's outside Bjorn's stock feature set and requires separate tooling (typically Aircrack-ng).

<a id="4-the-software-in-brief"></a>
## ⚡ 4. The Software, In Brief

### 4.1 Feature Inventory

Bjorn's stock modules, as documented in `README.md`, `DEVELOPMENT.md`, and the `actions/` directory of the source tree:

**Network discovery and reconnaissance**
- Live host discovery (ARP + ICMP sweep)
- TCP port scanning of discovered hosts
- Service identification on open ports
- Persistent host inventory in the **netkb** (Network Knowledge Base)

**Vulnerability assessment**
- Integrated nmap NSE vulnerability scanner (`nmap_vuln_scanner.py`)
- Results catalogued per host in `data/output/vulnerabilities/`

**Authentication attacks (brute force); one connector per service**
- `ftp_connector.py`; FTP credential brute force
- `ssh_connector.py`; SSH credential brute force
- `smb_connector.py`; SMB/CIFS credential brute force
- `rdp_connector.py`; RDP credential brute force
- `telnet_connector.py`; Telnet credential brute force
- `sql_connector.py`; SQL service brute force (MySQL, MSSQL, PostgreSQL, depending on detected service)

**Data exfiltration; one stealer per service**
- `steal_files_ftp.py`; FTP file enumeration and download
- `steal_files_ssh.py`; SSH/SCP file enumeration and download
- `steal_files_smb.py`; SMB share enumeration and download
- `steal_files_rdp.py`; RDP-accessible file download (where supported by the protocol stack)
- `steal_files_telnet.py`; Telnet shell file extraction
- `steal_data_sql.py`; SQL database table dump

**Orchestration and state**
- `orchestrator.py`; the heuristic engine that decides what to do next based on netkb state and configuration. The README calls this "Bjorn's AI"; it is a rule-based scheduler, not a learned model, but the term has stuck.
- `Bjorn.py`; entry point; brings up the orchestrator, the display thread, and the web server.
- `shared.py` / `init_shared.py`; global state shared across threads.
- `webapp.py`; the web UI server, bound to port 8000.

**Display and persona**
- `display.py`; manages the e-Paper drawing pipeline
- `epd_helper.py`; low-level Waveshare driver wrapper
- `comment.py`; generates the in-character Bjorn dialog and mood text that scrolls on the display

**Persistence and output**
The `data/output/` directory contains five subdirectories that map directly to attack outcomes:
- `scan_results/`; raw scanner output and netkb snapshots
- `vulnerabilities/`; nmap NSE findings per host
- `crackedpwd/`; recovered credentials (the cracked-password store)
- `data_stolen/`; exfiltrated files and SQL dumps
- `zombies/`; catalog of hosts where Bjorn maintains continued access

The "zombification" terminology in the README refers to this `zombies/` catalog; hosts that Bjorn has successfully compromised and continues to revisit on subsequent orchestrator cycles to extract additional data as it becomes available. It is not "implant a backdoor"; Bjorn does not install persistence on the target. It does, however, keep the recovered credentials and re-authenticates whenever the orchestrator says so.

### 4.2 The Web Interface

Bjorn's web UI runs on port 8000 (and the repository includes `kill_port_8000.sh` for cleaning up after a crashed instance). The interface shows:

- Live host inventory from netkb
- Current orchestrator status (what Bjorn is doing right now)
- Per-host attack progress
- Recovered credentials and stolen-data summaries
- Configuration panel for enabling/disabling specific actions
- Log stream

Authentication on the web UI is **not enabled by default** in the stock build. If you deploy Bjorn anywhere the web UI is reachable (and "the same LAN as the target" qualifies), enable authentication or firewall the port. This is a real consideration: a Bjorn that has cracked a dozen credentials and is exposing them on an unauthenticated web UI on the same LAN as the victims is a layered failure mode.

### 4.3 Custom Attack Modules

The `actions/` directory is the extension point. The project documentation in `DEVELOPMENT.md` describes the action class interface; any new module that subclasses the base Action class and lives in `actions/` is automatically discovered and run by the orchestrator subject to its configuration. The community Discord and the Reddit `r/Bjorn_CyberViking` regularly share new attack modules: VNC connectors, RDP file-stealer refinements, custom dictionaries, etc. For the operator, this means Bjorn is extensible in Python; a far easier extension target than the Arduino/PlatformIO C++ environment of Evil-M5 or Bruce.

<a id="5-installation"></a>
## 📦 5. Installation

The Bjorn install path is more involved than ESP32 firmware flashing but well documented. The `install_bjorn.sh` script handles the heavy lifting after you've prepared the Pi.

### 5.1 Step 1; Prepare The SD Card

Use the official **Raspberry Pi Imager** to write Raspberry Pi OS Lite to your microSD card:

1. Open Raspberry Pi Imager. Choose the OS:
   - **Pi Zero W:** "Raspberry Pi OS (Legacy, 32-bit) Lite", Debian 12 Bookworm, kernel 6.6; the release Bjorn's README specifies and the stable target.
   - **Pi Zero 2 W:** "Raspberry Pi OS (Legacy, 64-bit) Lite", same Debian/kernel.
   - The default "Raspberry Pi OS Lite" entry in Imager is now Debian 13 Trixie, which Bjorn upstream has not documented.
2. Choose the storage (your SD card).
3. **Critical: open the "Edit Settings" gear before writing.** Configure:
   - **Hostname:** `bjorn` (required; the install script depends on this)
   - **Username:** `bjorn` (also required)
   - **Password:** something strong; you'll SSH in with this
   - **Wi-Fi SSID/password:** for your lab network
   - **Enable SSH:** yes, password-based for now
   - **Locale settings:** as appropriate
4. Write the image.
5. Eject and boot in the Pi.

The hostname and username requirements are not optional; Bjorn's installer and runtime expect to find user `bjorn` at `/home/bjorn/`, and a number of paths in the codebase hard-code that location. Renaming after install is fragile; do it right the first time.

<a id="52-step-2-boot-and-verify-network-connectivity"></a>
### 5.2 Step 2; Boot & Verify Network Connectivity

1. Insert the SD card into the Pi.
2. Attach the e-Paper HAT to the GPIO header (Pi powered down).
3. Power the Pi via the micro-USB power port. First boot takes 1-2 minutes.
4. From your workstation, find the Pi's IP. Either:
   - Check your router's DHCP leases for hostname `bjorn`, or
   - Run the companion tool: `git clone https://github.com/infinition/bjorn-detector && cd bjorn-detector`, install `requirements.txt` in a venv, then `python bjorn-detector.py` (script name per upstream README); this scans the local subnet for the Bjorn signature.
5. SSH in: `ssh bjorn@<pi-ip>` and authenticate with the password you set in the imager.

### 5.3 Step 3; Run The Installer

Once you have an SSH session as user `bjorn`:

```bash
wget https://raw.githubusercontent.com/infinition/Bjorn/refs/heads/main/install_bjorn.sh
sudo chmod +x install_bjorn.sh
sudo ./install_bjorn.sh
```

The installer presents a menu:

- **Option 1: Automatic installation**; fully unattended. The installer downloads dependencies, installs Python packages, configures the systemd service, sets up SPI for the HAT, configures the e-Paper driver, and prepares Bjorn for first run. Choose this unless you have a specific reason not to.
- **Option 2: Manual installation**; walks through each step interactively. Useful for troubleshooting or for understanding what the installer does, but not necessary on a fresh image.

Total install time is typically 20-40 minutes on a Pi Zero W, 10-20 minutes on a Pi Zero 2 W, depending on network speed. The installer pulls a lot of Python packages and nmap dependencies.

When the installer completes, reboot:

```bash
sudo reboot
```

<a id="54-step-4-first-boot-and-verification"></a>
### 5.4 Step 4; First Boot & Verification

After reboot, the Pi comes back up running Bjorn as a systemd service. You should see:

1. The e-Paper HAT displaying the Bjorn character with introductory dialog
2. Status indicators showing the orchestrator coming online
3. The web UI reachable at `http://<pi-ip>:8000`

Open the web UI in your browser. You should see:

- The Bjorn dashboard
- Current orchestrator state
- An empty (or pre-populated, depending on whether scanning has started) host inventory
- Configuration controls

If the e-Paper HAT shows nothing or shows garbled output, the issue is almost always either the HAT version mismatch (Bjorn's display driver expects v2 or v4 by default) or SPI not enabled. Check `TROUBLESHOOTING.md` in the repository; the developer maintains a current list of known display issues and remediation steps.

### 5.5 Step 5; Configure Scope Before Running Anything Live

Before Bjorn touches anything, edit its configuration to constrain the network range it will scan. The web UI's configuration panel lets you set:

- **Target subnet**; the CIDR block Bjorn is allowed to scan. Set this to your isolated lab subnet, not your home LAN.
- **Enabled actions**; disable any modules you don't want running. For a first run, disable all the brute-force connectors and just enable network scanning + vulnerability assessment. Get comfortable with what Bjorn discovers before turning on the offensive modules.
- **Credential dictionaries**; Bjorn ships with default dictionaries in `data/input/dictionary/`. You can shrink or augment these as appropriate for your lab targets.
- **Rate limits**; how aggressively Bjorn brute-forces. Stock settings are deliberately slow to avoid tripping basic rate-limit defenses; you can tune them up for lab work.

**Do not skip this step.** Bjorn defaults are designed to be operationally productive, which means they assume you've defined a scope. Without one, the orchestrator will scan and attack whatever it finds at the subnet level; including, on a typical home LAN, your router, your NAS, your printers, your smart-home hub, and any neighbor's Wi-Fi-bridged device that's accessible through your network.

<a id="6-the-operational-model"></a>
## 🤖 6. The Operational Model

Bjorn does not present a menu. It runs. The operator interacts with it in two ways:

1. **The e-Paper display**; read-only. Shows what Bjorn is doing, its current "mood" (a charming bit of UI that maps to orchestrator state), live statistics (hosts discovered, vulnerabilities found, credentials cracked, files stolen), and the Viking character's commentary.
2. **The web UI**; configuration, status detail, results browsing, and the start/stop controls for the orchestrator and individual modules.

A typical operational sequence:

1. Power on. Bjorn boots, orchestrator initializes.
2. Orchestrator runs initial network discovery. The display shows "Scanning..." and counts hosts as they're found.
3. Discovered hosts are added to netkb. Port scans run against each.
4. Open services are identified. nmap NSE vulnerability scans run.
5. Brute-force connectors target services with known weak-credential exposure. Successes are written to `crackedpwd/`.
6. File stealers run against successfully-authenticated services. Results land in `data_stolen/`.
7. Successfully-compromised hosts are catalogued in `zombies/` for future cycles.
8. The orchestrator loops; rescans the network periodically, picks up new hosts, re-attempts services that previously failed, extracts new data.

The operator may dip into the web UI at any time to read results, pause specific modules, or update configuration. But the design assumption is that Bjorn runs unattended.

<a id="7-module-deep-dives"></a>
## 💻 7. Module Deep-Dives

### 7.1 Network Discovery

Bjorn's discovery module performs a layered sweep:

- **ARP probe** of the configured subnet, identifying hosts at L2.
- **ICMP echo** to confirm liveness at L3.
- **TCP SYN scan** of a configured port range on each live host.
- **Service banner identification** on each open port.

Output lands in `data/output/scan_results/` as JSON and is used to update the netkb. On a typical /24 subnet with 20-30 active hosts, the initial discovery completes in a few minutes on a Pi Zero W and under a minute on a Zero 2 W.

The netkb itself is a persistent record: hosts that appeared once will be retried on subsequent scans even if they're temporarily offline, with a confidence score that decays over time. This is what lets Bjorn pick up where it left off after a reboot.

### 7.2 Vulnerability Scanning

`nmap_vuln_scanner.py` invokes nmap with the **NSE vuln category** of scripts against discovered services. NSE includes hundreds of vulnerability-detection probes covering:

- Common CVEs against versioned services (e.g., EternalBlue/MS17-010 against SMBv1)
- Some information-disclosure vulnerabilities that NSE classifies as `vuln`
- Protocol-specific weaknesses (Heartbleed, POODLE, etc.)

Default-credential, anonymous-access and enumeration scripts (for example `ftp-anon`, `smb-enum-users`, `nfs-showmount`) are in the `auth`, `default` or `discovery` categories, not `vuln`; they run only if those categories or scripts are selected explicitly.

Findings are catalogued in `vulnerabilities/` per host. This output is consumed by the orchestrator to prioritize subsequent brute-force and exfiltration attempts.

A practical note: nmap NSE is noisy. Modern EDR and network IDS pick up NSE signatures readily; Bjorn doesn't try to evade detection. If you're operating in a lab and want to learn detection signatures, this is a feature: Bjorn provides a known-bad data source for tuning your IDS.

### 7.3 Brute-Force Connectors

Each service connector follows the same pattern:

1. Receives a target host + service from the orchestrator.
2. Loads username and password lists from `data/input/dictionary/`.
3. Connects to the service and attempts authentication with each (username, password) pair.
4. On success, writes the credential to `crackedpwd/` and signals the orchestrator.
5. On failure, marks the service "attempted" in netkb with the dictionary used, so it can be retried with a different dictionary later.

The connectors use the standard libraries for each protocol (Paramiko for SSH, pysmb for SMB, ftplib for FTP, etc.). They are not optimized for stealth; they make standard connections, and any service-side rate limiting or account-lockout policy will defeat them quickly.

This is a feature, not a flaw: a Bjorn that locks every SSH account in your lab on its first run is teaching you something about your account lockout policies. In production environments those policies should be tight enough that Bjorn's brute-force phase converges to "all targets locked" within minutes.

<a id="74-file-and-data-exfiltration"></a>
### 7.4 File & Data Exfiltration

The stealer modules activate after a brute-force connector reports success:

- `steal_files_ssh.py` walks remote directories over SFTP, downloads files matching configured patterns into `data_stolen/<host>/`, and respects size limits to avoid pulling huge files.
- `steal_files_smb.py` enumerates accessible shares and pulls files, focusing on common interesting filenames (configuration files, password files, document caches).
- `steal_files_ftp.py` and `steal_files_telnet.py` follow the same pattern against their respective services.
- `steal_files_rdp.py` is more limited; RDP file access requires a clipboard or drive-redirect channel, and the stealer captures what's accessible through standard RDP protocol features.
- `steal_data_sql.py` enumerates databases on a successfully-authenticated SQL service, dumps table schemas, and pulls table contents into `data_stolen/<host>/sql/`.

The default file-pattern lists prioritize "things that look interesting on a quick triage"; config files, .ssh keys, .git directories, password stores, .env files. This is configurable; for lab work, you may want to point it at deliberately-planted "interesting" files in your Metasploitable VMs to verify the stealer is working without it pulling random system files.

### 7.5 The "zombie" Catalog

Once a host has been compromised, Bjorn writes it to `data/output/zombies/` along with the credentials and access patterns that worked. The orchestrator revisits zombies on subsequent cycles:

- Re-authenticates with the stored credentials.
- Looks for new content (files modified since last visit, new database rows, etc.).
- Updates the stolen-data store.

This is not implanted persistence; Bjorn does not write to the target. It is simply persistent credential reuse from the attacker side. If the target rotates the credential, Bjorn's zombie entry goes stale and falls back to brute-force on the next cycle.

The term "zombification" in the README is colorful marketing language; the behavior described here is cataloged credential reuse. Do not use credential material against accounts or services outside the approved scope. Whether repeated attempts implicate a particular law depends on the conduct, authorization, applicable statutory elements and jurisdiction.

### 7.6 The Display Layer

Bjorn's personality lives in `display.py` and `comment.py`. The orchestrator publishes events; the display layer translates them into character pose, mood tag, and dialog text. The Tamagotchi framing is deliberate; it makes a network attacker feel like a pet, which is charming and disarming, but should not be confused with what the tool actually does.

On the e-Paper screen at any given moment you'll see:

- The Bjorn character (a small Viking with mood-appropriate expression)
- A scrolling dialog line ("Hunting for hosts...", "Found a juicy SMB share!", etc.)
- A stats panel: hosts found, vulnerabilities, credentials cracked, files stolen, zombies
- Network status indicator

The e-Paper refresh is slow (sub-1Hz partial refresh, much slower for full clear), which is fine for an autonomous device but means the display lags real-time activity by a few seconds.

<a id="8-playbook-closed-lab-exercises-only"></a>
## 🏋️ 8. Playbook; Closed-Lab Exercises Only

Every exercise in this section assumes a **fully isolated lab environment**. The recommended setup, leveraging the Proxmox cluster Jon already runs:

- **Target subnet**, isolated on its own VLAN with no route to any production network or to the internet at large (the lab can have controlled outbound for package updates, but inbound must be airtight).
- **Vulnerable target VMs:**
  - Metasploitable2; Linux with weak everything (FTP, SSH, Telnet, MySQL with msfadmin/msfadmin, SMB Samba 3 with anonymous shares)
  - Metasploitable3 (Linux and Windows variants); newer Rapid7-maintained vulnerable images
  - DVWA; web app focus, less Bjorn-relevant but useful for context
  - OWASP WebGoat / Juice Shop (replaced OWASP BWA); same
  - A Windows VM with anonymous SMB share enabled and a weak local administrator password
- **Bjorn deployment:** Pi Zero 2 W with e-Paper HAT, attached to the lab VLAN.
- **Observer station:** a separate VM running Wireshark and an IDS (Suricata or Zeek) on a SPAN port of the lab switch, so you can independently observe what Bjorn does.
- **A blank "production-style" subnet** that Bjorn is *not* allowed to touch; useful for verifying that your scope configuration works correctly.

### Exercise C1; Initial Discovery, Brute-Force Disabled

**Objective.** Run Bjorn against the lab subnet in discovery-only mode. Confirm it finds all hosts and identifies services accurately.

**Steps.**
1. In the web UI, set the target subnet to your lab CIDR.
2. Disable all brute-force and stealer modules.
3. Enable network scanning and vulnerability assessment.
4. Start the orchestrator.
5. Wait 10-20 minutes.

**Success criteria.**
- All lab VMs appear in netkb with correct IP and MAC.
- Open ports on each are correctly catalogued.
- Vulnerability findings from nmap NSE appear in `vulnerabilities/`.

**Debrief.** Compare Bjorn's output to a manual `nmap -sS -sV --script vuln <subnet>` run from a Kali VM. Are the findings consistent? Where do they differ?

### Exercise C2; SSH Brute-Force Against Metasploitable2

**Objective.** Watch Bjorn brute-force the known-weak SSH service on Metasploitable2 (`msfadmin:msfadmin`).

**Steps.**
1. With C1 completed, enable only the SSH brute-force connector.
2. Verify the credential dictionary contains `msfadmin` as both a username and password (it's in the default Bjorn dictionary).
3. Start the orchestrator.
4. Observe the e-Paper display and web UI.

**Success criteria.**
- Bjorn reports successful authentication on Metasploitable2's SSH service.
- The credential appears in `crackedpwd/`.
- On the observer station, Wireshark and the IDS capture the brute-force pattern (many failed authentications followed by success).

**Debrief.** How quickly did Bjorn converge on the correct credential? Now configure SSH on Metasploitable2 with `fail2ban` and a 5-failure lockout. Repeat. Document what changes.

### Exercise C3; File Exfiltration After Successful Authentication

**Objective.** Watch Bjorn enumerate and exfiltrate files from a compromised host.

**Steps.**
1. With C2 completed (Bjorn has Metasploitable2's SSH credentials), enable the SSH file stealer.
2. Pre-plant a deliberately interesting file at `/home/msfadmin/secrets.txt` on Metasploitable2 with known content.
3. Restart the orchestrator.

**Success criteria.**
- Bjorn re-authenticates and pulls files from `/home/msfadmin/`.
- Your planted file appears in `data_stolen/<metasploitable-ip>/`.
- The observer's IDS captures the SFTP/SCP transfer.

**Debrief.** What does this look like from the defender's perspective on the IDS? What detection rule would you write to catch this pattern?

### Exercise C4; SMB Exposure Against An Anonymous-Share Windows VM

**Objective.** Same as C3 but against SMB on a Windows VM with anonymous share enabled.

**Setup.** Configure a Windows 10 or Server VM with:
- An SMB share named "PublicShare" with Everyone read access
- A few innocuous files in the share

**Steps.**
1. Add the Windows VM to the lab subnet.
2. Re-run Bjorn's discovery.
3. Enable the SMB connector and stealer.
4. Observe.

**Success criteria.**
- Bjorn identifies the anonymous SMB share.
- Files from the share are pulled into `data_stolen/`.

**Debrief.** Anonymous SMB shares are still surprisingly common in production environments. What's the migration path? (Hint: SMB signing, share-level authentication, deprecation of guest access, network segmentation.)

### Exercise C5; Custom Attack Module

**Objective.** Write a new action module in Python and have Bjorn's orchestrator run it.

**Steps.**
1. Read `DEVELOPMENT.md` in the Bjorn repo for the action class interface.
2. Write a new module; for example, a VNC connector, or a service banner-grabber that catalogs HTTP server software versions for context.
3. Drop the module into `actions/` on the Pi.
4. Restart Bjorn.
5. Observe the orchestrator picking up your new action and running it.

**Success criteria.**
- Your module appears in the web UI's actions list.
- It runs without errors against discovered hosts.
- Output appears in an appropriate `data/output/` subdirectory.

**Debrief.** What did the extension experience teach you about Bjorn's internal architecture? Where could it be improved?

### Exercise C6; Blue Team Detection

**Objective.** From the defender's perspective, build a detection ruleset for Bjorn's activity.

**Setup.** With Bjorn running C2-C4 exercises, the observer station with Suricata or Zeek collecting traffic.

**Steps.**
1. Capture a full Bjorn session; discovery through brute-force through exfiltration.
2. Review the Suricata/Zeek logs. Identify:
   - The signature of the initial nmap scan (rate, port pattern, scan type)
   - The signature of the brute-force attempts (rate, failed authentication count)
   - The signature of the file exfiltration (SFTP volume, timing)
3. Write Suricata rules (or Zeek scripts) that would alert on this activity.

**Success criteria.**
- You have ruleset that would have detected Bjorn at scan, brute-force, and exfiltration stages.
- You have measured the false-positive rate of those rules against your normal lab traffic.

**Debrief.** This is the most valuable exercise in the chapter from a defensive perspective. Most environments have zero detection on credential brute-force at the network layer; they rely on host-side authentication logs. What does your ruleset add?

### Exercise C7; Lockout Cascade Analysis

**Objective.** Understand what Bjorn's brute-force phase does to account lockout policies.

**Setup.** Configure an Active Directory environment in the lab with:
- A domain controller
- Several domain user accounts with a 5-failed-attempts lockout policy and 30-minute lockout duration

**Steps.**
1. Enable Bjorn's SMB connector pointed at the AD environment.
2. Let it run for 30 minutes.
3. Examine the AD account lockout logs.

**Success criteria.**
- You can quantify how many accounts Bjorn locked.
- You can estimate the operational impact this would have in a production environment.

**Debrief.** Account lockouts can deny legitimate users access, but the timing and number of affected accounts depend on the connector, its rate limits, the target policy and the lab setup. Measure the result with synthetic accounts and report the observed lockouts and duration; do not extrapolate an unmeasured rate to production. A lockout is an operational impact, not by itself proof of a particular statutory offense. Discuss legal questions with qualified counsel.

<a id="service-layer-countermeasures-segmentation--wireshark-correlation"></a>
## 🛡️ Service-Layer Countermeasures, Segmentation & Wireshark Correlation

Bjorn runs on a Raspberry Pi but exercises **IP network services**. Do not mistake it for a Wi-Fi frame sniffer or assume its cartoon display can identify it from network traffic. Its meaningful signals are flows and logs. A device connected through Ethernet or a normal Wi-Fi association may be invisible to an RF-only WIDS.

| Threat Pattern | Defensive Evidence | Mitigation |
|---|---|---|
| Unauthorized service inventory | Zeek `conn.log`, firewall logs, bounded Wireshark TCP SYN patterns | Default-deny inter-zone ACLs, restrict management interfaces |
| Repeated authentication failures | SSH/SMB/IdP logs, source address and timing | MFA, lockout/rate policies and EDR |
| File share discovery | SMB access logs, share audit, unusual access breadth | Restrict shares to identities/services required |
| Unusual data transfer | Host audit, flow/bytes, approved destination list | Least privilege, egress rules, DLP as appropriate |
| Persistent embedded access | Switch MAC/LLDP, DHCP, NAC and port inventory | Disable spare ports, 802.1X, quarantine VLAN |

**Wireshark display filters:** `tcp.flags.syn == 1 && tcp.flags.ack == 0` is a **normal TCP handshake selector**, not proof of a scan. `smb2`, `tcp.port == 22`, and `dns` select evidence relevant to SSH/SMB/DNS, not automatic attack verdicts. Capture from a correctly configured [TAP/SPAN](./network-taps-and-packet-visibility.md); a sensor behind an unmanaged switch generally cannot see arbitrary other unicast traffic.

For practical zoning, follow [VLAN/ACL/DMZ Design](./network-segmentation-dmz-acl-vlan.md), [MITM Detection](./mitm-detection-prevention.md), [Wireshark Master Filters](./wireshark-master-filters.md) and [Counter-Surveillance](./counter-surveillance-wireless-threats.md). Use an **isolated synthetic lab** to tune rules, not an unattended real network.

<a id="9-blue-team-defenses-against-bjorn"></a>
## 👥 9. Blue Team; Defenses Against Bjorn

| Attack stage | Detection | Prevention |
|---|---|---|
| Network discovery (ARP/ICMP/TCP scan) | NIDS (Suricata, Zeek) signatures on rapid scan patterns; ARP-flood detection on managed switches | Network segmentation; ARP inspection on switches; honeypot hosts that alert on first contact |
| Vulnerability scanning (nmap NSE) | NIDS signatures on NSE script-specific traffic patterns; SIEM correlation of port-scan-followed-by-known-CVE-probe | Disable services that aren't needed; patch the ones you do need; service banners that obscure version |
| SSH brute-force | OS-level authentication logs (auth.log, journalctl); fail2ban; SSH-specific IDS rules | **Key-only authentication** (disable password auth entirely); MFA for privileged accounts; fail2ban with aggressive thresholds |
| SMB brute-force | Windows event log (4625 failed logon, 4740 account locked); SMB-specific IDS rules | Disable SMBv1 entirely; SMB signing required; account-lockout policy (5/30 is sufficient, with caveats); MFA for privileged accounts |
| FTP/Telnet brute-force | Service authentication logs; IDS rules | **Do not run FTP or Telnet in production.** If you must, restrict to specific source IPs and use FTPS/SFTP-only |
| RDP brute-force | Event 4625 with logon type 3 when NLA is enforced (the default) or type 10 without NLA; correlate with RDP/TerminalServices operational logs and source IP | NLA enforced; account lockout; Remote Desktop Gateway with MFA; restrict RDP source IPs |
| SQL brute-force | Database authentication logs; database-specific IDS rules (some IDS have MySQL probes) | Strong DB passwords; restrict DB access to application servers only via firewall; service accounts with minimal grants |
| File exfiltration (SSH/SMB/FTP) | Volume-based anomaly detection in the IDS; egress monitoring for unusual outbound transfers (Bjorn is on the LAN, so this is intra-LAN traffic; east-west monitoring needed) | Data-loss-prevention (DLP) on file servers; access logging and review; principle-of-least-privilege on file shares |
| SQL data dump | Database query logging and review; DAM (Database Activity Monitoring) tools | Limit database service-account scope; row-level access controls; database firewalls |
| Persistent compromised-host cataloging | Behavioral baselining on authentication patterns (the same source-IP authenticating to many hosts is anomalous) | Network access control (802.1X) so unknown devices can't get on the LAN; jump hosts and bastion architectures |

The headline mitigations, in priority order, are:

1. **SSH key-only auth everywhere.** Disabling password auth on SSH defeats Bjorn's most reliable attack vector entirely.
2. **Network segmentation.** Bjorn relies on being on the same LAN as its targets. Microsegmentation in modern environments (VLANs, zero-trust networking, SD-WAN policy) limits the lateral movement that makes Bjorn dangerous.
3. **802.1X port authentication.** An unauthenticated Pi plugged into a switch port should never get an IP or any L3 connectivity.
4. **Anomalous-authentication detection.** A single source generating failed authentications across multiple hosts is the canonical Bjorn signature. SIEMs can catch this; most don't, by default.
5. **DLP on file shares.** Most file shares have no monitoring of *what* leaves them. Bjorn pulls a lot, fast.

<a id="10-troubleshooting"></a>
## 🩹 10. Troubleshooting

**Pi boots but e-Paper HAT shows nothing.** SPI not enabled. Run `sudo raspi-config`, navigate to Interface Options, enable SPI, reboot. Then check `/boot/firmware/config.txt` (Raspberry Pi OS Bookworm and later; `/boot/config.txt` on Bullseye and earlier) for `dtparam=spi=on`.

**E-Paper shows garbled output or wrong refresh.** HAT version mismatch. The Bjorn installer defaults to v2; if you have a v4, edit `display.py` to load the v4 driver. The `TROUBLESHOOTING.md` in the repo has current guidance.

**Installer fails on Python dependencies.** Usually a stale package index. `sudo apt update && sudo apt upgrade -y`, reboot, re-run installer.

**Web UI not reachable on port 8000.** Either Bjorn isn't running (`sudo systemctl status bjorn`) or the firewall is blocking. The Pi's default firewall is open, but if you've enabled ufw, allow 8000.

**Bjorn finds no hosts.** Subnet configuration mismatch. The default scan range may not match your lab subnet; check the web UI's configuration panel.

**Brute-force never succeeds.** Dictionary doesn't contain the credential. Add to `data/input/dictionary/` and restart.

**Pi reboots randomly during operation.** Power supply undersized. Pi Zero W needs at least 1.2 A, Pi Zero 2 W at least 2.5 A. The official Raspberry Pi USB power supply is rated for the Pi alone; adding a HAT and running heavy network activity may push past the supply's headroom. Use a quality 3A supply.

**Pi-detector can't find the Pi.** Either the Pi isn't on the same broadcast domain as your workstation, or DHCP hasn't issued an IP yet. Wait 2-3 minutes after first boot and retry.

**Account lockouts ruining the lab.** Configure local user account lockout policies *on the target VMs* before you run Bjorn; this is the point of the exercise, but you may want to start with longer thresholds (e.g., 50 failures) to allow Bjorn to converge.

<a id="11-appendix-a-bjorn-vs-bruce-vs-evil-m5-when-to-use-which"></a>
## 🔀 11. Appendix A; Bjorn vs Bruce vs Evil-M5: When To Use Which

| Need | Best tool |
|---|---|
| Wi-Fi captive portal phishing | Evil-M5 |
| Wi-Fi deauth + KARMA | Evil-M5 |
| Wi-Fi handshake capture + crack | Evil-M5 |
| Multi-radio handheld (sub-GHz, NFC, IR, FM) | Bruce |
| NFC/RFID badge clone | Bruce |
| Sub-GHz remote replay | Bruce |
| BLE HID injection / BLE Spam | Bruce |
| Scripted attack chains (JS) | Bruce |
| Persistent on-site implant for remote access | Bruce (WireGuard) or Bjorn (Pi-side OpenVPN/Tailscale) |
| Autonomous network-service attack on a Pi | **Bjorn** |
| Network discovery + nmap-style vuln scanning, autonomous | **Bjorn** |
| SSH/SMB/FTP/RDP/SQL brute-force, autonomous | **Bjorn** |
| File/data exfiltration from compromised services | **Bjorn** |
| "Drop and leave" engagement device | **Bjorn** |
| Lab tool for teaching account-policy weaknesses | **Bjorn** |

The three tools are complementary, not competitive. A well-equipped lab has all three: Cardputer with Evil-M5 for Wi-Fi work, Cardputer with Bruce (or Lilygo T-Embed CC1101) for multi-radio work, Pi Zero 2 W with Bjorn for network-service work.

<a id="appendix-b-bill-of-materials-bjorn-build"></a>
## 🛠️ Appendix B; Bill Of Materials (Bjorn Build)

For a complete portable Bjorn deployment:

| Item | Source | Approximate cost |
|---|---|---|
| Raspberry Pi Zero 2 W | Adafruit, CanaKit, Pi-Shop | $15-20 |
| Waveshare 2.13" e-Paper HAT (v2 or v4) | Waveshare direct, Adafruit | $20-25 |
| microSD card, 16-32 GB Class 10 (High Endurance) | Sandisk, Samsung | $10-15 |
| micro-USB power supply (3A) or PiSugar HAT | Various | $10 (supply) or $35-50 (PiSugar) |
| 3D-printed enclosure | Printable in PETG/PLA on your Bambu X1C | $1-2 in filament |
| Optional: USB Wi-Fi adapter for monitor mode (RTL8812AU or AR9271) | Alfa, TP-Link | $25-40 |

**Total for the basic build:** ~$50-65.
**Total with PiSugar for true portability:** ~$85-100.
**Total with optional monitor-mode USB adapter:** ~$110-140.

<a id="appendix-c-pre-flight-compliance-checklist-bjorn-specific"></a>
## ⚖️ Appendix C; Pre-Flight Compliance Checklist (Bjorn-Specific)

This is the guide's conservative operational run standard, not a statement that each item is required by law or that checking every item guarantees legal compliance:

- [ ] Lab subnet is **fully isolated**; VLAN with no L3 route to any production network. Verified by attempting to ping a known production host from the lab VLAN (should fail).
- [ ] No third-party devices accessible from the lab subnet. Verified by enumerating all hosts on the subnet and confirming each is a known lab VM.
- [ ] If running on a "home network" segment, written affirmation that **every device on that segment** is owned by the operator and may be subjected to Bjorn's full attack chain. (This is a high bar; modern home networks include guest devices, IoT devices, neighbors' Wi-Fi-bridged devices, and many other items not actually "owned by the operator.")
- [ ] If running under a client ROE: the ROE explicitly authorizes:
  - Network scanning and port enumeration on the specified subnets
  - Vulnerability scanning (nmap NSE)
  - **Brute-force authentication attempts** on specified services
  - **Data exfiltration** from successfully-authenticated services
  - The specific time window during which Bjorn may run
  - The cleanup obligation (Bjorn-deployed device must be retrieved and its data destroyed per ROE timeline)
- [ ] No ROE? Bjorn does not run.
- [ ] Account lockout impact has been explicitly authorized. The client knows Bjorn may lock every account in a target domain, and they have accepted that risk in writing.
- [ ] Web UI port 8000 is firewalled or password-protected. (The web UI exposes recovered credentials; an unauthenticated UI on a target LAN is itself a data-exposure incident.)
- [ ] Bjorn's `data/output/` is encrypted at rest. (The Pi is a portable device with a SD card; if it's lost or stolen, recovered credentials should not be plaintext-readable.)
- [ ] A deployment inventory exists: which Pi, what serial, what physical location, when deployed, when scheduled for retrieval, who is responsible.
- [ ] E&O / professional liability insurance specifically covers offensive testing.
- [ ] The operator has read 18 USC § 1030, 18 USC § 2701, and 18 USC § 2511 in the past year and understands what they say. (This is not a joke; read the statutes.)

If any line is unchecked, Bjorn does not run.

<a id="appendix-d-adjacent-tools-and-forks"></a>
## 🛠️ Appendix D; Adjacent Tools & Forks

**Ragnar (PierreGode/Ragnar).** A community fork of Bjorn that adds hardware targets beyond the Pi + e-Paper HAT combo:

- **Headless server deployment** on Debian-based AMD64, ARM64, or ARMv7 systems (no display needed)
- **WiFi Pineapple Pager port** with full-color LCD (based on prior work by brAinphreAk's PagerBjorn/Loki project)
- Advanced features on 8GB+ RAM systems: real-time traffic analysis, enhanced vulnerability scanning
- Same MIT license, same core attack pipeline

Ragnar is worth knowing about because:
1. If you want Bjorn-style attacks on a beefier platform (a Pi 4 with 8GB, a small mini-PC, or a WiFi Pineapple Pager), Ragnar is the path.
2. The headless server build is convenient for lab environments where you don't need the Pi form factor.
3. The Pineapple Pager port is novel; combines Bjorn-style network attacks with the Pineapple's purpose-built RF hardware.

**Pwnagotchi.** Different tool, similar autonomous-on-Pi concept. Pwnagotchi targets Wi-Fi (WPA handshake capture and offline crack) using an AI-themed autonomous loop. Where Bjorn is a network-service attacker that runs on a Pi, Pwnagotchi is a Wi-Fi attacker that runs on a Pi. They are complementary; some operators run both on different devices in the same kit.

**RaspyJack.** [RaspyJack](https://github.com/dagnazty/Raspyjack) is a separate portable Raspberry Pi security-testing toolkit with a small display, web UI and optional assessment modules. It is **not a Bjorn firmware build or compatible drop-in module**. Because its upstream release includes active network tests and payload functions, use it only in a deliberately isolated environment and never enable intrusive features during inventory-only work.

**bjorn-detector.** The official companion utility from infinition for finding Bjorn devices on a local network. Useful during initial setup; available at `github.com/infinition/bjorn-detector`.

**Custom action modules.** The `r/Bjorn_CyberViking` subreddit and the Discord regularly publish new Python modules. As of late 2025, community-maintained modules include: VNC connectors, additional dictionary sources, HTTP service fingerprinting, basic web-app credential-stuffing connectors, and various exfiltration enhancements.

<a id="appendix-e-further-reading-and-resources"></a>
## 📚 Appendix E; Further Reading & Resources

- **Bjorn GitHub repository:** `https://github.com/infinition/Bjorn`
- **INSTALL.md:** `https://github.com/infinition/Bjorn/blob/main/INSTALL.md`; authoritative install steps
- **DEVELOPMENT.md:** `https://github.com/infinition/Bjorn/blob/main/DEVELOPMENT.md`; architecture and extension guide
- **TROUBLESHOOTING.md:** `https://github.com/infinition/Bjorn/blob/main/TROUBLESHOOTING.md`; current known issues
- **SECURITY.md:** `https://github.com/infinition/Bjorn/blob/main/SECURITY.md`; responsible-disclosure for issues in Bjorn itself
- **Discord:** `https://discord.com/invite/B3ZH9taVfT`
- **Reddit:** `r/Bjorn_CyberViking`
- **bjorn-detector:** `https://github.com/infinition/bjorn-detector`
- **Ragnar fork:** `https://github.com/PierreGode/Ragnar`
- **Pwnagotchi (adjacent):** `https://pwnagotchi.ai/`
- **Vulnerable target VMs for lab use:**
  - Metasploitable2: `https://docs.rapid7.com/metasploit/metasploitable-2`
  - Metasploitable3: `https://github.com/rapid7/metasploitable3`
  - DVWA: `https://github.com/digininja/DVWA`
  - OWASP WebGoat (replaced OWASP BWA): `https://owasp.org/www-project-webgoat/`
  - OWASP Juice Shop: `https://owasp.org/www-project-juice-shop/`
- **CFAA full text:** `https://www.law.cornell.edu/uscode/text/18/1030`
- **Stored Communications Act:** `https://www.law.cornell.edu/uscode/text/18/2701`
- **Wiretap Act:** `https://www.law.cornell.edu/uscode/text/18/2511`
- **Washington Cybercrime Act (RCW 9A.90):** `https://app.leg.wa.gov/RCW/default.aspx?cite=9A.90`

<a id="related-files"></a>
## 📎 See Also

- [evil_m5.md](evil_m5.md) - M5Cardputer Evil-M5Project: RF/WiFi layer attacks that complement Bjorn's network-service layer
- [flipper_zero_guide.md](flipper_zero_guide.md) - Flipper Zero: Sub-GHz, NFC, RFID physical layer tool; used alongside Bjorn in a complete engagement kit
- [bruce_firmware.md](bruce_firmware.md) - Bruce firmware on Cardputer: multi-radio tool referenced in Bjorn's tool-comparison appendix
- [wireshark.md](wireshark.md) - Wireshark: analyzing the brute-force and exfiltration traffic Bjorn generates (blue-team detection exercises)
- [pwnagotchi_cheatsheet.md](pwnagotchi_cheatsheet.md) - Pwnagotchi: autonomous Pi-based WiFi handshake capture (same Pi hardware, wireless layer)
- [../Homelab/](../Homelab/) - Proxmox/TrueNAS homelab guides for building the isolated VLAN lab Bjorn requires

---

*This chapter is for educational, authorized lab work. Unauthorized access, interception, credential use, file retrieval or service disruption may have legal or contractual consequences depending on the conduct, authorization, jurisdiction and applicable legal elements. This guide does not determine whether a particular action is lawful or state a penalty; consult qualified counsel for engagement-specific advice. Keep tests inside the defined lab or written scope and protect any data produced.*

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
