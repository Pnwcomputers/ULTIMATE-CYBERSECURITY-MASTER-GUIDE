# 📡 Wireless & Network Security Audit Playbook

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Professional Penetration Testing Procedures](#-professional-penetration-testing-procedures) · [Section 1: Pre-Engagement Checklist](#️-section-1-pre-engagement-checklist) · [Section 2: Wireless-Specific Testing Procedures](#-section-2-wireless-specific-testing-procedures) · [Section 3: Internal Network Testing Procedures](#-section-3-internal-network-testing-procedures) · [Section 4: External Perimeter Testing Procedures](#-section-4-external-perimeter-testing-procedures) · [Emergency Procedures](#-emergency-procedures)

## 🎯 Purpose

Provide a complete, engagement-ready procedure for auditing an organization's wireless and network security posture - from pre-engagement paperwork through evidence collection to final reporting - so that nothing gets skipped under time pressure and every finding is defensible.

## ⚙️ Function

Structured as eight sequential sections covering pre-engagement authorization, wireless-specific testing, internal network testing, external perimeter testing, documentation standards, evidence/screenshot requirements, post-testing analysis, and a tool reference guide. Each section is a checklist-style procedure meant to be followed in order during a live engagement, not just read once.

## 🏆 Goal

Ensure every network/wireless penetration test produces (1) legally defensible evidence, obtained under signed authorization, (2) consistent, comparable results across engagements and testers, and (3) a report that a client can act on.

## 📋 When To Use

- Running an internal network penetration test
- Conducting a wireless security assessment (WPA2/WPA3, rogue AP detection, deauth testing)
- Performing external perimeter testing
- Onboarding a new tester who needs a standardized procedure to follow
- Preparing engagement documentation and reports for a client

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [Professional Penetration Testing Procedures](#-professional-penetration-testing-procedures)
- [Section 1: Pre-Engagement Checklist](#️-section-1-pre-engagement-checklist)
- [Section 2: Wireless-Specific Testing Procedures](#-section-2-wireless-specific-testing-procedures)
- [Section 3: Internal Network Testing Procedures](#-section-3-internal-network-testing-procedures)
- [Section 4: External Perimeter Testing Procedures](#-section-4-external-perimeter-testing-procedures)
- [Section 5: Documentation Standards During Testing](#-section-5-documentation-standards-during-testing)
- [Section 6: Evidence Collection & Screenshot Requirements](#-section-6-evidence-collection--screenshot-requirements)
- [Section 7: Post-Testing Analysis & Reporting](#-section-7-post-testing-analysis--reporting)
- [Section 8: Tool Reference Guide](#️-section-8-tool-reference-guide)
- [Professional Standards & Ethics](#️-professional-standards--ethics)
- [Emergency Procedures](#-emergency-procedures)
- [End Of Playbook](#-end-of-playbook)
- [See Also](#-see-also)

<a id="professional-penetration-testing-procedures"></a>
## 🧪 Professional Penetration Testing Procedures

**Version 1.1**  
**Last Reviewed: November 2026**

---

**Broader assessment workflow:** [Staged client audit blueprint](assessment-service-integration-map.md) connects the scope and evidence rules below to [OWASP web/API checks](../WebAppSecurity/owasp-assessment-and-nuclei.md), [M365 SCuBA](../Cloud/m365-scuba-assessment.md), [SBOM checks](../ContainerSecurity/software-supply-chain-assessment.md) and [findings/retesting](assessment-findings-lifecycle.md) where explicitly included in customer authorization.

**Device inventory and read-only configuration checks:** [Network Device CLI Reference & Cheat Sheets](../Documentation/Network-CLI/README.md).

<a id="section-1-pre-engagement-checklist"></a>
## ☑️ Section 1: Pre-Engagement Checklist

### Before Beginning Any Assessment:

For every active technique, confirm the exact assets, allowed methods, time window, rate or attempt limits, impact tolerance, emergency contact, and stop condition in the signed scope. A general authorization to assess the network does not automatically authorize credential collection, service disruption, persistence, or testing third-party systems. Use dedicated test accounts and synthetic data; stop if activity affects an out-of-scope user or service.

- [ ] Define and record the engagement objectives (what is being tested, and what question the client needs answered)
- [ ] Obtain signed authorization letter with specific scope (IP ranges, domains, and systems explicitly in and out of scope)
- [ ] Verify emergency contact information (client POC, technical lead)
- [ ] Confirm testing windows and blackout periods
- [ ] Document all MAC addresses and serial numbers of testing devices
- [ ] Ensure all tools are updated and functioning
- [ ] Verify the approved encrypted channel for evidence transfer and the client's data-handling rules
- [ ] Brief team on rules of engagement and legal boundaries
- [ ] Establish secure storage for collected evidence
- [ ] Configure timestamping on all devices
- [ ] Backup all tool configurations

### Critical Legal Documentation Required:

- Signed Statement of Work (SOW)
- Rules of Engagement (ROE) document
- Authorization to Test letter on company letterhead
- NDA and liability waiver
- Emergency stop procedures documented

The ROE should state at least the testing windows, client contacts, permitted methods and constraints, and stop conditions. A prior approval does not automatically authorize new targets, new methods, or retesting; obtain renewed written approval for each.

### Threat Modeling Before Active Testing:

Before any active technique, build a short threat model from the scope and reconnaissance results so testing effort follows business risk rather than tool output:

- **Identify assets:** systems, data, and services the client most needs to protect
- **Determine threats:** realistic threat actors and their likely objectives against those assets
- **Assess vulnerabilities:** known or suspected weaknesses that could expose those assets
- **Prioritize risks:** rank combinations by likely impact and plausibility, and plan test order and depth accordingly

### Engagement Phases At A Glance:

| Phase | Key activities | Where it is covered in this playbook |
|---|---|---|
| Planning & scoping | Objectives, scope, ROE, legal documents | Section 1 |
| Information gathering | Passive reconnaissance first, then approved active reconnaissance; OSINT, DNS enumeration, subdomain discovery; social media profiling only when explicitly in scope | Sections 2.1, 3.1, 4.1 |
| Threat modeling | Assets, threats, vulnerabilities, risk priority | Section 1 (above) |
| Vulnerability analysis | Automated scanning plus manual checks and configuration review | Sections 3.2, 4.2 |
| Exploitation | Verify vulnerabilities, gain approved initial access, avoid damage, document every attempt | Section 3.3 |
| Post-exploitation | Privilege escalation, lateral movement, simulated (never real) data exfiltration, persistence only if explicitly authorized | Section 3.3 |
| Reporting & retest | Severity, findings, report, remediation, approved retest and closure | Section 7 and [findings lifecycle](assessment-findings-lifecycle.md) |

The planning-to-reporting structure follows [NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*](https://csrc.nist.gov/pubs/sp/800/115/final), which covers planning and conducting technical tests, analyzing findings, and developing mitigation strategies. Tool output is evidence to validate, not a verdict by itself.

<a id="section-2-wireless-specific-testing-procedures"></a>
## 🧪 Section 2: Wireless-Specific Testing Procedures

![Wireless security audit workflow](../assets/wireless_auditing.png)

*Illustrative wireless assessment workflow; execute only phases explicitly authorized in the engagement. Passive observation and active tests have different authorization and evidence-handling requirements.*

For a focused GPS-tagged **AP inventory** before any separately authorized active testing, follow the [Wardriving Field Workflow](../Wardriving/field-workflow.md) and select a tool in the [Wardriving Index](../Wardriving/README.md). The [Kismet guide](../Wardriving/kismet.md) documents its lightweight wardrive overlay; [Data Handling](../Wardriving/data-handling.md) distinguishes private records from public WiGLE uploads.

![Wireless assessment split between receive-only observation and separately authorized active testing](../assets/diagrams/wireless-passive-active-boundary.svg)

*Pwnagotchi AUTO mode and deauthentication can transmit frames. Keep them outside receive-only observation; authorize active tests separately and isolate the test AP and client.*

### 2.1 Passive Reconnaissance Phase

**Objective:** Identify wireless networks, access points, clients, and security configurations without actively engaging targets.

**Receive-only tools:** Kismet, Wireshark, or a monitor-mode capture tool configured without frame injection. Pwnagotchi AUTO mode is excluded from this passive phase; its behavior can include deauthentication when enabled (which upstream defaults enable), so treat it as active testing.

#### Procedure:

**STEP 1: Environmental Survey**

- Use Kismet or a monitor-mode capture configured for receive-only observation; verify that the adapter/tool is not transmitting test frames
- Position device in multiple physical locations throughout facility
- Duration: Minimum 2-4 hours per location
- Document:
  - All SSIDs discovered (hidden and broadcast)
  - BSSID (MAC addresses) of access points
  - Channel utilization
  - Signal strength measurements (RSSI)
  - Encryption types (Open, WEP, WPA, WPA2, WPA3)
  - Client devices and their associations

**STEP 2: Passive Packet Capture**

- Enable monitor mode on wireless interface:
  ```bash
  sudo airmon-ng start wlan0
  ```
- Begin packet capture on all channels. Without `--band`, `airodump-ng` hops 2.4 GHz only; without `-w`, it saves nothing:
  ```bash
  sudo airodump-ng --band abg -w site_scan_001 wlan0mon
  ```
- Alternate tool: Launch Kismet for comprehensive logging
- Capture duration: Minimum 4 hours for thorough analysis
- Save all .cap files with timestamps
- When finished, return the adapter to normal use:
  ```bash
  sudo airmon-ng stop wlan0mon
  ```

**STEP 3: Client Device Enumeration**

- Identify all client devices connected to target networks
- Document MAC addresses and manufacturers
- Note client roaming behavior and preferred networks
- Capture probe requests to identify previously connected networks

#### Documentation Requirements:

- CSV export of all discovered networks
- Signal strength heatmap (if using multiple collection points)
- Timestamp logs of all activities
- Photographs of physical locations where testing occurred

### 2.2 Active Wireless Testing Phase

**Objective:** Actively test wireless security controls, authentication mechanisms, and network access.

**Tools:** WiFi Pineapple, ESP32 Marauder, Kali Linux, Wireshark, or Pwnagotchi only when active behavior is explicitly approved

#### Procedure:

**STEP 1: Rogue Access Point Testing (Evil Twin)**

Using WiFi Pineapple:
- Use only a dedicated test AP and test client in an isolated environment; do not imitate a production SSID where real clients could connect.
- Do not harvest credentials. If portal behavior is in scope, use a clearly designated test portal and synthetic test account, and verify only whether the expected control blocks or permits that synthetic flow.
- Test client auto-association only with a dedicated test device and test SSID; do not enable karma against nearby or production clients.
- Document only the test-client outcome, time to connection, and control response. Do not collect or retain real credentials, session tokens, or unrelated device identifiers.

**STEP 2: Deauthentication Testing**

Using ESP32 Marauder or Kali:
- Purpose: In an isolated test, assess resilience or capture a test handshake. Deauthentication interrupts a client connection.
- Preconditions: Use an AP and client dedicated to the test, an explicitly approved time window, a named stop condition, and a rollback/communications plan. Do not target production clients unless the owner has approved the service impact.
- Select the test AP and one associated test client. The `-c` option is essential: without it, aireplay-ng targets all clients on that AP.
- Send the smallest approved test count (one in this example), then stop and verify the client reconnects:
  ```bash
  # Replace placeholders with the isolated test AP/client and monitor interface.
  aireplay-ng --deauth 1 -a [AP_MAC] -c [TEST_CLIENT_MAC] wlan0mon
  ```
- Capture only the test client's reconnection handshake.
- Document:
  - Time to client reconnection
  - Whether IDS/IPS detected the attack
  - Success rate of handshake capture
  - Any alerts generated

**STEP 3: WPS Vulnerability Testing**

Using Reaver/Bully on Kali:
- Scan for WPS-enabled access points:
  ```bash
  sudo wash -i wlan0mon
  ```
- Assess WPS only on an isolated access point that the engagement owner
  explicitly designated for this test. Do not use this workflow against production
  access points or clients.
- Before any active attempt, record the approved channel, maximum attempt count,
  maximum test duration, lockout/impact monitoring, emergency contact, and stop
  condition. Configure the selected tool to enforce those limits; stop immediately
  if the AP or a client behaves unexpectedly.
- Document whether WPS is enabled, the observed lockout behavior, the tool/version,
  approved limits, and the result. Test Pixie Dust only in the same isolated scope.

**STEP 4: Captive Portal Bypass Testing**

- Test DNS policy only with a controlled, non-sensitive marker and an approved destination.
- Test MAC filtering or VLAN isolation only on dedicated test equipment and ports; do not spoof production clients.
- Document the control result and approved test parameters. Avoid bypassing captive portals to access third-party or production services.

**STEP 5: Wireless IDS/IPS Testing**

- Generate various attack signatures
- Verify detection and response
- Test alert thresholds and tuning
- Document detection rates

### 2.3 Post-Capture Analysis

**Objective:** Analyze captured data for security weaknesses.

**Tools:** Wireshark, Hashcat, Aircrack-ng

#### Procedure:

**STEP 1: WPA/WPA2-PSK Handshake Analysis (Authorized Lab Captures Only)**

This Aircrack-ng dictionary workflow applies to captured WPA/WPA2-PSK four-way
handshakes. It is not a generic offline dictionary attack for WPA3-SAE. Assess
WPA3-SAE using an authorized, controlled configuration review or test plan designed
for that protocol; do not infer WPA3 password recoverability from a WPA2 capture.

- Verify handshake validity:
  ```bash
  aircrack-ng captured.cap   # lists each BSSID with its captured handshake count
  # (-J/-j only export legacy HCCAP/HCCAPX files; current hashcat uses hcxpcapngtool -> mode 22000)
  ```
- Attempt dictionary attack (with pre-approved wordlist):
  ```bash
  aircrack-ng -w wordlist.txt captured.cap
  ```
- For reporting: Document time to crack (if successful)
- Note: Never include actual passwords in reports

**STEP 2: Traffic Analysis**

- Open .cap files in Wireshark
- Filter for unencrypted traffic:
  - HTTP credentials
  - Clear-text protocols (FTP, Telnet)
  - Sensitive data leakage
- Identify misconfigured devices
- Check for vendor default configurations

**STEP 3: Client Security Analysis**

- Analyze probe requests for security risks
- Identify devices using weak security protocols
- Document devices attempting to connect to suspicious SSIDs

<a id="section-3-internal-network-testing-procedures"></a>
## 🧪 Section 3: Internal Network Testing Procedures

### 3.1 Network Discovery & Enumeration

**Objective:** Map internal network topology and identify active hosts.

**Tools:** Nmap, Netdiscover, Responder, Kali Linux tools

#### Procedure:

**STEP 1: Host Discovery**

- Perform network sweep:
  ```bash
  nmap -sn 192.168.1.0/24
  sudo netdiscover -r 192.168.1.0/24
  ```
- Document all active hosts with IP and MAC addresses
- Identify network segmentation
- Create network diagram

**STEP 2: Port Scanning**

- Comprehensive port scan of discovered hosts:
  ```bash
  sudo nmap -sS -sV -O -p- --script=default [target]
  ```
- Quick scan for common ports:
  ```bash
  nmap -T4 -F [target]
  ```
- Identify:
  - Operating systems
  - Running services and versions
  - Open ports and their purposes
  - Potential vulnerabilities

**STEP 3: Service Enumeration**

- SMB enumeration:
  ```bash
  enum4linux -a [target]
  smbclient -L //[target]
  ```
- SNMP enumeration:
  ```bash
  snmp-check [target]
  ```
- DNS enumeration:
  ```bash
  dnsenum [domain]
  fierce --domain [domain]
  ```

**STEP 4: Network Protocol Analysis**

Using Wireshark:
- Capture internal network traffic
- Identify:
  - Broadcast/multicast traffic
  - LLMNR/NBT-NS poisoning opportunities
  - Clear-text credentials
  - Misconfigured VLANs
  - Spanning tree topology
  - Internal routing protocols

### 3.2 Vulnerability Assessment

NSE vulnerability checks can probe services and may create load or trigger fragile behavior. Select targets and scripts individually from the written scope, agree on rate and timing limits, and prefer non-invasive checks first. Do not run broad script categories against production assets without explicit approval and a stop plan.

**Objective:** Identify security weaknesses in internal systems.

**Tools:** Nmap NSE scripts, Metasploit, OpenVAS (optional)

#### Procedure:

**STEP 1: Automated Vulnerability Scanning**

- Run Nmap vulnerability scripts:
  ```bash
  nmap --script vuln [target]
  ```
- Check for common vulnerabilities:
  - MS17-010 (EternalBlue)
  - SMBv1 enabled
  - Weak SSL/TLS configurations
  - Default credentials
  - Unpatched services
- Where a full vulnerability scanner is in scope, typical choices are OpenVAS, now part of Greenbone Community Edition (Kali package `gvm`: run `gvm-setup` once, verify with `gvm-check-setup`, then `gvm-start`), or commercial scanners such as Tenable Nessus or Rapid7 Nexpose. Apply the same target, rate and timing limits as for NSE scripts.
- Follow automated results with manual testing: targeted checks for specific findings and a configuration review of in-scope systems.

**STEP 2: Web Application Identification**

- Identify internal web applications
- Check for:
  - Default admin panels
  - Directory listings
  - Version disclosure
  - Common web vulnerabilities

**STEP 3: Credential Exposure Testing**

Using Responder only on an isolated, explicitly approved test segment:
- Responder can answer/poison name-resolution requests and capture challenge-response material; it is not a passive listener. Confirm the interface and VLAN are the dedicated test environment before starting it. Use a passive capture for observation-only work.
  ```bash
  sudo responder -I eth0 -v
  # Responder 3.2.x has no -r option and -d now enables DHCP poisoning; add -w only if rogue WPAD is in scope
  ```
- Use dedicated test accounts and synthetic credentials only; do not capture or crack employee credentials.
- Validate the relevant name-resolution protections and alerting using the approved test scenario.
- Document the control result without including challenge-response material or secrets.

### 3.3 Privilege Escalation & Lateral Movement

**Objective:** Test ability to escalate privileges and move laterally.

**Tools:** Metasploit (see the [Metasploit Framework guide](../Tradecraft/metasploit-framework-guide.md)), P4wnP1, various post-exploitation tools

**Exploitation and post-exploitation rules:**

- Verify each vulnerability (version, configuration, prerequisites) before attempting exploitation.
- Exploit carefully: choose the least disruptive approved method and stop if availability is affected.
- Document every exploit or module attempt, including failures, with time, source, target and result.
- Simulate data exfiltration with synthetic marker data only; never remove real client data.
- Establish persistence only when explicitly authorized, and remove it and verify cleanup before close.
- Never cover tracks. Record what an attacker could clear or alter, and leave all logs intact.

#### Procedure:

**STEP 1: Initial Access Testing**

Using P4wnP1 only when physical testing is explicitly in scope:
- Use a dedicated test workstation and a benign, reversible marker payload that makes no network connections and changes no security settings.
- Do not harvest credentials, install persistence/backdoors, or interact with employee accounts or data.
- Document marker execution and defensive detection outcomes; coordinate with the client before testing user awareness.

**STEP 2: Post-Exploitation Enumeration**

After gaining initial access (authorized):
- Enumerate user privileges
- Check for unpatched software
- Identify sensitive data stores
- Map network shares and permissions
- Document findings

**STEP 3: Lateral Movement Testing**

- Test SMB relay attacks (if authorized)
- Attempt pass-the-hash attacks
- Test for Kerberoasting opportunities
- Verify network segmentation effectiveness

<a id="section-4-external-perimeter-testing-procedures"></a>
## 🧪 Section 4: External Perimeter Testing Procedures

### 4.1 Reconnaissance

**Objective:** Gather information about external attack surface.

**Tools:** Nmap, Shodan, theHarvester, DNSrecon, Kali Linux

#### Procedure:

**STEP 1: OSINT Gathering**

- DNS enumeration:
  ```bash
  dnsenum [domain]
  dnsrecon -d [domain]
  ```
- Subdomain discovery:
  ```bash
  sublist3r -d [domain]
  amass enum -d [domain]
  ```
- Email harvesting:
  ```bash
  theHarvester -d [domain] -b all
  ```
- Shodan/Censys queries for exposed services

**STEP 2: External Network Mapping**

- Identify public IP ranges
- Perform port scanning on external IPs:
  ```bash
  sudo nmap -sS -sV -Pn -p- [external_IP]
  ```
- Document:
  - Exposed services
  - SSL/TLS configurations
  - Service banners and versions
  - Potential entry points

### 4.2 External Vulnerability Assessment

**Objective:** Identify vulnerabilities in external-facing systems.

**Tools:** Nmap, SSLScan, Nikto, various web testing tools

#### Procedure:

**STEP 1: Web Application Testing**

- Directory/file brute forcing
- SSL/TLS configuration testing:
  ```bash
  sslscan [target]
  testssl.sh [target]
  ```
- Check for:
  - Outdated software versions
  - Known CVEs
  - Security header misconfigurations
  - Information disclosure

**STEP 2: VPN/Remote Access Testing**

- Identify VPN technologies in use
- Test for:
  - Default credentials
  - Known vulnerabilities
  - Weak encryption
  - Information leakage

**STEP 3: Email Security Testing**

- SPF/DKIM/DMARC verification
- Mail server security testing
- Open relay testing (authorized)

<a id="section-5-documentation-standards-during-testing"></a>
## 🧪 Section 5: Documentation Standards During Testing

### 5.1 Real-Time Documentation Requirements

All testing activities must be documented in real-time with the following standards:

#### Timestamp Format:

- All entries must include: `YYYY-MM-DD HH:MM:SS [Timezone]`
- Use synchronized time source (NTP)
- Document timezone in all logs

#### Activity Log Structure:

For each testing activity, document:

```text
[TIMESTAMP] - Activity Initiated
Tool: [Tool name and version]
Target: [IP/Hostname/SSID]
Purpose: [What you're testing]
Command/Action: [Exact command or action taken]
Result: [Outcome]
Screenshot Reference: [Filename]
Notes: [Any relevant observations]
```

**Example Entry:**
```text
2025-10-23 14:32:15 PDT (UTC-07:00) - Wireless Network Scan Initiated
Tool: Airodump-ng v1.7
Target: Corporate Network Vicinity (Building A)
Purpose: Identify all wireless networks and access points
Command: airodump-ng wlan0mon --output-format csv --write corp_scan_001
Result: Discovered 12 access points, 34 client devices
Screenshot: IMG_20251023_143215_airodump.png
Notes: Strong WPA2 encryption on all corporate APs, detected one rogue AP
```

### 5.2 Evidence Chain Of Custody

Maintain strict chain of custody for all evidence:

#### Required Information:

- Evidence ID number (sequential)
- Date and time collected
- Collector name
- Evidence description
- Storage location
- Hash values (SHA-256) of all captured files
- Transfer records (if applicable)

#### Digital Evidence Storage:

- Store all evidence on encrypted drives
- Maintain backup copies
- Never modify original evidence files
- Use write-blocking where appropriate

### 5.3 Testing Notes Format

Maintain a master testing log with sections:

#### Daily Log Structure:

```text
Date: [YYYY-MM-DD]
Tester(s): [Names]
Testing Location: [Physical location]
Testing Phase: [Wireless/Internal/External/Other]
Weather Conditions: [If relevant for wireless testing]

Activities Summary:
[Bulleted list of major activities]

Findings Summary:
[Bulleted list of significant findings]

Issues Encountered:
[Any problems, anomalies, or deviations from plan]

Follow-up Required:
[Items needing additional testing or clarification]
```

<a id="section-6-evidence-collection--screenshot-requirements"></a>
## 🧾 Section 6: Evidence Collection & Screenshot Requirements

### 6.1 Screenshot Standards

#### Required Elements In Every Screenshot:

1. Timestamp visible (system clock or terminal timestamp)
2. Tool name and version visible
3. Command or action being performed visible
4. Relevant output/results visible, with secrets redacted
5. Minimum target information needed to support the finding
6. Redact usernames, tokens, client identifiers, and other personal or sensitive data unless the client explicitly requires them in a protected evidence record.

#### Screenshot Naming Convention:

`[DATE]_[TIME]_[TOOL]_[TARGET]_[DESCRIPTION].png`

**Example:** `20251023_1432_nmap_192.168.1.1_port_scan.png`

#### Minimum Screenshot Requirements:

**For Each Vulnerability Found:**
- Initial discovery screenshot
- Detailed information screenshot
- Proof of concept/exploitation screenshot (if applicable)
- Remediation verification screenshot (if retesting)

**For Network Scans:**
- Scan initiation (showing full command)
- Scan results overview
- Detailed results of interesting findings
- Scan completion with statistics

**For Wireless Testing:**
- Network discovery results
- Handshake capture confirmation
- Client connection attempts
- Deauthentication attack results
- Rogue AP connection logs

### 6.2 Packet Capture Requirements

#### For All Wireless Testing:

- Save full packet captures (.pcap/.cap format)
- Include only authorized network traffic
- Hash all capture files immediately after collection
- Document capture duration and statistics
- Filter and save separate files for specific findings

#### Capture File Naming:

`[DATE]_[TIME]_[INTERFACE]_[LOCATION]_[DESCRIPTION].pcap`

#### Required Metadata:

- Start/end timestamps
- Interface used
- Capture filter applied (if any)
- Total packets captured
- File size
- SHA-256 hash

### 6.3 Log File Collection

#### Required Logs To Collect:

**Tool Logs:**
- All terminal output saved to log files
- Use script/screen logging:
  ```bash
  script testing_session_$(date +%Y%m%d_%H%M%S).log
  ```
- Save tool-specific logs (Metasploit logs, Nmap XML output, etc.)

**System Logs (if provided by client):**
- IDS/IPS alerts during testing
- Firewall logs showing blocked/allowed connections
- Authentication logs
- System event logs

**Custom Tool Logs:**
- Pwnagotchi session logs and captured handshakes
- WiFi Pineapple logging database
- Responder captured hashes and logs
- Any custom script output

### 6.4 Evidence Organization

#### Directory Structure For Each Engagement:

```text
[CLIENT_NAME]_[ENGAGEMENT_DATE]/
├── 01_Planning/
│   ├── Authorization_Letter.pdf
│   ├── Scope_Document.pdf
│   └── Rules_of_Engagement.pdf
├── 02_Reconnaissance/
│   ├── OSINT/
│   ├── Network_Diagrams/
│   └── Findings_Summary.txt
├── 03_Wireless_Testing/
│   ├── Packet_Captures/
│   ├── Screenshots/
│   ├── Logs/
│   ├── Handshakes/
│   └── Wireless_Findings.txt
├── 04_Internal_Testing/
│   ├── Network_Scans/
│   ├── Screenshots/
│   ├── Logs/
│   ├── Vulnerability_Evidence/
│   └── Internal_Findings.txt
├── 05_External_Testing/
│   ├── Port_Scans/
│   ├── Screenshots/
│   ├── Logs/
│   └── External_Findings.txt
├── 06_Exploitation_POCs/
│   ├── Screenshots/
│   ├── Scripts_Used/
│   └── POC_Documentation.txt
├── 07_Raw_Evidence/
│   ├── evidence_manifest.csv
│   └── [All original evidence files with hashes]
└── 08_Final_Report/
    ├── Draft_Report.docx
    ├── Final_Report.pdf
    └── Executive_Summary.pdf
```

#### Evidence Manifest (CSV Format):

`Evidence_ID, Filename, SHA256_Hash, Date_Collected, Collector, Description`

<a id="section-7-post-testing-analysis--reporting"></a>
## 🧪 Section 7: Post-Testing Analysis & Reporting

### 7.1 Vulnerability Classification

For software and hardware vulnerabilities, use the client's required scoring policy; prefer CVSS v4.0 for new findings and include the vector string. Use CVSS v3.1 only when a client or reporting system requires it or for explicit comparison with legacy results. For control gaps that are not vulnerabilities, use a qualitative rating and explain the rationale rather than forcing a CVSS score. The following severity bands are a reporting aid:

#### Critical (CVSS 9.0-10.0):
- Requires immediate remediation
- Examples: Unauthenticated remote code execution, complete system compromise

#### High (CVSS 7.0-8.9):
- Requires urgent remediation (within 30 days)
- Examples: Authenticated RCE, critical data exposure, weak wireless encryption

#### Medium (CVSS 4.0-6.9):
- Requires remediation within 90 days
- Examples: Information disclosure, missing security controls, outdated software

#### LOW (CVSS 0.1-3.9):
- Requires remediation within 180 days
- Examples: Minor misconfigurations, informational findings

#### Informational:
- No immediate risk but worth noting
- Best practice recommendations

> [!NOTE]
> The day counts above are this playbook's default reporting aid, not a universal deadline. NIST SP 800-115 and CISA SSVC set no day counts; record the remediation date agreed with the client and owner. The [report templates' limits note](../Templates/README.md#-limits) explains how the templates apply these bands.

### 7.2 Finding Documentation Template

For Each Finding:

```text
Title: [Clear, concise title]
Risk Rating: [Critical/High/Medium/Low/Informational]
CVSS Version / Score / Vector: [If applicable; include the full vector string]

Description:
[Clear explanation of what was found]

Impact:
[Business and technical impact explanation]

Affected Assets:
[List all affected systems, networks, or devices]

Evidence:
[Reference to screenshots, logs, packet captures]
- Screenshot 1: [filename and description]
- Packet Capture: [filename and description]
- Log File: [filename and description]

Steps to Reproduce:
1. [Detailed steps]
2. [Including commands used]
3. [That allow client to verify]

Remediation Recommendations:
Short-term:
- [Immediate actions to mitigate risk]

Long-term:
- [Strategic improvements]

References:
[CVE numbers, vendor advisories, industry standards]
```

The validated fill-in version adds CVSS v4.0 nomenclature (CVSS-B/BT/BE/BTE), optional SSVC, CWE/CAPEC mapping and retest criteria; see the [filled finding example](../Templates/examples/vulnerability-finding-example.md).

**Canonical reference:** [Vulnerability Finding Template](../Templates/vulnerability-finding.md) — this section is a summary.

### 7.3 Report Structure

#### Recommended Section Order:
1. **Introduction:** scope, methodology, and testing limitations
2. **Executive Summary:** high-level findings for leadership
3. **Technical Findings:** detailed, verified vulnerabilities
4. **Risk Assessment:** severity ratings and business context
5. **Recommendations:** prioritized remediation steps
6. **Conclusion:** summary and next steps, including any approved retest

#### Executive Summary (2-3 Pages):
- Engagement overview
- Scope and methodology
- Key findings summary and business impact
- Overall risk posture assessment and risk ratings
- Strategic recommendations

#### Technical Findings (Detailed):
- Organized by severity
- Each finding with full documentation as per template above (exploitation or reproduction steps, screenshots/evidence, CVSS score and vector where applicable)
- Clear remediation guidance

#### Methodology Section:
- Tools used (with versions)
- Testing procedures followed
- Timeline of activities
- Limitations (excluded systems, time constraints, untested methods)

#### Appendices:
- Detailed findings and scan results
- Network diagrams
- Tool output samples and raw data (sanitized)
- Glossary of terms

Companion templates cover the [executive summary](../Templates/executive-summary.md), [remediation tracker](../Templates/remediation-tracker.md) and [retest and closure report](../Templates/retest-and-closure-report.md).

**Canonical reference:** [Security Assessment Report Template](../Templates/security-assessment-report.md) — this section is a summary.

---

<a id="report-building-and-quality-review-references"></a>
### Report-Building & Quality Review References

- [PwnDoc](https://github.com/pwndoc/pwndoc) supports reusable findings, audit review, CVSS v3/v4, collaborative authoring and configurable DOCX report templates. It is a **report-authoring option**, not an automated substitute for evidence validation, severity review, client-specific remediation or secure storage of engagement data.
- [Public Penetration Testing Reports](https://github.com/juliocesarfort/public-pentesting-reports) provides publicly released examples for studying structure, scope statements, evidence presentation and executive summaries. Treat third-party report formats as examples, not reusable client data or permission to copy protected content.

Before delivery, review redactions, attachments, timestamps, scope and finding ownership; retain the final signed-off version and evidence manifest under the engagement retention policy.

<a id="section-8-tool-reference-guide"></a>
## 🛠️ Section 8: Tool Reference Guide

### 8.1 Pwnagotchi

**Purpose:** Automated WPA handshake capture using AI  
**Use Cases:** Authorized active handshake testing and long-term monitoring. AUTO mode sends association and deauthentication frames by default, so it is not passive (see [2.1](#21-passive-reconnaissance-phase))  
**Key Commands:** Configure via web UI, AUTO/MANU modes  
**Documentation:** All captured handshakes saved to `/etc/pwnagotchi/handshakes/` on current jayofelony images (`/root/handshakes/` on the older original images)  
**Evidence:** Session logs, captured .pcap files with handshakes

### 8.2 Bjorn (IF Applicable)

**Purpose:** Multi-functional wireless security testing platform  
**Use Cases:** Combined wireless assessment tool  
**Key Features:** Check device-specific capabilities and documentation

### 8.3 WIFI Pineapple

**Purpose:** Wireless auditing platform for authorized testing  
**Use Cases:** Rogue AP testing, evil twin attacks, wireless MitM  
**Key Modules:** PineAP, Recon, Logging  
**Access:** Web interface at `172.16.42.1:1471`  
**Evidence:** Database exports, client connection logs, captured credentials

### 8.4 ESP32 Marauder

**Purpose:** Portable wireless attack/testing device  
**Use Cases:** Deauth attacks, beacon flooding, probe sniffing  
**Key Commands:** Access via serial or web interface  
**Evidence:** Terminal logs of attacks, statistics

### 8.5 P4WNP1 A.L.O.A

**Purpose:** HID attack platform and network implant  
**Use Cases:** Physical penetration testing, USB attack simulation  
**Key Features:** Rubber Ducky payloads, WiFi backdoor, Bluetooth attacks  
**Access:** Web interface when deployed  
**Evidence:** Payload execution logs, collected credentials, screenshots

### 8.6 Kali Linux Tools

#### Aircrack-Ng Suite:
- **airmon-ng:** Enable monitor mode
- **airodump-ng:** Capture wireless traffic
- **aireplay-ng:** Inject packets, deauth attacks
- **aircrack-ng:** WPA/WPA2 cracking

#### Nmap:
- Port scanning, service enumeration, OS detection
- NSE scripts for vulnerability detection
- Key flags: `-sS` (SYN scan), `-sV` (version detection), `-O` (OS detection)

#### Wireshark:
- Deep packet inspection and protocol analysis
- Filter syntax: `ip.addr`, `tcp.port`, `wlan.fc.type`
- Export options: PDFs of packet details, CSV summaries

#### Metasploit:
- Exploitation framework
- Use only with explicit authorization
- Document all modules used
- Canonical reference: [Metasploit Framework guide](../Tradecraft/metasploit-framework-guide.md)

#### Other Key Tools:
- **Responder:** LLMNR/NBT-NS poisoning
- **enum4linux:** SMB enumeration
- **Nikto:** Web server scanning
- **Burp Suite:** Web application testing

### 8.7 Tool Version Tracking

Maintain a tools manifest for each engagement:

| Tool Name | Version | Last Updated | Purpose |
|-----------|---------|--------------|---------|
| Kali Linux | Record installed release | Record verification date | Approved, isolated test platform |
| Nmap | Record installed version | Record verification date | Scope-limited network scanning |
| Wireshark | Record installed version | Record verification date | Authorized packet analysis |
| Additional approved tool (engagement-specific) | Record installed version | Record actual verification date | Describe authorized purpose |

<a id="professional-standards--ethics"></a>
## ⚖️ Professional Standards & Ethics

**Remember at all times:**

- Only test systems explicitly authorized in writing
- Stop testing immediately if requested by client
- Protect all client data with encryption
- Never retain client data longer than necessary for reporting
- Report critical vulnerabilities immediately (out-of-band)
- Maintain professional insurance and certifications
- Follow industry standards (PTES, OWASP, OSSTMM)
- Document everything - if it's not documented, it didn't happen

<a id="emergency-procedures"></a>
## 🚨 Emergency Procedures

**If you cause a system outage or incident:**

1. Stop all testing immediately
2. Contact client emergency contact
3. Document exact circumstances of incident
4. Preserve all evidence related to incident
5. Assist in restoration efforts as requested
6. Include incident in final report with full transparency

<a id="end-of-playbook"></a>
## 🏁 End Of Playbook

This playbook should be reviewed at least quarterly and updated to reflect:

- New tools and techniques
- Updated security standards
- Lessons learned from engagements
- Client feedback
- Industry best practices

**Document Control:**
- **Version:** 1.0
- **Created:** October 2025
- **Next Review:** February 2027
- **Owner:** Pacific Northwest Computers

For questions or suggestions, contact: [Your Contact Information]

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - PlayBooks section index
- [Penetration Testing Methodology summary](../ultimate_cybersecurity_master_guide.md#penetration-testing-methodology) - Master guide summary hub that points to this playbook as the operational procedure
- [assessment-findings-lifecycle.md](assessment-findings-lifecycle.md) - Findings tracking, remediation, retest and closure
- [assessment-service-integration-map.md](assessment-service-integration-map.md) - Staged client audit blueprint
- [../Tradecraft/metasploit-framework-guide.md](../Tradecraft/metasploit-framework-guide.md) - Metasploit module research, lab workflow and defensive validation
- [../Mobile/mobile_pentest_sop.md](../Mobile/mobile_pentest_sop.md) - Mobile platform variant of this SOP (NetHunter as primary attack platform)
- [../Mobile/OnePlus_A6003/Nethunter_SOP.md](../Mobile/OnePlus_A6003/Nethunter_SOP.md) - Per-module NetHunter field procedures
- [../Documentation/Network-CLI/troubleshooting/README.md](../Documentation/Network-CLI/troubleshooting/README.md) - Multivendor network troubleshooting playbooks built on read-only device commands
- [../Documentation/Network-CLI/toolkit/README.md](../Documentation/Network-CLI/toolkit/README.md) - netkit, an offline-first toolkit for reviewing saved device output
- [VoIP Checklist](../Checklists/voip-checklist.md)
- [Alpine Linux Network Auditing Toolkit Guide](../Mobile/UserLAnd/alpinelinux.md)
- [RouterSploit: Embedded Device Security & Controlled Router Assessments](../Tradecraft/routersploit-guide.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
