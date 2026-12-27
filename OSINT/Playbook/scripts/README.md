<a id="scripts-directory"></a>

# 📜 Scripts Directory

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Domain, IP, email and phone audit scripts**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md)*

![Section](https://img.shields.io/badge/Section-OSINT-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Custom OSINT investigation scripts that work on their own or with the main playbook.

This folder contains custom OSINT investigation scripts that integrate with the main playbook.

## ⚙️ Function

Lists the domain/IP, email and phone audit scripts with their options, the providers they query, and the API keys they need.

## 🏆 Goal

Collect provider results for authorized indicators in one run, with active scanning off unless it is requested.

## 📋 When To Use

- Auditing a domain, IP address, email address or phone number you are authorized to investigate
- Adding a script to the playbook menu
- Managing a whole case: start with the [OSINT Playbook](../README.md)

## 📑 Table Of Contents

- [Available Scripts](#-available-scripts)
- [Integration](#-integration)
- [Script Details](#-script-details)
- [Adding New Scripts](#-adding-new-scripts)
- [API Configuration](#-api-configuration)
- [See Also](#-see-also)

<a id="available-scripts"></a>
## 📂 Available Scripts

| Script | Purpose | Usage |
|--------|---------|-------|
| `scammer_audit.sh` | Comprehensive domain/IP investigation | `./scammer_audit.sh -d <domain>` or `-i <ip>` or `-e <email>` |
| `email_audit.sh` | Email address analysis and breach lookup | `./email_audit.sh -e <email>` |
| `phone_audit.sh` | Phone number lookup and validation | `./phone_audit.sh -p <phone>` |
| `full_nmap_scan.sh` | Comprehensive nmap reconnaissance (**not included in this repository**; `toolkit_integration.sh` only detects an external copy) | `./full_nmap_scan.sh <IP_ADDRESS>` |

<a id="integration"></a>
## 🔗 Integration

These scripts are automatically detected by `toolkit_integration.sh` and can be run from:

1. **CLI Menu**: `./osint_investigator.sh` → `[6] Integrated Tools`
2. **Direct Command**: `./toolkit_integration.sh --detect`
3. **Standalone**: Run each script directly with its arguments

<a id="script-details"></a>
## 🔎 Script Details

### scammer_audit.sh
Full domain/IP reconnaissance including:
- theHarvester integration
- CriminalIP, HIBP, LeakLookup, Netlas APIs
- Nmap, RustScan, WhatWeb, Nuclei, Dirsearch scanning (only with `-a`/`--active`)
- Master summary report generation

**Passive by default.** Without `-a`/`--active` the script only queries third-party providers and sends nothing to the targets. With `--active` it scans the `-d` domain and the IPs you supply with `-i`/`-f` only. IPs that theHarvester discovers are always looked up passively and never scanned. Use `--active` only when written scope covers every target.

```bash
./scammer_audit.sh -d example.com                    # Passive domain investigation
./scammer_audit.sh -i 192.0.2.10                     # Passive IP lookups
./scammer_audit.sh -d example.com -e scam@example.test  # Combined, passive
./scammer_audit.sh --active -d example.com -i 192.0.2.10  # In-scope active scan
./scammer_audit.sh --active -q -d example.com        # Active, quick mode
```

### email_audit.sh
Email OSINT including:
- HaveIBeenPwned breach checks
- Hunter.io verification
- EmailRep.io reputation
- Gravatar/social media discovery

```bash
./email_audit.sh -e target@example.com               # Single email
./email_audit.sh -e email1@example.test,email2@example.test # Multiple
./email_audit.sh -f emails.txt                       # From file
```

### phone_audit.sh
Phone number intelligence including:
- NumVerify/Veriphone validation
- Carrier and line type detection
- VoIP/virtual number identification
- Leak database checks

```bash
./phone_audit.sh -p +12025550123                     # Single number
./phone_audit.sh -p 12025550123,12025550199         # Multiple
./phone_audit.sh -f phones.txt                       # From file
```

### full_nmap_scan.sh
Comprehensive nmap reconnaissance:
- Basic service detection + default scripts
- Full 65535 port scan
- Aggressive OS detection (requires sudo)
- DNS NSID scripts
- Combined report

```bash
./full_nmap_scan.sh 192.0.2.10                       # Full scan (external script)
```

<a id="adding-new-scripts"></a>
## ➕ Adding New Scripts

1. Place your script in this folder
2. Make it executable: `chmod +x your_script.sh`
3. Update `toolkit_integration.sh` to include detection
4. Run `./toolkit_integration.sh --detect` to register

<a id="api-configuration"></a>
## 🔑 API Configuration

Scripts read API keys from the private `~/.config/osint-investigator/api_keys.conf` created by `bash osint_investigator.sh --config`. Never commit this file. URLhaus, ThreatFox, and MalwareBazaar lookups require `URLHAUS_AUTH_KEY`, `THREATFOX_AUTH_KEY`, and `MALWAREBAZAAR_AUTH_KEY` respectively; without a required key, each feed is reported as skipped/unknown. Use `bash osint_investigator.sh --config` to configure them.

Required for full functionality:
- `CRIMINALIP_API_KEY`
- `HAVEIBEENPWNED_API_KEY`
- `HUNTER_API_KEY`
- `LEAKLOOKUP_API_KEY`
- `NETLAS_API_KEY`
- `NUMVERIFY_API_KEY`
- `VERIPHONE_API_KEY`
- `URLHAUS_AUTH_KEY` (required for URLhaus lookups)
- `THREATFOX_AUTH_KEY` (required for ThreatFox lookups)
- `MALWAREBAZAAR_AUTH_KEY` (required for MalwareBazaar lookups)

## 📎 See Also

- **Related reading:** [Tool and API configuration](../tools_api.md)
- **Nearby pages:** [OSINT Section](../../README.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
