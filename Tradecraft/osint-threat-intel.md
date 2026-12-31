# 🎯 OSINT & Threat Intelligence: A Deep Dive

## 🎯 Purpose

OSINT methodology and threat intelligence deep-dive - covering passive recon, people/organization research, infrastructure mapping, social media OSINT, threat intel platform operationalization, and attribution methodology.

## ⚙️ Function

Covers: OSINT framework (OSINT Framework, Maltego, Spiderfoot), passive recon (Shodan, Censys, crt.sh, BGPView), people research (LinkedIn, email format discovery, social media correlation), infrastructure mapping (ASN, WHOIS, passive DNS), threat intel platforms (MISP, OpenCTI, VirusTotal), and IOC operationalization.

## 🏆 Goal

Enable practitioners to build comprehensive target intelligence pictures using only public sources, and to operationalize threat intelligence from external feeds into actionable detection and hunting workflows.

## 📋 When To Use

- Passive reconnaissance during an authorized engagement scoping phase
- Threat intelligence research on a suspected threat actor or campaign
- Building a threat intel feed ingestion pipeline (MISP/OpenCTI)
- OSINT-based attribution analysis during or after an incident

> **Scope:** Open-source intelligence methodology, tooling, and threat intelligence platforms. Covers passive recon, active enumeration, people/organization research, infrastructure mapping, and threat intel operationalization.

<a id="click-here-for-the-basicgeneral-osint-guide"></a>

**New to OSINT?** Start with the [basic OSINT guide](../OSINT/OSINT_GUIDE.md).

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [OSINT Methodology](#-osint-methodology)
- [Passive Reconnaissance](#-passive-reconnaissance)
- [DNS & Infrastructure Enumeration](#-dns--infrastructure-enumeration)
- [Web & Application Recon](#-web--application-recon)
- [People & Organization Intelligence](#-people--organization-intelligence)
- [Social Media Intelligence (SOCMINT)](#-social-media-intelligence-socmint)
- [Dark Web & Breach Data](#-dark-web--breach-data)
- [Threat Intelligence Platforms](#-threat-intelligence-platforms)
- [Threat Intel Operationalization](#-threat-intel-operationalization)
- [OPSEC For Investigators](#️-opsec-for-investigators)
- [Defensive Applications](#️-defensive-applications)
- [OSINT Tool Platform Reference](#️-osint-tool-platform-reference)
- [References](#-references)
- [See Also](#-see-also)

<a id="osint-methodology"></a>
## 🔍 OSINT Methodology

### The Intelligence Cycle

![Threat intelligence lifecycle from approved research requirements through source provenance, independent credibility checks, versioned indicators and evidence-based detection validation](../assets/diagrams/osint-cti-source-quality-to-detection.svg)

*Conceptual analytical workflow.* [MITRE ATT&CK's Threat Intelligence Program mitigation](https://attack.mitre.org/mitigations/M1019/) and [ATT&CK's published research methodology](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf) distinguish evidence-supported behavior mapping from unsupported attribution. An indicator match is a lead, not proof of an actor or successful detection.

### Defining Requirements

Before starting any OSINT collection:

- **Key Intelligence Questions (KIQs):** What do you need to answer?
- **Scope:** Target organization(s), individuals, infrastructure, time range
- **Legal authorization:** Confirm you have legal standing for investigation
- **Source prioritization:** Which sources are most relevant to the target?
- **OPSEC requirements:** How sensitive is the investigation?
### Intelligence Types

| Type | Description | Examples |
|---|---|---|
| OSINT | Open-source intelligence | Web, social media, public records |
| SIGINT | Signals intelligence | RF, packet captures |
| HUMINT | Human intelligence | Social engineering, interviews |
| GEOINT | Geospatial intelligence | Satellite imagery, maps |
| FININT | Financial intelligence | Corporate filings, transactions |

<a id="passive-reconnaissance"></a>
## 🔍 Passive Reconnaissance

Passive reconnaissance normally uses third-party datasets without directly querying target infrastructure. A search engine or archive can still log queries or disclose the investigated identifier; some so-called passive tools contact targets depending on their mode. Verify the actual behavior before classifying collection as passive.

### Google Dorking

```
# Site-specific search
site:example.test
 
# Find exposed files
site:example.test filetype:pdf OR filetype:xlsx OR filetype:docx
 
# Find login portals
site:example.test inurl:login OR inurl:portal OR inurl:admin
 
# Exposed credentials/config files
site:example.test filetype:env OR filetype:config OR filetype:cfg
 
# Find subdomains
site:*.example.test -site:www.example.test
 
# For independently archived historical pages, consult a trusted archive's
# published collections and document capture date and privacy implications.
# Google's former cache: operator has been discontinued.
 
# Find specific text on pages
site:example.test "internal use only" OR "confidential"
 
# Exposed directories
site:example.test intitle:"index of"
 
# Find tech stack clues
site:example.test intext:"powered by" OR intext:"built with"
```

Google's [Search Central update log](https://developers.google.com/search/updates) confirms that the former `cache:` operator no longer works. Archive lookup can still disclose the searched URL or material to an archive provider; verify available captures and their actual dates rather than claiming such methods always evade target logging.

### Shodan

The marked reference blocks mix provider query syntax, interactive prompts and local-tool examples. Verify provider access and current field definitions before using any scoped lookup.

```text
# Search by organization
org:"AUTHORIZED_ORG_NAME"
 
# Search by hostname
hostname:example.test
 
# Find specific services
org:"Target" port:3389           # RDP
org:"Target" port:22 product:OpenSSH
org:"Target" http.title:"admin"  # Admin panels
org:"Target" ssl.cert.subject.cn:"example.test"
 
# Find industrial/IoT
org:"Target" product:"Schneider Electric"
org:"Target" device:"webcam"
 
# Vulnerable services
vuln:CVE-2021-44228              # Log4Shell exposed
 
# Shodan CLI
shodan search --fields ip_str,port,org,hostnames "org:Target"
shodan host <IP>
shodan domain example.test
```

### Censys

```text
# Search certificates
names: example.test
 
# Search services by org
autonomous_system.name: "AUTHORIZED_ORG_NAME"
 
# Find specific software
services.software.product: "Microsoft Exchange"
 
# Censys CLI
censys search "names: example.test" --index-type certificates
censys view <IP>
```

### WHOIS & Registration Data

```text
# WHOIS lookup
whois example.test
whois <IP>
 
# Bulk WHOIS
for domain in $(cat domains.txt); do whois $domain | grep -i "registrant\|admin\|tech"; done
 
# Historical WHOIS (requires service account)
# DomainTools, WhoisXML API, SecurityTrails
 
# IP WHOIS
whois -h whois.arin.net <IP>     # ARIN (Americas)
whois -h whois.ripe.net <IP>     # RIPE (Europe)
whois -h whois.apnic.net <IP>    # APNIC (Asia-Pacific)
```

### Certificate Transparency

CT logs record certificates issued by publicly trusted CAs (browsers require this), which makes them useful for subdomain discovery; certificates from private/internal CAs and self-signed certificates do not appear:

```bash
# crt.sh
curl -s "https://crt.sh/?q=%25.example.test&output=json" | jq -r '.[].name_value' | sort -u
 
# Certificate search tools
amass enum -passive -d example.test   # Amass v5: -passive is deprecated (passive is the default)
subfinder -d example.test -silent
 
# certspotter
curl -s "https://api.certspotter.com/v1/issuances?domain=example.test&include_subdomains=true&expand=dns_names" | jq -r '.[].dns_names[]'
```

<a id="dns--infrastructure-enumeration"></a>
## 🌐 DNS & Infrastructure Enumeration

### Subdomain Enumeration

```bash
# Passive (no direct contact with target)
amass enum -d example.test   # passive is the default in Amass v5
subfinder -d example.test
assetfinder --subs-only example.test
findomain -t example.test
 
# Certificate transparency
ctfr.py -d example.test
 
# DNS brute force (active - makes DNS queries)
amass enum -brute -d example.test -w /opt/wordlists/subdomains-top1million.txt
gobuster dns --domain example.test -w /opt/SecLists/Discovery/DNS/bitquark-subdomains-top100000.txt
 
# Combine and deduplicate
cat amass.txt subfinder.txt assetfinder.txt | sort -u > all_subdomains.txt
```

### DNS Records

```text
# Full DNS enumeration
dig example.test ANY
dig example.test MX
dig example.test TXT        # SPF, DMARC, DKIM, domain verification tokens
dig example.test NS
dig example.test SOA
 
# Reverse DNS
dig -x <IP>
host <IP>
 
# Zone transfer attempt (rarely works, worth trying)
dig axfr example.test @ns1.example.test
 
# DNS history (passive)
securitytrails.com
passivedns.mnemonic.no
```

Microsoft documented August 1, 2026 as the [standalone Defender TI retirement date](https://github.com/MicrosoftDocs/learn/blob/5a943178128ea3434b1df90fd8d842b1bbc08054/learn-pr/wwl-sci/describe-threat-protection-with-microsoft-365-defender/includes/6b-describe-defender-threat-intelligence.md). Verify access to the successor threat intelligence features in your tenant before planning to use their data.

### ASN & IP Range Mapping

```bash
# Find ASN from organization name
# https://bgp.he.net - search by org name
 
# Get IP ranges for an ASN
whois -h whois.radb.net -- '-i origin AS12345'
curl -s "https://api.bgpview.io/asn/12345/prefixes" | jq '.data.ipv4_prefixes[].prefix'
 
# Reverse lookup all IPs in a range
nmap -sL 192.168.1.0/24 | grep "Nmap scan report"
 
# shodan
shodan search "net:192.168.1.0/24"
```

### MX Records & Email Infrastructure

```bash
# Identify email service providers
dig example.test MX
 
# Common MX indicators:
# *.google.com       → Google Workspace
# *.outlook.com      → Microsoft 365
# *.mimecast.com     → Mimecast (email security gateway)
# *.proofpoint.com   → Proofpoint
# *.barracuda.com    → Barracuda
 
# Find email security posture via TXT
dig example.test TXT | grep -i "spf\|dmarc\|dkim"
 
# DMARC
dig _dmarc.example.test TXT
 
# DMARC policy analysis (p= values are DMARC, not SPF)
# p=none  → monitoring only (no enforcement)
# p=quarantine → quarantine failing mail
# p=reject → reject failing mail (strongest)
# SPF uses mechanisms: -all (hard fail), ~all (soft fail), +all, ?all
```

<a id="web--application-recon"></a>
## 🌐 Web & Application Recon

### Technology Fingerprinting

```bash
# whatweb
whatweb -a 3 https://example.test
 
# Wappalyzer: the open-source npm CLI is no longer supported (npm "wappalyzer" 7.0.3 marked unsupported);
# use the official browser extension or Wappalyzer's commercial API instead.
 
# BuiltWith (web): https://builtwith.com/example.test
 
# Manual headers inspection
curl -I https://example.test | grep -i "server\|x-powered-by\|x-aspnet\|via"
 
# Nikto (active scan)
nikto -h https://example.test -ssl
```

### Web Archive & Historical Data

```bash
# Wayback Machine CDX index (public capture metadata, illustrative example)
curl --fail --show-error --location --proto '=https' --proto-redir '=https' \
  'https://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=20'
 
# Waybackurls - extract all historical URLs
waybackurls example.test | sort -u > wayback_urls.txt
 
# Find old admin panels, exposed files, decommissioned services
cat wayback_urls.txt | grep -i "admin\|login\|backup\|config\|\.env\|\.git"
 
# gau - get all URLs from multiple sources
gau example.test | sort -u
```

The [Internet Archive CDX reference](https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md) explains query parameters and JSON output. API responses may be unavailable, incomplete or rate-limited; missing results do not establish that a resource was never archived. Review archived URLs before making any active requests.

### Git & Source Code Exposure

```bash
# Search GitHub for target
# https://github.com/search?q=example.test&type=code
 
# Trufflehog - scan for secrets in git history
trufflehog git https://github.com/AUTHORIZED_ORG_SLUG/repo
trufflehog github --org=AUTHORIZED_ORG_SLUG
 
# Gitrob - find sensitive files in GitHub repos (archived/read-only since Jan 13, 2023)
gitrob AUTHORIZED_ORG_SLUG
 
# Search for hardcoded credentials
# Dorks:
# site:github.com "example.test" password
# site:github.com "example.test" api_key
# site:github.com "example.test" secret
# site:pastebin.com "example.test"
```

### Job Postings As Intelligence

Job postings reveal technology stack, internal tools, infrastructure, and team structure:

```text
"We use Kubernetes, Terraform, and AWS" → Cloud infrastructure details
"Experience with CrowdStrike required" → EDR vendor
"Our data team uses Snowflake and dbt"  → Data stack
"Familiarity with Jira/Confluence"      → Ticketing/wiki platform
```

Search: `site:linkedin.com/jobs OR site:indeed.com "target company" "engineer"`

<a id="people--organization-intelligence"></a>
## 👥 People & Organization Intelligence

### Corporate Structure

```bash
# SEC EDGAR (US public companies)
# https://efts.sec.gov/LATEST/search-index?q="target+company"
# 10-K (annual), 10-Q (quarterly), DEF 14A (proxy - exec names, salaries)
 
# OpenCorporates - global company data
curl "https://api.opencorporates.com/v0.4/companies/search?q=Target+Corp"
 
# LinkedIn company structure
# → Employee count by department
# → Org chart via LinkedIn Sales Navigator
# → Recent hires / departures (signals of change)
 
# Crunchbase - funding, acquisitions, investors
https://www.crunchbase.com/organization/target-company
 
# FOIA requests (US federal entities; FOIAonline was decommissioned 2023-09-30)
https://www.foia.gov/
```

### Email Permutation & Verification

```bash
# Hunter.io - find email format and addresses
curl "https://api.hunter.io/v2/domain-search?domain=example.test&api_key=KEY"
 
# Email permutation
# Common formats: firstname.lastname@, f.lastname@, firstnamel@, firstname@
# Tools: EmailHippo, Hunter, Snov.io
 
# Active SMTP recipient enumeration (this contacts the target mail server and may reveal recipient validity).
# Use only with explicit owner-approved scope and conservative rate limits.
# Prefer an authorized directory/API or provider test service where available.
smtp-user-enum -M RCPT -u firstname.lastname -D example.test -t mail.example.test   # -d is debug output, not domain
```

### Key Personnel Research

```bash
# LinkedIn profile enumeration
# Search: site:linkedin.com/in "target company" "security engineer"
 
# Twitter/X: Find employees discussing internal issues
# site:twitter.com "authorized organization" OR "WorkingAtAuthorizedOrg"
 
# GitHub: Find employee repos
# site:github.com "example.test" in:profile
 
# Conference talks: Find presentations by target employees
# site:youtube.com OR site:slideshare.net "target company" devcon security
```

<a id="social-media-intelligence-socmint"></a>
## 👥 Social Media Intelligence (SOCMINT)

### Twitter/X

```bash
# Advanced search operators
from:username since:2023-01-01 until:2024-01-01
to:@username
#hashtag filter:media
 
# OSINT tools
# NOTE: twint and snscrape's Twitter/X modules broke with X's 2023 API lockdown
# and are largely non-functional; current X collection generally requires the
# official (paid) API or authenticated tooling.
twint -u username --since 2023-01-01 --output tweets.csv --csv
snscrape twitter-user username > tweets.json
 
# Geolocation from media
# Use InVID/WeVerify browser extension to check image metadata
# ExifTool on downloaded images
exiftool image.jpg | grep -i "GPS\|Location\|Latitude\|Longitude"
```

### Instagram / Facebook / LinkedIn

```bash
# Instagram
# Picuki.com - view without account
# Imginn.com - view posts and stories
# Osintgram - not on PyPI; install from the Datalux/Osintgram GitHub repository
 
# Facebook
# Facebook Advanced Search: facebook.com/search/
# Sowsearch.info - search by phone, email
 
# LinkedIn
# Search without login: site:linkedin.com/in "John Smith" "AUTHORIZED_ORG_NAME"
# Proxycurl API - shut down July 2025 after LinkedIn litigation (no longer available)
```

### Image Reverse Search & Geolocation

```bash
# Reverse image search
# Google Images: images.google.com (drag/drop or URL)
# Yandex Images: yandex.com/images (best for faces)
# TinEye: tineye.com
# PimEyes: pimeyes.com (face recognition - legal/ethical use only)
 
# Geolocation from imagery
# SunCalc.org - determine time of day from shadows
# PeakFinder - identify mountains
# GeoGuessr-style techniques: signs, foliage, architecture, road markings
```

<a id="dark-web--breach-data"></a>
## 🚨 Dark Web & Breach Data

### Breach Data Sources

```bash
# HaveIBeenPwned API
curl "https://haveibeenpwned.com/api/v3/breachedaccount/user@example.test" \
  -H "hibp-api-key: YOUR_KEY"
 
# DeHashed (credential search; paid API key required)
# DeHashed has changed its API version, endpoint and authentication scheme over time;
# build requests from DeHashed's current official API documentation (linked from
# dehashed.com) rather than from older examples.
 
# IntelX (intelligence X)
# https://intelx.io/ - search pastes, dark web, file sharing
 
# Leak-Lookup
# Flare.io (commercial)
# SpyCloud (commercial)
```

### Dark Web Monitoring

```bash
# Tor Browser for manual investigation
# OnionSearch - search dark web indexes
python3 onionsearch.py "target company credentials"
 
# Ahmia.fi - clearnet dark web search engine
curl "https://ahmia.fi/search/?q=target+company"
 
# Key forums/markets to monitor (for CTI purposes):
# Exploit.in, XSS.is, BreachForums (frequently seized/relaunched)
# RaaS sites: LockBit, ALPHV/BlackCat leak sites (ALPHV went offline after its March 2024 exit scam)
 
# Commercial services:
# Recorded Future, Flashpoint, Intel 471
```

<a id="threat-intelligence-platforms"></a>
## 🎯 Threat Intelligence Platforms

### Open Source / Free

| Platform | URL | Strengths |
|---|---|---|
| VirusTotal | virustotal.com | File/URL/IP/domain reputation |
| AlienVault OTX | otx.alienvault.com | IOC sharing, threat pulses |
| AbuseIPDB | abuseipdb.com | IP reputation, abuse reports |
| URLScan.io | urlscan.io | URL/domain analysis, screenshots |
| Shodan | shodan.io | Internet-facing asset intelligence |
| Censys | censys.io | Certificate/host intelligence |
| GreyNoise | greynoise.io | Internet background noise filtering |
| Pulsedive | pulsedive.com | IOC enrichment |
| OpenCTI | github.com/OpenCTI-Platform | Self-hosted CTI platform |
| MISP | misp-project.org | Threat sharing platform |
| vx-underground | vx-underground.org | Malware samples, source code, APT reports, papers ([guide](../ReverseEngineering/vx-underground.md)) |
| MalwareBazaar | bazaar.abuse.ch | Fresh tagged malware samples, hash exports, API |

### Commercial

| Platform | Strengths |
|---|---|
| Recorded Future | Comprehensive, predictive intel |
| Mandiant Advantage | Threat actor tracking, dark web |
| CrowdStrike Falcon X | Integrated with EDR |
| Flashpoint | Criminal forum monitoring |
| Intel 471 | Threat actor profiling |
| ReliaQuest GreyMatter Digital Risk Protection (formerly Digital Shadows SearchLight) | Attack surface + dark web |

### VirusTotal Workflows

```text
# CLI usage
vt file <hash>
vt url https://malicious.example
vt ip 1.2.3.4
vt domain malicious.example
 
# Search for related infrastructure
vt search "entity:domain name:*.malicious.example"
 
# Find files communicating with C2
vt search "behaviour_network:malicious.example"
 
# Hunt for similar malware samples
vt search "tag:trojan AND size:50kb+ AND type:peexe AND fs:2024-01-01+"
```

### MISP Integration

```python
# Pull IOCs from MISP for SIEM ingestion
from pymisp import PyMISP
 
misp = PyMISP('https://your-misp-instance', 'API_KEY', ssl=True)
 
# Search recent events
events = misp.search(last='7d', type_attribute='ip-dst', pythonify=True)
for event in events:
    for attr in event.attributes:
        print(f"{attr.type}: {attr.value} | {event.info}")
 
# Export IOCs as flat list for firewall/SIEM
iocs = misp.search(type_attribute='ip-dst', to_ids=True, pythonify=True)
ips = [attr.value for event in iocs for attr in event.attributes]
```

<a id="threat-intel-operationalization"></a>
## 🎯 Threat Intel Operationalization

### IOC Lifecycle

```text
Collection → Validation → Enrichment → Scoring → Deployment → Expiration
```

**IOC Scoring Factors:**
- Source reliability (1–5 scale)
- Recency (fresh IOCs score higher)
- Context (is this targeted or generic noise?)
- Confidence (corroborated by multiple sources?)
- Fidelity (high false-positive potential?)
### IOC Formats

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--8f39257f-dcdb-4f1c-8e75-94c70c483990",
  "created": "2026-01-01T00:00:00.000Z",
  "modified": "2026-01-01T00:00:00.000Z",
  "name": "Synthetic reserved-address teaching indicator",
  "pattern": "[ipv4-addr:value = '198.51.100.5']",
  "pattern_type": "stix",
  "valid_from": "2026-01-01T00:00:00Z",
  "labels": ["test-indicator"]
}
```

*Illustrative STIX 2.1 indicator with a reserved documentation address, not a real IOC or actor attribution.* Validate required fields, UUIDs and timestamp types with the pinned [OASIS STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) before using this template in an integration. STIX is JSON, not XML.

```bash
# TAXII - transport protocol for STIX feeds
# cabby - TAXII 1.0/1.1 client only; for STIX 2.x over TAXII 2.1 use OASIS taxii2-client
# cabby installs taxii-* commands (there is no "cabby" binary); service paths are server-specific
taxii-discovery --host taxii.example.com --port 443 --https --path /DISCOVERY_SERVICE_PATH
taxii-collections --host taxii.example.com --port 443 --https --path /COLLECTION_MANAGEMENT_PATH
```

### Threat Actor Profiling

When building a threat actor profile, document:

```text
Name / Aliases:
Suspected origin:
Motivation: (financial, espionage, hacktivism, disruption)
Target sectors:
TTPs (MITRE ATT&CK):
    Initial Access: T1566.001 (Spearphishing Attachment)
    Execution: T1059.001 (PowerShell)
    Persistence: T1053.005 (Scheduled Task)
    ...
Known tooling:
    - Tool name, purpose, detection
Infrastructure indicators:
    - C2 IPs/domains
    - Registrar patterns
    - Certificate fingerprints
Campaign history:
    - Date, target, method
Detection rules: (Sigma, YARA, Snort)
References:
```

<a id="opsec-for-investigators"></a>
## 🕶️ OPSEC For Investigators

### Isolation Architecture

```text
[Analyst Workstation] 
    → [VPN / Tor] 
        → [Dedicated Research VM] 
            → [Burner accounts / Sock puppets] 
                → [Target investigation]
```

- Select network egress based on the documented threat model, client authorization, provider rules and privacy implications; no route is inherently anonymous
- Use dedicated VMs that can be snapshotted/restored
- Separate browsers per investigation
- Use temporary email/phone for account creation
- Do not log into personal accounts on investigation infrastructure
### Browser OPSEC

```bash
# Firefox hardening for OSINT
# Extensions:
#   uBlock Origin - ad/tracker blocking
#   Canvas Blocker - prevent fingerprinting
#   User-Agent Switcher - change browser fingerprint
#   Cookie AutoDelete
#   Privacy Badger
 
# Tor Browser - for anonymized browsing
# Whonix - OS-level Tor routing
```

### Operational Security Checklist

```text
☐ Verify the chosen approved network route for the specific applications in use; VPN and Tor do not make every program anonymous
☐ Using dedicated VM, not host OS
☐ Avoid unnecessary browser fingerprint changes; use the browser's supported privacy defaults and document the test context
☐ No personal accounts logged in
☐ Research VM isolated from production network
☐ Screen recording/logging is on for evidence chain
☐ Notes are dated, sourced, and attributed
☐ Evidence is hashed for integrity (sha256sum)
```

<a id="defensive-applications"></a>
## 🛡️ Defensive Applications

### External Attack Surface Mapping

Run the same passive recon against your own organization:

```bash
# Map your own attack surface
amass enum -d example.com   # passive by default in Amass v5
subfinder -d example.com
shodan search org:"Your Company"
certspotter example.com
trufflehog github --org=yourcompany   # Find leaked credentials
```

### Threat Intel Integration With SIEM

```bash
# Convert MISP IOCs to Suricata/Snort rules
# (there is no standard "misp2suri" tool; MISP exports Suricata rules via restSearch returnFormat "suricata")
curl -s -H "Authorization: KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"returnFormat":"suricata","to_ids":true}' https://misp.local/events/restSearch -o /etc/suricata/rules/misp.rules
 
# OpenCTI → ElasticSIEM connector
# GitHub: OpenCTI-Platform/connectors/elastic-siem
 
# Block at DNS (Pi-hole / OPNsense Unbound)
# Use threat feeds: Abuse.ch URLHaus, Emerging Threats
# Pi-hole: subscribe to the feed as a blocklist (stored in the gravity.db adlist table),
# then rebuild gravity. Do not append feeds to custom.list: that file is for local DNS
# records, and Pi-hole v6 keeps those as dns.hosts in /etc/pihole/pihole.toml.
#   List URL: https://urlhaus.abuse.ch/downloads/hostfile/
pihole -g
```

### Proactive Brand Monitoring

```bash
# Monitor for new domains typosquatting your brand
dnstwist --registered example.com
 
# Certificate transparency monitoring
# certstream.calidog.io - real-time CT log stream
python3 certstream_monitor.py --keyword yourcompany
 
# Monitor paste sites for leaked data
# Pastebin, GitHub Gist, JustPaste.it
# Commercial: PwnDB, Spycloud
```

<a id="osint-tool-platform-reference"></a>
## 🛠️ OSINT Tool Platform Reference

Most OSINT tools are Linux-native but many run on Windows. This section clarifies platform availability and Windows-specific setup for the full toolset.

### Windows OSINT Environment

**Buscador VM** (deprecated but concept lives on) - A dedicated OSINT Linux VM preconfigured with tools. The modern equivalent is building your own via a base Ubuntu VM + the tools below. On Windows, use WSL2 or a dedicated VM.

**OSINT on Windows - recommended setup:**

```powershell
# Install WSL2 for Linux tool access on Windows
wsl --install -d Ubuntu
 
# Or use a dedicated Kali/Ubuntu VM in VirtualBox/VMware
# Kali Linux packages many OSINT tools in the kali-tools-information-gathering metapackage
 
# Install Python-based OSINT tools natively on Windows
pip install shodan           # Shodan CLI
pip install censys           # Censys CLI
# theHarvester: PyPI "theHarvester" is a stale 2019 0.0.1 upload, not the current tool; use git clone + uv sync
# TruffleHog v3: install a pinned release from the official release page; inspect the release and verify its published checksum/signature before use.
# https://github.com/trufflesecurity/trufflehog/releases
pip install dnstwist         # Domain typosquatting monitor
pip install h8mail           # Email breach hunter
pip install holehe            # Email account checker
pip install maigret           # Username search
# PhoneInfoga: use a pinned release binary and verify its published checksum.
# https://sundowndev.github.io/phoneinfoga/getting-started/install/
 
# Install go-based tools (requires Go on Windows)
# https://go.dev/dl/
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
```

### Maltego (Windows/Linux/macOS)

Maltego is one of the few OSINT tools that runs better on Windows than Linux - it's a Java-based GUI platform for link analysis and relationship mapping.

```
# Download: https://www.maltego.com/downloads/
# Available for Windows (installer), Linux (AppImage/deb), macOS
 
# Free tier: Maltego CE (Community Edition)
# - Up to 24 results per transform (current Maltego CE docs; older releases capped at 12)
# - Requires free account registration
 
# Install transforms (data source connectors):
# Maltego → Transform Hub → Install:
#   Shodan           ← maps IPs, services, banners
#   VirusTotal       ← file/domain/IP reputation
#   HaveIBeenPwned   ← breach data lookups
#   FullContact      ← person/email enrichment
#   WhoisXML         ← domain registration data
#   Passive DNS / certificate data (RiskIQ PassiveTotal became Microsoft Defender
#   Threat Intelligence, whose standalone product retired August 1, 2026 into the
#   Defender portal; check the Transform Hub for what is currently offered)
#   GitHub           ← find repos linked to targets
 
# Core Maltego workflow:
# 1. Start with seed entity (domain, email, person, IP)
# 2. Run transforms → expand graph with related entities
# 3. Follow relationships to uncover infrastructure, personnel, accounts
# 4. Export graph as image or report
```

### SpiderFoot (Windows/Linux)

SpiderFoot automates OSINT collection from 200+ sources. Has both a web UI and CLI.

```powershell
# Install (SpiderFoot is not on PyPI): clone the repo, then
# pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001    # Start web UI
# Open browser: http://127.0.0.1:5001
 
# Kali: sudo apt install spiderfoot (provides the spiderfoot command)
spiderfoot -l 127.0.0.1:5001
 
# CLI scan (no UI)
spiderfoot -s example.test -t INTERNET_NAME -o tab > results.txt
 
# Key module categories:
# Footprint   - passive recon (DNS, WHOIS, certificates, Shodan)
# Investigate - active checks (port scan, crawl, brute force subdomains)
# Passive     - no direct contact with target
```

### Recon-Ng (Windows/Linux)

A full-featured web reconnaissance framework with a console interface similar to Metasploit.

```text
# Windows: recon-ng is not on PyPI; clone the repo (below) or use WSL/Kali
recon-ng
 
# Linux install
sudo apt install recon-ng
# or
git clone https://github.com/lanmaster53/recon-ng.git
cd recon-ng && pip3 install -r REQUIREMENTS
 
# Inside recon-ng console:
[recon-ng][default] > marketplace install all   # install all modules
[recon-ng][default] > workspaces create target_corp
[recon-ng][default] > db insert domains         # add seed domain
[recon-ng][default] > modules load recon/domains-hosts/hackertarget
[recon-ng][default] > run                       # enumerate subdomains
 
# Key modules:
# recon/domains-hosts/brute_hosts       - subdomain brute force
# recon/hosts-ports/shodan_ip           - Shodan port data
# recon/domains-contacts/whois_pocs     - WHOIS contact extraction
# recon/profiles-profiles/namechk       - username availability check
# reporting/html                        - generate HTML report
```

### theHarvester (Windows/Linux)

Passive email, subdomain, and name harvesting from public sources.

```powershell
# Windows (PyPI "theHarvester" is a stale 2019 0.0.1 upload; upstream uses git clone + uv sync)
# git clone https://github.com/laramies/theHarvester && cd theHarvester && uv sync
uv run theHarvester -d example.test -b all -l 500 -f results   # -f writes XML and JSON, not HTML
 
# Linux
sudo apt install theharvester
# or from source: uv sync && uv run theHarvester -h
 
# Common usage
theHarvester -d example.test -b crtsh,certspotter,duckduckgo,yahoo -l 200
theHarvester -d example.test -b shodan -l 100    # requires Shodan API key
theHarvester -d example.test -b all -f report    # writes report.xml + report.json
 
# Key sources (-b):
# duckduckgo, yahoo, brave     - search engine results
# (google, bing, linkedin and twitter are not sources in current theHarvester releases, e.g. 4.11; run -h for the current list)
# shodan                       - Shodan infrastructure data
# certspotter, crtsh            - certificate transparency
# dnsdumpster                  - DNS records
# all                          - all sources (slow but thorough)
```

### Shodan CLI (Windows/Linux)

```powershell
# Install on Windows or Linux
pip install shodan
 
# Initialize with API key
shodan init YOUR_API_KEY
 
# Core commands
shodan search org:"AUTHORIZED_ORG_NAME"
shodan search "hostname:example.test"
shodan host 1.2.3.4              # full host report
shodan domain example.test         # DNS + subdomains + services
shodan stats "org:Target"        # aggregate statistics
shodan scan submit 192.168.1.0/24  # on-demand scan (uses scan credits)
 
# Save results
shodan search --fields ip_str,port,org,hostnames "org:Target" > shodan_results.csv
 
# Alert on new exposed services (monitor mode)
shodan alert create "Target Monitor" 1.2.3.4/24
shodan alert list
```

### Censys CLI (Windows/Linux)

```text
# Install
pip install censys
 
# Configure
censys config    # prompts for API ID and secret
 
# Search hosts
censys search "autonomous_system.name: AUTHORIZED_ORG_NAME" --index-type hosts
 
# Search certificates
censys search "names: example.test" --index-type certificates
 
# View specific host
censys view 1.2.3.4 --index-type hosts
 
# Python API (for scripting)
python3 << 'EOF'
from censys.search import CensysHosts
h = CensysHosts()
results = h.search("autonomous_system.name: AUTHORIZED_ORG_NAME", per_page=100)
for host in results:
    print(host['ip'], host.get('services', []))
EOF
```

### amass (Windows/Linux)

The most comprehensive subdomain enumeration tool. Runs on both platforms.

```powershell
# Windows install
# Download binary from https://github.com/owasp-amass/amass/releases
# Or via Go:
go install -v github.com/owasp-amass/amass/v5/cmd/amass@latest   # current major version is v5
 
# Linux install
sudo apt install amass
# Avoid the snap: its stable channel is Amass v3.19.2 (released 2022), so the v5 syntax below will not work with it
 
# Passive enumeration (no direct contact with target)
amass enum -d example.test                          # passive is the default in Amass v5; -passive is deprecated
amass subs -names -d example.test -o subdomains.txt  # v5 enum has no -o flag; read results back with "subs"
 
# Active enumeration with brute force
amass enum -active -brute -d example.test -w /usr/share/wordlists/subdomains.txt
 
# Use API keys for more results (configure in ~/.config/amass/datasources.yaml)
# Supports: Shodan, Censys, VirusTotal, SecurityTrails, WhoisXML, etc.
 
# Visualize the attack surface
amass viz -d3 -d example.test -o viz_out/   # Interactive D3 graph (-o is an output directory in v5)
amass viz -dot -d example.test -o viz_out/  # Graphviz format
```

### trufflehog (Windows/Linux)

Scans git repositories and other sources for leaked credentials and secrets.

```powershell
# Windows install
# TruffleHog v3 is a Go binary, not a pip package. Download a pinned official release, inspect it, and verify its published checksum/signature before running.
# https://github.com/trufflesecurity/trufflehog/releases
 
# Linux
# Install a pinned official release after verifying provenance and its published checksum/signature.
 
# Scan a GitHub org for leaked secrets
trufflehog github --org=AUTHORIZED_ORG_SLUG --results=verified
 
# Scan a specific repo
trufflehog git https://github.com/AUTHORIZED_ORG_SLUG/repo --results=verified
 
# Scan local directory
trufflehog filesystem /path/to/cloned/repos --results=verified
 
# Scan S3 bucket
trufflehog s3 --bucket=target-bucket
 
# Output formats
trufflehog github --org=AUTHORIZED_ORG_SLUG --json    # machine-readable
# (TruffleHog has no --csv option; convert the --json output if a spreadsheet is needed)
```

### dnstwist (Windows/Linux)

Finds typosquatting, phishing, and lookalike domains targeting your brand.

```powershell
# Windows
pip install dnstwist
 
# Linux
pip3 install dnstwist
# or: sudo apt install dnstwist
 
# Find registered lookalike domains
dnstwist --registered example.test
 
# Check for MX records (phishing-ready domains)
dnstwist --registered --mxcheck example.test
 
# Fuzzy-hash similarity of page content (--ssdeep is deprecated in favor of --lsh; -p/--phash is the visual check)
dnstwist --registered --lsh ssdeep example.test
 
# Output to CSV for reporting
dnstwist --registered --format csv example.test > lookalikes.csv
 
# JSON output for integration
dnstwist --registered --format json example.test > lookalikes.json
 
# Common permutation types found:
# Homoglyph      - rn vs m, 0 vs o, 1 vs l
# Bitsquatting   - single bit flip in ASCII
# Transposition  - targe.tcom
# Omission       - targt.com
# Addition       - targets.com
```

> [!TIP]
> Beyond ASCII look-alikes (`rn` vs `m`), internationalized domains allow Cyrillic/Greek homoglyphs that render identically. See the [homoglyph chart](../Cryptography/Classical/alphabets.md#homoglyphs) and [homograph (IDN) attacks](../Cryptography/Classical/security.md#homograph-idn-attacks).

### h8mail (Windows/Linux)

Searches breach databases for email addresses associated with a target domain.

```powershell
# Install on Windows or Linux
pip install h8mail
 
# Search specific email
h8mail -t employee@example.test
 
# Use with API keys for more sources (HaveIBeenPwned, Hunter.io, etc.)
# Generate a template config (writes h8mail_config.ini in the current directory):
h8mail -g
# Then uncomment and fill keys under its [h8mail] section, e.g.:
# hibp = YOUR_KEY
 
# Domain search: -t expects email targets unless a custom query type is given;
# -q domain is supported by premium APIs configured in the config file
h8mail -t example.test -q domain -c h8mail_config.ini
 
# Output to file (CSV)
h8mail -t employee@example.test -c h8mail_config.ini --output results.csv
```

### OSINT VM Setup (Trace Labs / Kali)

For a fully pre-configured Linux OSINT environment:

```bash
# Kali Linux - includes most OSINT tools under information-gathering
sudo apt install kali-tools-information-gathering
 
# Key tools installed (per the metapackage dependencies):
# maltego, recon-ng, theharvester, nmap, masscan, smtp-user-enum,
# dmitry, fierce, dnsenum, dnsrecon, enum4linux, wafw00f
# (amass, spiderfoot, subfinder, gobuster, whatweb, nikto are separate packages)
 
# Trace Labs OSINT VM - specialized for investigations
# https://www.tracelabs.org/initiatives/osint-vm
# Based on Kali, adds investigation-specific tools and workflows
```

### Tool Platform Summary

| Tool | Windows | Linux | Notes |
|---|---|---|---|
| **Maltego** | ✅ native installer | ✅ AppImage/deb | Best on Windows - Java GUI |
| **SpiderFoot** | ✅ git clone + `pip install -r requirements.txt` | ✅ git clone / `apt install spiderfoot` (Kali) | Web UI on both |
| **Recon-ng** | ✅ git clone (or WSL/Kali) | ✅ `apt install recon-ng` | Console UI, Metasploit-like |
| **theHarvester** | ✅ git clone + `uv sync` | ✅ `apt install theharvester` | CLI, passive focused |
| **Shodan CLI** | ✅ `pip install` | ✅ `pip3 install` | Requires API key |
| **Censys CLI** | ✅ `pip install` | ✅ `pip3 install` | Requires API key |
| **amass** | ✅ binary/Go | ✅ `apt install` | Best passive subdomain tool |
| **subfinder** | ✅ Go binary | ✅ Go/apt | Fast, API-key driven |
| **trufflehog** | ✅ official v3 release binary (not pip: PyPI `trufflehog` is legacy v2) | ✅ install script | Secret scanning |
| **dnstwist** | ✅ `pip install` | ✅ `pip3/apt` | Brand monitoring |
| **h8mail** | ✅ `pip install` | ✅ `pip3 install` | Breach data hunting |
| **gobuster** | ✅ Go binary | ✅ `apt install` | DNS/dir brute force |
| **waybackurls** | ✅ Go binary | ✅ Go binary | Historical URL harvest |
| **gau** | ✅ Go binary | ✅ Go binary | URL harvest from multiple sources |
| **OSINT VM (Kali)** | ❌ (use WSL2 or VM) | ✅ native | Full pre-configured environment |

<a id="references"></a>
## 📚 References

- [OSINT Framework](https://osintframework.com/)
- [Bellingcat OSINT Toolkit](https://docs.google.com/spreadsheets/d/18rtqh8EG2q1xBo2cLNyhIDuK9jrPGwYr9DI2UncoqJQ/edit)
- [MITRE ATT&CK: Reconnaissance](https://attack.mitre.org/tactics/TA0043/)
- [SANS Posters (OSINT & DFIR)](https://www.sans.org/posters/)
- [IntelTechniques](https://inteltechniques.com/tools/)
- [Trace Labs project repositories](https://github.com/tracelabs)
- [OSINT Curious](https://osintcurio.us/)
- [Maltego](https://www.maltego.com/)
- [SpiderFoot](https://github.com/smicallef/spiderfoot)
- [Recon-ng](https://github.com/lanmaster53/recon-ng)
- [theHarvester](https://github.com/laramies/theHarvester)
- [amass](https://github.com/owasp-amass/amass)
- [trufflehog](https://github.com/trufflesecurity/trufflehog)
- [dnstwist](https://github.com/elceef/dnstwist)
- [Shodan CLI](https://cli.shodan.io/)
- [Censys CLI](https://github.com/censys/censys-python)
- [vx-underground](https://vx-underground.org) · [GitHub](https://github.com/vxunderground)

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Tradecraft section index
- [../OSINT/OSINT_GUIDE.md](../OSINT/OSINT_GUIDE.md) - Full OSINT methodology and tools catalog
- [../OSINT/OSINT_TOOLS_CATALOG.md](../OSINT/OSINT_TOOLS_CATALOG.md) - Comprehensive tool list
- [../ReverseEngineering/vx-underground.md](../ReverseEngineering/vx-underground.md) - Malware samples and APT report library, safe intake workflow
- [../AI/offensive_ai.md](../AI/offensive_ai.md) - AI-augmented OSINT and recon
- [../AI/AnythingLLM/flow-domain_recon.md](../AI/AnythingLLM/flow-domain_recon.md) - Automated OSINT AgentFlow

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
