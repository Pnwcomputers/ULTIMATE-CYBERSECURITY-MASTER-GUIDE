# 🛠️ Core OSINT Toolkit

**Section index:** [OSINT Investigator Playbook — Case Management & Evidence Collection](README.md)
The playbook integrates the following industry-standard tools for deep reconnaissance:

## 🎯 Purpose

List the tools and API services the OSINT playbook uses, with setup notes.

| Tool | Category | Primary Function |
| :--- | :--- | :--- |
| [**theHarvester**](https://github.com/laramies/theHarvester) | Recon | Email, subdomain, and host harvesting. |
| [**Sherlock**](https://github.com/sherlock-project/sherlock) | Social | Username search across 400+ platforms. |
| [**Recon-ng**](https://github.com/lanmaster53/recon-ng) | Framework | Modular web-reconnaissance and data management. |
| [**Amass**](https://github.com/owasp-amass/amass) | Infrastructure | In-depth DNS enumeration and attack surface mapping. |
| [**SpiderFoot**](https://github.com/smicallef/spiderfoot) | Automation | Automated OSINT collection from 100+ sources. |
| [**Maltego**](https://www.maltego.com/) | Analysis | Visual link analysis and relationship mapping. |
| [**Photon**](https://github.com/s0md3v/Photon) | Crawler | High-speed extraction of URLs, keys, and files. |
| [**H8mail**](https://github.com/khast3x/h8mail) | Breach | Email breach hunting and credential leak analysis. |
| [**Holehe**](https://github.com/megadose/holehe) | Verification | Email-to-account registration enumeration. |
| [**PhoneInfoga**](https://github.com/sundowndev/phoneinfoga) | Phone | Phone number intelligence and carrier tracking. |

## 🔑 Configuration & APIs

For provider-specific HTTP examples, privacy warnings, access models and the current URLhaus Auth-Key caveat, see the [curated Security API Catalog](../../Documentation/security-public-api-catalog.md). This page lists OSINT services; listing a provider is not proof that the current script authenticates successfully.
Configure keys with `bash osint_investigator.sh --config`; this writes to the private, permission-restricted `${HOME}/.config/osint-investigator/api_keys.conf`. The threat-feed checker requires separate `URLHAUS_AUTH_KEY`, `THREATFOX_AUTH_KEY`, and `MALWAREBAZAAR_AUTH_KEY` values for those feeds. Do not commit the private file. A provider listed below is not necessarily queried by the current scripts.
~~~mermaid
flowchart LR
    A[Analyst supplies an IOC] --> B[Type is detected or selected]
    B --> C[Only compatible feeds are queried]
    D[Private API keys] -. sent only to providers that require them .-> C
    C --> E[Per-feed response and status]
    E --> F{Result available?}
    F -->|Positive match| G[Review source and evidence]
    F -->|No match| H[No positive result; not cleared]
    F -->|Skipped, failed, or unavailable| I[Unknown / unverified]
~~~

The diagram describes the checker’s reporting limits: a missing key, error, or empty response does not establish that an indicator is safe.

### 1. Primary Intelligence & Threat Recon
* [**Shodan**](https://www.shodan.io/): IoT and Device Search
* [**VirusTotal**](https://www.virustotal.com/): Malware and URL Intelligence
* [**Censys**](https://censys.com/): Host & Certificate Intelligence (use the Censys Platform at platform.censys.io; Legacy Search and its API were decommissioned on September 30, 2026)
* [**SecurityTrails**](https://securitytrails.com/): DNS & Domain History
* [**ZoomEye**](https://www.zoomeye.ai/): Cyberspace Search Engine
* [**Criminal IP**](https://www.criminalip.io/): CTI & IP Scoring

### 2. Scanning & Asset Discovery
* [**FullHunt**](https://fullhunt.io/): Attack Surface Mapping
* [**Netlas**](https://netlas.io/): Internet Scanning Data
* [**ProjectDiscovery**](https://projectdiscovery.io/): Nuclei & Cloud Automation

### 3. Email, Breach & Identity
* [**HaveIBeenPwned**](https://haveibeenpwned.com/API/Key): Data Breach Intelligence
* [**Hunter.io**](https://hunter.io/): Professional Email Discovery
* [**EmailRep**](https://github.com/sublime-security/emailrep.io#detailed-usage): Email address reputation API documentation
* [**Intelligence X**](https://intelx.io/): Deep Web & Archive Search
* [**LeakLookup**](https://leak-lookup.com/): Credential Breach Search

### 4. Domain & Infrastructure
* [**WhoisXML API**](https://www.whoisxmlapi.com/): WHOIS Data & Domain Research
* [**DNSDumpster**](https://dnsdumpster.com/): DNS Mapping
* [**URLScan.io**](https://urlscan.io/): Website Analysis

### 5. Phone & Identity Verification
* [**Numverify**](https://numverify.com/): Phone Validation
* [**Veriphone**](https://veriphone.io/): Global Phone Lookup
* [**AbstractAPI**](https://www.abstractapi.com/): Identity & Location Validation

### 6. Blockchain & Abuse Tracking
* [**Etherscan**](https://etherscan.io/): Ethereum Explorer
* [**BlockCypher**](https://www.blockcypher.com/): Multi-chain Crypto Data
* [**AbuseIPDB**](https://www.abuseipdb.com/): IP Reputation & Blacklist Reporting

<a id="see-also"></a>
## 📎 See Also

- [OSINT Investigation Procedures Guide](./investigation_guide.md)
- [Core OSINT Toolkit](../OSINT_TOOLS_CATALOG.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
