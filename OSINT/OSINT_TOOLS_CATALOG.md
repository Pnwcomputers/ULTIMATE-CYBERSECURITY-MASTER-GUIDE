# 🛠️ Core OSINT Toolkit

**Additional OSINT catalogue:** [Bellingcat Toolkit and evidence verification](bellingcat-source-verification.md) helps select research tools and distinguish independent sources from reposts; listed providers are not automatically vetted.

**Source expansion:** [Awesome OSINT List curated workflows](awesome-osint-list-curated.md) add ICIJ/OCCRP records, geolocation/imagery, ADS-B/maritime context and verification tools not already in this install-focused catalog.

## 🎯 Purpose

Reference catalog of OSINT tools relevant to the Investigator Playbook. The current shell menu is a **prototype** and does not automatically run or integrate these tools; verify each tool's current support, license and installation guidance separately.

## ⚙️ Function

Documents each tool in the OSINT toolkit: theHarvester, Maltego, Shodan CLI, Recon-ng, SpiderFoot, OSINT Framework, Sherlock, Holehe, PhotonCrawler, and domain/IP/email/phone-specific tools - with installation commands and primary use cases.

## 🏆 Goal

Serve as a starting point for manual tool selection and verification. Listing installation examples does not certify current compatibility, enabled APIs or an automated investigator workflow.

## 📋 When To Use

- Installing the OSINT toolkit on a new system
- Looking up the purpose and usage of a specific OSINT tool
- Deciding which tool to use for a specific data type during an investigation

### Select A Tool And Preserve The Result

```mermaid
flowchart LR
    question["Define the research question and lawful scope"] --> data{"What public data is relevant?"}
    data -->|Domains and infrastructure| infra["Choose DNS, certificate, or exposure-data sources"]
    data -->|People or accounts| identity["Choose public-profile or username-search sources"]
    data -->|Images, video, or locations| media["Choose media metadata or geolocation sources"]
    data -->|Historical records| archive["Choose public records or web-archive sources"]
    infra --> verify["Corroborate important claims with independent sources"]
    identity --> verify
    media --> verify
    archive --> verify
    verify --> evidence["Record URL, collection time, tool/version, limits, and artifact hash"]
```

*This is a selection aid, not an automated workflow or assurance that a listed source is complete, current, or authoritative. Use only sources and collection methods allowed by the case scope.*

The catalog lists the following tools for manual selection and review. Their presence here does not mean the Playbook invokes or integrates them:

| Tool | Category | Primary Function |
| :--- | :--- | :--- |
| [**theHarvester**](https://github.com/laramies/theHarvester) | Recon | Email, subdomain, and host harvesting. |
| [**Sherlock**](https://github.com/sherlock-project/sherlock) | Social | Username search across configured services; results require independent identity verification. |
| [**UserSearch**](https://usersearch.com/) (Analytix Labs Ltd) | Hosted OSINT | Web-based research service; vendor lists free username and email searches with an account, and paid plans/credits for premium sources. Review provider privacy terms, use within lawful scope, and independently corroborate results. |
| [**Xquik**](https://github.com/Xquik-dev/x-twitter-scraper) | Social | X/Twitter search, profile lookup, follower export, and monitoring. |
| [**twtData Bot Detector**](https://twtdata.com/bot-detector/) (twtData) | Social | Paid hosted X/Twitter follower audit; vendor states it scores followers from public profile signals and exports flagged accounts as CSV. Review provider terms, use within lawful scope, and independently verify flagged accounts. |
| [**Recon-ng**](https://github.com/lanmaster53/recon-ng) | Framework | Modular web-reconnaissance and data management. |
| [**Amass**](https://github.com/owasp-amass/amass) | Infrastructure | In-depth DNS enumeration and attack surface mapping. |
| [**SpiderFoot**](https://github.com/smicallef/spiderfoot) | Automation | Automated OSINT collection using configured modules and sources; coverage changes with module and provider availability. |
| [**Maltego**](https://www.maltego.com/) | Analysis | Visual link analysis and relationship mapping. |
| [**Photon**](https://github.com/s0md3v/Photon) | Crawler | High-speed extraction of URLs, keys, and files. |
| [**H8mail**](https://github.com/khast3x/h8mail) | Breach | Email breach hunting and credential leak analysis. |
| [**Holehe**](https://github.com/megadose/holehe) | Verification | Email-to-account registration enumeration. |
| [**PhoneInfoga**](https://github.com/sundowndev/phoneinfoga) | Phone | Phone number intelligence and carrier tracking. |
| [**Maigret**](https://github.com/soxoj/maigret) | Enumeration | Username search with profile parsing and metadata extraction. |
| [**Blackbird**](https://github.com/antoniaci/blackbird) | Enumeration | Username and public email-account association research; independently confirm identity matches. |
| [**WhatsMyName**](https://github.com/WebBreacher/WhatsMyName#the-project-has-closed) | Historical | The maintainers closed and archived the project on November 9, 2026. Its website and catalog entries may be stale. |
| [**yt-dlp**](https://github.com/yt-dlp/yt-dlp) | Capture | Video + platform metadata download (TikTok, YouTube, and many others). |
| [**gallery-dl**](https://github.com/mikf/gallery-dl) | Capture | Bulk image/media download across many social platforms. |
| [**Instaloader**](https://instaloader.github.io/) | Capture | Instagram profile and media capture (login required for most targets). |
| [**waybackpy**](https://github.com/akamhy/waybackpy) / [gau](https://github.com/lc/gau) | Recovery | Historical and deleted content recovery via web archives. |
| [**memory.lo**l](https://github.com/travisbrown/memory.lol) | Recovery | X/Twitter handle-history and numeric-ID correlation. |
| [**ExifTool**](https://exiftool.org/) | Metadata | Metadata extraction from downloaded media. |
| [**Argus**](https://github.com/divinelabio/Argus) | Recon | A python-based toolkit for Information Gathering & Reconnaissance |

## 🔑 Configuration & APIs

**Additional provider references:** [Security API Catalog and Integration Cookbook](../Documentation/security-public-api-catalog.md) maps documented services to authorized OSINT, incident response and vulnerability workflows. The upstream directory's free-tier tags may be stale; verify official access and rate limits. In particular, [URLhaus documents Auth-Key requirements](https://urlhaus-api.abuse.ch/); the threat-feed script sends `URLHAUS_AUTH_KEY` as the `Auth-Key` header and skips the feed when it is unset.
The framework leverages several high-authority databases. Ensure your API keys are configured in `${HOME}/.config/osint-investigator/api_keys.conf`:

### API-Key Providers — _Free Only_

#### SpiderFoot
Third-party services mainline SpiderFoot (`smicallef/spiderfoot`) can query on a **free** tier — every entry is a module flagged `apikey` whose access model is free. Commercial-only and private/invite providers are excluded. Tags: **key** = free tier needs a key · **key optional** = works without one, a key raises limits.

#### 1. Internet Scanning & ATTACK Surface
* [**SHODAN**](https://www.shodan.io/): Obtain information from SHODAN about identified IP addresses. *(Free tier · key)*
* [**Censys**](https://censys.com/): Obtain host information from Censys.io. *(Free tier · key)*
* **BinaryEdge (legacy)**: The old app URL no longer resolves to the service. Check [Coalition’s transition FAQ](https://help.coalitioninc.com/?article=binaryedge-transition-faq-34383910057371) for availability and account changes.
* [**Onyphe**](https://www.onyphe.io): Check Onyphe data (threat list, geo-location, pastries, vulnerabilities)  about a given IP. *(Free tier · key)*
* [**LeakIX**](https://leakix.net/): Search LeakIX for host data leaks, open ports, software and geoip. *(Free · key)*
* [**FullHunt**](https://fullhunt.io/): Identify domain attack surface using FullHunt API. *(Free tier · key)*
* [**NetworksDB**](https://networksdb.io/): Search NetworksDB.io API for IP address and domain information. *(Free tier · key)*
* [**ProjectDiscovery**](https://projectdiscovery.io/): Nuclei & Cloud Automation
* [**Netlas**](https://netlas.io/): Internet Scanning Data

#### 2. DNS, Domain, WHOIS & Certificates
* [**SecurityTrails**](https://securitytrails.com/): Obtain Passive DNS and other information from SecurityTrails. *(Free tier · key)*
* [**DNSDB**](https://www.domaintools.com/products/farsight-dnsdb/): Query Farsight DNSDB for historical and passive DNS data. *(Farsight Security was acquired by DomainTools in 2021; the old farsightsecurity.com domain no longer resolves.)* *(Free tier · key)*
* [**CIRCL.LU**](https://www.circl.lu/): Obtain information from CIRCL.LU's Passive DNS and Passive SSL databases. *(Free · key)*
* [**Microsoft Defender threat intelligence**](https://github.com/MicrosoftDocs/learn/blob/5a943178128ea3434b1df90fd8d842b1bbc08054/learn-pr/wwl-sci/describe-threat-protection-with-microsoft-365-defender/includes/6b-describe-defender-threat-intelligence.md): Microsoft set August 1, 2026 as the retirement date for the standalone Defender TI product. Microsoft documents the transition to Defender XDR and Sentinel through the Defender portal. Confirm tenant permissions and licensing before assuming access to historical DNS or certificate data.
* [**Host.io**](https://host.io): Obtain information about domain names from host.io. *(Free tier · key)*
* [**Zetalytics**](https://zetalytics.com/): Query the Zetalytics database for hosts on your target domain(s). *(Free tier · key)*
* [**NetAPI**](https://netapi.com/zonefiles-io-api/): Domain query API compatible with the former ZoneFile.io API (zonefiles.io was shut down in August 2025). *(Free tier · key)*
* [**CertSpotter**](https://sslmate.com/certspotter/): Gather information about SSL certificates from SSLMate CertSpotter API. *(Free tier · key)*
* [**ViewDNS.info**](https://viewdns.info/): Identify co-hosted websites and perform reverse Whois lookups using ViewDNS.info. *(Free tier · key)*
* [**JsonWHOIS.com**](https://jsonwhois.com): Search JsonWHOIS.com for WHOIS records associated with a domain. *(Free tier · key)*
* **SpyOnWeb (historical reference; unavailable/unverified):** Previous service URL is insecure and could not be verified. Use [ViewDNS](https://viewdns.info/) or another approved provider for co-host research; corroborate results independently.
* [**WhoisXML API**](https://www.whoisxmlapi.com/): WHOIS Data & Domain Research
* [**DNSDumpster**](https://dnsdumpster.com/): DNS Mapping
* [**URLScan.io**](https://urlscan.io/): Website Analysis

#### 3. Threat Intelligence & IP/DOMAIN Reputation
* [**VirusTotal**](https://www.virustotal.com/): Obtain information from VirusTotal about identified IP addresses. *(Free tier · key)*
* [**AbuseIPDB**](https://www.abuseipdb.com): Check if an IP address is malicious according to AbuseIPDB.com blacklist. *(Free tier · key)*
* [**AlienVault OTX**](https://otx.alienvault.com/): Obtain information from AlienVault Open Threat Exchange (OTX). *(Free tier · key)*
* [**GreyNoise**](https://greynoise.io/): Obtain IP enrichment data from GreyNoise. *(Free tier · key)*
* [**GreyNoise Community**](https://greynoise.io/): Obtain IP enrichment data from GreyNoise Community API. *(Free tier · key)*
* [**Pulsedive**](https://pulsedive.com/): Obtain information from Pulsedive's API. *(Free tier · key)*
* [**XForce Exchange**](https://exchange.xforce.ibmcloud.com/): Obtain IP reputation and passive DNS information from IBM X-Force Exchange. *(Free tier · key)*
* [**Fraudguard**](https://fraudguard.io/): Obtain threat information from Fraudguard.io. *(Free tier · key)*
* [**MalwarePatrol**](https://www.malwarepatrol.net/): Searches malwarepatrol.net's database of malicious URLs/IPs. *(Free tier · key)*
* [**MetaDefender**](https://metadefender.opswat.com/): Search MetaDefender API for IP address and domain IP reputation. *(Free tier · key)*
* **Threat Jammer**: IP reputation service. *(Discontinued: as of 2026-12-10 the threatjammer.com domain serves unrelated online-gambling content, not Threat Jammer. Do not visit it or send API keys or data to it.)*
* [**Hybrid Analysis**](https://www.hybrid-analysis.com): Search Hybrid Analysis for domains and URLs related to the target. *(Free · key)*
* [**Koodous**](https://koodous.com/apks/): Search Koodous for mobile apps. *(Free tier · key)*
* [**Project Honey Pot**](https://www.projecthoneypot.org/): Query the Project Honey Pot database for IP addresses. *(Free · key)*
* [**BotScout**](https://botscout.com/): Searches BotScout.com's database of spam-bot IP addresses and e-mail addresses. *(Free · key optional)*
* [**Abusix Mail Intelligence**](https://github.com/abusix/abusix-rsync-helper/blob/0d6d6be6bb8e3283a19739ffea4d4757a4163a2d/README.md): Publisher information for DNS blocklist zone downloads and the separate public look-up service. Check the access requirements for the service you use.
* [**IPQualityScore**](https://www.ipqualityscore.com/): Determine if target is malicious using IPQualityScore API. *(Free tier · key)*
* [**ZoomEye**](https://www.zoomeye.ai/): Cyberspace Search Engine (the legacy `zoomeye.org` domain is currently returning a server error; `zoomeye.ai` is the actively promoted current domain)
* [**Criminal IP**](https://www.criminalip.io/): CTI & IP Scoring
* [**Google SafeBrowsing**](https://developers.google.com/safe-browsing/v4/lookup-api): Check if the URL is included on any of the Safe Browsing lists. *(Free · key)*

#### 4. IP Geolocation & Network Data
* [**IPInfo.io**](https://ipinfo.io): Identifies the physical location of IP addresses identified using ipinfo.io. *(Free tier · key)*
* [**ipstack**](https://ipstack.com/): Identifies the physical location of IP addresses identified using ipstack.com. *(Free tier · key)*
* [**ipapi.com**](https://ipapi.com/): Queries ipapi.com to identify geolocation of IP Addresses using ipapi.com API. *(Free tier · key)*
* [**ipregistry**](https://ipregistry.co/): Query the ipregistry.co database for reputation and geo-location. *(Free tier · key)*
* [**Focsec**](https://focsec.com/): Look up IP address information from Focsec. *(Free tier · key)*
* [**Google Maps**](https://cloud.google.com/maps-platform/): Identifies potential physical addresses and latitude/longitude coordinates. *(Free tier · key)*

#### 5. Email, Breach & Credential Intelligence
* [**Leak-Lookup**](https://leak-lookup.com/): Searches Leak-Lookup.com's database of breaches. *(Free · key)*
* [**IntelligenceX**](https://intelx.io/): Obtain information from IntelligenceX about identified IP addresses, domains, e-mail addresses and phone numbers. *(Free tier · key)*
* [**PasteBin**](https://pastebin.com/): PasteBin search (via Google Search API) to identify related content. *(Depends on the Google Custom Search JSON API, which is closed to new customers and ends January 1, 2027.)*
* [**Trashpanda**](https://got-hacked.wtf): Queries Trashpanda to gather intelligence about mentions of target in pastesites. *(Check the project site for current API access and terms.)*
* [**Grayhat Warfare**](https://buckets.grayhatwarfare.com/): Find bucket names matching the keyword extracted from a domain from Grayhat API. *(Free tier · key)*
* [**Hunter.io**](https://hunter.io/): Check for e-mail addresses and names on hunter.io. *(Free tier · key)*
* [**EmailRep**](https://github.com/sublime-security/emailrep.io#detailed-usage): Publisher documentation for email address reputation lookups. Verify current access requirements before use.
* [**EmailCrawlr**](https://emailcrawlr.com/): Search EmailCrawlr for email addresses and phone numbers associated with a domain. *(Check the vendor site for current availability and pricing.)*
* [**Snov**](https://snov.io/): Gather available email IDs from identified domains. *(Free tier · key)*
* [**Clearbit**](https://clearbit.com/): Check for names, addresses, domains and more based on lookups of e-mail addresses on clearbit.com. *(Clearbit has joined HubSpot; its free tools were discontinued on April 30, 2025 per the [Clearbit changelog](https://clearbit.com/changelog/2025-02-13). Check HubSpot for current paid access.)*
* [**FullContact**](https://www.fullcontact.com): Gather domain and e-mail information from FullContact.com API. *(Free tier · key)*
* [**NameAPI**](https://www.nameapi.org/): Check whether an email is disposable. *(Free tier · key)*
* [**HaveIBeenPwned**](https://haveibeenpwned.com/API/Key): Data Breach Intelligence
* [**Intelligence X**](https://intelx.io/): Deep Web & Archive Search
* [**LeakLookup**](https://leak-lookup.com/): Credential Breach Search

#### 6. Web Tech, Company & Search
* [**BuiltWith**](https://builtwith.com/): Query BuiltWith.com's Domain API for information about your target's web technology stack, e-mail addresses and more. *(Free tier · key)*
* [**WhatCMS**](https://whatcms.org/): Check web technology using WhatCMS.org API. *(Free tier · key)*
* [**Bing**](https://www.bing.com/): Obtain information from bing to identify sub-domains and links. *(Retired: Microsoft [retired the public Bing Search APIs on August 11, 2025](https://learn.microsoft.com/en-us/lifecycle/announcements/bing-search-api-retirement); this module no longer has a supported key source.)*
* [**Bing (Shared IPs)**](https://www.bing.com/): Search Bing for hosts sharing the same IP. *(Retired with the Bing Search APIs on August 11, 2025.)*
* [**Google**](https://developers.google.com/custom-search): Obtain information from the Google Custom Search API to identify sub-domains and links. *(Existing keys only: Google's [Custom Search JSON API overview](https://developers.google.com/custom-search/v1/overview) states it is closed to new customers and will be discontinued on January 1, 2027.)*
* [**OpenCorporates**](https://opencorporates.com): Look up company information from OpenCorporates. *(Free · key optional)*
* [**StackOverflow**](https://www.stackexchange.com): Search StackOverflow for any mentions of a target domain. Returns potentially related information. *(Free · key optional)*
* [**Ahmia**](https://ahmia.fi/): Search the Tor network for onion services mentioning the target. *(Replaces the defunct Onion.link / "Onion City" Tor2web gateway — most Tor2web services shut down after the Tor Project deprecated Tor2web in 2019.)* *(Free)*

#### 7. Phone Number Intelligence
* [**numverify**](https://numverify.com/): Lookup phone number location and carrier information from numverify.com. *(Free tier · key)*
* [**Twilio**](https://www.twilio.com/): Obtain information from Twilio about phone numbers. Ensure you have the Caller Name add-on installed in Twilio. *(Free tier · key)*
* [**TextMagic**](https://www.textmagic.com/): Obtain phone number type from TextMagic API. *(Free tier · key)*
* [**NeutrinoAPI**](https://www.neutrinoapi.com/): Search NeutrinoAPI for phone location information, IP address information, and host reputation. *(Free tier · key)*
* [**AbstractAPI**](https://app.abstractapi.com/): Look up domain, phone and IP address information from AbstractAPI. *(Free · key optional)*
* [**Veriphone**](https://veriphone.io/): Global Phone Lookup

#### 8. Social Media & Identity
* [**Social Media Profile Finder**](https://developers.google.com/custom-search): Tries to discover the social media profiles for human names identified. *(Depends on the Google Custom Search JSON API, which is closed to new customers and ends January 1, 2027.)*

* [**Blackbird**](https://github.com/antoniaci/blackbird): Public username/email association research; verify every identity match manually and respect site terms. *(Open source)*

#### 9. Cryptocurrency & Blockchain
* [**Etherscan**](https://etherscan.io): Queries etherscan.io to find the balance of identified ethereum wallet addresses. *(Free · key optional)*
* [**BitcoinAbuse**](https://www.bitcoinabuse.com/): Legacy Bitcoin abuse-report database. [TRM Labs acquired it in October 2023](https://www.globenewswire.com/news-release/2023/10/11/2758400/0/en/TRM-Labs-Acquires-Bitcoinabuse-com.html) to fold its reports into [Chainabuse](https://www.chainabuse.com/); use Chainabuse for current reports.
* [**Bitcoin Who's Who**](https://bitcoinwhoswho.com/): Check for Bitcoin addresses against the Bitcoin Who's Who database of suspect/malicious addresses. *(Free tier · key)*
* [**BlockCypher**](https://www.blockcypher.com/): Multi-chain Crypto Data

#### 10. Torrent, P2P & Wireless
* [**Iknowwhatyoudownload.com**](https://iknowwhatyoudownload.com/en/peer/): Check iknowwhatyoudownload.com for IP addresses that have been using torrents. *(Free tier · key)*
* [**WiGLE**](https://wigle.net/): Query WiGLE to identify nearby WiFi access points. *(Free · key)*
* [**OUI Master Database**](https://github.com/Ringmast4r/OUI-Master-Database): Enrich observed MAC addresses with vendor prefixes; randomized/local MACs are unreliable for attribution. Use with [authorized surveying](../Wardriving/README.md). *(Open source)*

---

### Related Files
- [README.md](README.md) - OSINT section index
- [OSINT_CHEATSHEET.md](OSINT_CHEATSHEET.md) - Quick command reference for these tools
- [Playbook/README.md](Playbook/README.md) - Playbook that orchestrates these tools
- [argus_osint.md](argus_osint.md) - Argus toolkit installation
- [Core OSINT Toolkit](./Playbook/tools_api.md)
- [Sherlock: Username OSINT, Verification & Ethical Investigation](./sherlock-guide.md)

## 📎 See Also

- [Bellingcat Toolkit & OSINT Source Verification](bellingcat-source-verification.md)
- [Awesome OSINT List — Curated Tools & Verification Workflows](awesome-osint-list-curated.md)
- [Security API Catalog & Integration Cookbook](../Documentation/security-public-api-catalog.md)
- [Comprehensive OSINT Investigator Cheat Sheet](OSINT_CHEATSHEET.md)
- [Argus Recon Toolkit - Installation Guide](argus_osint.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
