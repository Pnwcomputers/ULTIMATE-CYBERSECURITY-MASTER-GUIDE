# 🎯 Threat-Intel API Integration Pattern

> [!NOTE]
> This is a **design reference**, not a released tool. It describes how a private cyberdeck build can call third-party threat-intelligence services safely. No application code, keys or live configuration are published here. Provider details were checked against each provider's public documentation in December 2026 where reachable (✓). Rows marked ⚠ relied on secondary references for at least one operation. Re-verify every provider against its current documentation before you depend on it.

[Cyberdeck Home](../README.md) · [Orchestrated Runs](ORCHESTRATED_RUNS.md) · [Updates & Operations](UPDATES_AND_OPERATIONS.md) · [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md) · [Implementation Roadmap](IMPLEMENTATION_ROADMAP.md)

<a id="purpose"></a>
## 🎯 Purpose

Field and remote assessments benefit from quick context about an IP, domain, URL, file hash or product version. That context comes from reputation feeds, internet-scan datasets, malware sandboxes and breach indexes. A deck can query many of these from one command or one local portal panel. The risks are leaked API keys, client data disclosed to third parties, and "reputation" being mistaken for a confirmed finding.

**Principle:** lookups go to the *provider's* API, never to a client asset. Results are **unconfirmed context**, never findings.

<a id="recommended-architecture"></a>
## 🏗️ Recommended Architecture

| Component | Responsibility |
| --- | --- |
| Key loader | Reads a **gitignored** local key file with owner-only permissions (`chmod 600`); refuses group/world-readable or symlinked files; allows per-key environment overrides |
| HTTP client | HTTPS only by default; **never follows redirects**, so a key is not replayed to another host; caps response size and time |
| Indicator detection | Auto-detects IP, domain, URL, hash (MD5/SHA-1/SHA-256/SHA-512), email, phone, wallet address; accepts defanged input (`hxxp`, `[.]`) |
| Provider registry | One declaration per service: credentials, supported indicator types, submissions, summary function, a `verified` flag |
| Engine | Fans out to every configured provider for the detected type, in parallel, with per-provider pacing |
| Cache & audit | Local SQLite cache with a TTL and daily call counts; an append-only audit log of provider, type, indicator and status, **never keys** |
| Exports | Table, JSON, Markdown and self-contained HTML (escape all provider-supplied text) |
| Case binding (optional) | Writes the export into the engagement folder with a SHA-256 and a journal entry, labeled as third-party context |

<a id="guardrails-to-build-in"></a>
## 🛠️ Guardrails To Build In

| Guardrail | Why |
| --- | --- |
| Refuse private/reserved IPs before any request | Prevents leaking internal topology to third parties |
| Personal-data providers off by default | Breach, email, phone, name and torrent-history lookups need a separate, lawful purpose and explicit opt-in |
| Plaintext-HTTP providers off by default | Some free tiers only offer `http://`, which exposes the key on the network |
| Submissions require explicit confirmation | Uploading or submitting sends data to the provider |
| Uploads need a second "shared publicly" acknowledgement | Public sandboxes can make submitted files available to other users; never upload client files without written permission |
| Passive analysis only | Do not wire provider features that actively probe a target (on-demand scans, active "probe" modes) |
| Per-provider pacing tuned to free tiers | Avoids bans and quota burn (some public tiers allow only a few requests per minute) |
| Keys scrubbed from errors and logs | Provider error bodies can echo credentials |
| `verified` flag per operation plus a live self-test | Endpoints change; a self-test with benign samples (for example `8.8.8.8`, `example.com`, the EICAR test hash) proves each key and route before field use |

> [!WARNING]
> **Never commit the key file.** Name it so an existing ignore rule covers it (for example `config/local*.json`), and confirm with `git check-ignore -v <file>` before adding keys. A private repository reduces exposure but does not remove it: every clone, connected app and CI runner with repository access can read committed secrets, and they remain in history after deletion. If keys were committed, move them to the ignored file, stop tracking the old one, and rotate anything paid or password-based.

<a id="provider-catalog"></a>
## 🗂️ Provider Catalog

`*` = personal-data lookup (opt-in only). Keys: whether the service needs an account key for the listed lookups.

| Service | Category | Lookups | Submissions | Key | Docs check |
| --- | --- | --- | --- | --- | --- |
| [Censys Platform](https://docs.censys.com/reference/get-started) | Exposure / scan data | ip | — | required | ✓ |
| [FullHunt](https://docs.fullhunt.io/) | Exposure / scan data | domain, ip | — | required | ✓ |
| [Netlas](https://docs.netlas.io/api-reference/) | Exposure / scan data | ip, domain | — | required | ✓ |
| [Shodan](https://developer.shodan.io/api) | Exposure / scan data | ip, domain, query | — | required | ✓ |
| [Shodan InternetDB (keyless)](https://internetdb.shodan.io/) | Exposure / scan data | ip | — | none | ⚠ |
| [ZoomEye](https://www.zoomeye.ai/doc) | Exposure / scan data | ip, domain, query | — | required | ✓ |
| [Abusix Mail Intelligence](https://docs.abusix.com/docs/abusix-mail/executing-dig-host-nslookup) | Reputation | ip | — | required | ✓ |
| [AlienVault / LevelBlue OTX](https://otx.alienvault.com/assets/static/external_api.html) | Reputation | ip, domain, hash, url | — | optional | ✓ |
| [BotScout](https://botscout.com/api.htm) | Reputation | ip, email*, username* | — | required | ✓ |
| [Criminal IP](https://search.criminalip.io/developer/api/get-asset-ip-report) | Reputation | ip | — | required | ✓ |
| [FraudGuard](https://docs.fraudguard.io/) | Reputation | ip | — | required | ⚠ |
| [GreyNoise Community](https://docs.greynoise.io/docs/using-the-greynoise-community-api) | Reputation | ip | — | optional | ✓ |
| [IPQualityScore](https://www.ipqualityscore.com/documentation/about-ipqs-apis/submitting-data-to-ipqs-apis) | Reputation | ip, url, email*, phone* | — | required | ⚠ |
| [NIST NVD (CVE API 2.0)](https://nvd.nist.gov/developers/vulnerabilities) | Reputation | query | — | optional | ⚠ |
| [PhishStats](https://phishstats.info/api-docs) | Reputation | ip, domain, url | — | none | ⚠ |
| [Project Honey Pot http:BL](https://www.projecthoneypot.org/httpbl_api.php) | Reputation | ip | — | required | ✓ |
| [Pulsedive](https://docs.pulsedive.com/api/quickstart.md) | Reputation | ip, domain, url | analyze, analyze_result | optional | ✓ |
| [SANS Internet Storm Center](https://isc.sans.edu/api/) | Reputation | ip | — | none | ⚠ |
| [urlscan.io](https://docs.urlscan.io/apis/urlscan-openapi) | Reputation | ip, domain, url, hash | url, result | optional | ✓ |
| [VirusTotal](https://docs.virustotal.com/reference/overview) | Reputation | ip, domain, hash, url | url, file, analysis | required | ✓ |
| [abuse.ch URLhaus + MalwareBazaar](https://bazaar.abuse.ch/api/) | Malware & files | url, domain, ip, hash | — | required | ⚠ |
| [Hybrid Analysis](https://hybrid-analysis.com/docs/api/v2) | Malware & files | hash | url, file | required | ⚠ |
| [Koodous (Android)](https://docs.koodous.com/api/index.html) | Malware & files | hash | — | required | ⚠ |
| [OPSWAT MetaDefender Cloud](https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4) | Malware & files | hash, ip, domain, url | file, result | required | ✓ |
| [ThreatFox (abuse.ch)](https://threatfox.abuse.ch/api/) | Malware & files | ip, domain, url, hash | ioc | required | ⚠ |
| [DNSDumpster](https://dnsdumpster.com/developer/) | DNS / WHOIS | domain | — | required | ✓ |
| [host.io](https://host.io/docs) | DNS / WHOIS | domain, ip | — | required | ✓ |
| [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io/docs/fetch-subdomains) | DNS / WHOIS | domain | — | required | ✓ |
| [SecurityTrails](https://docs.securitytrails.com/docs/authentication) | DNS / WHOIS | domain | — | required | ✓ |
| [ViewDNS.info](https://viewdns.info/api/reverse-ip-lookup/) | DNS / WHOIS | ip, domain | iphistory | required | ⚠ |
| [WhoisXML API](https://whois.whoisxmlapi.com/documentation/making-requests) | DNS / WHOIS | domain, ip, email* | — | required | ✓ |
| [WHOXY](https://www.whoxy.com/reverse-whois/) | DNS / WHOIS | domain, email*, name*, query | — | required | ✓ |
| [ipapi.co](https://ipapi.co/api/) | Geolocation | ip | — | optional | ⚠ |
| [IPinfo (Lite)](https://ipinfo.io/developers) | Geolocation | ip | — | required | ✓ |
| [ipregistry](https://ipregistry.co/docs/authentication) | Geolocation | ip | — | required | ⚠ |
| [ipstack](https://ipstack.com/free-ip-api/) | Geolocation | ip | — | required | ✓ |
| [Have I Been Pwned](https://haveibeenpwned.com/API/v3) | Breach (personal data) | email* | — | required | ✓ |
| [Intelligence X](https://help.intelx.io/api/) | Breach (personal data) | email*, domain*, ip*, url*, query* | — | required | ✓ |
| [Leak-Lookup](https://leak-lookup.com/docs/search) | Breach (personal data) | email*, username*, domain*, ip* | — | required | ✓ |
| [Abstract API (Email Validation)](https://docs.abstractapi.com/api/email-validation) | Identity (personal data) | email* | — | required | ✓ |
| [FullContact](https://docs.fullcontact.com/docs/getting-started-with-enrich-1) | Identity (personal data) | email*, domain | — | required | ⚠ |
| [Hunter.io](https://hunter.io/api-documentation/v2) | Identity (personal data) | domain*, email* | — | required | ✓ |
| [I Know What You Download](https://iknowwhatyoudownload.com/en/api/) | Identity (personal data) | ip* | — | required | ⚠ |
| [NameAPI](https://www.nameapi.org/fileadmin/apidocs/rest/v5.3/nameapi-rest-documentation.html) | Identity (personal data) | email, name* | — | required | ⚠ |
| [Numverify](https://numverify.com/) | Identity (personal data) | phone* | — | required | ⚠ |
| [Etherscan (API V2)](https://docs.etherscan.io/introduction) | Blockchain | eth | — | required | ✓ |
| [Pastebin](https://pastebin.com/doc_api) | Paste | — | paste | required | ✓ |

### Service Notes

- **abuse.ch** (URLhaus, MalwareBazaar, ThreatFox) requires an `Auth-Key` header from the abuse.ch authentication portal; one key covers all three.
- **Censys** uses the Platform API v3 with a Personal Access Token (`Authorization: Bearer`); legacy API ID/secret pairs are a different API.
- **Etherscan** uses the V2 multichain endpoint with a `chainid` parameter.
- **Pastebin** has no search API. Its scraping API needs a paid plan plus a whitelisted IP, so only paste creation is practical. Without a user key, pastes are anonymous "guest" pastes you cannot delete later.
- **AbstractAPI** issues a separate key per product (email validation, IP geolocation and so on).
- **DNS-list services** (Project Honey Pot http:BL, Abusix) put the key inside the DNS query name. The query goes to whatever resolver the host uses, so use a trusted resolver.
- **NVD** keyword search of an identified product plus version (for example `OpenSSH 8.2p1`) returns *possible* CVEs; version strings from service banners are often inexact.

<a id="acceptance-checks"></a>
## ✅ Acceptance Checks

Add these to the [acceptance matrix](ACCEPTANCE_TESTS.md):

| Check | Pass condition |
| --- | --- |
| Key hygiene | `git check-ignore` confirms the key file is ignored; loader refuses a world-readable copy |
| Live self-test | Every configured provider answers its benign sample or fails with a recorded reason |
| Private-address refusal | Lookup of an RFC 1918 address is rejected before any network call |
| Personal-data gate | Breach/identity providers are skipped unless explicitly enabled |
| Submission gate | Upload without both confirmations is refused; the audit log records the attempt without the key |

## 📎 See Also

- [One-Click Orchestrated Runs & Result-Driven Pivots](ORCHESTRATED_RUNS.md)
- [Updates, Launchers & Headless Operation](UPDATES_AND_OPERATIONS.md)
- [Evidence, Privacy & Integrity](EVIDENCE_AND_PRIVACY.md)
- [Public Reference To Private Implementation](IMPLEMENTATION_ROADMAP.md)
- [Acceptance & Qualification Matrix](ACCEPTANCE_TESTS.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
