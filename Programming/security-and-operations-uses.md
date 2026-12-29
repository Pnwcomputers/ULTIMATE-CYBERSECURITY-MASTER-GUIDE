# 🛡️ Security & Operations Uses: Defense, Testing, Operations & Record Keeping

_Last reviewed: 2026-12-06_

*Every column ends the same way: a reviewable output and a record of how it was produced.*

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security testing, education, and defensive research. Testing outside your authorization may violate applicable law, contracts, or policy; legal requirements depend on jurisdiction and circumstances. Obtain written authorization and stay within scope. See [LEGAL.md](../LEGAL.md).

[Programming Hub](./README.md) · [Languages Compared](./languages-compared.md) · [Complete Programs](./complete-programs.md) · [Script & Program Index](./script-index.md)

## 🎯 Purpose

Show how the same programming skills serve defense, authorized testing, operations and data collection.

The same language skills serve four kinds of work. What changes is the **scope**, the **side effects you allow**, and the **evidence you keep**.

![Grid of four work areas — defense, authorized testing, IT operations, and data collection with record keeping — showing typical tasks in each and the language most often used: SIEM queries and Python for detection, Bash and Python for test automation, PowerShell and Bash for operations, and Python with SQL for collection and reporting.](../assets/diagrams/programming-security-uses-map.svg)

<a id="defense--detection"></a>
## 🚨 Defense & Detection

| Task | Typical Language | Why | In This Repository |
|---|---|---|---|
| Triage authentication logs | Python, SIEM query | Parsing variable text into counts per source | [auth_log_triage.py](./programs/auth_log_triage.py) |
| Detect unexpected file changes | Python, Rust, PowerShell `Get-FileHash` | Hashing and directory walking are in every standard library | [file_integrity_baseline.py](./programs/file_integrity_baseline.py), [Rust integrity lab](Rust/labs/README.md) |
| Verify the firewall exposes only approved ports | Go, Python | Concurrency with strict limits; one binary for a jump host | [port_policy_check](./programs/port_policy_check/main.go) |
| Windows posture checks | PowerShell | Native access to Defender, firewall, CIM, event logs | [Get-HostAuditSnapshot.ps1](./programs/Get-HostAuditSnapshot.ps1) |
| Detection-as-code | YAML (Sigma), YARA, Suricata rules + Python test harness | Rules are data; Python replays fixtures and checks verdicts | [Detection Engineering lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md), [identity detections](../Cloud/Identity/detections/run_detections.py) |
| Alert enrichment and SOAR glue | Python | Calls threat-intel and ticketing APIs, normalizes JSON | [nzyme bridge](../IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md), [Kismet bridge](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md) |
| Hunting across collected logs | SPL, KQL, ES\|QL | Runs where the data lives, at scale | [SIEM](../IncidentResponse/SIEM/README.md) |

**Defensive coding habits:** treat every log line as hostile input (attackers control usernames and user agents), validate IP addresses before using them as keys, bound memory, and never "fix" anything automatically from an unreviewed signal.

<a id="authorized-security-testing-offense"></a>
## ⚠️ Authorized Security Testing (Offense)

Security testing code exists to produce **evidence for a client within an agreed scope**. Most of a tester's programming is not exploitation; it is preparation, parsing and reporting.

| Task | Typical Language | Notes |
|---|---|---|
| Turn a scope document into target lists and rate limits | Python, Bash | Make scope a file the tools must read; refuse targets outside it |
| Parse and merge scanner output (Nmap XML, Nuclei JSON, Burp exports) | Python, jq | The [historical gnmap and masscan parsers](./script-index.md#network-discovery--scanning-authorized-scope) show older approaches |
| Protocol work in a lab | Python (Scapy, Impacket) | Libraries implement packet and Windows protocol details |
| Extend tools | Lua (Nmap NSE), Ruby (Metasploit), Java/Python (Burp, Ghidra) | Write the check inside the tool that already handles transport and reporting |
| Windows and Active Directory assessment | PowerShell, C#/.NET | Know what these tools look like in logs; that is the purple-team payoff |
| Single-binary tooling for varied targets | Go, Rust | Cross-compiled binaries need no runtime on the target |
| Exploit proof-of-concept and analysis | Python, C, assembly | Demonstrate impact safely, in a lab or with explicit approval |
| Report generation | Python, Markdown templates | See [Report templates](../Templates/README.md) |

> [!WARNING]
> Many scripts in the older [Scripts collection](../Scripts/README.md) were retired in place because they captured credentials, guessed passwords without limits or delivered payloads. The [Script & Program Index](./script-index.md) marks them. Do not revive retired code; write a bounded, logged replacement for the specific engagement.

**Testing-code habits:** read scope from a file, rate-limit by default, log every action with a timestamp, make destructive or noisy actions opt-in with an explicit flag, and keep raw output with its hash for the report.

<a id="it-operations--administration"></a>
## 🔄 IT Operations & Administration

| Task | Windows | Linux / macOS | Notes |
|---|---|---|---|
| Health snapshot of a machine | [Get-HostAuditSnapshot.ps1](./programs/Get-HostAuditSnapshot.ps1) | [host_snapshot.sh](./programs/host_snapshot.sh) | Same idea, native tools, same JSON shape philosophy |
| User onboarding/offboarding | PowerShell (Active Directory, Microsoft Graph modules) | Bash with `useradd`, configuration management | Always a dry run first; log every change |
| Software install and updates | PowerShell, `winget` | Bash, `apt`/`dnf` | See the [installers](./script-index.md#setup-installers--device-builds) |
| Backups and restore tests | PowerShell, Robocopy | Bash, `rsync`, `restic` | A backup is unproven until a restore test passes: [backup-restore lab](../IncidentResponse/Recovery/labs/backup-restore/README.md) |
| Fleet-wide changes | PowerShell remoting, Intune | Ansible (YAML + Python) | Declarative tools beat loops of SSH commands |
| Hardware burn-in | — | Python | [Hardware test suite](../HardwareTesting/README.md) |

<a id="data-collection-scraping--assessment"></a>
## 🗄️ Data Collection, Scraping & Assessment

Collecting data from the web or an API is legitimate, common work: vulnerability feeds, vendor advisories, asset portals, certificate transparency logs. Do it in this order of preference:

1. **A documented API or data feed** (CISA KEV JSON, NVD API, vendor JSON). Stable, intended for machines, usually rate-limited and documented. Example: [kev_inventory_match.py](./programs/kev_inventory_match.py).
2. **An official export** (CSV download, report scheduler).
3. **HTML parsing of a page you are permitted to automate.** Check the site's terms, authentication rules and rate limits. `robots.txt` expresses the site owner's crawling preferences; it is not permission and not a security boundary.
4. **Browser automation** (Playwright, Selenium) only for pages that require JavaScript and only with permission.

| Collection Practice | Implementation |
|---|---|
| Identify yourself | A descriptive `User-Agent` with a contact URL |
| Be gentle | Timeouts, a delay between requests, exponential backoff on 429/503 |
| Cache | Save raw responses with a timestamp and hash; re-parse the cache instead of re-fetching |
| Validate | Check required fields; fail loudly when the format changes |
| Minimize | Collect only fields you need; do not hoard personal data |
| Record provenance | Source URL, retrieval time, catalog/version field, tool version |

**Assessment** means joining collected data to your own: inventory × vulnerability feed, user list × breach notice, certificate list × expiry date. Most of that work is careful matching and honest wording. A KEV match means "investigate", not "vulnerable" (see the program's [limits section](./complete-programs.md#cisa-kev-inventory-matcher)).

Related guides: [OSINT playbook scripts](../OSINT/README.md), [security public API catalog](../Documentation/security-public-api-catalog.md), [API and file ingestion](../Data-Engineering/Phase2/api_file_ingestion.md).

<a id="housekeeping-record-keeping--the-boring-stuff"></a>
## 🗄️ Housekeeping, Record Keeping & "The Boring Stuff"

This is where scripting pays for itself fastest. Python is the usual choice because its standard library and a few well-known packages cover files, spreadsheets, PDFs and email.

| Chore | Tool or Library | Repository Example or Starting Point |
|---|---|---|
| Sort a Downloads or scan folder | `pathlib`, `shutil` | [tidy_folder.py](./programs/tidy_folder.py) (dry run + undo journal) |
| Rename files to a convention (`2026-12-06_ClientName_Invoice.pdf`) | `pathlib`, `re` | [Code Recipes: walk a directory](./code-recipes.md#walk-a-directory-tree) |
| Merge many CSV exports into one | `csv` (or `pandas`) | [Code Recipes: read CSV](./code-recipes.md#read-a-csv-file-safely) |
| Read/write Excel workbooks | `openpyxl` | Keep the original; write a new workbook |
| Extract text or fill forms in PDFs | `pypdf` | Verify output visually for client documents |
| Email a finished report | `smtplib` + `email.message` | Credentials from a protected file, never in the script |
| Evidence and chain-of-custody manifests | `hashlib` | [file_integrity_baseline.py](./programs/file_integrity_baseline.py), [Cyberdeck evidence manifest](../Cyberdeck/tools/evidence_manifest.py) |
| Job and asset records | `sqlite3` | [Code Recipes: SQLite](./code-recipes.md#keep-records-in-sqlite) |
| Run it on a schedule | cron, systemd timers, Windows Task Scheduler | [Code Recipes: schedule a job](./code-recipes.md#schedule-a-job) |

**Record-keeping rules worth automating:**

- Every report states *what was checked, when, with which tool version, against which input (hash)*.
- Originals are never modified; derived files are written next to them or into a separate folder.
- Times are UTC or carry an explicit offset.
- Retention is deliberate: delete transient exports on a schedule and say so in the record.

<a id="see-also"></a>
## 📎 See Also

- [Complete Programs, Explained](./complete-programs.md)
- [Incident Response](../IncidentResponse/README.md) and [Digital Forensics](../IncidentResponse/Digital-Forensics/README.md)
- [Documentation & reporting](../Documentation/README.md)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
