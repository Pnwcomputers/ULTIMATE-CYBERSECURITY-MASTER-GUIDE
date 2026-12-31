# 🔍 OSINT (Open Source Intelligence) Resources

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**A comprehensive collection of OSINT tools, techniques, methodologies, and resources**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![OSINT](https://img.shields.io/badge/OSINT-Intelligence%20Gathering-blue?style=for-the-badge)
![Tools](https://img.shields.io/badge/Tools-Curated-green?style=for-the-badge)
![Legal](https://img.shields.io/badge/Use-Legal%20Only-red?style=for-the-badge)

</div>

---

## 🎯 Purpose

OSINT section index - covering open source intelligence tools, methodologies, and investigative playbooks for cybersecurity professionals, investigators, and threat intelligence analysts.

## ⚙️ Function

Indexes the OSINT section: basic guide, comprehensive cheat sheet, tools catalog, Argus toolkit setup, the OSINT Investigator Playbook, and recon scripts for domain/IP, email, and phone investigation.

## 🏆 Goal

Provide a complete OSINT reference hub that takes practitioners from initial reconnaissance through structured investigation workflows, with documented manual procedures and selected scripts; the linked case-directory shell menu is a **partially implemented operator toolkit**, not a finished automated investigator. It can manage cases and run selected evidence-preserving collectors, but its numbered report submenu and web UI are incomplete; see the [feature matrix](Playbook/README.md).

## 📋 When To Use

- Starting an OSINT investigation and navigating to the right sub-guide
- Onboarding to the OSINT Investigator Playbook for scam/fraud investigations
- Reviewing what tools and scripts are available before a recon engagement

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Overview](#-overview)
- [What Is OSINT?](#-what-is-osint)
- [Folder Contents](#-folder-contents)
- [Quick Start](#-quick-start)
- [Legal & Ethical Notice](#️-legal--ethical-notice)
- [Learning Path](#️-learning-path)
- [Recommended Resources](#-recommended-resources)
- [Contributing](#-contributing)
- [Quick Links](#-quick-links)
- [Repository Statistics](#-repository-statistics)
- [Use Cases](#-use-cases)
- [Published Coverage & Remaining Gaps](#-published-coverage--remaining-gaps)
- [Feedback & Support](#-feedback--support)
- [License & Disclaimer](#-license--disclaimer)
- [Acknowledgments](#-acknowledgments)
- [Security, Legal & Ethical Considerations](#️-security-legal--ethical-considerations)
- [See Also](#-see-also)

## 🚀 Start Here

| Resource | Best for |
|---|---|
| [Learn OSINT foundations](./OSINT_GUIDE.md) | Methodology and reference material |
| [Find tools](./OSINT_TOOLS_CATALOG.md) | Tool selection and limitations |
| [Plan an investigation](./Playbook/README.md) | Evidence-led case workflow |
| [Verify sources](./bellingcat-source-verification.md) | Corroboration, uncertainty and provenance |

### Quick Reference Resources

| Reference | Description |
|---|---|
| [OSINT Investigator Cheat Sheet](./OSINT_CHEATSHEET.md) | Fast syntax and field references |
| [Cheat Sheet & Reference Index](../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md) | Cross-section reference inventory |

For evidence handling, verification and case files, use the investigation playbook.

## 🧭 Overview

This directory contains **comprehensive Open Source Intelligence (OSINT) resources** curated for cybersecurity professionals, researchers, investigators, and students. The content focuses on practical application of OSINT techniques for legitimate security research, threat intelligence, and authorized investigations.

**What You'll Find Here:**
- 📚 Complete OSINT methodology and frameworks
- 🛠️ Curated OSINT tool references with usage notes
- 📖 Step-by-step investigation workflows
- 🖥️ VM setup guides and automation scripts
- 🔐 OPSEC and privacy best practices
- ⚖️ Legal and ethical guidelines
- 📝 Cheat sheets and quick references

## 🔎 What Is OSINT?

![Responsible OSINT collection verification and reporting](../assets/diagrams/osint-verification-workflow.svg)

*Verify provenance and distinguish facts from inference.*

**Open Source Intelligence (OSINT)** is the collection and analysis of information gathered from publicly available sources. OSINT is used for:

- **Cybersecurity**: Threat intelligence, vulnerability research, attack surface mapping
- **Penetration Testing**: Reconnaissance phase of security assessments
- **Incident Response**: Threat actor attribution and IOC correlation
- **Corporate Security**: Due diligence, brand protection, competitive analysis
- **Law Enforcement**: Investigations and intelligence gathering
- **Research**: Academic and investigative journalism

### Core Principles

✅ **Publicly Available**: Only collect information accessible to the public  
✅ **Legally Obtained**: No hacking, unauthorized access, or circumvention  
✅ **Ethically Collected**: Respect privacy laws and terms of service  
✅ **Properly Documented**: Maintain chain of custody and source attribution

## 📂 Folder Contents

### Core Documentation

| File | Description | Status |
|------|-------------|--------|
| **[OSINT Guide](./OSINT_GUIDE.md)** | 📘 **Master OSINT Guide** - Comprehensive reference covering methodology, tools, workflows, and best practices | ✅ Complete |
| **[Sherlock Username OSINT](./sherlock-guide.md)** | Self-audit, username discovery, identity uncertainty & evidence verification | Guide |
| **[OSINT Playbook](./Playbook/README.md)** | Manual investigation guide plus case management, selected evidence-preserving lookup modules and optional integrations; unfinished report submenu and missing web UI are documented in the feature matrix | Prototype |
| **[Toolkit FAQ](./docs/FAQ.md)** | Questions on scope, case state, provider and feature limits | Maintained |
| **[Toolkit Installation](./docs/INSTALLATION.md)** | Dependencies and installation preflight | Check actual version |
| **[Toolkit Compatibility](./docs/COMPATIBILITY.md)** | Platform targets and validation limitations | Not all lab-tested |
| **[Toolkit Troubleshooting](./docs/TROUBLESHOOTING.md)** | Diagnostic steps for failed/partial collection, missing tools and unfinished features | Maintained |
| **[OSINT Tools](./OSINT_TOOLS_CATALOG.md)** | 🛠️ Detailed tool catalog with installation guides | ✅ Complete |
| **[OSINT Cheatsheet](./OSINT_CHEATSHEET.md)** | ⚡ Quick reference commands and techniques | ✅ Complete |

### Specialized Guides

| Guide | Focus Area | Status |
|-------|------------|--------|
| **[OSINT_socialmedia.md](./OSINT_socialmedia.md)** | Social media investigation techniques | ✅ Complete |
| **[Email_OSINT.md](./scripts/Email_OSINT.md)** | Email enumeration and analysis | ✅ Complete |
| **[Domain_IP_Recon.md](./scripts/Domain_IP_Recon.md)** | Domain and infrastructure reconnaissance | ✅ Complete |
| **[Phone_OSINT.md](./scripts/Phone_OSINT.md)** | Phone number investigation methods | ✅ Complete |
| **[Geolocation & Imagery](./OSINT_GUIDE.md#geolocation--imagery)** | Image metadata (ExifTool, triage script), reverse image search, IP geolocation databases and mapping, covered in the OSINT Guide; a standalone Geolocation_OSINT.md is still planned | ✅ In OSINT Guide |
| **[People Search](./OSINT_GUIDE.md#people-search--background-sites)** | People-search sites with FCRA and terms-of-service limits, plus the [person workflow](./OSINT_GUIDE.md#workflow-1-person-investigation); a standalone People_Search.md is still planned | ✅ In OSINT Guide |
| **[argus_osint.md](./argus_osint.md)** | How-to for installing the Argus OSINT Python Utility | ✅ Complete |
| **[Tsurugi Linux OSINT Guide](./TSURUGI_LINUX_OSINT_GUIDE.md)** | Verified Tsurugi LAB setup, OSINT profile, native tools, case and evidence workflows | ✅ Complete |

### Scripts & Automation

| Directory / File | Contents | Status |
|------------------|----------|--------|
| **[Playbook/](./Playbook/)** | Menu-driven `osint_investigator.sh` + case management | ✅ |
| **[Playbook/scripts/](./Playbook/scripts/)** | Audit & report scripts (below) | ✅ |
| **[Playbook/abuse_report_generator.sh](./Playbook/abuse_report_generator.sh)** | Auto-drafts IC3 / FTC / registrar abuse reports | ✅ |
| **[Playbook/toolkit_integration.sh](./Playbook/toolkit_integration.sh)** | Wires external tools into the playbook | ✅ |
| **[Playbook/tools_api.md](./Playbook/tools_api.md)** | Tool + API reference | ✅ |
| **[Playbook/branding.conf.example](./Playbook/branding.conf.example)** | Operator branding template (copy to local config) | ✅ |
| **templates** | Report templates and investigation forms | 🔨 Planned |

#### Audit Scripts (`Playbook/scripts/`)

| Script | Purpose |
|--------|---------|
| `scammer_audit.sh` | Full scam/fraud infrastructure workup (domain + IP + email) |
| `email_audit.sh` | Email enumeration, breach, reputation |
| `phone_audit.sh` | Phone number intelligence |
| `username_audit.sh` | Username search across platforms |
| `domain_monitor.sh` | Baseline + change detection for DNS / WHOIS / SSL / CT |
| `whois_bulk.sh` | Batch WHOIS lookups |
| `ssl_cert_audit.sh` | SSL/TLS certificate analysis |
| `crypto_audit.sh` | BTC / ETH / LTC / DOGE / XMR / XRP / BCH / XNO on-chain + scam-DB checks |
| `threat_feed_check.sh` | Parallel threat-intel feed IOC scoring |
| `metadata_stripper.sh` | Evidence metadata extract + strip |
| `screenshot_archive.sh` | Automated screenshots / page archival |
| `case_report_generator.sh` | Rolls a case directory into one report |

> **Setup:** copy `Playbook/branding.conf.example` to `~/.config/osint-investigator/branding.conf`
> and add your details; API keys go in `~/.config/osint-investigator/api_keys.conf` (never committed).
>
> **XNO lookups and privacy:** `crypto_audit.sh` reads Nano (XNO) addresses from a node RPC set by
> `NANO_RPC_URL` (default `https://rainstorm.city/api`, a public node; jq is required). That node receives
> each address you look up together with your source IP, so for sensitive cases set `NANO_RPC_URL` in the
> environment or in `api_keys.conf` to a node you run or trust. That keeps the balance and history
> lookups private, not the whole audit: the scam check still sends every address, XNO included, to
> CryptoScamDB (`api.cryptoscamdb.org`). The endpoint is printed with any `user:pass@`, query string and
> fragment replaced by `<redacted>`. Balances are shown as node-reported and confirmed, history entries
> carry their confirmation status, and timestamps are printed as the queried node reports them: its own
> record of each block, not a creation time. A node that synced or upgraded its ledger later can show that
> later time for older blocks, so confirm dates against a second node or explorer.

### Case Studies

| Study | Description | Status |
|-------|-------------|--------|
| **case-studies/** | Real-world OSINT investigation examples | 🔨 Planned |

## ⚡ Quick Start

### For Beginners

1. **Start Here**: Read the [OSINT_GUIDE.md](./OSINT_GUIDE.md) introduction
2. **Learn the Methodology**: Understand the [OSINT intelligence cycle](./OSINT_GUIDE.md#the-osint-cycle) and its [activities checklist](./OSINT_GUIDE.md#cycle-activities-checklist)
3. **Set Up Your Environment**: Follow the VM setup guide; for Tsurugi LAB use the [Tsurugi Linux OSINT Guide](./TSURUGI_LINUX_OSINT_GUIDE.md)
4. **Practice**: Try the investigation workflows on authorized targets
5. **Stay Legal**: Review the legal and ethical considerations section

### For Experienced Practitioners

1. **Tool Reference**: Jump to the Core OSINT Tools section
2. **Advanced Workflows**: Review domain/company investigation procedures
3. **Automation**: Check the scripts directory for time-saving tools
4. **Cheat Sheets**: Use quick reference guides for common commands

### Essential Tools To Install First

```text
# Core OSINT toolkit (Top 10)
1. theHarvester - Email/subdomain harvesting
2. Sherlock - Username search across platforms
3. Recon-ng - Reconnaissance framework
4. Amass - Network mapping (OWASP)
5. SpiderFoot - Automated OSINT
6. Maltego - Link analysis and visualization
7. Photon - Fast web crawler
8. H8mail - Email breach hunting
9. Holehe - Email account enumeration
10. PhoneInfoga - Phone number intelligence
```

See [OSINT_GUIDE.md - VM Setup](./OSINT_GUIDE.md#osint-vm-setup) for complete installation instructions. On Kali, most of these are distribution packages (see [Install Core OSINT Tools](./OSINT_GUIDE.md#install-core-osint-tools)). Do not install theHarvester or PhoneInfoga from PyPI: the PyPI `theHarvester` is a stale 2019 upload and PyPI `phoneinfoga` is an unrelated project.

## ⚖️ Legal & Ethical Notice

### 🔴 Critical: Read Before Using Any OSINT Techniques

```text
⚠️ LEGAL USE ONLY ⚠️

This content is provided for:
✅ Educational purposes
✅ Authorized security research
✅ Legal investigations with proper authority
✅ Ethical intelligence gathering within legal boundaries

STRICTLY PROHIBITED:
🚫 Stalking, harassment, or doxxing
🚫 Unauthorized access to systems or data
🚫 Violations of privacy laws (GDPR, CCPA, etc.)
🚫 Circumventing security measures
🚫 Social engineering or pretexting
🚫 Any illegal activities

ALWAYS:
- Confirm lawful scope and obtain authorization where applicable, especially for access, testing, private data, or work performed under a client or employer mandate
- Respect all applicable laws and regulations
- Follow website terms of service
- Consider privacy and ethical implications
- Document your sources and methods
- Consult legal counsel when in doubt
```

### Applicable Laws & Regulations

- **United States**: Computer Fraud and Abuse Act (CFAA), Electronic Communications Privacy Act (ECPA)
- **European Union**: General Data Protection Regulation (GDPR)
- **California**: California Consumer Privacy Act (CCPA)
- **State Laws**: Various state privacy and computer crime statutes
- **International**: Laws vary by jurisdiction - know your local regulations

Accessing a computer without the authorization required by applicable law may be unlawful. The legal outcome depends on the conduct, scope, facts and jurisdiction; this guide does not determine authority for a specific investigation.

<a id="-learning-path"></a>
## 🗺️ Learning Path

### Level 1: Fundamentals
- [ ] Understand OSINT principles and methodology
- [ ] Learn basic Google dorking
- [ ] Practice username enumeration
- [ ] Set up basic OSINT tools

### Level 2: Intermediate
- [ ] Master subdomain enumeration
- [ ] Conduct full domain reconnaissance
- [ ] Perform social media investigations
- [ ] Use automation frameworks (Recon-ng, SpiderFoot)

### Level 3: Advanced
- [ ] Dark web investigation techniques
- [ ] Advanced geolocation analysis
- [ ] Threat intelligence correlation
- [ ] Custom script development
- [ ] Complex case investigations

### Level 4: Expert
- [ ] Tool development and customization
- [ ] Advanced OPSEC and counter-OSINT
- [ ] Teaching and mentoring others
- [ ] Contributing to OSINT community

## 📚 Recommended Resources

### Training & Certifications

- **[IntelTechniques by Michael Bazzell](https://inteltechniques.com)** - Books, training, tools
- **[Trace Labs projects](https://github.com/tracelabs)** — missing-persons OSINT projects and event materials
- **[SANS SEC487](https://www.sans.org/cyber-security-courses/open-source-intelligence-gathering/)** - Professional OSINT training
- **[TCM Security OSINT Course](https://tcm-sec.com/academy/)** - Practical OSINT training

### Essential Books

1. **"Open Source Intelligence Techniques" by Michael Bazzell** ⭐ Must Read
2. **"OSINT Handbook" by i-intelligence** (Free)
3. **"Social Engineering" by Christopher Hadnagy**
4. **"The Art of Invisibility" by Kevin Mitnick**

### Communities

- **Reddit**: r/OSINT, r/SocialEngineering
- **Discord**: Trace Labs, OSINT Curious
- **Twitter**: #OSINT hashtag
- **Blogs**: Bellingcat, IntelTechniques, Sector035

### Practice Platforms

- **Trace Labs CTF** - Missing persons OSINT competitions
- **OSINT Exercises (Gralhix)** - gralhix.com/list-of-osint-exercises
- **TryHackMe** - OSINT learning paths
- **Sector035 Quizzes** - Weekly OSINT exercises

## 🤝 Contributing

This OSINT knowledge base is continuously growing. Contributions are welcome!

### How To Contribute

1. **Tools**: Submit new OSINT tools with descriptions and examples
2. **Techniques**: Share investigation methodologies and workflows
3. **Scripts**: Contribute automation scripts or improvements
4. **Case Studies**: Submit anonymized investigation examples (with authorization)
5. **Documentation**: Improve existing guides, fix errors, add clarifications
6. **Resources**: Share training materials, articles, or tutorials

### Contribution Guidelines

- ✅ Only submit legally and ethically obtained information
- ✅ Test all tools and commands before submission
- ✅ Provide proper attribution and credits
- ✅ Include warnings for sensitive or advanced techniques
- ✅ Follow markdown formatting standards
- ✅ Redact any sensitive or personal information

**Submit via**: Pull requests on the main repository or open an issue with suggestions

## 🔗 Quick Links

### Internal Links
- [🏠 Main Repository](../README.md)
- [📘 Master OSINT Guide](./OSINT_GUIDE.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)

### External Resources
- [OSINT Framework](https://osintframework.com) - Comprehensive tool directory
- [Awesome OSINT](https://github.com/jivoi/awesome-osint) - Curated GitHub list
- [Bellingcat's Toolkit](https://www.bellingcat.com) - Investigative resources
- [IntelTechniques Tools](https://inteltechniques.com/tools/) - Free OSINT tools

## 📊 Repository Statistics

```text
📁 Total Files: Growing collection
🛠️ Tools Documented: Curated catalog; count and availability vary
📖 Guides: Core guide complete, more coming
🔄 Editorial status checked: November 24, 2026 (individual tools require separate verification)
👥 Maintained by: Pacific Northwest Computers (PNWC)
```

## 🎯 Use Cases

This OSINT collection supports:

### Security Professionals
- Penetration testing reconnaissance
- Vulnerability research
- Threat intelligence gathering
- Attack surface mapping

### Investigators
- Background checks (authorized)
- Due diligence research
- Fraud investigations
- Missing persons cases (with authority)

### Researchers
- Academic research
- Investigative journalism
- Open source intelligence studies
- Security awareness training

### Students
- Learning OSINT methodologies
- Practicing ethical hacking skills
- Preparing for certifications (CEH, OSCP, GPEN)
- Building security career skills

## 📈 Published Coverage & Remaining Gaps

_Editorial status checked November 24, 2026. Individual commands, APIs and target websites require their own verification._

| Area | Published Resource | Current Limitation |
|---|---|---|
| Structured Investigation & Evidence | [Investigator Playbook](Playbook/README.md) | Case management and selected collectors exist, but not all report-menu actions or the web interface |
| Methodology & Verification | [OSINT Master Guide](OSINT_GUIDE.md) and [Source Verification](bellingcat-source-verification.md) | Validate source provenance, rights, dates and provider restrictions for each case |
| Curated External Resources | [Tools Catalog](OSINT_TOOLS_CATALOG.md) and [Awesome OSINT Curation](awesome-osint-list-curated.md) | Third-party tools and service availability change; index inclusion is not live testing |
| Automation & Scripts | [OSINT Scripts](scripts/) and [Playbook Scripts](Playbook/scripts/) | Some examples and adapters are historical or incomplete; inspect before running |
| Toolkit Installation & Support | [Installation](docs/INSTALLATION.md), [Compatibility](docs/COMPATIBILITY.md), [FAQ](docs/FAQ.md), [Troubleshooting](docs/TROUBLESHOOTING.md) | Confirm versions and inspect errors before calling a lookup completed |

**Open development priorities:** implement/report the unfinished numbered reports menu, design and test a secured local web UI *if needed*, improve input and provider adapter validation, add reproducible offline fixtures for third-party integrations, and capture independent verification results. Avoid declaring these complete before tests exist.

## 💬 Feedback & Support

### Questions Or Issues?
- Open an issue on GitHub
- Check existing documentation first
- Be specific about your use case
- Include relevant details (OS, tools, errors)

### Feature Requests
- Suggest new tools to document
- Propose new investigation workflows
- Request specific guides or tutorials
- Share ideas for improvements

### Community
- Join discussions on GitHub
- Share your OSINT successes (ethically)
- Help others in the community
- Contribute back to the project

## 📜 License & Disclaimer

### Copyright & Attribution

This OSINT resource collection is part of the ULTIMATE CYBERSECURITY MASTER GUIDE:
- Compiled by **Pacific Northwest Computers (PNWC)**
- Content sourced from 70+ professional cybersecurity books
- Tools and techniques from industry-leading researchers
- Community contributions from OSINT practitioners

All tools referenced are property of their respective creators. This is an educational resource compilation under fair use. Purchase original books and support tool developers.

### Disclaimer

```text
THE AUTHORS AND CONTRIBUTORS PROVIDE THIS CONTENT "AS IS" WITHOUT
WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. USE AT YOUR OWN RISK.

The maintainers assume no liability for:
- Misuse of information or tools
- Legal consequences of unauthorized activities
- Privacy violations or harm caused
- Accuracy of third-party resources
- Outcomes of OSINT investigations

Users are responsible for:
- Complying with all applicable laws
- Obtaining proper authorization
- Ethical use of techniques
- Consequences of their actions
```

## 🌟 Acknowledgments

This OSINT collection wouldn't exist without:

### OSINT Pioneers
- **Michael Bazzell** - IntelTechniques, Buscador VM
- **Trace Labs Community** - OSINT VM, CTF competitions
- **Bellingcat** - Open source investigative journalism
- **Sector035** - OSINT education and resources

### Tool Developers
- Christian Martorella (theHarvester)
- Sherlock Project Team
- Steve Micallef (SpiderFoot)
- Tim Tomes (Recon-ng)
- OWASP Team (Amass)
- ProjectDiscovery Team (Subfinder, Nuclei)
- And many other tool creators

### Organizations
- OWASP Foundation
- SANS Institute
- IntelTechniques
- Trace Labs
- Open Source Intelligence Community

**Thank you for making OSINT accessible to everyone.**

---


***

<a id="security-legal-and-ethical-considerations-️"></a>
<a id="security-legal--ethical-considerations-️"></a>
## ⚖️ Security, Legal & Ethical Considerations

<a id="-critical-legal-and-ethical-osint-use-only"></a>
### 🔴 Critical: Legal & Ethical OSINT Use Only

**OSINT involves collecting publicly available information - but "public" does NOT mean "unrestricted use."**

### Legal Framework & Compliance

**ALWAYS comply with applicable laws:**

#### United States
- **Computer Fraud and Abuse Act (CFAA)**: [18 U.S.C. § 1030](https://uscode.house.gov/us/usc/119-134/t18/s1030/) defines several offenses involving protected computers, including specified conduct without authorization or exceeding authorized access. Statutory elements and penalties differ by subsection; DOJ's [charging policy](https://www.justice.gov/jm/jm-9-48000-computer-fraud) is guidance for federal prosecutors, not a complete statement of every applicable law.
- **Electronic Communications Privacy Act (ECPA)**: Protects electronic communications and stored data
- **State Privacy Laws**: Many states have additional privacy and anti-stalking statutes
- **California Consumer Privacy Act (CCPA)**: Regulates collection and use of California residents' data

#### European Union
- **General Data Protection Regulation (GDPR)**: [Article 3](https://eur-lex.europa.eu/eli/reg/2016/679/oj) sets territorial scope, including processing in the context of an EU establishment and certain processing by organizations outside the EU when offering goods or services to people in the Union or monitoring their behavior there. A person's location or residence alone does not automatically make every processing operation subject to GDPR.
  - Where GDPR applies, assess lawful basis, purpose limitation, data minimization, retention and security in context.
  - Data subject rights, including erasure under Article 17, have conditions and exceptions.

#### International
- Laws vary significantly by jurisdiction
- Some countries restrict OSINT activities more strictly than others
- Cross-border investigations may trigger multiple legal frameworks

### Terms Of Service (ToS) Compliance
```text
⚠️ Violating website Terms of Service can result in:
- Legal action from the website operator
- Account termination and IP bans
- Civil lawsuits for damages
- Potential CFAA violations in some cases
```

**Many websites explicitly prohibit:**
- Automated scraping or data collection
- Creating fake accounts or misrepresentation
- Accessing data through unauthorized means
- Commercial use of collected data

**ALWAYS review and comply with ToS before collecting data from any platform.**

---

### ✅ Legal Use Cases For OSINT

**Authorized and Legitimate Uses:**

- ✅ **Cybersecurity Threat Intelligence**: Identifying threats to your organization
- ✅ **Authorized Penetration Testing**: Reconnaissance phase with written authorization
- ✅ **Incident Response**: Threat actor attribution and IOC correlation
- ✅ **Corporate Due Diligence**: Business intelligence with proper authorization
- ✅ **Law Enforcement Investigations**: With proper legal authority and warrants
- ✅ **Missing Persons Cases**: Authorized search and rescue operations (e.g., Trace Labs)
- ✅ **Investigative Journalism**: Public interest reporting within legal bounds
- ✅ **Academic Research**: Ethical research with IRB approval
- ✅ **Personal Security**: Monitoring your own digital footprint
- ✅ **Background Checks**: With consent and for legitimate purposes
- ✅ **Fraud Prevention**: Protecting your organization from fraud
- ✅ **Competitive Intelligence**: Ethical business research from public sources
- ✅ **Educational Purposes**: Learning in controlled, authorized environments
- ✅ **CTF Competitions**: Authorized OSINT challenges (Trace Labs, etc.)

---

### 🚫 Prohibited Uses - Zero Tolerance

**The activities below are harmful and prohibited for use of this guide; depending on the facts and jurisdiction, they may also violate criminal or civil law, privacy duties, platform terms or professional standards:**

- 🚫 **Stalking or Harassment**: Using OSINT to follow, intimidate, or harass individuals
- 🚫 **Doxxing**: Publishing private information with intent to harm
- 🚫 **Identity Theft**: Using collected information to impersonate or defraud
- 🚫 **Blackmail or Extortion**: Threatening to release information for gain
- 🚫 **Unauthorized Private Investigation**: Operating without proper licensing
- 🚫 **Invasion of Privacy**: Collecting information beyond legal scope
- 🚫 **Corporate Espionage**: Using illegal methods for competitive advantage
- 🚫 **Unauthorized Access**: Circumventing security or authentication
- 🚫 **Social Engineering**: Pretexting or deception to obtain information
- 🚫 **Child Endangerment**: Any activity that could harm minors
- 🚫 **Discrimination**: Using OSINT for discriminatory purposes
- 🚫 **Revenge or Retaliation**: Personal vendettas or grudges

---

### Ethical Guidelines For OSINT Practitioners

#### Core Principles

1. **Respect Privacy**: Collect only what is necessary for your legitimate purpose
2. **Do No Harm**: Consider the potential consequences of your investigation
3. **Transparency**: Understand who you're working for and why
4. **Legal Compliance**: Follow all applicable laws and regulations
5. **Professional Standards**: Maintain objectivity, accuracy, and integrity
6. **Data Minimization**: Collect the minimum information needed
7. **Proper Storage**: Protect collected data from unauthorized access
8. **Responsible Disclosure**: Report security issues through proper channels

#### Before Starting Any Investigation

**Ask yourself:**
- Do I have legal authority or authorization for this investigation?
- What is my legitimate purpose for collecting this information?
- Am I respecting individual privacy and dignity?
- Could my actions cause harm to individuals or organizations?
- Am I complying with all applicable laws and regulations?
- Am I following ethical guidelines for my profession?
- Would I be comfortable if my methods were made public?

---

### Operational Security (OPSEC) Requirements

Choose controls from the investigation's threat model, approved scope and organizational policy. A VPN shifts trust to its operator; Tor protects only applications configured to use it, and Tor Project recommends its own browser for web use. Neither tool authorizes access, defeats platform restrictions, nor guarantees anonymity.

#### Network Security
- ✅ Use an approved, patched and isolated environment appropriate to the investigation; record snapshots and network controls when they affect evidence.
- ✅ Select direct organizational egress, a vetted VPN, or Tor only when permitted and suitable for the case.
- 🚫 Do not rotate IP addresses, circuits or user-agent strings to evade rate limits, blocks or abuse controls. If authorized testing requires multiple source addresses, document the approved range and schedule.

#### Identity Protection
- ✅ Use only accounts and access methods allowed by the engagement and platform rules; document approval for any account activity.
- ✅ Avoid personal-account use when possible, but do not create burner accounts or personas by default.
- 🚫 Do not impersonate people or create sock-puppet identities without explicit approval, a defined purpose and review of platform rules.
- ✅ Minimize identifiers shared with third-party services and record what information a provider receives.

![OSINT OPSEC decision path for authorized network egress and identity use](../assets/diagrams/osint-opsec-scope-decision.svg)

*Choose egress and account use from approved scope and the threat model. Stop or seek clarification when a platform blocks or challenges the activity; do not evade the control.*

#### Data Security
- ✅ Encrypt all collected investigation data
- ✅ Use secure storage with access controls
- ✅ Maintain proper chain of custody for evidence
- ✅ Securely delete data when no longer needed
- ✅ Follow data retention policies and regulations

---

### Documentation & Evidence Handling

**Proper documentation is essential:**

#### Required Practices
- 📝 Screenshot everything with timestamps
- 📝 Capture locally first and record URL, UTC time, tool/version, omissions and hash; submit to a public archive only after a separate privacy, terms and authorization review (see the [evidence preservation procedure](OSINT_GUIDE.md#evidence-preservation--chain-of-custody))
- 📝 Record video for dynamic content
- 📝 Log all commands and queries used
- 📝 Document sources for all information
- 📝 Calculate and verify file hashes
- 📝 Maintain detailed investigation notes
- 📝 Preserve metadata where relevant

#### Chain Of Custody
- Maintain unbroken documentation of evidence handling
- For physical storage-media acquisition, use a validated write blocker where appropriate. For online evidence, preserve the original capture, record the URL, time, tool and version, and hash the saved artifact.
- Store multiple copies in different locations
- Follow proper legal procedures for evidence preservation

---

### International Considerations

**OSINT crosses borders - laws vary:**

- 🌍 **Jurisdiction Matters**: Different countries have different privacy laws
- 🌍 **Data Protection**: EU GDPR, UK DPA, Brazil LGPD, etc.
- 🌍 **Cultural Sensitivity**: Respect cultural norms and expectations
- 🌍 **Legal Authority**: Some techniques legal in one country may be illegal in another
- 🌍 **Export Controls**: Some tools may be restricted for international use

---

### Red Lines - Never Cross These Boundaries
```text
🔴 Automated actions that violate ToS
🔴 Circumventing authentication or security measures
🔴 Accessing protected or private information without authorization
🔴 Social engineering, pretexting, or deception
🔴 Creating accounts with false information (unless authorized)
🔴 Distributed denial of service or system disruption
🔴 Exploiting vulnerabilities without authorization
🔴 Sharing collected intelligence for illegal purposes
🔴 Conducting investigations for stalking or harassment
🔴 Using OSINT to facilitate any illegal activity
```

---

### Disclaimer & Liability
```text
⚠️ IMPORTANT LEGAL NOTICE ⚠️

The authors, contributors, and maintainers of this OSINT resource:

- Provide this content "AS IS" without warranty of any kind
- Assume NO liability for misuse of information or tools
- Are NOT responsible for legal consequences of unauthorized activities
- Do NOT endorse any illegal or unethical use of these techniques
- Strongly advocate for legal, ethical, and authorized OSINT only

USERS ARE SOLELY RESPONSIBLE FOR:
✓ Ensuring their activities comply with all applicable laws
✓ Obtaining proper authorization before conducting investigations
✓ Understanding and following ethical guidelines
✓ Respecting individual privacy and dignity
✓ Consequences of their actions and investigations

This content is for educational purposes and authorized security research only.
Unauthorized or unethical use is strictly prohibited.

WHEN IN DOUBT, CONSULT LEGAL COUNSEL.
```

---

### Professional Licensing Requirements

**Some jurisdictions require licensing for:**
- Private investigation services
- Security consulting
- Background check services
- Due diligence research

**Check your local requirements before offering OSINT services commercially.**

---

### Reporting Concerns

**If you discover:**
- ❗ Criminal activity during OSINT investigations
- ❗ Child endangerment or exploitation
- ❗ Threats to public safety
- ❗ Security vulnerabilities in critical systems

**Take appropriate action:**
1. Document findings securely
2. Report to appropriate authorities (law enforcement, CERT, etc.)
3. Follow responsible disclosure practices
4. Consult with legal counsel if uncertain

---

### Zero Tolerance For Abuse

This OSINT resource collection has **zero tolerance** for misuse. We strongly condemn:
- Stalking, harassment, and doxxing
- Privacy violations and unauthorized surveillance
- Discrimination and hate crimes
- Any illegal or unethical activities

**Use OSINT for good. Protect people. Respect privacy. Follow the law.**

---

### Final Reminder
```text
┌─────────────────────────────────────────────────────────────┐
│                                                             │
│  OSINT is a powerful capability that must be used           │
│  responsibly and ethically.                                 │
│                                                             │
│  With great power comes great responsibility.              │
│                                                             │
│  Your actions can impact real people's lives.              │
│                                                             │
│  Always operate within legal and ethical boundaries.       │
│                                                             │
│  When in doubt - DON'T.                                    │
│  Consult legal counsel and ethical guidelines.             │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

**Disclaimer reviewed**: November 24, 2026  
**Review this disclaimer regularly as laws and regulations evolve.**

<a id="related-files"></a>
## 📎 See Also

- [OSINT_GUIDE.md](OSINT_GUIDE.md) - Basic/general OSINT methodology guide
- [OSINT_CHEATSHEET.md](OSINT_CHEATSHEET.md) - Quick-reference tool and command cheat sheet
- [OSINT_TOOLS_CATALOG.md](OSINT_TOOLS_CATALOG.md) - Full toolkit catalog
- [OSINT_socialmedia.md](OSINT_socialmedia.md) - Social media investigation methodology and per-platform collection
- [Playbook/README.md](Playbook/README.md) - OSINT Investigator Playbook for fraud investigations
- [../Tradecraft/osint-threat-intel.md](../Tradecraft/osint-threat-intel.md) - Advanced OSINT and threat intelligence techniques
- [../Cryptography/Classical/](../Cryptography/Classical/) - Decoding leetspeak, homoglyphs, Morse, and classical ciphers found during investigations
- **Historical security literature:** [Stealing the Network — historical and modern tools](../CaseStudies/Stealing-the-Network/tools-and-technologies.md) relates public information and corroboration to authorized defensive research.
- **Historical OSINT/CTF recon reading:** [Cypherpunk toolkit curation](../Documentation/cypherpunk-pentesting-toolkit-review.md) flags outdated people-search links and separates public challenge research from live-person targeting.
- **Search & network-analysis foundations:** [Search, Sorting, Indexing & PageRank](../Algorithms/search-sorting-and-indexing.md) covers inverted indexes, graph ranking and link-manipulation caveats; [Cryptographic Trust Graphs](../Algorithms/cryptography-parallels.md#3-network-graphs-versus-trust-graphs) explains why a valid chain of signatures is different from evidence of truth. These support source corroboration rather than replacing it.
- **Adjacent research ecosystems:** [h4cker OSINT, threat-intelligence and security collections](../Documentation/awesome-hacking-collections-integration.md); use [the curated Awesome OSINT reference](awesome-osint-list-curated.md) for evidence-first collection.
- **Outbound proxy choices:** [Proxy trust, Froxy and DNS-leak reference](../OPSEC/proxy-reference-froxy.md) distinguishes disposable public-proxy research from vetted, contractual OSINT egress. For active client tests use stable, auditable and authorized source addresses; see [anonymity layering](../OPSEC/anonymity-layering.md).
- **Security API companion:** [Curated Public APIs catalog](../Documentation/security-public-api-catalog.md) distinguishes existing OSINT providers from future integrations, with authentication, quota and client-data cautions.
- **Evidence provenance:** [Bellingcat Toolkit and source-verification workflow](bellingcat-source-verification.md) covers independent corroboration, UTC capture, integrity and uncertainty; see the [OSINT case playbook](Playbook/README.md).
- **Expanded curated sources:** [Awesome OSINT List investigation guide](awesome-osint-list-curated.md) integrates company/beneficial-ownership, imagery, geolocation, transport, domain intelligence, evidence preservation and training sources without duplicating the core catalog.

---

<div align="center">

**📖 Start Your OSINT Journey: [Read the Master Guide](./OSINT_GUIDE.md)**

*Use this knowledge responsibly, ethically, and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **Active testing or access beyond public sources requires clear authority and a defined scope.** ⚠️

Unauthorized computer access or related conduct can carry criminal or civil consequences when the elements of an applicable law are met. The CFAA defines multiple offenses with different elements and penalties; there is no single penalty for every unauthorized use.

For an engagement, document permission, target scope, allowed methods, time window, data handling and stop conditions. Public-source research also requires attention to privacy, contractual, platform and jurisdiction-specific limits.

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
