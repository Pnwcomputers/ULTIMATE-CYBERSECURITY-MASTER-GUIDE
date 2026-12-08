# 🙏 Credits, Tools & Bibliography

> Moved from the root README in December 2026. Listing a project, book or
> person here is an acknowledgment, not an endorsement or a claim of affiliation.

_Last reviewed: 2026-12-07_


This guide stands on the shoulders of the global cybersecurity community.

### 📎 Cited Sources For Curated Reference Additions

The following external resources informed **selected, original PNWC reference
pages**; their content is not bulk mirrored. Links point to the source projects
and their own license terms. Specific command or installation instructions
should be checked against the linked maintainers' current documentation before
use.

| Original source and license | Where its ideas/links are used | Scope and cautions |
| --- | --- | --- |
| [Beautiful Docs — matheusfelipeog](https://github.com/matheusfelipeog/beautiful-docs) ([MIT](https://github.com/matheusfelipeog/beautiful-docs/blob/master/LICENSE)) | [Curated technical documentation](./Documentation/curated-technical-docs.md), [style conventions](./STYLE_GUIDE.md), and topic-specific learning links | Inspiration and links to independent docs, not a guarantee that their version-specific instructions are current |
| [Froxy — matheusfelipeog](https://github.com/matheusfelipeog/froxy) ([MIT](https://github.com/matheusfelipeog/froxy/blob/master/LICENSE)); underlying [proxy-list — clarketm](https://github.com/clarketm/proxy-list) | [Proxy types, Froxy and DNS-leak reference](./OPSEC/proxy-reference-froxy.md) in [OPSEC](./OPSEC/README.md) | Python free-proxy directory interface only; not vetted egress or a promise of anonymity; never send confidential client information through unknown proxies |
| [Docker Cheat Sheet — wsargent](https://github.com/wsargent/docker-cheat-sheet) ([CC BY 4.0](https://github.com/wsargent/docker-cheat-sheet/blob/master/LICENSE)) | [Docker operations and diagnostics](./ContainerSecurity/docker-cli-operations-reference.md) and [container security](./ContainerSecurity/README.md) | Third-party historical command collection; this guide uses independently written examples and prioritizes [official Docker CLI](https://docs.docker.com/reference/cli/docker/) and [Engine security](https://docs.docker.com/engine/security/) documentation |

**Review scope (November 2, 2026):** source READMEs and licensing were
inspected; new cross-references were checked for repository path correctness.
External tool behavior, every older upstream link and production Docker/Froxy
execution were **not** exhaustively tested. The documentation does not authorize
active probing, anonymous-proxy use with client data, or unapproved Docker
changes. See the [legal notice](./LEGAL.md).

**Other already-integrated references:** [Devhints commands (merged PR #156)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/156) from [rstacruz/cheatsheets](https://github.com/rstacruz/cheatsheets), [Public APIs catalog (merged PR #157)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/157) from [public-apis/public-apis](https://github.com/public-apis/public-apis), and [Beautiful Docs/Froxy/Docker references (merged PR #158)](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/pull/158).

### 📎 Additional Sourced Assessment, Detection & Research Workflows

New PNWC guides are original summaries and procedural checklists with direct
links to upstream source repositories. **Documentation-only integration does
not imply installation, third-party content mirroring or production testing.**
The complete source and license register is [available in the upstream project register](./Documentation/upstream-security-projects-register.md).

| Original GitHub resources | Where their guidance is integrated |
| --- | --- |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) (CC BY-SA 4.0) | [Catalog, Top 10:2025 map, finding → fix lookup and offline mirror](./WebAppSecurity/owasp-cheat-sheet-series.md) |
| [OWASP WSTG](https://github.com/OWASP/wstg) and [OWASP ASVS](https://github.com/OWASP/ASVS) (CC BY-SA 4.0); [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) (MIT) | [Versioned web/API verification and safe template review](./WebAppSecurity/owasp-assessment-and-nuclei.md) |
| [Red Canary Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (MIT); [SigmaHQ](https://github.com/SigmaHQ/sigma); [Elastic detection rules](https://github.com/elastic/detection-rules) | [Purple Team test procedures](./PlayBooks/purple-team-detection-validation.md) and [detection rule validation](./IncidentResponse/SIEM/detection-content-validation.md). Check individual rule licensing. |
| [Velociraptor](https://github.com/Velocidex/velociraptor) and [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) (Apache-2.0 for ForensicArtifacts) | [Consent-first endpoint and DFIR evidence acquisition](./IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) |
| [CISA ScubaGear](https://github.com/cisagov/ScubaGear) (CC0-1.0) | [Microsoft 365/Entra configuration baseline assessment](./Cloud/m365-scuba-assessment.md) |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (BSD-3-Clause) | [Issue management, evidence, remediation and retests](./PlayBooks/assessment-findings-lifecycle.md) |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard), [Syft](https://github.com/anchore/syft), [OSV-Scanner](https://github.com/google/osv-scanner), [Trivy](https://github.com/aquasecurity/trivy), [Cosign](https://github.com/sigstore/cosign) (Apache-2.0); [Gitleaks](https://github.com/gitleaks/gitleaks) (MIT) | [Software supply-chain / SBOM assurance](./ContainerSecurity/software-supply-chain-assessment.md) |
| [Bellingcat Toolkit](https://github.com/bellingcat/toolkit) and [MVT](https://github.com/mvt-project/mvt) | [OSINT source verification](./OSINT/bellingcat-source-verification.md) and [consensual mobile forensic triage](./Mobile/mvt-forensic-triage.md). Review source-specific licenses and data practices. |
| [YARA-X](https://github.com/VirusTotal/yara-x) (BSD-3-Clause), [Promptfoo](https://github.com/promptfoo/promptfoo) (MIT), and [rtl_433](https://github.com/merbanan/rtl_433) (GPL-2.0) | [Malware rule lab](./ReverseEngineering/yara-x-rule-lab.md), [LLM/agent evaluations](./AI/llm-security-evaluation-promptfoo.md), and [receive-only IoT telemetry](./SDR/rtl433-passive-telemetry-lab.md) |

**Verification boundary:** References, methodology and internal paths were
reviewed; upstream code execution, customer scans, Microsoft tenant access,
radio capture and automated deployment were not undertaken. Confirm source
release, file license and legal scope before operational reuse.

### 🛠️ Key Tools & Frameworks

#### Exploitation & Post-exploitation

| Resource | Notes |
|---|---|
| [Metasploit Framework](https://www.rapid7.com/) | Rapid7 |
| [Impacket](https://github.com/fortra/impacket) | Fortra |
| [BloodHound](https://github.com/SpecterOps/BloodHound) | SpecterOps |
| [CrackMapExec](https://github.com/byt3bl33d3r/CrackMapExec) | *(archived)* |
| [NetExec](https://github.com/Pennyw0rth/NetExec) | Network assessment and administration tool for authorized internal security testing |
| [Empire](https://github.com/BC-SECURITY/Empire) | BC Security |
| [PowerSploit](https://github.com/PowerShellMafia/PowerSploit) | *(archived)* |
| [Nishang](https://github.com/samratashok/nishang) | PowerShell scripts for authorized penetration testing and red-team labs |
| [PEASS-ng](https://github.com/peass-ng/PEASS-ng) | Carlos Polop |
| [Responder](https://github.com/lgandx/Responder) | Laurent Gaffié |

#### OSINT

| Resource | Notes |
|---|---|
| [theHarvester](https://github.com/laramies/theHarvester) | Collects public email addresses, names and subdomains |
| [Sherlock](https://github.com/sherlock-project/sherlock) | Finds social-network profiles associated with a username |
| [Maltego](https://www.maltego.com/) | Visual link analysis and OSINT investigation platform |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | Automates OSINT collection and attack-surface mapping |
| [Recon-ng](https://github.com/lanmaster53/recon-ng) | Modular framework for collecting and organizing open-source intelligence |
| [Amass](https://github.com/owasp-amass/amass) | OWASP project for asset discovery and attack-surface mapping |
| [Maigret](https://github.com/soxoj/maigret) | Builds username-based profiles across public websites |
| [Holehe](https://github.com/megadose/holehe) | Checks whether an email address is associated with supported online services |
| [H8mail](https://github.com/khast3x/h8mail) | Email OSINT and breach-data research; supports local data and external services |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | Phone-number OSINT and public-source information gathering |
| [Photon](https://github.com/s0md3v/Photon) | Web crawler for OSINT data collection |
| [Michael Bazzell / IntelTechniques](https://inteltechniques.com/) | OSINT and privacy books, training and investigation resources |
| [Trace Labs projects](https://github.com/tracelabs) | Nonprofit coordinating crowdsourced OSINT searches for missing people |

#### Network & Web Security

| Resource | Notes |
|---|---|
| [Nmap](https://nmap.org/) | Network discovery, port scanning and service identification |
| [Wireshark](https://www.wireshark.org/) | Packet capture and network-protocol analysis |
| [Burp Suite](https://portswigger.net/burp) | PortSwigger web application security testing platform |
| [ZAP](https://www.zaproxy.org/) | Zed Attack Proxy (formerly OWASP ZAP; left OWASP in 2023, now "ZAP by Checkmarx"); web application scanning and testing |
| [Nikto](https://github.com/sullo/nikto) | Web server scanner for known issues and configuration weaknesses |
| [SQLmap](https://sqlmap.org/) | Automated SQL injection detection and database security testing |
| [Gobuster](https://github.com/OJ/gobuster) | Enumerates web paths, DNS names and virtual hosts |
| [ffuf](https://github.com/ffuf/ffuf) | Web fuzzing for discovering paths, parameters and other application inputs |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | ProjectDiscovery template-based vulnerability scanner |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | ProjectDiscovery passive subdomain discovery tool |
| [httpx](https://github.com/projectdiscovery/httpx) | ProjectDiscovery |
| [AutoRecon](https://github.com/AutoRecon/AutoRecon) | Tib3rius |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Reference collection of web security payloads and testing techniques |
| [SecLists](https://github.com/danielmiessler/SecLists) | Wordlists and test data for security assessments |
| [ExploitDB](https://www.exploit-db.com/) | Public archive of exploit references, proof-of-concept code and security papers |

#### Password & Credentials

| Resource | Notes |
|---|---|
| [Hashcat](https://hashcat.net/hashcat/) | CPU/GPU password recovery and offline hash auditing |
| [John the Ripper](https://www.openwall.com/john/) | Openwall password recovery and offline password-strength auditing |
| [Hydra](https://github.com/vanhauser-thc/thc-hydra) | THC tool for authorized network login and password auditing |
| [Mimikatz](https://github.com/gentilkiwi/mimikatz) | Benjamin Delpy |

#### Wireless & RF

| Resource | Notes |
|---|---|
| [Aircrack-ng](https://www.aircrack-ng.org/) | Wi-Fi capture, analysis and security auditing suite |
| [Kismet](https://www.kismetwireless.net/) | Wireless discovery, packet collection and intrusion detection |
| [Wifite2](https://github.com/derv82/wifite2) | Automates wireless network security auditing (Kali packages the [kimocoder fork](https://github.com/kimocoder/wifite2)) |
| [Bettercap](https://www.bettercap.org/) | Simone Margaritelli |
| [ChipWhisperer](https://github.com/newaetech/chipwhisperer) | NewAE Technology |
| [OpenOCD](https://openocd.org/) | On-chip debugging, programming and boundary-scan support |
| [Bus Pirate](https://docs.buspirate.com/) | Hardware interface tool for interacting with embedded serial buses |

#### Forensics & Reverse Engineering

| Resource | Notes |
|---|---|
| [Volatility](https://volatilityfoundation.org/) | Memory-forensics framework for investigating RAM captures |
| [Autopsy](https://www.autopsy.com/) | Digital-forensics platform for examining disks and file-system evidence |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/) | NSA |
| [radare2](https://rada.re/) | pancake |
| [IDA Pro](https://hex-rays.com/ida-pro) | Hex-Rays |
| [Binwalk](https://github.com/ReFirmLabs/binwalk) | Firmware inspection and embedded-file extraction |
| [YARA](https://github.com/VirusTotal/yara) | Pattern-based rules for identifying and classifying files and malware |
| [vx-underground](https://vx-underground.org) | Malware research archive with source code, samples and papers |
| [MalwareBazaar](https://bazaar.abuse.ch/) | malware sample and research libraries |
| [Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/) | Mark Russinovich |

#### Monitoring & Defense

| Resource | Notes |
|---|---|
| [Snort](https://www.snort.org/) | Rule-based network intrusion detection and prevention |
| [Suricata](https://suricata.io/) | Network intrusion detection, prevention and security monitoring |
| [Zeek](https://zeek.org/) | Network traffic analysis with structured logs for security investigations |
| [OSSEC](https://www.ossec.net/) | Host intrusion detection, log analysis and file-integrity monitoring |
| [Elastic Stack](https://www.elastic.co/) | Search, ingestion and visualization tools for logs and security analytics |
| [Splunk](https://www.splunk.com/) | Machine-data search, log analysis and security monitoring platform |
| [Graylog](https://graylog.org/) | Centralized log collection, search and security analytics |
| [Wazuh](https://wazuh.com/) | Open-source SIEM and XDR platform for endpoint and security monitoring |
| [Security Onion](https://securityonionsolutions.com/) | Integrated platform for network security monitoring and threat hunting |
| [nzyme](https://nzyme.org/) | Network defense platform for traffic visibility and threat detection |

#### Honeypots & Deception

| Resource | Notes |
|---|---|
| [OpenCanary](https://github.com/thinkst/opencanary) | Thinkst |
| [Cowrie](https://github.com/cowrie/cowrie) | Michel Oosterhof |
| [Dionaea](https://github.com/DinoTools/dionaea) | DinoTools |
| [T-Pot](https://github.com/telekom-security/tpotce) | Deutsche Telekom Security |

### 📚 Book Authors & Publishers

**No Starch Press** *(primary reference publisher)*

- David Kennedy et al. - *Metasploit: The Penetration Tester's Guide*
- Georgia Weidman - *Penetration Testing: A Hands-On Introduction*
- OccupyTheWeb - *Linux Basics for Hackers*
- Justin Seitz - *Black Hat Python*
- Al Sweigart - *Automate the Boring Stuff with Python*

**Other key works:** Nick Aleks & Dolev Farhi (*Black Hat Bash*) · Travis Goodspeed (*Microcontroller Exploits*) · Seth Enoka (*Cybersecurity for Small Networks*) · Peter Kim (*The Hacker Playbook 3*) · Ben Clark (*RTFM / BTFM*) · Christopher Hadnagy (*Social Engineering*) · Kevin Mitnick (*The Art of Invisibility*)

> See the [full 78-entry bibliography](#complete-bibliography) below.

### 🐧 Security Linux Distributions

| Distribution | Reference |
|---|---|
| BackBox | [Official Site](https://www.backbox.org/) |
| BlackArch | [Official Site](https://blackarch.org/) |
| Kali Linux | [Official Site](https://www.kali.org/) |
| Parrot Security OS | [Official Site](https://www.parrotsec.org/) |
| Tails | [Official Site](https://tails.net/) |
| Whonix | [Official Site](https://www.whonix.org/) |

### 🌐 Knowledge Frameworks & Communities

| Resource | Type / Notes |
|---|---|
| [CISA](https://www.cisa.gov/) | Cybersecurity advisories and guidance |
| [CVE](https://www.cve.org/) | Vulnerability identifier program |
| [Hack The Box](https://www.hackthebox.com/) | Practical security training |
| [MITRE ATT&CK](https://attack.mitre.org/) | Adversary tactics and techniques |
| [NIST NVD](https://nvd.nist.gov/) | Vulnerability records |
| [OverTheWire](https://overthewire.org/) | Interactive security exercises |
| [OWASP](https://owasp.org/) | Application security |
| [PentesterLab](https://pentesterlab.com/) | Web security training |
| [SANS](https://www.sans.org/) | Security training and research |
| [TryHackMe](https://tryhackme.com/) | Guided security labs |
| [TryHackMe FREE Roadmap](https://github.com/uttambodara/TryHackMeRoadmap) | Community-curated learning roadmap, by [Uttambodara](https://github.com/uttambodara); availability and room counts may change |
| [VulnHub](https://www.vulnhub.com/) | Practice machines |

### 🔐 Privacy & Anonymity Tools

| Resource | Type |
|---|---|
| [IVPN](https://www.ivpn.net/) | VPN service |
| [Mullvad VPN](https://mullvad.net/) | VPN service |
| [Proton Mail](https://proton.me/mail) | Email service |
| [ProtonVPN](https://protonvpn.com/) | VPN service |
| [Signal](https://signal.org/) | Encrypted messaging |
| [Tor Project](https://www.torproject.org/) | Anonymity network |
| [VeraCrypt](https://veracrypt.io/) | Encrypted storage |

### 🎓 Certification Bodies

| Organization | Training / Certification Examples |
|---|---|
| [CompTIA](https://www.comptia.org/) | Security+, PenTest+, CySA+ |
| [EC-Council](https://www.eccouncil.org/) | CEH, CHFI |
| [GIAC](https://www.giac.org/) | GPEN, GWAPT, GCIH |
| [ISC2](https://www.isc2.org/) | CISSP |
| [OffSec](https://www.offsec.com/) | Security training and certifications |

### 👥 Notable Security Researchers

Kevin Mitnick (1963–2023) · Bruce Schneier · Dan Kaminsky (1979–2021) · HD Moore · Tavis Ormandy · Marcus Hutchins · Brian Krebs · Troy Hunt · Katie Moussouris · Parisa Tabriz · The Grugq · and countless others

---

<a id="complete-bibliography"></a>

## 📚 Complete Bibliography

### I. Foundational & General Hacking

1. **Hacking: The Art of Exploitation (2nd Ed.)** - Jon Erickson · No Starch Press · 2008 · ISBN 978-1593271442
2. **The Basics of Hacking and Penetration Testing (2nd Ed.)** - Patrick Engebretson · Syngress · 2013 · ISBN 978-0124116443
3. **Gray Hat Hacking: The Ethical Hacker's Handbook (5th Ed.)** - Allen Harper et al. · McGraw-Hill · 2018 · ISBN 978-1260108415
4. **The Hacker's Underground Handbook** - David Melnichuk · Self-published · 2008
5. **Hacking: Computer Hacking Beginners Guide** - Alan T. Norman · Self-published
6. **The Code Book** - Simon Singh · Anchor Books · 1999 · ISBN 978-0385495325
7. **Steal This Computer Book 4.0** - Wallace Wang · No Starch Press · 2006 · ISBN 978-1593271053
8. **Cybersecurity - Attack and Defense Strategies** - Yuri Diogenes, Erdal Ozkaya · Packt · 2018 · ISBN 978-1788475297
9. **The NICE Cyber Security Framework** - Izzat Alsmadi · Springer · 2019 · ISBN 978-3030023591
10. **Ethical Hacking MindMap** - Educational material
11. **Introduction to Ethical Hacking** - Chinni Diwakar · Educational material

### II. Penetration Testing & Operations

12. **Penetration Testing: A Hands-On Introduction to Hacking** - Georgia Weidman · No Starch Press · 2014 · ISBN 978-1593275648
13. **The Hacker Playbook 3: Red Team Edition** - Peter Kim · Secure Planet · 2018 · ISBN 978-1980901754
14. **Advanced Penetration Testing** - Wil Allsopp · Wiley · 2017 · ISBN 978-1119367680
15. **Google Hacking for Penetration Testers, Vol. 2** - Johnny Long et al. · Syngress · 2007 · ISBN 978-1597491761
16. **Real-World Bug Hunting** - Peter Yaworski · No Starch Press · 2019 · ISBN 978-1593278618
17. **Quick Start Guide to Penetration Testing** - Sagar Rahalkar · Apress · 2019 · ISBN 978-1484242698
18. **Offensive Security OSCP Exam with AD Preparation** - Michael Mancao · Educational material · 2022
19. **OSCP Like Vulns Machines** - Joas Antonio · Educational material
20. **Pentest in Office365 and Security** - Joas Antonio · Educational material
21. **Exploiting Misconfigurations (CSP Bypass)** - Jamy Casteel · GIAC/SANS Gold Paper · 2021

### III. Defense & Team Strategies

22. **RTFM: Red Team Field Manual** - Ben Clark · CreateSpace · 2014 · ISBN 978-1494295509
23. **Blue Team Field Manual (BTFM)** - Alan J. White, Ben Clark · CreateSpace · 2017 · ISBN 978-1541216044
24. **Purple Team Field Manual (PTFM)** - Tim Bryant · Self-published · 2020
25. **Jump-start Your SOC Analyst Career** - Tyler Wall, Jarrett Rodrick · Apress · 2021 · ISBN 978-1484269039

### IV. Operating Systems, Tools & Frameworks

26. **Kali Linux Revealed** - Raphaël Hertzog, Jim O'Gorman, Mati Aharoni · Offsec Press · 2017 · ISBN 978-0997615609
27. **Mastering Kali Linux for Advanced Penetration Testing** - Robert W. Beggs · Packt · 2014 · ISBN 978-1782163121
28. **Linux Basics for Hackers** - OccupyTheWeb · No Starch Press · 2019 · ISBN 978-1593278557
29. **Metasploit: The Penetration Tester's Guide (2nd Ed.)** - David Kennedy et al. · No Starch Press · 2024 · ISBN 978-1718502987
30. **Metasploit Penetration Testing Cookbook** - Abhinav Singh · Packt · 2012 · ISBN 978-1849517409
31. **Nmap 6: Network Exploration and Security Auditing Cookbook** - Paulino Calderón Pale · Packt · 2012 · ISBN 978-1849517447
32. **Reconnaissance: Nmap and NSE Practical Guide** - INVETECK GLOBAL · Educational material
33. **Hacking Android** - Kotipalli, Imran · Packt · 2016 · ISBN 978-1785883149
34. **Developing Burp Suite Extensions** - Luca Carettoni · DOYENSEC · Conference presentation
35. **Linux for Beginners** - Noah Herrmann · Self-published · 2021
36. **How Linux Works (3rd Ed.)** - Brian Ward · No Starch Press · 2021 · ISBN 978-1718500402
37. **Linux Command Line and Shell Scripting Bible (3rd Ed.)** - Blum, Bresnahan · Wiley · 2015 · ISBN 978-1118983843
38. **Shell Scripting: Expert Recipes** - Steve Parker · Wrox
39. **Ultimate Linux Projects** - Future PLC (Linux Format) · 2022

### V. Web & Network Security

40. **The Web Application Hacker's Handbook (2nd Ed.)** - Stuttard, Pinto · Wiley · 2011 · ISBN 978-1118026472
41. **Web Application Security for Dummies** - Mike Shema · Wiley · 2011 · ISBN 978-1119994879
42. **Network Security Assessment (3rd Ed.)** - Chris McNab · O'Reilly · 2016 · ISBN 978-1491910955
43. **The Shellcoder's Handbook (2nd Ed.)** - Anley, Heasman, Lindner, Richarte · Wiley · 2007 · ISBN 978-0470080238
44. **Web Scraping with Python (2nd Ed.)** - Ryan Mitchell · O'Reilly
45. **SAST Scanners Cheat Sheet** - WeHackPurple / @SheHacksPurple · Educational material
46. **Session Hijacking** - Educational material
47. **SQL Injection - Comprehensive Guide** - Educational material
48. **Learn SQL Using Squid Game** - @codechips (Cody) · Educational material

### VI. Wireless & Mobile Hacking

49. **WiFi Hacking for Beginners** - James Wells · Self-published
50. **Kali Linux Wireless Pentesting and Security for Beginners** - Hardeep Singh · 2017
51. **WiFi: Hack Proof Your Wireless Network** - Barnes, Bautts, Lloyd et al. · Syngress
52. **Hacking HLR, HSS and MME Core Network Elements** - Philippe Langlois · Black Hat USA 2014
53. **Hacking LTE Public Warning Systems** - Weiguang Li · HAXPO Conference

### VII. Reverse Engineering & Exploit Development

54. **Practical Reverse Engineering** - Dang, Gazet, Bachaalany · Wiley · 2014 · ISBN 978-1118787311
55. **Mastering Reverse Engineering** - Reginald Wong · Packt · 2018 · ISBN 978-1788838849
56. **Reverse Engineering for Beginners** - Dennis Yurichev · Creative Commons · 2016
57. **Reverse Engineering for Beginners (Lite)** - Dennis Yurichev · Creative Commons

### VIII. Programming & Data Science For Security

58. **Black Hat Python** - Justin Seitz · No Starch Press · 2014 · ISBN 978-1593275907
59. **Violent Python** - TJ O'Connor · Syngress · 2012 · ISBN 978-1597499576
60. **Understanding Network Hacks: Attack and Defense with Python** - Bastian Ballmann · Springer · 2015 · ISBN 978-3662444368
61. **Hacking with Python: The Ultimate Beginner's Guide** - Steve Tale · Self-published · 2017
62. **Perl Programming for Beginners** - Nathan Metzler · Lightbulb Publishing
63. **Malware Data Science** - Joshua Saxe, Hillary Sanders · No Starch Press · 2018 · ISBN 978-1593278595
64. **Machine Learning Mastery with Python** - Jason Brownlee · Machine Learning Mastery · 2016
65. **Deep Learning with Python** - Jason Brownlee · Machine Learning Mastery · 2016
66. **Long Short-Term Memory Networks with Python** - Jason Brownlee · Machine Learning Mastery · 2017
67. **Machine Learning with Python for Everyone** - Mark E. Fenner · Addison-Wesley

### IX. Social Engineering & Forensics

68. **Social Engineering: The Science of Human Hacking** - Christopher Hadnagy · Wiley · 2018 · ISBN 978-1119433385
69. **The Art of Invisibility** - Kevin Mitnick · Little, Brown & Company · 2017 · ISBN 978-0316380492
70. **Digital Forensics Explained (2nd Ed.)** - Greg Gogolin · CRC Press · 2021 · ISBN 978-0367502812
71. **How to Hide Data in Audio Files (Steganography)** - Ismael Nelson S. · Educational material

### X. Dark Web & Lab Guides

72. **Dark Web: Exploring and Data Mining the Dark Side of the Web** - Hsinchun Chen · Springer · 2012 · ISBN 978-1461415565
73. **Inside the Dark Web** - Arun Adhikari · DARKNET
74. **Footprinting and Reconnaissance LAB** - Chinni Diwakar · Educational material
75. **Sniffers LAB - Network Traffic Analysis & MITM** - Chinni Diwakar · Educational material
76. **DOS LAB - Denial of Service Attack Techniques** - Chinni Diwakar · Educational material
77. **Metasploit Framework Guide** - Chinni Diwakar · Educational material
78. **System Hacking LAB** - Chinni Diwakar · Educational material

## Related Files

- [Root README](./README.md) · [Guide Catalog](./Documentation/guide-catalog.md) · [LEGAL.md](./LEGAL.md)
