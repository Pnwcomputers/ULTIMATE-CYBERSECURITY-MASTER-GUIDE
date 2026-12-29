# 👥 Notable Hackers, Phreakers & Security Researchers

*Part of the [Cybersecurity Case Studies](./README.md) · [History of Cybersecurity & Landmark Investigations](./history-of-cybersecurity.md)*

**Source review:** December 10, 2026 (Ormandy, Tabriz & Krebs added the same day). Each profile was checked against court records, government releases, institutional pages, the person's own publications or contemporary reporting, linked under each entry. Profiles summarize the public record; they are not biographies, endorsements or legal findings beyond what the cited sources state.

**⚡ Jump to:** [Quick Reference](#-quick-reference) · [Career Paths At A Glance](#-career-paths-at-a-glance)

> [!NOTE]
> These profiles separate **convictions and pleas** (court outcomes) from **allegations** (charges never tried) and from **self-reported or retrospective claims** (memoirs, interviews, later popular retellings). The "Status" row in each profile says which applies. Labels such as "white hat," "hero" or "whistleblower" are interpretations; this page uses them only as section groupings and describes conduct instead.

<a id="purpose"></a>
## 🎯 Purpose

Give readers a companion to the [Kevin Mitnick Investigation](./kevin-mitnick-investigation.md) that covers his contemporaries, the people who pursued or followed him, and the researchers whose work changed how defenders disclose, patch and test. Every profile ends with a defensive lesson you can apply to a current environment.

## 📑 Table Of Contents

- [How To Use This Page](#-how-to-use-this-page)
- [Quick Reference](#-quick-reference)
- [Career Paths At A Glance](#-career-paths-at-a-glance)
- [The "White Hat" Pioneers](#-the-white-hat-pioneers)
- [Disclosure & Defensive Research Pioneers](#️-disclosure--defensive-research-pioneers)
- [Investigative Reporting](#-investigative-reporting)
- [Early Phreakers & Classic Era Hackers](#️-early-phreakers--classic-era-hackers)
- [Ideology, Curiosity & Disclosure Controversies](#️-ideology-curiosity--disclosure-controversies)
- [Youthful Offenders & Second Acts](#-youthful-offenders--second-acts)
- [Cautionary Case: The Informant Who Ran The Ring](#️-cautionary-case-the-informant-who-ran-the-ring)
- [Discussion Questions](#-discussion-questions)
- [See Also](#-see-also)

<a id="how-to-use-this-page"></a>
## 🔄 How To Use This Page

| If You Want To… | Start With |
|---|---|
| See who moved from intrusion to defense, and how | [The "White Hat" Pioneers](#the-white-hat-pioneers) |
| Understand where coordinated disclosure & bug bounties came from | [Disclosure & Defensive Research Pioneers](#disclosure--defensive-research-pioneers) |
| Learn how the telephone network was abused before the internet | [Early Phreakers & Classic Era Hackers](#early-phreakers--classic-era-hackers) |
| See how investigative reporting exposes cybercrime | [Investigative Reporting](#investigative-reporting) |
| Compare ideological or curiosity-driven intrusions | [Ideology, Curiosity & Disclosure Controversies](#ideology-curiosity--disclosure-controversies) |
| Discuss juvenile offenders & rehabilitation | [Youthful Offenders & Second Acts](#youthful-offenders--second-acts) |
| Study an insider who betrayed an investigation | [Cautionary Case: The Informant Who Ran The Ring](#cautionary-case-the-informant-who-ran-the-ring) |

<a id="quick-reference"></a>
## ⚡ Quick Reference

| Person | Era | Best Known For | Legal Outcome |
|---|---|---|---|
| [Tsutomu Shimomura](#tsutomu-shimomura) | 1994–1995 | Helping the FBI trace Kevin Mitnick | None (investigator & victim) |
| [Marcus Hutchins](#marcus-hutchins-malwaretech) | 2012–2019 | Registering the WannaCry kill-switch domain | Guilty plea (Kronos/UPAS Kit), time served |
| [Charlie Miller](#charlie-miller) | 2007–2015 | First public iPhone exploit; remote Jeep Cherokee hack | None (authorized research) |
| [HD Moore](#hd-moore) | 2003–present | Creating the Metasploit Framework | None |
| [L0pht & Mudge](#peiter-mudge-zatko--the-l0pht) | 1998–2022 | 1998 Senate testimony; 2022 Twitter disclosure | None |
| [Dan Kaminsky](#dan-kaminsky) | 2008 | Coordinated DNS cache-poisoning fix | None |
| [Barnaby Jack](#barnaby-jack) | 2010–2013 | ATM "jackpotting"; medical-device research | None |
| [Joanna Rutkowska](#joanna-rutkowska) | 2006–present | Blue Pill; Qubes OS | None |
| [Katie Moussouris](#katie-moussouris) | 2010–present | Microsoft bug bounties; "Hack the Pentagon" | None |
| [Tavis Ormandy](#tavis-ormandy) | 2007–present | Cloudbleed (2017); Zenbleed (2023); disclosure-deadline disputes | None |
| [Parisa Tabriz](#parisa-tabriz) | 2007–present | Leading Chrome security & Project Zero; HTTPS adoption, Site Isolation | None |
| [Brian Krebs](#brian-krebs) | 1995–present | KrebsOnSecurity; naming the Mirai authors after a 620 Gbps attack on his site | None (journalist & DDoS victim) |
| [John Draper](#john-draper-captain-crunch) | 1960s–1970s | Popularizing 2600 Hz phone phreaking | Arrested 1972 |
| [Kevin Poulsen](#kevin-poulsen-dark-dante) | 1990–1995 | Seizing KIIS-FM's phone lines to win a Porsche | Guilty plea, 51 months |
| [Robert Tappan Morris](#robert-tappan-morris) | 1988–1990 | The Morris Worm | First felony conviction under the CFAA |
| [Mark Abene](#mark-abene-phiber-optik) | 1980s–1994 | Masters of Deception | Guilty plea, one year & a day |
| [Adrian Lamo](#adrian-lamo) | 2001–2010 | New York Times intrusion; reporting Chelsea Manning | Guilty plea, probation with home detention |
| [Gary McKinnon](#gary-mckinnon-solo) | 2001–2012 | Alleged intrusion into 97 U.S. military & NASA computers | Charged in U.S.; extradition blocked; never tried |
| [Jonathan James](#jonathan-james-c0mrade) | 1999–2000 | DTRA & NASA intrusions as a minor | First juvenile detained for computer crime in the U.S. |
| [Samy Kamkar](#samy-kamkar) | 2005–present | The Samy MySpace worm | Felony plea, probation |
| [Albert Gonzalez](#albert-gonzalez) | 2005–2010 | TJX & Heartland card thefts while a Secret Service informant | Guilty pleas, 20 years |

<a id="career-paths-at-a-glance"></a>
## ⚡ Career Paths At A Glance

```mermaid
flowchart LR
    A[Curiosity or unauthorized access] --> B{Outcome}
    B -->|Prosecuted| C[Conviction or plea]
    B -->|Never tried| D[Allegation only]
    C --> E[Rebuilt career in research, journalism or academia]
    C --> F[Further offending]
    G[Authorized research from the start] --> H[Coordinated disclosure]
    H --> I[Vendor fix, recall or new program]
    E --> H
```

*Original conceptual diagram. It groups the routes these profiles took; it is not a model of how people become attackers or defenders, and no route is implied to be typical.*

<a id="the-white-hat-pioneers"></a>
## 📰 The "White Hat" Pioneers

These people are best known for work that helped defenders. Only one of them, Marcus Hutchins, has a criminal record; the others came to security through research, government service or as victims of an intrusion. Their paths were different, so read each profile on its own terms.

### Tsutomu Shimomura

| Field | Detail |
|---|---|
| Role | Computational physicist; Senior Fellow, San Diego Supercomputer Center (SDSC) |
| Known for | Tracing the intruder who broke into his systems on December 25, 1994 |
| Status | Investigator and victim; no charges |

**Synopsis.** Shimomura's home computers near San Diego were broken into on Christmas Day 1994. Logging he had set up copied records to a separate machine, which let SDSC colleagues spot the intrusion. Working with the FBI and providers, he helped trace the activity to a cellular modem connection in Raleigh, North Carolina, where Kevin Mitnick was arrested on February 15, 1995. The DOJ announcement credits SDSC and Shimomura with significant assistance. He later co-wrote *Takedown* (1996) with New York Times reporter John Markoff. Rival accounts, including Jonathan Littman's *The Fugitive Game* and Mitnick's own memoir, dispute parts of that narrative.

**Defensive lesson.** Off-host log forwarding is what made the intrusion visible. Logs stored only on the compromised machine can be altered by the intruder.

**Sources:** [DOJ arrest release (1995)](https://www.justice.gov/archive/opa/pr/Pre_96/February95/89.txt.html) · [SDSC press release (January 1996)](https://www.sdsc.edu/news/1996/PR0115962.html) · [Kirkus review of *Takedown*](https://www.kirkusreviews.com/book-reviews/tsutomu-with-john-markoff-shimomura/takedown-the-pursuit-and-capture-of-kevin-mitni/)

### Marcus Hutchins (MalwareTech)

| Field | Detail |
|---|---|
| Role | British malware researcher, then at Kryptos Logic |
| Known for | Registering the unregistered domain that acted as WannaCry's kill switch (May 12, 2017) |
| Status | Pleaded guilty in 2019 to two counts tied to the Kronos and UPAS Kit malware (2012–2015); sentenced to time served & one year of supervised release |

**Synopsis.** While analyzing a WannaCry sample, Hutchins noticed it queried an unregistered domain and registered it to sinkhole the traffic. He did not know beforehand that it was a kill switch. Once the domain resolved, new infections stopped running the encryption payload, which halted the outbreak's damage; other researchers, including Darien Huss, identified the same behavior that day. In August 2017 he was arrested in Las Vegas after DEF CON. He pleaded guilty to developing and conspiring to distribute banking malware as a teenager, and the judge credited him with having turned away from that conduct before he was charged.

**Correction to common retellings.** The kill switch stopped the ransomware from encrypting data on newly infected machines; it did not remove infections that had already happened. "Previously created Kronos" is accurate only in the sense of his guilty plea: the case covered Kronos and UPAS Kit, written and sold years before 2017.

**Defensive lesson.** Sinkholing unknown malware domains is a standard, low-cost step in triage. Treat a kill switch as a temporary reprieve, not a fix: patch the underlying SMB exposure ([EternalBlue](../ENHANCED_MASTER_GUIDE.md#eternalblue-exploitation)).

**For more details** on the outbreak and how the kill switch worked, see the [WannaCry breakdown](../ENHANCED_MASTER_GUIDE.md#wannacry-breakdown) and [EternalBlue](../ENHANCED_MASTER_GUIDE.md#eternalblue-exploitation).

**Sources:** [Hutchins: "How to Accidentally Stop a Global Cyber Attack"](https://malwaretech.com/2017/05/how-to-accidentally-stop-a-global-cyber-attacks.html) · [TechCrunch on the sinkhole (2019)](https://techcrunch.com/2019/07/08/the-wannacry-sinkhole/) · [Dark Reading on sentencing (2019)](https://www.darkreading.com/attacks-breaches/malware-researcher-hutchins-sentenced-to-supervised-release/d/d-id/1335363)

### Charlie Miller

| Field | Detail |
|---|---|
| Role | Former NSA analyst; later at Independent Security Evaluators, Twitter, Uber, Cruise & GM |
| Known for | First public remote iPhone exploit (2007); first public Android exploit (2008); remote Jeep Cherokee hack with Chris Valasek (2015) |
| Status | Authorized research; no charges |

**Synopsis.** In July 2007, Miller and ISE colleagues Jake Honoroff and Joshua Mason showed that a malicious web page could take over an unmodified iPhone through its Safari browser. In 2008 he published the first exploit against Android's browser, on the T-Mobile G1, and won Pwn2Own four years running (2008–2011). In 2015 he and Chris Valasek remotely controlled a 2014 Jeep Cherokee's systems through its Uconnect head unit over the Sprint cellular network, with a Wired reporter driving. Within days Fiat Chrysler announced a voluntary recall of about 1.4 million vehicles, and Sprint closed the exposed port.

**Correction to common retellings.** The iPhone and Jeep work were both team efforts; credit Honoroff & Mason (2007) and Valasek (2012–2015). The recall was a concrete result; claims that the demo alone "overhauled vehicle cybersecurity" go beyond the record, though it is widely cited as a turning point.

**Defensive lesson.** Network-reachable services on embedded systems need the same port hygiene as servers. An open port on a carrier network turned an entertainment unit into a vehicle-control path.

**Sources:** [eWeek on the 2007 iPhone exploit](https://www.eweek.com/fr/security/researchers-crack-the-iphone/) · [Miller, Black Hat Japan 2008 slides](https://www.blackhat.com/presentations/bh-jp-08/bh-jp-08-Miller/BlackHat-Japan-08-Miller-Hacking-OSX.pdf) · [PBS on the 1.4 million vehicle recall](https://www.pbs.org/newshour/nation/fiat-chrysler-announces-recall-response-hackers-gaining-control-moving-car) · [Dark Reading on the open port 6667](https://www.darkreading.com/jeep-hack-0day-an-exposed-port/d/d-id/1321642) · [USENIX VehicleSec 2025 retrospective keynote](https://www.usenix.org/conference/vehiclesec25/presentation/miller-valasek-keynote)

### HD Moore

| Field | Detail |
|---|---|
| Role | Creator of the Metasploit Framework; later Rapid7 chief research officer; co-founder & CTO of runZero |
| Known for | Building the most widely used open exploit-development and penetration-testing framework |
| Status | No charges |

**Synopsis.** Moore released Metasploit in 2003 as a Perl tool with a menu interface and 11 exploits; it was later rewritten in Ruby. Rapid7 acquired the project in October 2009 and kept the framework free and open. Moore left Rapid7 in 2016 and in 2018 co-founded Rumble, renamed runZero in 2022, which focuses on asset discovery.

**Correction to common retellings.** Metasploit is dual-use: the same modules serve authorized testers and attackers. Its defensive value lies in giving defenders a reproducible way to verify exposure and patches, not in any shift away from exploit work.

**Defensive lesson.** If a public Metasploit module exists for a vulnerability, assume low-skill attackers can use it and prioritize the patch accordingly.

**Sources:** [Moore, "Metasploit and Money," Black Hat DC 2010](https://blackhat.com/presentations/bh-dc-10/Moore_HD/BlackHat-DC-2010-Moore-Metasploit-and-Money-wp.pdf) · [Rapid7 acquisition announcement (2009)](https://blog.rapid7.com/2009/10/21/metasploit-rising/) · [Dark Reading profile (2023)](https://www.darkreading.com/cybersecurity-operations/hd-moore-discovery-journey)

<a id="disclosure--defensive-research-pioneers"></a>
## 🛡️ Disclosure & Defensive Research Pioneers

These researchers shaped how vulnerabilities are reported, fixed and paid for. None of them has a criminal record from the work described.

### Peiter "Mudge" Zatko & The L0pht

| Field | Detail |
|---|---|
| Role | Most prominent member of the Boston hacker collective L0pht; later DARPA program manager; Twitter head of security (2020–2022) |
| Known for | May 19, 1998 Senate testimony; L0phtCrack; the 2022 Twitter whistleblower disclosure |
| Status | No charges |

**Synopsis.** All seven L0pht members testified before the Senate Governmental Affairs Committee under their handles. Asked whether they could make the internet unusable within 30 minutes, Mudge agreed, citing weaknesses in core routing (BGP). Some experts at the time called that hyperbole. L0pht became the consultancy @stake in 1999. Zatko later ran the DARPA Cyber Fast Track program and, in September 2022, testified to the Senate Judiciary Committee about security problems he said he had raised at Twitter.

**Defensive lesson.** Shared infrastructure such as routing and authentication fails across organizational boundaries; risk owners need a channel for researchers to report systemic flaws, not only product bugs.

**Sources:** [CBS News on the 1998 hearing](https://www.cbsnews.com/news/hackers-we-can-cripple-internet) · [Senate Judiciary written statement (2022)](https://www.judiciary.senate.gov/imo/media/doc/Testimony%20-%20Zatko%20-%202022-09-13.pdf) · [Rep. Ted Lieu interview with Space Rogue (2016)](https://lieu.house.gov/media-center/in-the-news/i-spoke-hacker-who-could-have-taken-down-internet-30-minutes)

### Dan Kaminsky

| Field | Detail |
|---|---|
| Role | Penetration tester at IOActive (Seattle) when he made the 2008 finding |
| Known for | The 2008 DNS cache-poisoning flaw ("the Kaminsky bug") and its coordinated, multi-vendor fix |
| Status | No charges; died April 23, 2021; inducted into the Internet Hall of Fame (2021) |

**Synopsis.** Kaminsky found that nearly every DNS resolver could be tricked into caching forged answers, enabling email interception and website impersonation. Rather than publish, he quietly brought DNS vendors and operators together to ship patches at the same time before disclosing details at Black Hat. That embargoed, multiparty approach became a model for later coordinated disclosure. Earlier, he had used DNS cache snooping to estimate that the 2005 Sony BMG rootkit had reached at least 568,000 networks.

**Defensive lesson.** Source-port and transaction-ID randomization raised the bar; [DNSSEC](../Documentation/dns-hijacking-secure-dns.md) addresses the underlying trust problem. Verify that your resolvers use both.

**Sources:** [Internet Hall of Fame inductee page](https://www.internethalloffame.org/inductee/dan-kaminsky/) · [The Register obituary (2021)](https://www.theregister.com/2021/04/25/dan_kaminsky_obituary/)

### Barnaby Jack

| Field | Detail |
|---|---|
| Role | New Zealand researcher; McAfee, then IOActive director of embedded device security |
| Known for | "Jackpotting" two ATMs on stage at Black Hat USA 2010; insulin-pump and implant research |
| Status | No charges; died July 25, 2013, a week before a scheduled talk on implantable medical devices |

**Synopsis.** Jack bought ATMs, studied them, and showed both a physical attack using the machines' shared service keys and a remote attack that made them dispense cash. At McAfee he showed an insulin pump could be commanded from a distance; Medtronic later brought in outside security reviewers. His planned 2013 talk was to cover implants and how manufacturers could improve them.

**Defensive lesson.** Shared physical keys and unauthenticated maintenance interfaces are recurring weaknesses in embedded systems. Compare the [Onity hotel-lock research](./hardware/onity-locks-2012.md).

**Sources:** [NPR obituary (2013)](https://www.npr.org/sections/thetwo-way/2013/07/26/205868748/elite-hacker-barnaby-jack-dies-at-36) · [Al Jazeera on his medical-device work](https://www.aljazeera.com/news/americas/2013/07/2013726183435825929.html) · [MDDI Online on his influence](https://www.mddionline.com/software/the-enduring-influence-of-device-hacker-barnaby-jack)

### Joanna Rutkowska

| Field | Detail |
|---|---|
| Role | Polish researcher; founder of Invisible Things Lab (2007) |
| Known for | Blue Pill hypervisor rootkit concept (2006); Evil Maid attack (2009); Qubes OS |
| Status | No charges |

**Synopsis.** Blue Pill used AMD's hardware virtualization to slide a running operating system under a thin malicious hypervisor, raising questions about whether such a layer could be detected. A related concept, VMBR, was published by other researchers in May 2006. Her lab later attacked Intel Trusted Execution Technology and then turned to defense, releasing Qubes OS 1.0 in 2012. Qubes isolates tasks in separate virtual machines ("security by isolation").

**Defensive lesson.** Assume some component will be compromised and limit what it can reach. Compartmentalization is a design choice, not a product.

**Sources:** [Rutkowska, "Introducing Blue Pill" (2006)](https://theinvisiblethings.blogspot.com/2006/06/introducing-blue-pill.html) · [The Register on Qubes 1.0 (2012)](https://www.theregister.com/2012/09/05/qubes_secure_os_released/) · [Invisible Things Lab](https://invisiblethingslab.com/)

### Katie Moussouris

| Field | Detail |
|---|---|
| Role | Former @stake tester; Microsoft senior security strategist (2007–2014); HackerOne chief policy officer; founder & CEO of Luta Security |
| Known for | Microsoft's first bug bounty programs; Microsoft Vulnerability Research; the DoD "Hack the Pentagon" pilot (2016); co-editor of ISO/IEC 29147 & 30111 |
| Status | No charges |

**Synopsis.** Moussouris built the programs that made paying outside researchers acceptable at a major vendor, then spent years persuading the Department of Defense to try the same thing. "Hack the Pentagon" in 2016 was the first bug bounty run by the U.S. federal government. She also worked with the State Department on export-control language in the Wassenaar Arrangement that affected security research.

**Defensive lesson.** A bug bounty is not a substitute for an internal security program. Publish a vulnerability disclosure policy first, then decide whether paid bounties fit your maturity.

**Sources:** [Congressional witness biography (2021)](https://www.congress.gov/117/meeting/house/112699/witnesses/HHRG-117-SY21-Bio-MoussourisK-20210525.pdf) · [Lawfare interview on bug bounties (2024)](https://www.lawfaremedia.org/article/lawfare-daily--katie-moussouris-on-bug-bounties)

### Tavis Ormandy

| Field | Detail |
|---|---|
| Role | English vulnerability researcher at Google; longtime member of Project Zero |
| Known for | Cloudbleed (2017); Zenbleed, CVE-2023-20593 (2023); bugs in antivirus products, LibTIFF and Windows |
| Status | No charges |

**Synopsis.** In 2010 Ormandy published a working exploit for a Windows XP Help and Support Center flaw five days after reporting it to Microsoft. Microsoft issued an advisory, and the short deadline drew criticism and helped fuel the debate over how long vendors should get. Project Zero, announced in July 2014, later formalized a fixed 90-day deadline with a public bug tracker. In February 2017 he found that a Cloudflare parser bug was leaking memory, including private messages and other sensitive data, into cached web pages ("Cloudbleed"). In 2023 he reported Zenbleed, a flaw affecting AMD Zen 2 processors that could leak register contents across processes.

**Correction to common retellings.** Ormandy did not invent Project Zero's 90-day policy; he was one of its researchers. The 2010 Windows case predates it and is the one usually cited against very short deadlines.

**Defensive lesson.** Memory-safety bugs in shared infrastructure (CDNs, parsers, CPUs) leak other customers' data, not only your own. Track vendor advisories for every layer you depend on.

**Sources:** [eWeek on the 2010 Windows Help Center advisory](https://www.eweek.com/?p=66801) · [Ormandy, Zenbleed write-up](https://lock.cmpxchg8b.com/zenbleed.html) · [Fortune on Project Zero & Cloudbleed (2017)](https://fortune.com/2017/06/23/google-project-zero-hacker-swat-team)

### Parisa Tabriz

| Field | Detail |
|---|---|
| Role | Google security engineer from 2007; Chrome security lead from 2012; manager of Project Zero from 2016; later VP & general manager of Chrome |
| Known for | The "Security Princess" title she chose for her business cards; driving HTTPS adoption and Site Isolation in Chrome |
| Status | No charges |

**Synopsis.** Tabriz joined Google full-time in 2007 as a "hired hacker," finding and fixing flaws in Google's web applications and training other engineers. She chose "Security Princess" over "information security engineer" because it seemed less boring. After taking over Chrome's security team in 2012, she pushed efforts such as HTTPS adoption and Site Isolation. She took over responsibility for Project Zero in 2016. Outside Google she consulted for the U.S. Digital Service and serves on the board of Code.org.

**Defensive lesson.** Browser-wide defaults such as HTTPS-by-default and process isolation protect far more people than any single bug fix. Push for secure defaults in the products you control.

**Sources:** [Chrome Dev Insider: "The Year That Was" (Tabriz, 2022)](https://developer.chrome.com/blog/insider-dec-22?hl=en) · [Fortune 40 Under 40 (2019)](https://fortune.com/40-under-40/2019/parisa-tabriz) · [Code.org leadership page](https://code.org/about/leadership/parisa_tabriz)

<a id="investigative-reporting"></a>
## 🔍 Investigative Reporting

Journalists have identified criminals that investigators had not yet charged. Their work is a form of open-source intelligence and carries legal and personal risk.

### Brian Krebs

| Field | Detail |
|---|---|
| Role | Washington Post reporter (1995–2009), author of its Security Fix blog; founder of KrebsOnSecurity (2009) |
| Known for | Investigations of profit-driven cybercrime; identifying the likely Mirai authors after his site was hit by a record DDoS attack |
| Status | Journalist and victim; no charges |

**Synopsis.** Krebs wrote more than 1,300 Security Fix posts at the Post. In 2008 his reporting led upstream providers to cut off Intercage (Atrivo), a California host linked to cybercrime. He left the Post in December 2009 and launched KrebsOnSecurity. On September 20, 2016, his site was hit by an attack of about 620 Gbps from the Mirai IoT botnet, nearly double the largest Akamai had seen before. Akamai, which had protected him for free, dropped the site, and Google's free Project Shield took it on. In January 2017 Krebs publicly named Rutgers student Paras Jha as a likely Mirai author. Jha, Josiah White and Dalton Norman pleaded guilty in December 2017.

**Defensive lesson.** Unpatched IoT devices with default credentials are a shared problem: they become the attack traffic aimed at everyone else. Change default passwords and block inbound telnet on devices you manage.

**Sources:** [KrebsOnSecurity: "Hit With Record DDoS" (2016)](https://krebsonsecurity.com/2016/09/krebsonsecurity-hit-with-record-ddos/) · [KrebsOnSecurity: Project Shield (2016)](https://krebsonsecurity.com/?p=36451) · [KrebsOnSecurity: Mirai co-authors plead guilty (2017)](https://krebsonsecurity.com/2017/12/mirai-iot-botnet-co-authors-plead-guilty/) · [About the author](https://krebsonsecurity.com/about/) · [Cloudflare retrospective on Mirai](https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis)

<a id="early-phreakers--classic-era-hackers"></a>
## 🕰️ Early Phreakers & Classic Era Hackers

These contemporaries of Mitnick targeted the telephone network and early networked computers in the 1970s through the early 1990s.

### John Draper (Captain Crunch)

| Field | Detail |
|---|---|
| Role | Former U.S. Air Force electronics technician; phone phreak; later programmer (EasyWriter for the Apple II) |
| Known for | Using the 2600 Hz tone, including from a Cap'n Crunch toy whistle, and building "blue boxes" to seize long-distance trunks |
| Status | Arrested by the FBI & phone-company security on May 8, 1972 |

**Synopsis.** AT&T's long-distance network used an in-band 2600 Hz tone to signal that a trunk line was idle. A bosun's whistle given away with Cap'n Crunch cereal could produce that tone, letting a caller take control of the trunk. Draper took his nickname from the whistle and built electronic blue boxes that generated the full set of control tones. Ron Rosenbaum's October 1971 Esquire article "Secrets of the Little Blue Box" made him famous and led Steve Wozniak and Steve Jobs to seek him out.

**Correction to common retellings.** Draper did not discover the whistle trick on his own; he learned of it from other phreaks, including Joe Engressia, who could whistle the tone. His contribution was popularizing it and building better hardware. He has also faced public accusations of inappropriate conduct at conventions where he was a guest; treat his biography with that context.

**Defensive lesson.** When control signals travel on the same channel as user data (in-band signaling), users can inject commands. The same flaw class reappears as injection attacks in modern software.

**Sources:** [Village Voice on the 1972 arrest](https://www.villagevoice.com/hackers-before-they-were-hackers-phone-phreaks/) · [TechRadar on the Esquire article & 2600 Hz signaling](https://techradar.com/news/world-of-tech/how-hackers-tricked-the-us-phone-system-using-simple-musical-tones-613139) · [Atlas Obscura on the whistle](https://www.atlasobscura.com/articles/Capn-Crunch-Whistle)

### Kevin Poulsen (Dark Dante)

| Field | Detail |
|---|---|
| Role | Hacker; later Wired senior editor and investigative journalist |
| Known for | Taking over KIIS-FM's phone lines on June 1, 1990 to be the 102nd caller and win a Porsche 944 S2 |
| Status | Pleaded guilty in 1994 to seven counts including mail, wire & computer fraud, money laundering and obstruction of justice; sentenced in 1995 to 51 months, then the longest U.S. sentence for hacking |

**Synopsis.** By controlling the station's incoming lines through phone-company systems, Poulsen blocked other callers and placed the winning call himself. Prosecutors said he also rigged other radio contests, winning a second Porsche, cash and trips to Hawaii. He was a fugitive for about 17 months before his arrest. After release he became a journalist and later co-developed SecureDrop, the open-source system news organizations use to receive documents from sources.

**Defensive lesson.** Control of carrier infrastructure defeats any control at the customer end. Phone-based verification, including SMS codes, inherits that risk today.

**Sources:** [UPI on the 1994 guilty plea](https://www.upi.com/Archives/1994/06/14/Hacker-pleads-guilty-to-fraud/7490771566400/) · [Fortune on the 51-month sentence](https://fortune.com/2015/03/18/famous-hackers-jobs/) · [Purdue CyberTAP summary](https://cyber.tap.purdue.edu/blog/articles/porches-and-pacific-bell-dumpsters)

### Robert Tappan Morris

| Field | Detail |
|---|---|
| Role | Cornell graduate student in 1988; later co-founder of Viaweb and Y Combinator; tenured MIT professor (2006) |
| Known for | The Morris Worm, released from an MIT system on November 2, 1988 |
| Status | First felony conviction under the 1986 Computer Fraud and Abuse Act (1990); three years' probation, 400 hours of community service, about $10,050 in fines & costs |

**Synopsis.** The worm spread through a sendmail debug feature, a `fingerd` buffer overflow and weak passwords. Morris has been described as trying to gauge the size of the internet. To get past machines that claimed to be infected, the worm reinfected them a fraction of the time anyway, and that design choice made it replicate far faster than intended. An estimated 6,000 of roughly 60,000 connected computers were affected within about 24 hours. The incident led directly to the creation of CERT/CC. See the standalone [Morris Worm case study](./morris-worm-1988.md).

**Correction to common retellings.** The "measure the internet" motive comes from Morris's defense and later accounts; the court still found the release unauthorized. "Crashed thousands of systems" is best stated as "slowed or disabled an estimated 6,000 machines," since many were degraded rather than crashed.

**Defensive lesson.** Debug features left on in production and unchecked buffers are still common footholds. Inventory and disable what you do not use.

**For more details** on how the worm spread, the response and the defensive lessons, see the [Morris Worm case study](./morris-worm-1988.md).

**Sources:** [FBI: "The Morris Worm: 30 Years Since First Major Attack on the Internet"](https://www.fbi.gov/news/stories/morris-worm-30-years-since-first-major-attack-on-internet-110218) · [Cornell alumni retrospective](https://alumni.cornell.edu/cornellians/morris-worm/) · [MIT CSAIL faculty page](https://www.csail.mit.edu/person/robert-morris)

### Mark Abene (Phiber Optik)

| Field | Detail |
|---|---|
| Role | New York hacker; member of the Legion of Doom, then the Masters of Deception (MOD) |
| Known for | Deep knowledge of phone-company switching systems; public advocacy for hacker culture |
| Status | Pleaded guilty in 1993 to conspiracy and unauthorized access; sentenced to one year & a day plus 600 hours of community service; released November 1994 |

**Synopsis.** MOD members were prosecuted in the Southern District of New York for breaking into telephone-company computers; all five defendants pleaded guilty in 1993. Abene became a cause célèbre: Time called him "the first underground hero of the Information Age." After prison he worked in security consulting.

**Defensive lesson.** Telecom operations support systems held enormous power with weak access controls. Privileged management networks still need separate authentication and monitoring.

**Sources:** [RISKS Digest on the sentence (1993)](https://cypherpunks.venona.com/date/1993/11/msg00134.html) · [Village Voice, "The Prisoner" (1994), EFF archive](https://w2.eff.org/Net_culture/Hackers/phiber_jailed.article) · [New York Times (1995), MIT mirror](https://groups.csail.mit.edu/mac/classes/6.805/articles/computer-crime/abene-1-14-95.txt)

<a id="ideology-curiosity--disclosure-controversies"></a>
## ⚖️ Ideology, Curiosity & Disclosure Controversies

Unlike Mitnick, whose accounts emphasize curiosity and challenge, these figures are linked to stated beliefs or to controversy over disclosure.

> [!NOTE]
> Neither person below fits "hacktivist" or "whistleblower" neatly. Lamo described himself as curious and was best known for *reporting* a leaker; McKinnon said he was looking for evidence about UFOs and suppressed energy technology. The grouping reflects motives other than profit, not a political category.

### Adrian Lamo

| Field | Detail |
|---|---|
| Role | Hacker, later threat analyst |
| Known for | Being dubbed the "Homeless Hacker" for working from coffee shops and libraries; the 2002 New York Times intrusion; reporting Chelsea Manning in 2010 |
| Status | Pleaded guilty in January 2004 to one felony count covering intrusions at Microsoft, LexisNexis and The New York Times; sentenced to two years' probation with six months' home detention |

**Synopsis.** Lamo often told companies how he had gotten in and offered to help fix the hole; WorldCom publicly thanked him in 2001. At the Times he used an open proxy to reach the newsroom intranet and added himself to its database of expert sources. In 2010 Army intelligence analyst Chelsea Manning told him in online chats that she had leaked classified material to WikiLeaks; Lamo reported her to military investigators and the FBI. Many in the hacker community condemned that decision. He died in March 2018, aged 37.

**Defensive lesson.** Misconfigured proxies and internal tools exposed to the internet remain common entry points. Run an external exposure scan of your own perimeter.

**Sources:** [KrebsOnSecurity obituary (2018)](https://krebsonsecurity.com/2018/03/adrian-lamo-homeless-hacker-who-turned-in-chelsea-manning-dead-at-37/) · [PBS Frontline (2018)](https://www.pbs.org/wgbh/frontline/article/hacker-adrian-lamo-who-reported-chelsea-manning-dies-at-37) · [NPR (2019)](https://www.npr.org/2019/09/19/760317486/the-mysterious-death-of-the-hacker-who-turned-in-chelsea-manning)

### Gary McKinnon (Solo)

| Field | Detail |
|---|---|
| Role | Scottish systems administrator |
| Known for | U.S. allegations that, between February 2001 and March 2002, he accessed 97 U.S. military and NASA computers from London |
| Status | **Allegation only.** Indicted in the U.S. in 2002; UK Home Secretary Theresa May blocked extradition on human-rights grounds on October 16, 2012; the Crown Prosecution Service declined to prosecute in the UK on December 14, 2012 |

**Synopsis.** A U.S. prosecutor called it the "biggest military computer hack of all time," a phrase widely repeated in coverage. McKinnon admitted accessing the systems but said he was searching for evidence of UFOs and suppressed free-energy technology, and that many systems had blank or default passwords. U.S. officials said he deleted files and caused hundreds of thousands of dollars in damage, figures he disputed. The decade-long extradition fight made his case a reference point for UK–US extradition law.

**Correction to common retellings.** McKinnon was never tried or convicted, so "orchestrated" overstates the record; "accused of" or "admitted accessing" is accurate. The "biggest hack of all time" line is a prosecutor's characterization, not a finding.

**Defensive lesson.** Blank and default passwords on internet-reachable systems are a recurring cause of intrusions. Test for them as part of every external assessment.

**Sources:** [Al Jazeera on the extradition block (2012)](https://www.aljazeera.com/news/europe/2012/10/20121016135643679848.html) · [Dark Reading on the CPS decision (2012)](https://darkreading.com/cyberattacks-data-breaches/britain-declines-to-prosecute-alleged-nasa-hacker) · [NBC News / Reuters (2012)](https://www.nbcnews.com/tech/tech-news/britain-blocks-hackers-extradition-us-flna1C6502371)

<a id="youthful-offenders--second-acts"></a>
## 📰 Youthful Offenders & Second Acts

### Jonathan James (c0mrade)

| Field | Detail |
|---|---|
| Role | Miami teenager |
| Known for | 1999 intrusions into a Defense Threat Reduction Agency server and NASA's Marshall Space Flight Center |
| Status | Pleaded guilty to juvenile delinquency in September 2000; six months in a detention facility. DOJ called it the first time a juvenile hacker would be incarcerated for computer crime |

**Synopsis.** Prosecutors said that at 15 he installed a backdoor on a DTRA-related server, intercepting thousands of messages and collecting employee credentials. At NASA he downloaded software supporting the International Space Station's environmental controls, which NASA valued at about $1.7 million; NASA shut systems down for 21 days at a cost of about $41,000. He died in 2008, aged 24.

**Defensive lesson.** Backdoors installed on a single server can expose an entire mail flow. Monitor for new listening services and unexpected outbound connections.

**Sources:** [DOJ release (September 21, 2000)](https://www.justice.gov/archive/opa/pr/2000/September/555crm.htm) · [ABC News (2000)](https://abcnews.go.com/Technology/story?id=119423)

### Samy Kamkar

| Field | Detail |
|---|---|
| Role | Security and privacy researcher |
| Known for | The Samy worm (October 4, 2005), a MySpace cross-site scripting worm that added over a million "friends" in under a day |
| Status | Felony plea in January 2007; three years' probation, community service and restitution |

**Synopsis.** Kamkar found that some browsers ran obfuscated JavaScript hidden in CSS, which MySpace's filters missed. Each infected profile displayed "but most of all, samy is my hero" and copied the worm to visitors, forcing MySpace offline to clean up. It is often cited as the first major self-propagating XSS worm. After probation he became a prominent researcher, publishing open hardware tools such as MagSpoof and PoisonTap.

**Defensive lesson.** Filtering user-supplied HTML with blocklists fails. Use context-aware output encoding and a Content Security Policy. See [Web App Security](../WebAppSecurity/README.md).

**Sources:** [SC Media on the sentence (2007)](https://www.scworld.com/myspace-superworm-creator-sentenced-to-probation-community-service/article/34514/) · [Vice retrospective](https://www.vice.com/en/article/the-myspace-worm-that-changed-the-internet-forever)

<a id="cautionary-case-the-informant-who-ran-the-ring"></a>
## ⚠️ Cautionary Case: The Informant Who Ran The Ring

### Albert Gonzalez

| Field | Detail |
|---|---|
| Role | Former ShadowCrew member turned paid U.S. Secret Service informant |
| Known for | Leading thefts of tens of millions of payment-card numbers from TJX, BJ's Wholesale Club, Heartland Payment Systems, Hannaford, 7-Eleven and others |
| Status | Guilty pleas; sentenced in March 2010 to 20 years in federal prison (concurrent terms) |

**Synopsis.** After his 2003 arrest, Gonzalez helped the Secret Service build a case against ShadowCrew and became a paid informant. While working for the agency, he ran a crew that used wardriving against retail Wi-Fi and SQL injection to plant packet sniffers in card-processing networks, and he tipped off a co-conspirator about investigations. TJX reported costs of at least $171.5 million; Heartland reported nearly $130 million.

**Defensive lesson.** Trusted insiders, including those inside an investigation, need least-privilege access and independent oversight. Encrypt card data in transit inside your own network, not only at the edge.

**Sources:** [DOJ sentencing release (March 2010)](https://www.justice.gov/opa/pr/leader-hacking-ring-sentenced-massive-identity-thefts-payment-processor-and-us-retail) · [Network World on the sentence & losses](https://www.networkworld.com/article/727104/malware-cybercrime-20-years-for-notorious-tjx-hacker-gonzalez.html) · [Berkman Klein Center summary](https://cyber.harvard.edu/cybersecurity/Albert_Gonzalez)

<a id="discussion-questions"></a>
## ❓ Discussion Questions

1. Which profiles show **authorized** research, and which involved unauthorized access before a later career change? What evidence would you need to tell them apart in a new case?
2. Compare Kaminsky's coordinated DNS disclosure with the Miller & Valasek Jeep demonstration. What did each approach gain or risk?
3. For McKinnon and Lamo, list what is documented by a court, what is an allegation and what is self-reported.
4. Pick one "Defensive lesson" and write a validation test for your own environment, with a pass/fail criterion.

<a id="related-guides"></a>
## 📎 See Also

- [Kevin Mitnick Investigation](./kevin-mitnick-investigation.md)
- [Morris Worm (1988)](./morris-worm-1988.md)
- [Operation Sundevil (1990)](./operation-sundevil-1990.md), the crackdown that coincided with the Legion of Doom and MOD era
- [WannaCry breakdown](../ENHANCED_MASTER_GUIDE.md#wannacry-breakdown)
- [Web App Security](../WebAppSecurity/README.md)
- [Incident Response](../IncidentResponse/README.md)
- [Legal & Responsible Use](../LEGAL.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
