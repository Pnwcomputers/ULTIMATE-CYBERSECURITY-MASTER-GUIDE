# 👁️ Five, Nine & Fourteen Eyes: Intelligence-Sharing Alliances Explained

_Last reviewed: 2026-12-07_

**⚡ Jump to:** [Quick Answers](#-quick-answers)

**Section index:** [OPSEC (Operational Security)](README.md)

**Prerequisites:** none. Read this before choosing a VPN, cloud or messaging provider "because of its jurisdiction", and before writing a threat model that names state-level adversaries. Pairs with [Anonymity Layering](./anonymity-layering.md) and the [VPN recommendations](./README.md#-vpn-recommendations-by-environment).

## 🎯 Purpose

Explain what the "Eyes" alliances are, who belongs to them, what they actually do, how they are overseen, and what they do and do not mean for everyday privacy and security decisions. The page separates **officially confirmed facts** from **leaked or reported** information, because much of this topic circulates online as marketing copy for VPN products.

> [!IMPORTANT]
> Intelligence agencies publish little about these arrangements. The Five Eyes partnership and its oversight council are officially acknowledged. The membership of the wider "Nine Eyes" and "Fourteen Eyes" groups comes from leaked NSA documents published by journalists in 2013 and 2018. Treat those lists as well-sourced reporting, not as official membership rosters, and expect them to have changed since.

![Three nested rings: Five Eyes (US NSA, UK GCHQ, Canada CSE, Australia ASD, New Zealand GCSB) inside Nine Eyes (adding Denmark, France, the Netherlands and Norway) inside Fourteen Eyes or SIGINT Seniors Europe (adding Belgium, Germany, Italy, Spain and Sweden), with side panels on the Pacific forum and on what the alliances are and are not.](../assets/diagrams/opsec-five-nine-fourteen-eyes.svg)

*The rings show how the groupings are usually described. Only the inner ring is defined by a published treaty text.*

<a id="quick-answers"></a>
## ⚡ Quick Answers

| Question | Short Answer |
|---|---|
| What are the "Five Eyes"? | The signals-intelligence (SIGINT) partnership of the US, UK, Canada, Australia and New Zealand under the UKUSA Agreement, which grew into wider intelligence, security and cyber-defense cooperation |
| Where does the name come from? | From the classification marking **"AUS/CAN/NZ/UK/US EYES ONLY"**, meaning material may be seen only by those five countries |
| What are "Nine" and "Fourteen" Eyes? | Informal labels for wider SIGINT-sharing groups that add European partners. "Fourteen Eyes" corresponds to a forum called **SIGINT Seniors Europe (SSEUR)** |
| Is it a single surveillance system? | No. Each agency collects under its own national law and shares selected intelligence with partners |
| Does avoiding member countries make a VPN private? | Not by itself. The provider's logging, ownership, security and the laws that reach it matter more (see [What This Means For You](#what-this-means-for-you)) |

<a id="history--the-ukusa-agreement"></a>
## 🕰️ History & The UKUSA Agreement

| Year | Event | Source |
|---|---|---|
| 1943 | The UK Government Code and Cypher School and the US War Department agree to share certain "special intelligence" (often called the 1943 BRUSA agreement) | [NSA UKUSA release](https://nsa.gov/News-Features/Declassified-Documents/UKUSA) |
| 5 Mar 1946 | The British–US Communication Intelligence Agreement (BRUSA) is signed; it is the agreement later known as UKUSA | [NSA UKUSA release](https://www.nsa.gov/Helpful-Links/NSA-FOIA/Declassification-Transparency-Initiatives/Historical-Releases/UKUSA/smdpage14704/2/) |
| 1948–1949 | Canada joins. NSA's 2010 press release gives 1948; GCHQ and CSE date it to 1949, when the Canada–US (CANUSA) letters were exchanged | [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/1629812/declassified-ukusa-signals-intelligence-agreement-documents-available/) · [GCHQ history](https://www.gchq.gov.uk/information/brief-history-of-ukusa) · [CSE: CANUSA](https://cse-cst.gc.ca/en/culture-and-community/history/canusa) |
| Mid-1950s | The agreement is renamed UKUSA; an internal NSA history dates the renaming to 1954 | [NSA "Six Decades of Second Party Relations"](https://media.defense.gov/2021/Jun/29/2002751966/-1/-1/0/SIX_DECADES_OF_SECOND_PARTY_RELATIONS.PDF) |
| 1956 | Australia and New Zealand join, completing the Five Eyes | [GCHQ history](https://www.gchq.gov.uk/information/brief-history-of-ukusa) · [ASD: intelligence partnerships](https://asd.gov.au/75th-anniversary/stories/2022-03-16-intelligence-partnerships) |
| 1982 | SIGINT Seniors Europe forms with nine members, focused then on the Soviet military | [The Intercept, 2018](https://theintercept.com/2018/03/01/nsa-global-surveillance-sigint-seniors/) |
| 2000–2001 | The European Parliament's temporary committee investigates the ECHELON interception system (report A5-0264/2001, rapporteur Gerhard Schmid, tabled 11 July 2001; resolution adopted 5 September 2001) | [EP Legislative Observatory](https://oeil.europarl.europa.eu/oeil/en/document-summary?id=601538) · [EP history study](https://historicalarchives.europarl.europa.eu/files/live/sites/historicalarchive/files/03_PUBLICATIONS/03_European-Parliament/01_Documents/the-echelon-affair-en.pdf) |
| 2005 | SIGINT Seniors Pacific (SSPAC) forms | [The Intercept, 2018](https://theintercept.com/2018/03/01/nsa-global-surveillance-sigint-seniors/) |
| June 2010 | GCHQ and NSA publish the declassified agreement documents covering 1940–1956 | [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/1629812/declassified-ukusa-signals-intelligence-agreement-documents-available/) |
| 2013 | Snowden documents published by journalists describe Five Eyes collection programs and the wider SSEUR membership | [electrospaces.net analysis](https://www.electrospaces.net/2019/09/?m=0) |
| 2018 onward | The Five Eyes Intelligence Oversight and Review Council (FIORC) meets annually under its charter; the earliest published executive summary covers Canberra, October 2018 | [ODNI: FIORC](https://www.dni.gov/index.php/who-we-are/organizations/icig/icig-partnerships/icig-fiorc) |

<a id="who-is-in-which-group"></a>
## 👥 Who Is In Which Group

### Five Eyes (UKUSA Second Parties)

| Country | Signals-Intelligence Agency | Other Notable Partners In The Wider Alliance |
|---|---|---|
| United States | National Security Agency (NSA) | CIA, FBI, DIA, CISA (cyber defense) |
| United Kingdom | Government Communications Headquarters (GCHQ), including the NCSC | MI5, MI6 (SIS), Defence Intelligence |
| Canada | Communications Security Establishment (CSE), including the Canadian Centre for Cyber Security | CSIS |
| Australia | Australian Signals Directorate (ASD), including the ACSC | ASIO, ASIS |
| New Zealand | Government Communications Security Bureau (GCSB), including NCSC-NZ | NZSIS |

ASD lists its Five Eyes partners as CSE, GCHQ, GCSB and NSA ([ASD](https://asd.gov.au/75th-anniversary/stories/2022-03-16-intelligence-partnerships)). Within NSA terminology these four are **Second Parties**; other cooperating countries are **Third Parties**, which share on narrower, bilateral terms and are not parties to the UKUSA Agreement.

### Nine Eyes & Fourteen Eyes (Third-Party Groupings)

| Label | Adds | What The Label Refers To |
|---|---|---|
| **Nine Eyes** | Denmark, France, Netherlands, Norway | An informal label for a group reported in 2013. Later analysis tied it to the Afghanistan SIGINT Coalition, which started in 2009 with nine members and grew to the same fourteen ([electrospaces.net](https://www.electrospaces.net/2019/09/?m=0)) |
| **Fourteen Eyes** | Belgium, Germany, Italy, Spain, Sweden | **SIGINT Seniors Europe (SSEUR)**: heads of SIGINT agencies coordinating military and counter-terrorism intelligence. Swedish television published NSA documents listing the members in December 2013 ([electrospaces.net](https://www.electrospaces.net/2019/09/?m=0)) |
| **SIGINT Seniors Pacific (SSPAC)** | Reported founding members beyond the Five Eyes: South Korea, Singapore, Thailand; France and India had joined by 2013 | The Asia-Pacific counterpart, formed in 2005 ([The Intercept](https://theintercept.com/2018/03/01/nsa-global-surveillance-sigint-seniors/)) |

Other groupings appear in reporting (for example a European SIGINT group called "Maximator" and a wartime coalition sometimes called "41 Eyes"). They are not needed for most threat models and are not shown in the diagram.

<a id="what-the-alliances-actually-do"></a>
## 🕶️ What The Alliances Actually Do

| Activity | Description | Publicly Visible Example |
|---|---|---|
| **Share signals intelligence** | Divide collection by region and share reporting, under each country's own legal authorities | Declassified UKUSA appendices describe division of effort and handling rules |
| **Share standards & methods** | Common classification markings, procedures and technical standards | The "EYES ONLY" releasability markings themselves |
| **Publish joint cyber-security guidance** | The cyber agencies co-sign advisories for defenders | The 22 June 2026 joint statement *The AI Shift in Cyber Risk* from the Five Eyes cyber agencies ([NSA](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/4523810/five-eyes-cyber-security-agencies-statement/)) |
| **Coordinate oversight** | Independent oversight bodies compare practice | FIORC annual meetings; the 2025 meeting was held in London, 13–17 October ([ODNI summary](https://www.dni.gov/files/ICIG/Documents/Partnerships/FIORC/2025_Annual_FIORC_Meeting_Executive_Summary_Final.pdf)) |

For defenders, the most practical output is the joint advisories: they are free, vendor-neutral and often include detection guidance. See [OSINT & Threat Intel tradecraft](../Tradecraft/osint-threat-intel.md) and [Detection Engineering](../IncidentResponse/DetectionEngineering/README.md) for turning them into detections.

<a id="oversight--controversy"></a>
## ⚖️ Oversight & Controversy

**Oversight.** Each country oversees its own agencies through its own legislature, courts and inspectors. The **Five Eyes Intelligence Oversight and Review Council (FIORC)** links the non-political oversight bodies of the five countries; its charter describes a forum for exchanging views and best practice, says the council meets in person at least once a year, and states that the charter is not legally binding ([IGIS charter](https://igis.gov.au/sites/default/files/2024-05/fiorc_charter_-_signatures_removed.pdf), [IGIS: FIORC](https://igis.gov.au/about/cooperation/fiorc)).

**Controversy.** Critics, including the European Parliament's ECHELON inquiry and later civil-liberties litigation, have raised concerns about:

- **Collection affecting allies' citizens and businesses**, including alleged commercial espionage, which was central to the ECHELON inquiry.
- **Gaps between national rules**: oversight bodies are confined to their own country, while data flows between agencies. FIORC's own 2021 summary lists jurisdictional constraints that create gaps in coverage of the agencies' combined activities as a discussion topic ([2021 FIORC summary](https://www.igis.gov.au/sites/default/files/2025-01/2021%20Annual%20FIORC%20Meeting%20Executive%20Summary.pdf)).
- **Secrecy**: the text of the UKUSA Agreement was not released until 2010, and the wider groups have never been officially confirmed.

Supporters argue that the partnership spreads the cost of collection, provides warning of military and terrorist threats, and underpins joint cyber defense, and that national oversight regimes have been strengthened since 2013. Both views are represented in the sources above.

<a id="myths-vs-facts"></a>
## 🚫 Myths vs Facts

| Claim Often Seen Online | What The Evidence Supports |
|---|---|
| "Fourteen Eyes countries share **everything**." | Third parties share selectively and bilaterally; even Second Parties restrict some material. The groupings are forums, not one pooled database |
| "Member countries spy on their own citizens through each other to evade domestic law." | This allegation has been made repeatedly. Some documents show cooperation that raised these concerns, but the published record does not establish it as general practice; treat it as contested |
| "A VPN outside the Fourteen Eyes cannot be compelled to hand over data." | Every country has some lawful-access regime, and providers can be compelled where they operate, keep servers or have staff. Non-member countries may also have weaker legal safeguards |
| "Nine and Fourteen Eyes are official treaty alliances." | No public treaty defines them. They are labels for working groups described in leaked documents |
| "Five Eyes is a law-enforcement data-sharing pact." | Its origin is SIGINT. Law-enforcement access runs through separate channels such as mutual legal assistance treaties and US CLOUD Act agreements |

<a id="what-this-means-for-you"></a>
## ❓ What This Means For You

The alliances matter to ordinary security decisions in three narrow ways: **which laws can compel your provider**, **whether end-to-end encryption protects you from the provider**, and **how much you should trust jurisdiction-based marketing**.

### Laws Worth Knowing In Five Eyes Countries

| Country | Law | What It Allows | Recent Development |
|---|---|---|---|
| United Kingdom | **Investigatory Powers Act 2016, s.253** | The Home Secretary may give a "relevant operator" a technical capability notice requiring it to maintain capabilities to assist with warrants; the decision must be approved by a Judicial Commissioner, and notices can be given to persons outside the UK ([legislation.gov.uk](https://www.legislation.gov.uk/ukpga/2016/25/section/253)) | Apple stopped offering Advanced Data Protection to new UK users in February 2025 ([Apple](https://support.apple.com/122234)). On 19 November 2026 the Investigatory Powers Tribunal ruled that the Home Office may no longer refuse to confirm that it gave Apple a technical capability notice; the lawfulness of the notice was not decided ([The Register](https://www.theregister.com/security/2026/11/20/uk-government-cant-keep-its-encryption-busting-order-to-apple-a-secret-tribunal-rules/5311292), [Privacy International](https://privacyinternational.org/news-analysis/5896/win-tribunal-orders-uk-government-come-clean-about-secret-order-apple)) |
| Australia | **Telecommunications and Other Legislation Amendment (Assistance and Access) Act 2018** (assented 8 December 2018) | Technical assistance requests (TARs), technical assistance notices (TANs) and technical capability notices (TCNs); section 317ZG prohibits requiring a "systemic weakness or systemic vulnerability" ([Act text](https://www.ato.gov.au/law/view/fulldocument?filename=PAC20180148), [OAIC submission](https://oaic.gov.au/engage-with-us/submissions/inquiry-into-the-telecommunications-and-other-legislation-amendment-assistance-and-access-act-2018-submission-to-the-parliamentary-joint-committee-on-intelligence-and-security)) | The meaning of "systemic weakness" remains debated in parliamentary reviews |
| United States | **CLOUD Act** (March 2018) | Makes explicit that a provider subject to US jurisdiction can be required to produce data in its control regardless of where it is stored, and allows executive agreements with partner countries (UK 2019, Australia 2021) ([DOJ CLOUD Act resources](https://www.justice.gov/criminal/cloud-act-resources)) | Agreements apply to serious-crime investigations and are separate from intelligence collection |

These describe the legal position as reported at the review date. They are not legal advice; check current law and consult counsel for client decisions.

### Practical Guidance

| Decision | Do | Avoid |
|---|---|---|
| **Choosing a VPN** | Judge the provider on independent no-logs audits, ownership transparency, security track record, open-source clients and where it actually operates servers. Then treat jurisdiction as one factor among many. See the [VPN evaluation checklist](../Documentation/VPN.md) and [Anonymity Layering](./anonymity-layering.md#optional-vpn-its-role-in-the-trust-model) | Choosing a provider *only* because its head office is outside the Fourteen Eyes |
| **Protecting content** | Prefer end-to-end encryption where you hold the keys, so a compelled provider has nothing readable to hand over. See [Encryption Fundamentals](../Cryptography/README.md) | Assuming encryption "in transit" or "at rest" protects you from the provider itself |
| **Cloud storage for clients** | Encrypt sensitive files client-side before upload ([Encrypted Storage](../Cryptography/encrypted-storage.md)) and document which laws can reach each provider in your data map | Promising clients that data "never leaves" a country without checking the provider's legal exposure |
| **Threat modeling** | State-level SIGINT is relevant to journalists, activists, diplomats and some businesses ([Press Freedom](./press-freedom/README.md)); most small organizations face criminals first | Letting alliance anxiety displace patching, MFA and backups |
| **Staying current** | Follow joint Five Eyes advisories as defensive threat intelligence | Treating VPN marketing pages as a source on alliance membership |

<a id="glossary"></a>
## 📖 Glossary

[Five Eyes (FVEY)](../GLOSSARY.md#general--governance), [UKUSA](../GLOSSARY.md#general--governance), [SIGINT](../GLOSSARY.md#osint--threat-intel) and [SSEUR](../GLOSSARY.md#osint--threat-intel) are defined in the repository glossary.

<a id="sources"></a>
## 📚 References

Primary and official: [NSA UKUSA release](https://nsa.gov/News-Features/Declassified-Documents/UKUSA) · [NSA 2010 press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/1629812/declassified-ukusa-signals-intelligence-agreement-documents-available/) · [GCHQ: brief history of UKUSA](https://www.gchq.gov.uk/information/brief-history-of-ukusa) · [CSE: CANUSA](https://cse-cst.gc.ca/en/culture-and-community/history/canusa) · [ASD](https://asd.gov.au/75th-anniversary/stories/2022-03-16-intelligence-partnerships) · [ODNI: FIORC](https://www.dni.gov/index.php/who-we-are/organizations/icig/icig-partnerships/icig-fiorc) · [European Parliament ECHELON procedure](https://oeil.europarl.europa.eu/oeil/en/document-summary?id=601538) · [legislation.gov.uk IPA s.253](https://www.legislation.gov.uk/ukpga/2016/25/section/253) · [DOJ CLOUD Act](https://www.justice.gov/criminal/cloud-act-resources).

Reporting and analysis: [The Intercept on SIGINT Seniors (2018)](https://theintercept.com/2018/03/01/nsa-global-surveillance-sigint-seniors/) · [electrospaces.net on Nine/Fourteen Eyes](https://www.electrospaces.net/2019/09/?m=0).

<a id="see-also"></a>
## 📎 See Also

- [OPSEC Hub](./README.md) and [VPN Recommendations By Environment](./README.md#-vpn-recommendations-by-environment)
- [Anonymity Layering for OSINT & Active Engagements](./anonymity-layering.md)
- [Press Freedom & Source Protection](./press-freedom/README.md)
- [Encrypted Storage](../Cryptography/encrypted-storage.md)
- [Glossary](../GLOSSARY.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
