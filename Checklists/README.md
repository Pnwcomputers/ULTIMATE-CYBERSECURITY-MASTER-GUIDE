# ✅ Security Checklists & Assessment Templates

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Comprehensive security checklists for penetration testing, security audits, and compliance assessments**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Pentesting](https://img.shields.io/badge/Pentesting-Checklists-red?style=for-the-badge)
![Audit](https://img.shields.io/badge/Security-Audits-blue?style=for-the-badge)
![Compliance](https://img.shields.io/badge/Compliance-Standards-green?style=for-the-badge)

</div>

---

<a id="purpose"></a>
## 🎯 Purpose

Working checklists for authorized security assessments, from initial access and privilege escalation through detection review and Windows build review. They keep coverage consistent and record what was and was not assessed.

These checklists serve as:
- **Methodology guides** for systematic security assessments
- **Quality assurance** to ensure comprehensive testing coverage
- **Documentation aids** for tracking assessment progress
- **Training materials** for developing security assessment skills
- **Attack path references** for penetration testing

## ⚙️ Function

Groups the checklists by assessment area (Active Directory and domain, initial access, privilege escalation, lateral movement and persistence, detection and application control, applications and infrastructure, system hardening), then explains how assessors, red teams, defenders and auditors each use them.

## 🏆 Goal

Every assessment starts from the same list of checks and ends with items marked applicable, not applicable or not assessed, so gaps in coverage are visible. A completed checklist is not proof of full coverage or security.

## 📋 When To Use

- Planning the checks for an engagement with written scope and authorization
- Turning attack-path checklists into detection hypotheses and control reviews
- Reviewing a Windows build, AppLocker policy, Exchange server, VoIP system or Android application
- Looking for the defensive side of a check: use [Hardening & Defensive Baselines](../Hardening/README.md) instead

## 📑 Table Of Contents

- [Overview](#-overview)
- [Current Checklists](#-current-checklists)
- [Checklist Categories](#️-checklist-categories)
- [How To Use These Checklists](#-how-to-use-these-checklists)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [Repository Statistics](#-repository-statistics)
- [Best Practices Summary](#-best-practices-summary)
- [Feedback & Support](#-feedback--support)
- [Acknowledgments](#-acknowledgments)
- [See Also](#-see-also)

## 🧭 Overview

This directory contains **comprehensive security checklists, assessment templates, and methodologies** for cybersecurity professionals conducting authorized security testing, audits, and compliance assessments.

**What You'll Find Here:**
- 📝 Penetration testing attack path checklists
- 🔍 Security assessment methodologies
- 🖥️ System hardening and configuration reviews
- 🌐 Network and infrastructure security checklists
- 📱 Application security testing guides
- 🔐 Active Directory security assessments
- ⚡ Privilege escalation methodologies
- 📊 Security configuration baselines

## 📂 Current Checklists

### Active Directory & Domain Security

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[ActiveDirectory.md](./ActiveDirectory.md)** | Comprehensive Active Directory security assessment and attack vectors | AD Security |
| **[Domain-Escalation.md](./Domain-Escalation.md)** | Domain privilege escalation techniques and paths | Escalation |
| **[Domain-Persistence.md](./Domain-Persistence.md)** | Domain-level persistence mechanisms and detection | Persistence |

### Initial Access & Exploitation

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Initial-Access.md](./Initial-Access.md)** | Initial access techniques and vectors (MITRE ATT&CK) | Entry Points |
| **[Credential-Access.md](./Credential-Access.md)** | Credential dumping, theft, and access techniques | Credentials |
| **[Environment-Breakout-Checklist.md](./Environment-Breakout-Checklist.md)** | Kiosk, published-application and restricted-desktop breakout review prompts | Breakout |

### Privilege Escalation

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Windows-Privilege-Escalation.md](./Windows-Privilege-Escalation.md)** | Windows privilege escalation vectors and techniques | Windows PrivEsc |
| **[Linux-Privilege-Escalation.md](./Linux-Privilege-Escalation.md)** | Linux/Unix privilege escalation methodologies | Linux PrivEsc |

### Lateral Movement & Persistence

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Lateral-Movement.md](./Lateral-Movement.md)** | Lateral movement techniques across networks | Movement |
| **[Persistence.md](./Persistence.md)** | System-level persistence mechanisms | Persistence |
| **[command-and-control.md](./command-and-control.md)** | Command and Control (C2) techniques and channels | C2 |

### Detection & Application-Control Validation

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Defense-Evasion.md](./Defense-Evasion.md)** | Process-lineage telemetry and detection validation | Detection |
| **[AppLocker.md](./AppLocker.md)** | AppLocker policy effectiveness review | Application Control |

### Application & Infrastructure Security

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Android-Applications-Checklist.md](./Android-Applications-Checklist.md)** | Android application security assessment | Mobile Security |
| **[voip-checklist.md](./voip-checklist.md)** | Voice over IP security testing and assessment | VoIP Security |
| **[microsoft-exchange.md](./microsoft-exchange.md)** | Microsoft Exchange server security assessment | Exchange |

### System Hardening & Configuration

| Checklist | Description | Focus Area |
|-----------|-------------|------------|
| **[Windows-Build-Review-Checklist.md](./Windows-Build-Review-Checklist.md)** | Windows system build and configuration review | Hardening |

## 🗂️ Checklist Categories

### 1. Active Directory & Domain Security

**Purpose**: Comprehensive assessment of Active Directory environments and domain security controls.

**What's Covered**:
- Domain enumeration techniques
- Trust relationship exploitation
- Kerberos attacks (Kerberoasting, AS-REP roasting)
- Domain privilege escalation paths
- Persistence mechanisms in AD
- Golden/Silver ticket attacks
- DCSync and replication attacks

**Use Cases**:
- Internal penetration testing
- Red team operations
- Active Directory security assessments
- Domain compromise simulation
- Security hardening validation

---

### 2. Initial Access & Credential Theft

**Purpose**: Techniques for gaining initial foothold and obtaining credentials.

**What's Covered**:
- Phishing and social engineering vectors
- Exploit delivery mechanisms
- Credential dumping (LSASS, SAM, LSA Secrets)
- Pass-the-hash/ticket attacks
- Kerberos delegation abuse
- NTLM relay attacks

**Use Cases**:
- Initial access testing
- Credential security assessment
- Password policy evaluation
- Authentication mechanism testing
- User awareness training validation

---

### 3. Privilege Escalation

**Purpose**: Systematic methodology for escalating privileges on Windows and Linux systems.

**What's Covered**:
- Kernel exploits
- Service misconfigurations
- Scheduled task abuse
- DLL hijacking
- Token manipulation
- Sudo/SUID misconfigurations
- Capabilities abuse

**Use Cases**:
- Local privilege escalation testing
- System hardening validation
- Configuration review
- Exploit chain development
- Security baseline verification

---

### 4. Lateral Movement & Persistence

**Purpose**: Techniques for moving laterally across networks and maintaining access.

**What's Covered**:
- Remote execution methods (WMI, PSExec, WinRM)
- Pass-the-hash lateral movement
- RDP/VNC pivoting
- Service installation
- Registry persistence
- Scheduled tasks
- WMI event subscriptions
- Startup folder abuse

**Use Cases**:
- Network segmentation testing
- Detection capability assessment
- Persistence mechanism identification
- Post-exploitation operations
- Blue team detection validation

---

<a id="5-defense-evasion"></a>

### 5. Defense Evasion (Stealth & Defense Impairment)

> [!NOTE]
> ATT&CK v19 (April 2026) split Defense Evasion into **Stealth** (TA0005) and **Defense Impairment** (TA0112).

**Purpose**: Techniques for evading security controls and anti-malware solutions.

**What's Covered**:
- AppLocker/WDAC bypass
- AMSI bypass techniques
- PowerShell logging evasion
- AV/EDR evasion
- Process injection
- Code obfuscation
- Living-off-the-land binaries (LOLBins)

**Use Cases**:
- Detection capability testing
- Security control validation
- Purple team exercises
- EDR/AV efficacy assessment
- Security monitoring gaps

---

### 6. Application Security

**Purpose**: Security assessment of mobile applications and specialized infrastructure.

**What's Covered**:
- Android application vulnerabilities
- VoIP security weaknesses
- Microsoft Exchange misconfigurations
- API security issues
- Authentication/authorization flaws
- Data storage security

**Use Cases**:
- Mobile application security testing
- VoIP infrastructure assessment
- Exchange server security review
- Third-party application assessment
- Compliance verification

## 📖 How To Use These Checklists

![Security assessment checklist lifecycle from authorization to closure](../assets/diagrams/checklist-assessment-quality.svg)

*A checklist helps ensure consistent coverage but is not proof of complete security.*

### For Authorized Assessors

1. **Set the boundary:** Confirm written approval, in-scope assets, allowed methods, test window, exclusions, stop conditions, and emergency contacts.
2. **Select applicable checks:** Use the checklist to organize the agreed objectives. Mark items as applicable, not applicable, or not assessed; a completed list is not proof of full coverage or security.
3. **Gather proportionate evidence:** Prefer configuration review and benign validation. Record source, time, environment, expected impact, and uncertainty; collect only what the engagement requires.
4. **Escalate safely:** Stop if scope is unclear, an unexpected impact occurs, or sensitive data is encountered. Use the agreed contact and incident process.
5. **Report and close:** Separate verified findings from leads, explain limitations, recommend owner-approved remediation, and retain or dispose of evidence under the engagement terms. Retest only when authorized.
<a id="for-red-team-and-adversary-simulation-teams"></a>
### For Red Team & Adversary Simulation Teams

1. **Agree on objectives and rules:** Confirm the written authorization, exact scope, permitted simulations, time window, safety limits, notification path, and cleanup responsibilities.
2. **Choose proportionate scenarios:** Map objectives to relevant behaviors and expected defensive evidence. Prefer synthetic fixtures or benign emulation when they can answer the question with less risk.
3. **Coordinate execution:** Perform only the approved actions. Monitor for unexpected impact, stop at the agreed trigger, and notify the designated contact through the rules-of-engagement process.
4. **Assess the response:** Record what telemetry was produced, what responders observed, and where visibility was limited. A simulation tests the stated scenario and conditions; it does not prove that untested techniques are detected or that an environment is secure.
5. **Report improvements:** Separate observed facts from interpretation, document timing and limitations, and recommend owner-approved detection or control changes. Retest only within renewed or continuing authorization.
### For Blue Team / Security Defenders

1. **Prioritize relevant behavior:** Use the checklist as a source of hypotheses, then consider the assets, identities, threat model, and business impact in your environment.
2. **Confirm telemetry:** Identify the event sources, configuration prerequisites, retention, and expected gaps before writing a detection. An absent event or alert does not prove that behavior did not occur.
3. **Build and tune analytics:** Correlate signals where practical, document expected false positives and blind spots, and assign an owner for review and maintenance.
4. **Validate safely:** Prefer representative synthetic events or benign simulations. Any live testing needs written approval, defined scope, safeguards, and a stop path.
5. **Improve controls and response:** Record what the validation did and did not establish, tune response procedures, and track remediation and retesting with explicit coverage limits.
### For Security Auditors

1. **Set audit criteria:** Confirm the engagement objective, authorized scope, applicable framework and version, control owners, evidence access, and reporting requirements.
2. **Plan evidence collection:** Map applicable checklist items to the criteria and define the evidence sources, sampling method, and limitations before assessment. A checklist alone is not a certification or assurance opinion.
3. **Review and record:** Examine approved documentation and configuration evidence without making unapproved changes. Record source, date, sample, coverage, exceptions, and unresolved questions.
4. **Validate findings:** Discuss factual accuracy with the control owner. Tie each finding to a stated criterion and supporting evidence; distinguish a confirmed gap from an unverified lead or missing evidence.
5. **Report and follow up:** Describe scope and limitations, risk rationale, owner-appropriate remediation, and agreed retest or follow-up criteria. Do not imply full coverage where only a sample was reviewed.

## ⚠️ Security & Legal Disclaimer

### 🔴 Critical: Authorized Use Only

```text
⚠️ LEGAL AND ETHICAL USE ONLY ⚠️

These security checklists contain attack techniques and methodologies for:

✅ AUTHORIZED USES:
   • Penetration testing with explicit written authorization
   • Red team operations with organizational approval
   • Security assessments with client permission
   • Blue team training and detection development
   • Purple team exercises in controlled environments
   • Security research in isolated lab environments
   • Educational purposes with proper supervision
   • CTF competitions and authorized challenges

🚫 STRICTLY PROHIBITED:
   • Unauthorized penetration testing or "hacking"
   • Attacking systems without explicit written permission
   • Exceeding authorized scope of engagement
   • Testing techniques on production systems without approval
   • Using attack techniques for malicious purposes
   • Bypassing security controls without authorization
   • Causing harm, disruption, or data loss
   • Any illegal or unethical activities
```

---

### Legal Requirements For Security Testing

<a id="authorization-and-rules-of-engagement"></a>
#### Authorization & Rules Of Engagement

For active security testing, obtain approval in a form accepted by the system owner and consistent with applicable law, contracts, and organizational policy. NIST describes rules of engagement as the constraints and guidelines established before a test. The points below are planning prompts, not a universal legal checklist or a substitute for counsel.

- **Authority and scope:** Identify the approving owner, named systems and accounts, allowed source locations, third-party or cloud-provider approvals, exclusions, and any dependencies.
- **Permitted activity:** Describe the objectives, methods, tools or simulations, test accounts, impact limits, prohibited actions, and change-control requirements.
- **Timing and coordination:** Record the test window, time zone, emergency contacts, notification and deconfliction plan, and clear conditions that require work to stop.
- **Information handling:** Specify what evidence may be collected, access controls, storage and transfer methods, retention, reporting recipients, and approved disposal.
- **Recovery and reporting:** Assign restoration responsibilities, escalation steps, deliverables, and how findings will be validated and retested.

Address commercial terms, liability, insurance, and indemnification through the applicable agreement and qualified counsel; these are not universal technical prerequisites for every assessment.

See [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) and the NIST [Rules of Engagement definition](https://csrc.nist.gov/glossary/term/rules_of_engagement).
#### Scope Boundaries

```text
✅ IN SCOPE (With Explicit Authorization):
   • Systems explicitly listed in engagement letter
   • Networks defined in written agreement
   • Specific techniques approved by client
   • Test accounts created for engagement
   • Designated time windows only

🚫 OUT OF SCOPE (Even If Discovered):
   • Third-party systems or cloud services
   • Production systems not explicitly authorized
   • Personal devices of employees
   • Partner or vendor systems
   • Anything not explicitly in writing
   • Techniques not approved (e.g., DoS, destructive)
```

#### Rules Of Engagement

**Essential Guidelines for Attack Technique Testing:**

1. **Stop Immediately if Uncertain**: If scope is ambiguous, STOP and get clarification
2. **Report Critical Vulns Immediately**: Don't wait for final report if system is at risk
3. **No Destructive Actions**: Unless explicitly authorized (ransomware, wipers, etc.)
4. **No Denial of Service**: Unless specifically approved and planned
5. **Data Protection**: Never exfiltrate, modify, or delete real production data
6. **Communication Protocol**: Use established secure channels for updates
7. **Social Engineering Limits**: Respect agreed boundaries (no physical threats, etc.)
8. **Physical Access**: Only if specifically authorized in writing
9. **Time Windows**: Test only during approved times
10. **Document Everything**: Every command, technique, and finding

---

### ATTACK Technique Legal Considerations

<a id="computer-fraud-and-abuse-act-cfaa---united-states"></a>
#### Computer Fraud & Abuse Act (Cfaa) - United States

```text
The Computer Fraud and Abuse Act (18 U.S.C. § 1030) contains multiple offenses
with different elements and penalties. Whether conduct is covered depends on the
specific subsection and facts, including authorization, intent, and impact. Do not
infer a particular charge or sentence from this summary. Review the [statute](https://uscode.house.gov/us/usc/119-118/t18/s1030/)
and [DOJ charging guidance](https://www.justice.gov/jm/jm-9-48000-computer-fraud),
and obtain jurisdiction-specific legal advice.

For work involving another country, consult the applicable local law and counsel;
UK, EU member-state, Canadian, and Australian rules have their own scope and elements.
```


#### International Laws

- **UK Computer Misuse Act 1990**: Section 1 defines an unauthorized-access offense with specific statutory elements
- **EU**: Member-state laws implement EU instruments and have jurisdiction-specific elements
- **Canada Criminal Code Section 342.1**: Unauthorized computer use
- **Australia**: Computer-related offenses appear in federal and state/territory laws; check the applicable provisions

**Key Point**: Written authorization, precise scope, and local legal review are important;
the applicable law and consequences depend on the jurisdiction and conduct.

---

### Technique-Specific Warnings

#### Credential Dumping & Theft

```text
⚠️ WARNING: Credential Access Techniques

LEGAL CONSIDERATIONS:
   • Credential collection outside approved scope may violate applicable law, contract, or policy
   • Pass-the-hash attacks may violate CFAA
   • Credential misuse may raise separate access-device, fraud, privacy, or theft issues depending on the facts
   • Use ONLY with explicit authorization

REQUIRED AUTHORIZATION:
   ✓ Explicit permission to access credentials
   ✓ Approval for specific dumping techniques
   ✓ Data handling and storage requirements
   ✓ Credential disposal procedures

PROHIBITED WITHOUT AUTHORIZATION:
   🚫 Accessing others' accounts or credentials
   🚫 Using stolen credentials on unauthorized systems
   🚫 Exfiltrating credential databases
   🚫 Selling or sharing stolen credentials
```

#### Privilege Escalation

```text
⚠️ WARNING: Privilege Escalation Techniques

LEGAL CONSIDERATIONS:
   • Exceeding authorized access may violate computer-misuse law depending on statutory elements and facts
   • Privilege escalation outside approved scope may violate applicable law, contract, or policy
   • Exploitation may create access or integrity risks; authorization and scope matter
   • Testing without required authorization may violate applicable rules; requirements vary by context

REQUIRED AUTHORIZATION:
   ✓ Permission to attempt privilege escalation
   ✓ Approval for exploit usage
   ✓ Clear scope of accounts and systems
   ✓ Rollback and restoration procedures

PROHIBITED:
   🚫 Escalating privileges without authorization
   🚫 Using exploits on unauthorized systems
   🚫 Leaving backdoors or persistence
   🚫 Modifying system security settings
```

#### Detection & Application-Control Review

```text
⚠️ WARNING: Active control testing

LEGAL CONSIDERATIONS:
   • Disabling security controls may violate authorization
   • Active AMSI or application-control simulation requires explicit approval
   • Any AV/EDR validation must stay within documented scope
   • Creating malware-like tools has legal risks

REQUIRED AUTHORIZATION:
   ✓ Explicit permission for the selected validation method
   ✓ Approval for security control bypass
   ✓ Agreement on tools and methods
   ✓ Restoration of security controls post-test

PROHIBITED:
   🚫 Disabling security on unauthorized systems
   🚫 Publishing operational bypass instructions
   🚫 Using evasion for malicious purposes
   🚫 Leaving systems in insecure state
```

---

### Professional Standards

#### Code Of Ethics For Security Testing

**Core Principles:**

1. **Authorization**: Never test without explicit written permission
2. **Integrity**: Act honestly and transparently with clients
3. **Confidentiality**: Protect all client information and findings
4. **Competence**: Only use techniques you fully understand
5. **Responsibility**: Accept accountability for all actions
6. **Legal Compliance**: Follow all applicable laws and regulations
7. **Do No Harm**: Minimize risk and impact of testing

#### Professional Responsibilities

```text
✅ DO:
   • Obtain written authorization before every test
   • Verify authorization is current and valid
   • Document all activities and techniques used
   • Report findings responsibly and promptly
   • Protect client confidentiality at all times
   • Restore systems to secure state after testing
   • Maintain professional liability insurance
   • Continue professional development and training

🚫 DON'T:
   • Test without written authorization (ever)
   • Exceed authorized scope "just to see"
   • Use findings for personal gain or harm
   • Share client vulnerabilities publicly
   • Disclose techniques used without permission
   • Leave systems in compromised state
   • Misrepresent your qualifications or findings
   • Guarantee results or claim infallibility
```

---

### Risk Considerations

#### Technical Risks Of Using These Checklists

**System Impact:**
- Exploitation attempts may cause system instability
- Privilege escalation can crash services
- Credential dumping may trigger lockouts
- Persistence mechanisms may conflict with production
- Lateral movement may cause network disruption

**Detection & Response:**
- Security tools will detect and alert on techniques
- EDR/AV may quarantine testing tools
- SOC teams may respond to testing activities
- Incident response may be triggered
- Legal/compliance may be notified

**Data Risks:**
- Accidental access to sensitive data
- Credential theft may expose real passwords
- Logs may contain PII or confidential information
- Evidence must be properly secured
- Data disposal must follow procedures

#### Legal Risks

**Criminal Liability:**
- Federal computer crime charges (CFAA)
- State computer crime charges
- Wire fraud or identity theft charges
- Conspiracy or aiding/abetting charges
- International prosecution under various laws

**Civil Liability:**
- Damages from system disruption
- Data breach liability
- Privacy violations and lawsuits
- Breach of contract (exceeding scope)
- Loss of business or reputation

**Professional Consequences:**
- Loss of security certifications (OSCP, CEH, etc.)
- Professional license revocation
- Employment termination
- Industry blacklisting
- Inability to work in cybersecurity

#### Risk Mitigation Strategies

```text
✅ Mitigation Measures:

Authorization & Documentation:
   • Comprehensive written authorization
   • Clear scope and boundaries defined
   • Regular authorization verification
   • Detailed activity logging
   • Evidence preservation procedures
   • Client communication protocols

Technical Controls:
   • Test in non-production first
   • Use snapshots and backups
   • Implement rollback procedures
   • Monitor testing impact
   • Have emergency contacts ready
   • Prepare incident response plan

Professional Practices:
   • Maintain $1M+ E&O insurance
   • Consult legal counsel when uncertain
   • Follow industry standards (PTES, OSSTMM)
   • Participate in professional organizations
   • Continuous education and training
   • Peer review of methodologies
```

---

### Incident Handling During Testing

#### If Something Goes Wrong

```text
🚨 IMMEDIATE ACTIONS:

1. STOP all testing immediately
2. Document exactly what happened
3. Notify client using emergency contact
4. Preserve all evidence and logs
5. Assess system status and impact
6. Assist with remediation if requested
7. Document incident for final report
8. Conduct post-incident review
9. Update procedures to prevent recurrence
```

#### Critical Finding Or System Compromise

```text
🔴 CRITICAL VULNERABILITY PROTOCOL:

1. Document finding thoroughly with evidence
2. Assess immediate risk to organization
3. Verify exploitability and impact
4. Notify client IMMEDIATELY (don't wait for report)
5. Provide temporary mitigation recommendations
6. Offer emergency remediation assistance
7. Follow up to ensure remediation
8. Document in final report with timeline
```

---

### Warranty Disclaimer

```text
⚠️ DISCLAIMER OF WARRANTIES ⚠️

These security checklists are provided "AS IS" without warranty of any kind,
either expressed or implied, including but not limited to:

• Warranties of accuracy or completeness
• Warranties of technique effectiveness
• Warranties of safety or non-disruption
• Warranties of legal compliance
• Warranties of fitness for a particular purpose

THE AUTHORS, CONTRIBUTORS, AND MAINTAINERS:
• Make no guarantees about checklist completeness
• Are not responsible for damages from checklist use
• Do not warrant techniques will work in all environments
• Are not liable for legal consequences of misuse
• May update content without notice
• Disclaim all liability for unauthorized use

USERS EXPLICITLY ACKNOWLEDGE:
• They use these checklists at their own risk
• They are responsible for obtaining authorization
• They must comply with all applicable laws
• They are liable for their testing activities
• They understand legal implications of techniques
• They accept all risks of using attack methodologies

CRITICAL REMINDER:
These are ATTACK TECHNIQUES that can cause:
   - System disruption or damage
   - Data loss or corruption
   - Security control bypass
   - Legal prosecution if misused
   - Professional and personal consequences
```

---

### Liability Limitations

**The Authors, Contributors, and Maintainers are NOT liable for:**

- Direct, indirect, incidental, or consequential damages
- Criminal charges resulting from unauthorized use
- Civil lawsuits from testing activities
- System failures, crashes, or data loss
- Security breaches or compromises
- Network disruption or service outages
- Privacy violations or regulatory fines
- Professional license loss or termination
- Employment termination
- Legal fees or criminal defense costs
- Any damages whatsoever arising from checklist use

**Maximum Liability:**
To the extent permitted by law, total liability shall not exceed the amount
paid for these checklists (which is zero for free distribution).

**User Assumption of Risk:**
By using these attack technique checklists, users explicitly acknowledge and
accept all risks, including criminal prosecution, civil liability, professional
consequences, and any other damages that may result.

## 🤝 Contributing

### How To Contribute Checklists

We welcome contributions from security professionals to improve and expand this collection.

#### Contribution Guidelines

**To Submit a New Checklist:**
1. Fork the repository
2. Create checklist following MITRE ATT&CK format where applicable
3. Include clear sections for each technique
4. Add tool recommendations and commands
5. Include detection/mitigation guidance
6. Add comprehensive legal warnings
7. Test techniques in authorized environments
8. Submit pull request with detailed description

**Checklist Quality Standards:**
- ✅ Clear, systematic technique organization
- ✅ MITRE ATT&CK technique mapping
- ✅ Tool and command examples
- ✅ Detection and mitigation guidance
- ✅ Risk ratings for each technique
- ✅ Authorization reminders throughout
- ✅ Proper attribution for sources
- ✅ Legal warnings prominently displayed

#### What We're Looking For

**High Priority:**
- Cloud platform attack techniques (AWS, Azure, GCP)
- Container security and Kubernetes attacks
- API security testing methodologies
- Modern authentication bypass techniques
- EDR/XDR evasion techniques
- Zero-trust architecture testing
- DevSecOps security assessments

## 📚 Resources

### Methodology Frameworks

- **MITRE ATT&CK**: https://attack.mitre.org/
- **PTES**: Penetration Testing Execution Standard
- **OWASP Testing Guide**: https://owasp.org/www-project-web-security-testing-guide/
- **OSSTMM**: Open Source Security Testing Methodology Manual
- **NIST SP 800-115**: Technical Guide to Information Security Testing

### ATTACK Technique Databases

- **MITRE ATT&CK Enterprise**: https://attack.mitre.org/matrices/enterprise/
- **LOLBAS Project**: Living Off The Land Binaries and Scripts
- **GTFOBins**: Unix binaries for privilege escalation
- **WADComs**: Windows/AD attack cheat sheets
- **HackTricks**: Pentesting methodology and techniques

### Professional Certifications

- **OSCP**: Offensive Security Certified Professional
- **OSCE³**: OffSec Certified Expert³ (awarded for OSWE + OSEP + OSED; replaced the retired OSCE)
- **OSEP**: Offensive Security Experienced Penetration Tester
- **GPEN**: GIAC Penetration Tester
- **GXPN**: GIAC Exploit Researcher and Advanced Penetration Tester
- **CRTP**: Certified Red Team Professional

## 🔗 Quick Links

### Internal Links
- [🏠 Main Repository](../README.md)
- [🎯 START HERE Guide](../START_HERE.md)
- [💻 Cybersecurity Master Guide](../ultimate_cybersecurity_master_guide.md)
- [🗡️ Tradecraft Deep Dives](../Tradecraft/README.md) - full write-ups behind several of these checklists
- [📘 Playbooks](../PlayBooks/README.md) - blue-team investigation procedures
- [📄 PDF Library](../PDF/README.md) - reference PDFs behind several of these checklists
- [💻 Security Scripts & Tools](../Scripts/README.md) - scripts that implement several of these techniques
- [🔍 OSINT Resources](../OSINT/README.md)
- [📚 Documentation](../Documentation/README.md)
- [🔒 OPSEC Guidelines](../OPSEC/README.md)

### External Resources
- [MITRE ATT&CK](https://attack.mitre.org/)
- [OWASP Foundation](https://owasp.org)
- [Offensive Security](https://www.offsec.com/)
- [SANS Institute](https://www.sans.org/)

## 📊 Repository Statistics

```text
📁 Current Checklists: 17 comprehensive checklists
📖 Categories: AD Security, Initial Access, PrivEsc, Lateral Movement, Evasion, Applications
🔄 Last Updated: November 2026 (see each checklist for its own review date)
👥 Maintained by: Pacific Northwest Computers (PNWC)
📝 Status: Active & Growing
```

## 🎓 Best Practices Summary

### Always Remember

**Legal Requirements:**
- ✅ Written authorization is MANDATORY (no exceptions)
- ✅ Clear scope and boundaries documented
- ✅ Current, valid authorization verified
- ✅ Professional liability insurance maintained
- ✅ All activities documented with timestamps

**Technical Safety:**
- ✅ Test in non-production first when possible
- ✅ Have rollback and restoration procedures
- ✅ Monitor system impact during testing
- ✅ Maintain emergency contacts and procedures
- ✅ Document every technique and command used

**Professional Ethics:**
- ✅ Never exceed authorized scope
- ✅ Report findings responsibly
- ✅ Protect client confidentiality
- ✅ Restore systems to secure state
- ✅ Accept responsibility for all actions

## 💬 Feedback & Support

### Questions Or Issues?
- Open an issue on GitHub
- Review documentation and warnings thoroughly first
- Provide specific context about your situation
- Include authorization status (never share client details)
- Respect response times

### Suggest Improvements
- Report inaccuracies or outdated techniques
- Suggest additional attack techniques
- Share detection/mitigation strategies
- Contribute new checklists
- Help improve documentation

## 🌟 Acknowledgments

### Knowledge Sources
- **MITRE Corporation** - ATT&CK Framework
- **Offensive Security** - OSCP methodology
- **SANS Institute** - GPEN methodology
- **SpecterOps** - Active Directory research
- **Security research community** - Technique disclosure

### Professional Community
- Penetration testers sharing methodologies
- Red team operators documenting TTPs
- Blue team defenders providing detection logic
- Security researchers discovering techniques
- Open source tool developers

**Thank you for responsible security testing and ethical hacking.**

## 📎 See Also

- **Defensive counterpart:** [Hardening & Defensive Baselines](../Hardening/README.md) covers the configurations these checklists test.

---

<div align="center">

**📖 Use These Checklists Responsibly: Authorization is MANDATORY**

*Attack techniques are powerful - use them ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate law, contract, or policy depending on conduct, authorization, and jurisdiction. Obtain the authorization required for your activity and follow the agreed scope.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
