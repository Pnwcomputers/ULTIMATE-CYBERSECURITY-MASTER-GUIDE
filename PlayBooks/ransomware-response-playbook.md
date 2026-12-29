# 🦠 Ransomware Response Playbook

*Part of [Playbooks](./README.md) · [Incident Response](../IncidentResponse/README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!IMPORTANT]
> This playbook is a planning aid, not legal advice. Notification duties, sanctions rules and insurance terms vary. Call your cyber-insurance carrier's breach hotline and legal counsel early: many policies require you to use their approved responders, and statements made in the first hours can matter later.

<a id="purpose"></a>
## 🎯 Purpose

A step-by-step response for a small or mid-sized organization from the first sign of encryption through recovery, linking to the repository's deeper recovery guides.

<a id="phase-overview"></a>
## 🖼️ Phase Overview

```mermaid
flowchart LR
    A[0. Prepare] --> B[1. Detect & triage]
    B --> C[2. Contain]
    C --> D[3. Scope & preserve evidence]
    D --> E[4. Notify]
    E --> F[5. Eradicate]
    F --> G[6. Recover]
    G --> H[7. Lessons learned]
    D --> P{Ransom decision: counsel, insurer, law enforcement}
    P --> F
```

*Original conceptual diagram. Phases overlap; notification clocks can start during step 1.*

<a id="0-prepare-before-anything-happens"></a>
## 🚀 0. Prepare (Before Anything Happens)

| Item | Done? |
|---|---|
| Offline or immutable backups, with a recent restore test ([guide](../IncidentResponse/Recovery/backup-isolation-and-restore-testing.md)) | ☐ |
| Printed contact sheet: insurer hotline, counsel, IT provider, FBI field office, bank, key vendors | ☐ |
| Out-of-band communication (personal phones, a separate chat) in case email is down | ☐ |
| Admin credentials and recovery keys stored offline | ☐ |
| Known RTO/RPO for critical systems ([RPO/RTO validation](../IncidentResponse/Recovery/rpo-rto-validation.md)) | ☐ |
| Tabletop exercise in the last 12 months ([exercises](../IncidentResponse/Recovery/exercises-tabletop-and-functional.md)) | ☐ |

<a id="1-detect--triage-first-30-minutes"></a>
## 🚨 1. Detect & Triage (First 30 Minutes)

| Signal | Example |
|---|---|
| Ransom note files | `README.txt`, `HOW_TO_DECRYPT.html` on desktops and shares |
| Mass file renames | New extensions on many files at once |
| EDR alerts | Shadow-copy deletion (`vssadmin delete shadows`), backup-service stops, mass encryption behavior |
| Users | "My files won't open" from several people |

Record the time of first detection; legal clocks often start at discovery.

<a id="2-contain"></a>
## 🚨 2. Contain

| Do | Don't |
|---|---|
| **Isolate** affected machines from the network (unplug Ethernet, disable Wi-Fi, or use EDR network isolation) | Don't power off by reflex: memory can hold encryption keys and attacker tools. Isolate first; let responders decide. If you cannot disconnect a machine at all, CISA's guide says to power it down to stop the spread, knowing that loses the memory evidence |
| Disconnect or protect backups immediately | Don't connect backup drives to infected systems |
| Disable compromised accounts; reset privileged passwords from a clean device | Don't use the possibly compromised domain admin account to "fix" things |
| Block known malicious IPs and domains at the firewall | Don't wipe and rebuild before evidence is preserved |
| Revoke VPN and remote-access sessions; check vendor remote tools | Don't talk to the attackers without counsel and the insurer |

<a id="3-scope--preserve-evidence"></a>
## 🔭 3. Scope & Preserve Evidence

- Identify the ransomware family from the note or a sample (for example with [ID Ransomware](https://id-ransomware.malwarehunterteam.com/)). Check [No More Ransom](https://www.nomoreransom.org/) for a free decryptor.
- Find the entry point: phishing, exposed RDP or VPN, an unpatched edge device, a stolen password or a compromised vendor.
- Determine whether data was **stolen** as well as encrypted ("double extortion"). This decides most notification duties.
- Preserve logs, memory images and disk images following [destructive-event evidence collection](../IncidentResponse/Recovery/destructive-event-evidence-collection.md) and the [chain-of-custody template](../Templates/evidence-and-chain-of-custody.md).

<a id="4-notify"></a>
## 📘 4. Notify

| Who | When / Notes |
|---|---|
| Cyber-insurance carrier | Immediately; follow policy requirements |
| Legal counsel | Immediately; consider privileged investigation |
| FBI ([IC3](https://www.ic3.gov/) or local field office) | Encouraged; the FBI may have decryptors or intelligence |
| CISA ([report](https://www.cisa.gov/report)) | Voluntary today for most organizations |
| Regulators and affected people | Depends on data and location, e.g. state breach laws, HIPAA, the FTC Safeguards Rule (500+ consumers, 30 days); see [Small-Business Program](../Hardening/small-business-security-program.md#rules-that-often-apply-to-small-firms) |
| Customers, staff, partners | Coordinated with counsel |

> [!NOTE]
> **CIRCIA status (as of December 2026):** Under the Cyber Incident Reporting for Critical Infrastructure Act, covered critical-infrastructure entities will have to report covered incidents to CISA within 72 hours and ransom payments within 24 hours. CISA sent the final rule to the White House Office of Management and Budget for review on October 1, 2026; requirements apply only once the final rule takes effect ([Paubox](https://www.paubox.com/blog/circia-final-rule-white-house-deadlines-set-scope-open), [Covington](https://www.cov.com/-/media/files/corporate/publications/2026/09/cisa-town-halls-signal-key-cyber-rule-changes-ahead.pdf)). Check the current status before relying on this note.

### The Ransom Decision

The FBI does not encourage paying. Payment does not guarantee a working decryptor or deletion of stolen data, and it can fund further attacks. Paying a sanctioned person or group can violate U.S. sanctions law; see the Treasury OFAC advisory on ransomware payments. Decide with counsel, the insurer and law enforcement, and document the reasoning.

<a id="5-eradicate"></a>
## 🚨 5. Eradicate

- Remove persistence: scheduled tasks, services, new admin accounts, remote-access tools the attacker installed.
- Reset **all** passwords, starting with admins, service accounts and the Kerberos `krbtgt` account (twice, with replication time between) if Active Directory was compromised.
- Patch or close the entry point before reconnecting anything.

<a id="6-recover"></a>
## ♻️ 6. Recover

| Step | Guide |
|---|---|
| Rebuild from known-clean media rather than "cleaning" infected hosts | [Known-Clean Rebuild](../IncidentResponse/Recovery/known-clean-rebuild.md) |
| Restore identity and DNS first, then business systems in priority order | [Identity & DNS Recovery](../IncidentResponse/Recovery/identity-and-dns-recovery.md) · [Dependency Mapping](../IncidentResponse/Recovery/recovery-dependency-mapping.md) |
| Scan restored data before returning it to users | — |
| Watch closely for re-entry for at least 30 days | [SIEM](../IncidentResponse/SIEM/README.md) |

<a id="7-lessons-learned"></a>
## 🎓 7. Lessons Learned

Within two weeks of recovery: timeline, root cause, what worked, what didn't, and dated owners for each fix. Use the [incident timeline template](../Templates/incident-timeline.md). Feed fixes into the [Hardening section](../Hardening/README.md).

<a id="sources"></a>
## 📚 References

- [CISA #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide) · [CISA incident reporting](https://www.cisa.gov/report)
- [NIST SP 800-61 Rev. 3 (April 2025)](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [No More Ransom](https://www.nomoreransom.org/) · [FBI IC3](https://www.ic3.gov/)
- [Paubox: CIRCIA final rule at OMB (October 2026)](https://www.paubox.com/blog/circia-final-rule-white-house-deadlines-set-scope-open)

<a id="related-guides"></a>
## 📎 See Also

- [Incident Response Recovery index](../IncidentResponse/Recovery/README.md)
- [Legal, insurance & regulatory decision records](../IncidentResponse/Recovery/decision-records-legal-insurance-regulatory.md)
- [Blue Team IR Playbook (Enhanced)](./BlueTeam_IncResp_Enhanced.md)
- [WannaCry case study](../ENHANCED_MASTER_GUIDE.md#wannacry-breakdown) · [NotPetya](../ENHANCED_MASTER_GUIDE.md#notpetya-ransomware)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
