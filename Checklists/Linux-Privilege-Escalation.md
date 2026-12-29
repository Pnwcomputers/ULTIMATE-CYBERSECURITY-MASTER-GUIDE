# ⚔️ Linux Privilege Escalation

**⚡ Jump to:** [Checklist](#️-checklist)

**Related reading:** [Linux audit logging and monitoring](../IncidentResponse/Endpoint-Visibility/Linux/auditd_syslog.md)

## 🎯 Purpose

Covers the path from an unprivileged shell on a Linux host to root - the standard set of misconfigurations and kernel vulnerabilities that show up repeatedly across real-world Linux systems and CTF-style privilege escalation challenges alike. Unlike the AD-focused checklists in this repo, most items here are host-local rather than network/protocol-based.

_Common Linux local privilege escalation vectors._

## 📋 When To Use

Begin with authorized, read-only host inventory and confirm the exact OS distribution, vendor package build, patch status and actual effective sudo/SUID/cron permissions. Distribution backports mean the upstream kernel version alone cannot prove a CVE is present or fixed. Any intrusive validation, automated enumeration that executes third-party code, service changes or kernel exploit reproduction requires a separate approved lab method and rollback plan.

## ☑️ Checklist

* [LPE-01 - Dirty Cow](https://dirtycow.ninja/)
* [LPE-02 - SUID Executables](https://pentestlab.blog/2017/09/25/suid-executables/)
* [LPE-03 - Sudo Users](https://gtfobins.org/gtfobins/sudo/)
* [LPE-04 - Wildcard Injection](https://hacktricks.wiki/en/linux-hardening/interesting-files-permissions/wildcards-spare-tricks.html)
* [LPE-05 - Kernel Exploits](https://github.com/lucyoa/kernel-exploits)
* [LPE-06 - Path Hijacking](https://hacktricks.wiki/en/linux-hardening/linux-basics/linux-privilege-escalation/index.html) (section "Writable PATH abuses")
* [LPE-07 - Misconfigured Cron jobs](https://hacktricks.wiki/en/linux-hardening/linux-basics/linux-privilege-escalation/index.html) (section "Scheduled/Cron jobs")
* [LPE-08 - Baron Samedit](https://blog.qualys.com/vulnerabilities-threat-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit)

## ⚙️ Function

The list spans three categories: named CVEs with specific affected version ranges (Dirty COW in the Linux kernel; Baron Samedit in the setuid `sudo` binary), misconfiguration abuse (SUID binaries, sudo permissions, cron jobs, PATH hijacking - legitimate system features configured too permissively), and technique classes rather than single bugs (wildcard injection is a pattern that applies to any privileged script calling `tar`/`rsync`/`chown` unsafely, not a single fixed vulnerability).

![Defensive Linux privilege exposure assessment from identifying exact distribution and installed package versions through sudo/SUID/cron configuration, vendor CVE applicability and approved remediation](../assets/diagrams/linux-privilege-risk-and-vendor-patch-triage.svg)

*Conceptual risk triage, not an instruction to elevate privileges.* Distribution vendors often backport patches without changing upstream version numbers; [Canonical's Ubuntu CVE tracker](https://ubuntu.com/security/cves) and [Red Hat's security data](https://access.redhat.com/security/security-updates/) identify affected package builds and fixes. A `uname -r` release or downloaded exploit list is not sufficient to establish vulnerability or a safe exploit test.

## 🏆 Goal

Identify, classify and remediate verified Linux local privilege risks and distinguish configuration exposure from a confirmed exploit path. Kernel/package vulnerability handling and sudo/SUID/cron permission hardening have different evidence and remediation requirements; never equate a scan match with proven root compromise.

<a id="related-files"></a>
## 📎 See Also

<a id="-pdf-reference-linux_privilege_escalationpdf"></a>

**📄 PDF reference:** [Linux_Privilege_Escalation.pdf](../PDF/Linux_Privilege_Escalation.pdf)

- [README.md](README.md) - Checklists section index

<div align="center">

**📖 Use These Checklists Responsibly: Authorization is MANDATORY**

*Attack techniques are powerful - use them ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate law or contract; consequences depend on jurisdiction and conduct.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
