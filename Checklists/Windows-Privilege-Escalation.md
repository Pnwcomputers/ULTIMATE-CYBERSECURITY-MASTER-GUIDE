# ⚔️ Windows Privilege Escalation

**⚡ Jump to:** [Checklist](#️-checklist)

## 🎯 Purpose

Covers the path from a standard/low-privileged user to SYSTEM or local Administrator on a single Windows host - the local counterpart to [Domain Escalation](./Domain-Escalation.md), scoped to one machine rather than the domain. This is the checklist most directly validated by findings from [Windows Build Review](./Windows-Build-Review-Checklist.md); several items here are the exploitation half of misconfigurations that checklist would flag during a passive audit.

_Common Windows local privilege escalation vectors, from weak service permissions to kernel exploits. Source: Pentest Laboratories._

## 📋 When To Use

Run automated enumeration (WinPEAS, PowerUp, or the scripts below) first to shortlist which vectors are actually present, then manually verify and exploit the most promising ones - service misconfigurations and weak registry permissions are typically both more common and lower-risk to test than the named-CVE items like HiveNightmare, which may have narrower applicable version ranges. Cross-reference against [Windows Build Review](./Windows-Build-Review-Checklist.md): findings there (weak service permissions, unquoted paths) often predict exactly which items on this list will succeed.

## ☑️ Checklist

*Linked articles are source references; this table does not assert ATT&CK mappings.*
| Code | Technique |
|---|---|
| WPE-01 | [Stored Credentials](https://pentestlab.blog/2017/04/19/stored-credentials/) |
| WPE-02 | [Windows Kernel](https://pentestlab.blog/2017/04/24/windows-kernel-exploits/) |
| WPE-03 | [DLL Injection](https://pentestlab.blog/2017/04/04/dll-injection/) |
| WPE-04 | [Weak Service Permissions](https://pentestlab.blog/2017/03/30/weak-service-permissions/) |
| WPE-05 | [DLL Hijacking](https://pentestlab.blog/2017/03/27/dll-hijacking/) |
| WPE-06 | [Hot Potato](https://pentestlab.blog/2017/04/13/hot-potato/) |
| WPE-07 | [Group Policy Preferences](https://pentestlab.blog/2017/03/20/group-policy-preferences/) |
| WPE-08 | [Unquoted Service Path](https://pentestlab.blog/2017/03/09/unquoted-service-path/) |
| WPE-09 | [Always Install Elevated](https://pentestlab.blog/2017/02/28/always-install-elevated/) |
| WPE-10 | [Token Manipulation](https://pentestlab.blog/2017/04/03/token-manipulation/) |
| WPE-11 | [Secondary Logon Handle](https://pentestlab.blog/2017/04/07/secondary-logon-handle/) |
| WPE-12 | [Insecure Registry Permissions](https://pentestlab.blog/2017/03/31/insecure-registry-permissions/) |
| WPE-13 | [Intel SYSRET](https://pentestlab.blog/2017/06/14/intel-sysret/) |
| WPE-14 | [Print Spooler](https://pentestlab.blog/2021/08/02/universal-privilege-escalation-and-persistence-printer/) |
| WPE-15 | [HiveNightmare](https://pentestlab.blog/2021/08/16/hivenightmare/) |
| WPE-16 | [Resource Based Constrained Delegation](https://pentestlab.blog/2021/10/18/resource-based-constrained-delegation/) |

## ⚙️ Function

The list spans configuration abuse (weak service permissions, unquoted service paths, insecure registry permissions, Group Policy Preferences - all cases of a legitimate Windows feature configured too loosely) and code-level exploitation (DLL injection/hijacking, Token Manipulation, Hot Potato/token impersonation attacks, and specific named vulnerabilities like HiveNightmare and Intel SYSRET). Token manipulation abuses existing tokens via impersonation/duplication privileges, while the Hot Potato family tricks a privileged process into authenticating to an attacker-controlled listener - both abuse Windows' privilege/impersonation model rather than a single misconfiguration.

## 🏆 Goal

Establish every independent path from the current user context to SYSTEM/Administrator on the host, and - since several of these are the direct result of specific configuration choices - trace each successful escalation back to a concrete, fixable root cause rather than leaving it as an abstract "privilege escalation possible" finding.

<a id="related-files"></a>
## 📎 See Also

<a id="️-related-scripts-scriptspowershellsystem_enumps1--scriptspowershell"></a>

**🛠️ Related scripts:** [Scripts/PowerShell/system_enum.ps1](../Scripts/PowerShell/system_enum.ps1) · [Scripts/PowerShell/](../Scripts/PowerShell/)

- [README.md](README.md) - Checklists section index

<div align="center">

**📖 Use These Checklists Responsibly: Authorization is MANDATORY**

*Attack techniques are powerful - use them ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate applicable law, contracts, or policy depending on the conduct, authorization, and jurisdiction. Obtain written approval and follow the agreed scope.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
