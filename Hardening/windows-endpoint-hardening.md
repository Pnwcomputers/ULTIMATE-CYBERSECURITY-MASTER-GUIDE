# 🛡️ Windows Endpoint Hardening

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

**⚡ Jump to:** [Quick Audit Script](#-quick-audit-script)

> [!CAUTION]
> Test every baseline on a pilot group before broad deployment. Settings such as attack surface reduction (ASR) rules, Administrator protection and SMB signing can break line-of-business apps, scanners and older printers. Start ASR rules in **Audit** mode.

<a id="purpose"></a>
## 🎯 Purpose

Apply a known-good configuration to Windows 11 and Windows Server so that common attacks (phishing payloads, credential theft, lateral movement with shared admin passwords) fail by default.

<a id="start-from-a-published-baseline"></a>
## 📊 Start From A Published Baseline

Do not invent settings from scratch. Pick one baseline, apply it, then document deviations.

| Baseline | Best For | Where |
|---|---|---|
| Microsoft Security Baselines | Organizations on Intune or Group Policy; tracks each Windows release | [Security Compliance Toolkit](https://www.microsoft.com/download/details.aspx?id=55319) · [baseline blog](https://techcommunity.microsoft.com/category/microsoft-security-baselines) |
| CIS Benchmarks (Level 1 / Level 2) | Audits and insurers that ask for CIS by name | [cisecurity.org](https://www.cisecurity.org/cis-benchmarks) |
| ASD "Hardening Microsoft Windows 11 Workstations" | A clear, prioritized narrative; updated for 25H2 in January 2026 | [cyber.gov.au](https://www.cyber.gov.au/business-government/protecting-devices-systems/hardening-systems-applications/system-hardening/hardening-microsoft-windows-11-workstations) |

Current Microsoft baselines as of this review: Windows 11 **26H2** (September 2026), 25H2 and 24H2, and Windows Server 2025. The 26H2 package was updated when **Administrator protection** became generally available ([Microsoft](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382)).

> [!WARNING]
> Windows 10 reached end of support on October 14, 2025. Devices still on Windows 10 without a paid Extended Security Updates arrangement no longer get security fixes; plan replacement or upgrade.

<a id="core-controls"></a>
## 🛡️ Core Controls

| Control | Why | Check (Read-Only) |
|---|---|---|
| **Windows LAPS** | Unique, rotated local admin password per device; stops one stolen password unlocking every PC. Built into Windows; legacy Microsoft LAPS was deprecated in October 2023 | `Get-LapsADPassword -Identity PC01` or `Get-LapsAADPassword -DeviceIds <id>` (needs rights) |
| **BitLocker** with TPM | Protects data on lost or stolen devices; escrow recovery keys to Entra ID or AD | `Get-BitLockerVolume` · `manage-bde -status` |
| **Microsoft Defender Antivirus** with cloud protection and tamper protection | Baseline malware protection even without a third-party EDR | `Get-MpComputerStatus \| Select AMRunningMode, RealTimeProtectionEnabled, IsTamperProtected` |
| **ASR rules** | Block common payload behaviors (Office spawning processes, credential theft from LSASS) | `Get-MpPreference \| Select AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions` |
| **Credential Guard / VBS** | Isolates secrets from malware with admin rights | `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard` |
| **Secure Boot** | Blocks boot-level malware | `Confirm-SecureBootUEFI` |
| **No daily admin rights; Administrator protection** | Users run as standard; elevation requires a separate, just-in-time token | Review local Administrators group: `Get-LocalGroupMember Administrators` |
| **SMBv1 off; SMB signing on** | Removes old worm vector and relay attacks | `Get-SmbServerConfiguration \| Select EnableSMB1Protocol, RequireSecuritySignature` |
| **Windows Firewall on all profiles** | Limits lateral movement | `Get-NetFirewallProfile \| Select Name, Enabled` |
| **Application control** (App Control for Business / AppLocker) | Only approved software runs | See [AppLocker checklist](../Checklists/AppLocker.md) |
| **PowerShell logging** | Script-block logging gives defenders visibility | Check policy `Turn on PowerShell Script Block Logging` |

<a id="asr-rules-to-start-with"></a>
## 💡 ASR Rules To Start With

Deploy in Audit (value `2`), review events (Event ID 1121/1122 in *Microsoft-Windows-Windows Defender/Operational*), then switch to Block (`1`).

| Rule | GUID |
|---|---|
| Block credential stealing from the Windows local security authority subsystem (lsass.exe) | `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` |
| Block all Office applications from creating child processes | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` |
| Block executable content from email client and webmail | `be9ba2d9-53ea-4cdc-84e5-9b1eeee46550` |
| Block abuse of exploited vulnerable signed drivers | `56a863a9-875e-4185-98a7-b882c64b5ce5` |
| Block process creations originating from PSExec and WMI commands (added to the 25H2 baseline in Audit) | `d1e49aac-8f56-4280-b9ba-993a6d77406c` |

```powershell
# CHANGE: enable one rule in Audit mode on a pilot device (run as admin)
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 `
                 -AttackSurfaceReductionRules_Actions AuditMode
```

In managed environments, set ASR rules through Intune or Group Policy instead, so they do not drift.

<a id="quick-audit-script"></a>
## 📜 Quick Audit Script

Read-only snapshot you can run on a client PC during an assessment:

```powershell
# Run in an elevated PowerShell session; reads settings only
[pscustomobject]@{
  Computer        = $env:COMPUTERNAME
  OSBuild         = (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).BuildNumber
  SecureBoot      = try { Confirm-SecureBootUEFI } catch { 'Unsupported' }
  BitLockerC      = (Get-BitLockerVolume -MountPoint C:).ProtectionStatus
  DefenderRTP     = (Get-MpComputerStatus).RealTimeProtectionEnabled
  TamperProtected = (Get-MpComputerStatus).IsTamperProtected
  SMB1            = (Get-SmbServerConfiguration).EnableSMB1Protocol
  FirewallOff     = (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Name -join ','
  LocalAdmins     = (Get-LocalGroupMember Administrators).Name -join '; '
  ASRRuleCount    = @((Get-MpPreference).AttackSurfaceReductionRules_Ids).Count
}
```

<a id="rollout-order-for-a-small-business"></a>
## 💼 Rollout Order For A Small Business

![Baseline change-control gates: select and audit a baseline, pilot changes, verify controls and compatibility, then either hold and retest or approve staged rollout](../assets/diagrams/hardening-endpoint-baseline-rollout-gates.svg)

*Original conceptual endpoint rollout decision flow. Windows attack surface reduction (ASR) is an example of a control that benefits from audit-mode evaluation before enforcement.*

Choose a baseline and target devices, assess the starting state, and prepare recovery access and key escrow where applicable. Pilot the baseline; for Windows ASR, review audit events before enabling Block. Verify effective settings and compatibility against the validation criteria below. If results fail or remain unknown, hold broad rollout, document exceptions, preserve recovery access and retest. If the pilot passes, approve a staged rollout and continue auditing. The table below gives the Windows-specific order; see [Linux & macOS Hardening](./linux-and-macos-hardening.md) for platform-specific checks.

| Step | Action |
|---|---|
| 1 | Inventory devices and remove local admin rights from daily-use accounts |
| 2 | Turn on BitLocker and escrow keys; enable Windows LAPS |
| 3 | Confirm Defender (or your EDR) is active with tamper protection |
| 4 | Apply the Microsoft baseline to a pilot group through Intune or GPO |
| 5 | Add ASR rules in Audit, review for two weeks, then Block |
| 6 | Disable SMBv1, enforce SMB signing, review firewall rules |
| 7 | Re-run the audit script and record exceptions |

<a id="validation"></a>
## ✅ Validation

| Test | Pass Criterion |
|---|---|
| Audit script on every device | No unexpected admins, BitLocker on, Defender active |
| Office macro launching `cmd.exe` in a lab VM | Blocked by ASR (Event 1121) |
| Two PCs compared | Different LAPS passwords |
| [Windows Build Review Checklist](../Checklists/Windows-Build-Review-Checklist.md) run against a hardened image | Fewer findings than the unhardened image |

<a id="sources"></a>
## 📚 References

- [Microsoft: Windows 11 26H2 security baseline](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382) · [25H2 baseline](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231) · [23H2 baseline (Windows LAPS inbox)](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-23h2-security-baseline/3967618)
- [ASD: Hardening Microsoft Windows 11 Workstations](https://www.cyber.gov.au/business-government/protecting-devices-systems/hardening-systems-applications/system-hardening/hardening-microsoft-windows-11-workstations)
- [Microsoft Learn: ASR rules reference](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference)

<a id="related-guides"></a>
## 📎 See Also

- [Vulnerability & Patch Management](./vulnerability-and-patch-management.md)
- [Windows Build Review Checklist](../Checklists/Windows-Build-Review-Checklist.md)
- [LOLBins & LOLBAS](../Tradecraft/lolbins-lolbas.md)
- [Wazuh SIEM](../IncidentResponse/SIEM/wazuh.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
