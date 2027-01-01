# 🛡️ Linux & macOS Endpoint Hardening

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!CAUTION]
> Automated "fix" modes change many settings at once and can lock you out (for example by disabling SSH password logins before keys are in place). Run audits first, fix on a test system, and keep console access during rollout.

<a id="purpose"></a>
## 🎯 Purpose

Bring Linux servers and workstations and Macs to a documented baseline, using the vendors' and CIS's own tools where they exist.

<a id="linux-baseline"></a>
## 🖥️ Linux Baseline

Use the [endpoint baseline rollout decision flow](./windows-endpoint-hardening.md#rollout-order-for-a-small-business) for the general audit, pilot, verify and staged rollout gates; the Windows ASR example in that diagram is Windows-specific. Test Linux changes before broad application and preserve console access, as noted above.

### Pick A Benchmark

| Option | Notes |
|---|---|
| [CIS Benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux) | Free PDF for non-commercial use. Current Ubuntu listings include 24.04 LTS (v2.0.0) and 22.04 LTS (v3.0.0); check the site for 26.04 LTS |
| [Ubuntu Security Guide (USG)](https://documentation.ubuntu.com/security/docs/compliance/usg/) | Canonical's audit and fix tool for CIS and DISA STIG profiles; requires Ubuntu Pro (free for limited personal use) |
| DISA STIGs | Required for some U.S. government work |
| [Lynis](https://cisofy.com/lynis/) | Open-source auditor for any distribution; gives a hardening index and suggestions |

```bash
# Ubuntu Pro + USG (Ubuntu 24.04 example)
sudo pro enable usg
sudo apt install usg
sudo usg audit cis_level1_server        # read-only audit, writes an HTML/XML report
# sudo usg fix cis_level1_server        # CHANGE: applies the profile (test first)

# Distribution-neutral audit
sudo lynis audit system
```

### Core Controls

| Control | Check (Read-Only) | Target |
|---|---|---|
| Automatic security updates | `systemctl status unattended-upgrades` (Debian/Ubuntu) · `systemctl status dnf-automatic.timer` (RHEL family) | Enabled for security updates |
| Pending updates | `apt list --upgradable` · `dnf check-update` | None older than your patch window |
| SSH | `sudo sshd -T \| grep -Ei 'permitrootlogin\|passwordauthentication\|kbdinteractive'` | `permitrootlogin no`, password login off once keys work |
| Host firewall | `sudo ufw status verbose` · `sudo firewall-cmd --list-all` | Default deny inbound |
| Mandatory access control | `sudo aa-status` (AppArmor) · `getenforce` (SELinux) | Enforcing |
| Listening services | `sudo ss -tulpn` | Only what the host needs |
| Admin accounts | `getent group sudo wheel` | Named people only; no shared accounts |
| Logging & audit | `systemctl status auditd` · `journalctl --disk-usage` | auditd on servers; logs shipped off-host |
| Disk encryption (laptops) | `lsblk -o NAME,TYPE,FSTYPE \| grep crypt` | LUKS on portable devices |
| Brute-force protection | See [Fail2ban](../IncidentResponse/IDS%26IPS/fail2ban.md) | On any internet-facing SSH |

```bash
# CHANGE: turn on unattended security updates (Debian/Ubuntu)
sudo apt install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades
```

<a id="macos-baseline"></a>
## 🖥️ macOS Baseline

### Pick A Benchmark

| Option | Notes |
|---|---|
| [macOS Security Compliance Project (mSCP)](https://github.com/usnistgov/macos_security) | Joint NIST, NASA, DISA and Los Alamos project; generates guidance, audit/fix scripts and MDM configuration profiles. Supports macOS 26 Tahoe with CIS Level 1 & 2, NIST 800-53, 800-171, CMMC and other baselines. Authoritative through [NIST SP 800-219r1](https://csrc.nist.gov/projects/macos-security) |
| CIS Apple macOS 26 (Tahoe) Benchmark | Also produced through mSCP |
| DISA Apple macOS 26 STIG | V1R1 released September 11, 2025; V1R3 (July 1, 2026) was the latest release when checked in December 2026 ([NCP](https://ncp.nist.gov/checklist/1308)) |

```bash
# mSCP: generate a CIS Level 1 baseline (from the project's quick guide)
./mscp.py baseline -k cis_lvl1
./mscp.py guidance custom/baselines/cis_lvl1_macos_26.0.yaml -A
# Output includes a compliance script, mobileconfig profiles and a PDF/HTML guide
```

Deploy the generated configuration profiles through your MDM (Jamf, Intune, Kandji, Mosyle) rather than running fix scripts by hand on each Mac.

### Core Controls

| Control | Check (Read-Only) | Target |
|---|---|---|
| FileVault | `fdesetup status` | On; recovery key escrowed to MDM |
| Gatekeeper | `spctl --status` | `assessments enabled` |
| System Integrity Protection | `csrutil status` | Enabled |
| Firewall | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | Enabled |
| Updates | `softwareupdate -l` | No pending security updates; MDM enforces a deadline |
| MDM enrollment | `profiles status -type enrollment` | Enrolled (supervised for company Macs) |
| Remote login (SSH) | `sudo systemsetup -getremotelogin` | Off unless needed |
| Admin rights | `dscl . -read /Groups/admin GroupMembership` | Users are standard accounts |
| Screen lock | Check the MDM profile or System Settings › Lock Screen | Short idle timeout with password required |

<a id="validation"></a>
## ✅ Validation

| Test | Pass Criterion |
|---|---|
| USG or Lynis audit before and after | Score improves; remaining failures documented as exceptions |
| mSCP compliance script `--check` on a sample of Macs | Matches the chosen baseline |
| Attempt SSH as root on a test server | Refused |
| Lost-device drill | Encrypted disk; device lockable/wipeable through MDM |

<a id="sources"></a>
## 📚 References

- [CIS Ubuntu Linux Benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux) · [Ubuntu: CIS hardening automation for 24.04](https://ubuntu.com/blog/hardening-automation-for-cis-benchmarks-now-available-for-ubuntu-24-04-lts) · [USG documentation](https://documentation.ubuntu.com/security/docs/compliance/usg/) · [Ubuntu 26.04 LTS security changes](https://ubuntu.com/blog/ubuntu-26-04-lts-security-updates)
- [mSCP on GitHub](https://github.com/usnistgov/macos_security) · [mSCP quick guide](https://pages.nist.gov/macos_security/welcome/quick-guide) · [NIST mSCP project page](https://csrc.nist.gov/projects/macos-security) · [Apple: mSCP certification page](https://support.apple.com/guide/certifications/apc322685bb2/web)

<a id="related-guides"></a>
## 📎 See Also

- [Vulnerability & Patch Management](./vulnerability-and-patch-management.md)
- [Windows Endpoint Hardening](./windows-endpoint-hardening.md)
- [Linux Privilege Escalation Checklist](../Checklists/Linux-Privilege-Escalation.md), the tester's view of what these controls prevent
- [Linux Cheat Sheet](../Documentation/LinuxCheatSheet.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
