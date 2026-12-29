# 🪟 Windows Security Workstation: Bare Metal & VM Toolkit

_Last reviewed: 2026-12-04_

**⚡ Jump to:** [The Split At A Glance](#-the-split-at-a-glance)

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Testing outside your authorization
> may violate applicable law, contracts, or policy; legal requirements depend on
> jurisdiction and circumstances. Obtain written authorization and stay within
> scope. See [LEGAL.md](../LEGAL.md).

**Development reference:** [CLI & Development Environments](../Programming/development-environment.md).

## 🎯 Purpose

Split a Windows security toolkit between the bare-metal host and virtual machines (VMs), and install each half with a winget script whose package IDs were checked against the winget community source.

## ⚙️ Function

Explains which tools belong on the host and which belong in a VM, then documents two installers:

| Script | Runs On |
|---|---|
| [install-windows-host-toolkit.ps1](../Scripts/PowerShell/install-windows-host-toolkit.ps1) | The bare-metal Windows host |
| [install-windows-vm-toolkit.ps1](../Scripts/PowerShell/install-windows-vm-toolkit.ps1) | A Windows VM used for testing, analysis & evidence |

## 🏆 Goal

A daily-driver host that stays clean with Microsoft Defender fully on, plus disposable VMs that hold hostile content, client data and offensive tooling and can be rolled back or destroyed per engagement.

## 📋 When To Use

- Building or rebuilding a Windows technician or assessment laptop
- Standardizing tool installs across a team
- Deciding where a new tool should live

**Prerequisites:** [Lab Setup & Maintenance](./HomeLab_Setup.md) for hypervisor choice and network isolation. Terms such as WSL, NIC and DFIR are defined in the [Glossary](../GLOSSARY.md).

<a id="the-split-at-a-glance"></a>
## ⚡ The Split At A Glance

![A three-step tool placement workflow: keep trusted work on the host, isolate sensitive or untrusted work in a dedicated guest, and control exports.](../assets/diagrams/windows-workstation-tool-placement.svg)

*Conceptual placement guide.* For a guest that should not reach the host or LAN, an internal/host-only network is not the same as a private guest-to-guest switch. Verify the actual hypervisor settings and connectivity; disable shared folders, clipboard, and device redirection unless needed. Keep evidence backups separately from VM [checkpoints](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints). For ordinary local scripting practice, use the [CLI programming examples](../Data-Engineering/CLI-Programming/README.md).

| Bare Metal (Host) | Virtual Machine |
|---|---|
| Everyday utilities and your password manager | Web-application proxies and fuzzers |
| Tools that need hardware: physical network interface (NIC) capture, GPU cracking | Vulnerability scanners |
| The hypervisor and Kali on WSL2 (Windows Subsystem for Linux) | Reverse engineering and malware analysis |
| Host health: Sysinternals, Sysmon, hardening audits | Digital forensics & incident response (DFIR) on client evidence |
| Defender **fully on**, no exclusions | Snapshots, rollback and per-engagement clones |

### Decision Rules

1. **Needs direct hardware** (GPU, physical NIC, the hypervisor itself)? Install it on the host.
2. **Touches hostile content** (malware, suspicious documents, exploit code)? Use a VM on a host-only network.
3. **Touches client data or evidence**? Use a per-engagement VM so the data is archived or destroyed with the engagement.
4. **Flagged by Defender** (for example Mimikatz, Rubeus, SharpHound or C2 frameworks)? Use Commando VM. Never add Defender exclusions on the host.
5. **Anything else** goes on the host only if it is signed, mainstream and something you would trust running all day.

> [!WARNING]
> Windows 11 Home has no Hyper-V Manager. WSL2 still works there; use VMware Workstation Pro or VirtualBox for full VMs.

## 🖥️ Bare Metal (Host)

### Installed By The Host Script

| Tool | Use | Group |
|---|---|---|
| [Git](https://git-scm.com/) | Version control | Core |
| [Python 3.13](https://www.python.org/downloads/windows/) | Scripting | Core |
| [Visual Studio Code](https://code.visualstudio.com/) | Editor | Core |
| [Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/) | Terminal | Core |
| [7-Zip](https://www.7-zip.org/) | Archives | Core |
| [KeePassXC](https://keepassxc.org/) | Password manager | Core |
| [Wireshark](https://www.wireshark.org/download.html) | Packet capture on physical NICs | Network |
| [Angry IP Scanner](https://angryip.org/) | Quick LAN sweep | Network |
| [Advanced IP Scanner](https://www.advanced-ip-scanner.com/) | LAN inventory | Network |
| [Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite) | Process Explorer, Autoruns, TCPView, Sysmon | BlueTeam |
| [Kali Linux on WSL2](https://www.kali.org/docs/wsl/wsl-preparations/) | Linux command-line tooling without a full VM | Kali |
| [VirtualBox](https://www.virtualbox.org/) | Hypervisor (opt-in; skip if you use VMware) | Hypervisor |

### Download Manually (Host)

| Tool | Why It Is Manual |
|---|---|
| [Nmap + Npcap](https://nmap.org/download.html) | winget only carries Nmap 7.80 (2019). The nmap.org installer also installs Npcap, which Wireshark needs for live capture. |
| [Hashcat](https://hashcat.net/hashcat/) | Not on winget. Host-only because it needs the GPU; keep hash files in an encrypted, per-engagement folder. |
| [VMware Workstation Pro](https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion) | Free, but the download needs a Broadcom account. Alternative to the Hypervisor group. |
| [HardeningKitty](https://github.com/scipag/HardeningKitty) | PowerShell module; audits the host against CIS and Microsoft baselines. |
| [Microsoft Security Compliance Toolkit](https://www.microsoft.com/en-us/download/details.aspx?id=55319) | Security baselines, LGPO and Policy Analyzer. |
| [CyberChef](https://gchq.github.io/CyberChef/) | Runs in the browser; "Download CyberChef" gives an offline copy. |

### Run The Host Script

Run from the repository root. The dry run needs no administrator rights and changes nothing.

```powershell
# Dry run
powershell -ExecutionPolicy Bypass -File .\Scripts\PowerShell\install-windows-host-toolkit.ps1 -ListOnly

# Install (elevated PowerShell)
powershell -ExecutionPolicy Bypass -File .\Scripts\PowerShell\install-windows-host-toolkit.ps1

# Install and add VirtualBox
powershell -ExecutionPolicy Bypass -File .\Scripts\PowerShell\install-windows-host-toolkit.ps1 -Group Core,Network,BlueTeam,Kali,Hypervisor
```

### Host Post-Install

1. Install Npcap (through the Nmap installer) before live captures in Wireshark.
2. Install Sysmon with a tuned configuration; see the [Sysmon guide](../IncidentResponse/Endpoint-Visibility/Windows/sysmon.md).
3. Open **Kali Linux** from the Start menu, create your user, then install the headless tool set:

   ```bash
   sudo apt update && sudo apt full-upgrade -y && sudo apt install -y kali-linux-headless
   ```

4. Run HardeningKitty against the host and fix the findings you accept.

## 🧪 Virtual Machines

### Recommended VM Layout

| VM | Role & Network |
|---|---|
| Kali Linux | Main attack box. Pass a USB Wi-Fi adapter through for wireless testing; WSL2 cannot do this. |
| Windows test VM | Built with [install-windows-vm-toolkit.ps1](../Scripts/PowerShell/install-windows-vm-toolkit.ps1). Web testing, scanning, reverse engineering and forensics on Windows. |
| [Commando VM](https://github.com/mandiant/commando-vm) | Full offensive Windows build. Its installer has you disable Defender inside that VM, so keep it separate from the Windows test VM. |
| [FLARE-VM](https://github.com/mandiant/flare-vm) or [REMnux](../ReverseEngineering/remnux-malware-analysis-guide.md) | Malware analysis on a host-only network with no shared folders, clipboard or drag-and-drop. |

### Installed By The VM Script

| Tool | Use | Group |
|---|---|---|
| [Git](https://git-scm.com/), [Python 3.13](https://www.python.org/downloads/windows/), [Visual Studio Code](https://code.visualstudio.com/), [7-Zip](https://www.7-zip.org/) | Utilities | Core |
| [Temurin JDK 21](https://adoptium.net/) | Java runtime for ZAP | Core |
| [Temurin JDK 25](https://adoptium.net/) | Java for Ghidra 12.2 and newer | Core |
| [Burp Suite Community](https://portswigger.net/burp/communitydownload) | Intercepting web proxy | Web |
| [ZAP](https://www.zaproxy.org/download/) | Web application scanner | Web |
| [ffuf](https://github.com/ffuf/ffuf) | Content discovery and fuzzing | Web |
| [Nessus Essentials](https://www.tenable.com/products/nessus/nessus-essentials) | Vulnerability scanning (free for 5 IPs) | Scanning |
| [x64dbg](https://x64dbg.com/) | User-mode debugger | ReverseEngineering |
| [dnSpyEx](https://github.com/dnSpyEx/dnSpy) | .NET decompiler and debugger | ReverseEngineering |
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) | File type, packer and compiler identification | ReverseEngineering |
| [PE-bear](https://github.com/hasherezade/pe-bear) | PE file inspection | ReverseEngineering |
| [HxD](https://mh-nexus.de/en/hxd/) | Hex editor | ReverseEngineering |
| [Autopsy](https://www.autopsy.com/) | Disk image analysis | Forensics |
| [Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite) | Live system inspection | Forensics |

### Download Manually (VM)

| Tool | Why It Is Manual |
|---|---|
| [Nmap + Npcap](https://nmap.org/download.html) | winget package is outdated (7.80). |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) | Not on winget. Unzip and run `ghidraRun.bat`; uses Temurin JDK 25 (Ghidra 12.2 needs Java 25). See the [Reverse Engineering index](../ReverseEngineering/README.md). |
| [John the Ripper](https://www.openwall.com/john/) | Not on winget. CPU cracking; GPU cracking stays on the host. |
| [CyberChef](https://gchq.github.io/CyberChef/) | Use the offline download in isolated VMs. |
| [Velociraptor](https://github.com/Velocidex/velociraptor/releases) | winget only carries 0.65.3. See [Velociraptor artifact triage](../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md). |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa/releases) | Not on winget. Event log threat hunting. |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw/releases) | Not on winget. Event log threat hunting. |
| [Eric Zimmerman tools](https://ericzimmerman.github.io/) | `Get-ZimmermanTools.ps1` downloads the whole set. |
| KAPE | Kroll registration form. Not available for paid engagements since January 1, 2026. See [Autopsy & KAPE](../IncidentResponse/Digital-Forensics/Disks/autopsy_kape.md). |
| [FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) | Vendor registration form. |
| [PingCastle](https://www.pingcastle.com/download/) | Active Directory (AD) risk report. Check license terms for client use. |
| [Purple Knight](https://www.purple-knight.com/) | AD and Entra ID assessment. Requires registration. |
| [BloodHound CE](https://github.com/SpecterOps/BloodHound) | Runs in Docker. |

### Run The VM Script

Copy the script into the VM. It refuses to install on a machine that does not look like a VM unless you pass `-Force`.

```powershell
# Dry run
powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1 -ListOnly

# Install (elevated PowerShell inside the VM)
powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1

# Install selected groups only
powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1 -Group Core,ReverseEngineering
```

### VM Hygiene

1. Snapshot the clean VM, run the script, then snapshot again as "tools installed".
2. Clone or revert for each engagement, and archive or destroy the clone with that engagement's data.
3. Use host-only networking for malware work, with shared folders, clipboard and drag-and-drop off.
4. Use bridged networking only when scanning an authorized lab or client subnet; NAT hides the VM behind the host.
5. Apply Windows and tool updates to the base image, not to engagement clones.

<a id="how-the-scripts-work"></a>
## 💻 How The Scripts Work

- Each package installs from the winget community source with an exact ID. winget checks the installer's SHA-256 hash from its manifest before running it.
- Packages that are already installed are skipped. `-ListOnly` reports what would change and needs no administrator rights.
- An install writes a transcript log next to the script, prints a summary table, then lists the post-install steps and the manual downloads.
- Installs pass `--accept-package-agreements` and `--accept-source-agreements`, which accepts each package license on your behalf. Remove those flags in `Install-WingetPackage` to review licenses one at a time.

| Result | Meaning |
|---|---|
| `Installed` | winget exit code 0 |
| `Already installed` | Found by `winget list`, or exit code `0x8A15002B` |
| `Installed (reboot needed)` | Exit code `0x8A150109`, `0x8A15010A` or MSI `3010` |
| `FAILED 0x...` | Any other exit code; retry with `winget install --id <Id> -e` |

<a id="verification-record"></a>
## ✅ Verification Record

| Check | Result |
|---|---|
| winget IDs | Every catalog ID resolved with `winget show --id <Id> -e --source winget` on 2026-12-04 (winget v1.29.380). |
| Left off winget on purpose | `Insecure.Nmap` (7.80) and `Velocidex.Velociraptor` (0.65.3) are outdated. |
| Not on winget | Ghidra, Hashcat, John the Ripper, CyberChef, Hayabusa, Chainsaw, VMware Workstation Pro, FTK Imager, Npcap. |
| Dry runs | `-ListOnly` for both scripts on Windows 11 with Windows PowerShell 5.1 on 2026-12-04; unknown groups exit 1 with a warning. |
| Full install | **Not tested.** No elevated install run has been recorded for either script. |
| External links | Checked 2026-12-04. The Kroll KAPE page returns 403 to automated checks, so it is not linked directly; the HxD site returned 502 at check time. |

<a id="see-also"></a>
## 📎 See Also

| Resource | Description |
|---|---|
| [Homelab Index](./README.md) | Section index |
| [Lab Setup & Maintenance](./HomeLab_Setup.md) | Hypervisors, networks and isolation |
| [Sysmon](../IncidentResponse/Endpoint-Visibility/Windows/sysmon.md) | Host telemetry configuration |
| [REMnux Malware Analysis](../ReverseEngineering/remnux-malware-analysis-guide.md) | Isolated malware-analysis workstation |
| [Autopsy & KAPE](../IncidentResponse/Digital-Forensics/Disks/autopsy_kape.md) | Disk forensics workflow |
| [Tradecraft](../Tradecraft/README.md) | Red, blue and purple team techniques |
| [Scripts Index](../Scripts/README.md) | All repository scripts |

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
