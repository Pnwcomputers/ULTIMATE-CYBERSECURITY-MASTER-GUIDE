# Script: install-windows-vm-toolkit.ps1
# Purpose: Install the VIRTUAL MACHINE half of the Windows security toolkit with winget.
# Usage: powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1 [-ListOnly] [-Group <names>] [-Force]
# Requirements: A Windows 10 21H2+ / Windows 11 virtual machine, winget (App Installer), elevated PowerShell (except -ListOnly)
# Scope: Installs software only. Use the installed tools only on systems you own or are authorized to assess.
# Guide: Homelab/windows-security-workstation.md
# ==============================================================================
# DISCLAIMER & LEGAL NOTICE:
# This script is provided STRICTLY for authorized security testing, defense
# evaluation, and educational purposes in controlled lab environments.
# ==============================================================================

<#
.SYNOPSIS
  Installs the virtual-machine half of the Windows security toolkit.

.DESCRIPTION
  Run this INSIDE a Windows VM, never on your daily-driver host. The VM holds the tools that
  touch hostile content or client data: web-app testing proxies, vulnerability scanning,
  reverse engineering and forensic analysis. Snapshot the VM before and after installing so
  you can roll back to a clean state for each engagement.

  The script refuses to install on a machine that does not look like a VM unless you pass
  -Force. -ListOnly works anywhere.

  Every winget ID was checked against the winget community source on 2026-12-04.

  NOTE: installs pass --accept-package-agreements and --accept-source-agreements, which
  accepts each package's license for you. Remove those two flags in Install-WingetPackage
  to review licenses one at a time.

.PARAMETER Group
  Groups to install. Default: Core, Web, Scanning, ReverseEngineering, Forensics.
  Comma-separated lists work with both "-File" and "&" invocation.

.PARAMETER ListOnly
  Dry run. Shows what is installed and what would be installed. Changes nothing and does
  not need an elevated prompt.

.PARAMETER Force
  Install even if this machine does not look like a virtual machine.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1 -ListOnly

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-vm-toolkit.ps1 -Group Core,ReverseEngineering
#>
[CmdletBinding()]
param(
  # Not a ValidateSet: "powershell -File" passes "Core,Web" as one string, so it is split and checked below.
  [string[]]$Group = @('Core', 'Web', 'Scanning', 'ReverseEngineering', 'Forensics'),

  [switch]$ListOnly,

  [switch]$Force
)

# Leave $ErrorActionPreference at its default: under 'Stop', Windows PowerShell 5.1 turns
# stderr from winget into terminating errors.

# ---------------------------------------------------------------------------
# Package catalog (winget IDs verified 2026-12-04)
# ---------------------------------------------------------------------------
$Catalog = @(
  # Core: runtimes and utilities the other tools depend on
  @{ Group = 'Core'; Id = 'Git.Git';                          Name = 'Git' }
  @{ Group = 'Core'; Id = 'Python.Python.3.13';               Name = 'Python 3.13' }
  @{ Group = 'Core'; Id = 'EclipseAdoptium.Temurin.21.JDK';   Name = 'Temurin JDK 21 (Java for ZAP)' }
  @{ Group = 'Core'; Id = 'EclipseAdoptium.Temurin.25.JDK';   Name = 'Temurin JDK 25 (Java for Ghidra 12.2+)' }
  @{ Group = 'Core'; Id = 'Microsoft.VisualStudioCode';       Name = 'Visual Studio Code' }
  @{ Group = 'Core'; Id = '7zip.7zip';                        Name = '7-Zip' }

  # Web application testing
  @{ Group = 'Web'; Id = 'PortSwigger.BurpSuite.Community';   Name = 'Burp Suite Community' }
  @{ Group = 'Web'; Id = 'ZAP.ZAP';                           Name = 'ZAP' }
  @{ Group = 'Web'; Id = 'ffuf.ffuf';                         Name = 'ffuf' }

  # Vulnerability scanning
  @{ Group = 'Scanning'; Id = 'Tenable.Nessus';               Name = 'Nessus (activate as Essentials)' }

  # Reverse engineering
  @{ Group = 'ReverseEngineering'; Id = 'x64dbg.x64dbg';      Name = 'x64dbg' }
  @{ Group = 'ReverseEngineering'; Id = 'dnSpyEx.dnSpy';      Name = 'dnSpyEx' }
  @{ Group = 'ReverseEngineering'; Id = 'horsicq.DIE-engine'; Name = 'Detect It Easy' }
  @{ Group = 'ReverseEngineering'; Id = 'hasherezade.PE-bear'; Name = 'PE-bear' }
  @{ Group = 'ReverseEngineering'; Id = 'MHNexus.HxD';        Name = 'HxD Hex Editor' }

  # Forensics and triage
  @{ Group = 'Forensics'; Id = 'SleuthKit.Autopsy';           Name = 'Autopsy' }
  @{ Group = 'Forensics'; Id = 'Microsoft.Sysinternals.Suite'; Name = 'Sysinternals Suite' }
)

# VM tools that need a manual download (not on winget, stale on winget, or vendor sign-up).
$ManualTools = @(
  @{ Name = 'Nmap + Npcap';          Url = 'https://nmap.org/download.html';                           Note = 'winget only has Nmap 7.80 (2019). Use bridged networking when scanning a real lab subnet.' }
  @{ Name = 'Ghidra';                Url = 'https://github.com/NationalSecurityAgency/ghidra/releases'; Note = 'Unzip and run ghidraRun.bat. Ghidra 12.2+ needs Java 25: use the Temurin JDK 25 from the Core group.' }
  @{ Name = 'John the Ripper';       Url = 'https://www.openwall.com/john/';                           Note = 'Community "jumbo" Windows build (CPU cracking; GPU cracking stays on the host).' }
  @{ Name = 'CyberChef';             Url = 'https://gchq.github.io/CyberChef/';                        Note = 'Use the offline download inside isolated VMs.' }
  @{ Name = 'Velociraptor';          Url = 'https://github.com/Velocidex/velociraptor/releases';        Note = 'winget only has 0.65.3, which is outdated.' }
  @{ Name = 'Hayabusa';              Url = 'https://github.com/Yamato-Security/hayabusa/releases';      Note = 'Event log threat hunting.' }
  @{ Name = 'Chainsaw';              Url = 'https://github.com/WithSecureLabs/chainsaw/releases';       Note = 'Event log threat hunting.' }
  @{ Name = 'Eric Zimmerman tools';  Url = 'https://ericzimmerman.github.io/';                         Note = 'Get-ZimmermanTools.ps1 downloads the whole set.' }
  @{ Name = 'KAPE';                  Url = 'See IncidentResponse/Digital-Forensics/Disks/autopsy_kape.md'; Note = 'Kroll requires a short registration form.' }
  @{ Name = 'FTK Imager';            Url = 'https://www.exterro.com/digital-forensics-software/ftk-imager'; Note = 'Requires a short registration form.' }
  @{ Name = 'PingCastle';            Url = 'https://www.pingcastle.com/download/';                     Note = 'AD risk report. Check license terms for client/commercial use.' }
  @{ Name = 'Purple Knight';         Url = 'https://www.purple-knight.com/';                           Note = 'AD / Entra ID assessment. Requires registration.' }
  @{ Name = 'BloodHound CE';         Url = 'https://github.com/SpecterOps/BloodHound';                 Note = 'Runs in Docker.' }
  @{ Name = 'Commando VM';           Url = 'https://github.com/mandiant/commando-vm';                  Note = 'Full offensive Windows build. Use its own dedicated VM, not this one.' }
  @{ Name = 'FLARE-VM';              Url = 'https://github.com/mandiant/flare-vm';                     Note = 'Full malware-analysis build. Use its own dedicated, host-only VM.' }
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Get-WingetPath {
  $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }

  $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
  if (Test-Path $alias) { return $alias }

  $pkgDir = Get-ChildItem -Path (Join-Path $env:ProgramFiles 'WindowsApps') -Directory `
    -Filter 'Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe' -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | Select-Object -First 1
  if ($pkgDir) {
    $exe = Join-Path $pkgDir.FullName 'winget.exe'
    if (Test-Path $exe) { return $exe }
  }
  return $null
}

function Format-ExitCode([int]$Code) {
  return ('0x{0:X8}' -f $Code)
}

function Test-WingetInstalled([string]$Id) {
  & $script:Winget list --id $Id --exact --source winget --disable-interactivity --accept-source-agreements *> $null
  return ($LASTEXITCODE -eq 0)
}

function Install-WingetPackage([string]$Id) {
  $wingetArgs = @(
    'install', '--id', $Id, '--exact', '--source', 'winget',
    '--silent', '--disable-interactivity',
    '--accept-package-agreements', '--accept-source-agreements'
  )
  # Send winget's output to the console so it is not mixed into the return value.
  & $script:Winget @wingetArgs | Out-Host
  return $LASTEXITCODE
}

function Get-InstallResult([int]$Code) {
  switch ($Code) {
    0           { return 'Installed' }
    -1978335189 { return 'Already installed' }          # 0x8A15002B no applicable upgrade
    -1978334967 { return 'Installed (reboot needed)' }  # 0x8A150109
    -1978334966 { return 'Installed (reboot needed)' }  # 0x8A15010A
    3010        { return 'Installed (reboot needed)' }  # MSI ERROR_SUCCESS_REBOOT_REQUIRED
    default     { return ('FAILED ' + (Format-ExitCode $Code)) }
  }
}

function Test-IsVirtualMachine {
  # Matches the system/BIOS strings of common hypervisors. Hyper-V guests report the model
  # "Virtual Machine"; VirtualBox reports "innotek GmbH" / "VirtualBox"; Proxmox reports QEMU.
  try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $text = '{0} {1} {2} {3}' -f $cs.Manufacturer, $cs.Model, $bios.Manufacturer, $bios.SerialNumber
    return ($text -match 'VMware|VirtualBox|innotek|Virtual Machine|QEMU|KVM|Xen|Parallels|Bochs')
  } catch {
    return $false
  }
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
$validGroups = @('Core', 'Web', 'Scanning', 'ReverseEngineering', 'Forensics')
$Group = @($Group | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$badGroups = @($Group | Where-Object { $validGroups -notcontains $_ })
if ($badGroups.Count -gt 0) {
  Write-Warning ("Unknown group(s): {0}. Valid groups: {1}" -f ($badGroups -join ', '), ($validGroups -join ', '))
  exit 1
}

$isVm = Test-IsVirtualMachine
if (-not $isVm) {
  if ($ListOnly) {
    Write-Warning 'This machine does not look like a virtual machine. Run the real install inside your VM.'
  } elseif (-not $Force) {
    Write-Warning 'This machine does not look like a virtual machine. This toolkit belongs inside a VM.'
    Write-Warning 'Run it inside your VM, use install-windows-host-toolkit.ps1 on the host, or pass -Force to override.'
    exit 1
  }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ListOnly -and -not $isAdmin) {
  Write-Warning 'Run this from an elevated PowerShell (Run as administrator), or add -ListOnly for a dry run.'
  exit 1
}

$script:Winget = Get-WingetPath
if (-not $script:Winget) {
  Write-Warning 'winget was not found. Install or update "App Installer" from the Microsoft Store, then run this again.'
  exit 1
}

$transcriptStarted = $false
if (-not $ListOnly) {
  $logDir = $PSScriptRoot
  if (-not $logDir) { $logDir = (Get-Location).Path }
  $logPath = Join-Path $logDir ('vm-toolkit-install-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
  try { Start-Transcript -Path $logPath -ErrorAction Stop | Out-Null; $transcriptStarted = $true } catch { }
}

$mode = 'INSTALL'
if ($ListOnly) { $mode = 'DRY RUN (nothing will be changed)' }
Write-Host ''
Write-Host "Windows security toolkit - VIRTUAL MACHINE - $mode" -ForegroundColor Cyan
Write-Host ("winget: {0}" -f $script:Winget)
Write-Host ("Groups: {0}" -f ($Group -join ', '))
Write-Host ("Virtual machine detected: {0}" -f $isVm)
Write-Host ''
if (-not $ListOnly) {
  Write-Host 'Reminder: take a clean VM snapshot now if you have not already.' -ForegroundColor Magenta
  Write-Host ''
}

# ---------------------------------------------------------------------------
# winget packages
# ---------------------------------------------------------------------------
$results = New-Object System.Collections.Generic.List[object]
$selected = @($Catalog | Where-Object { $Group -contains $_.Group })
$i = 0

foreach ($pkg in $selected) {
  $i++
  Write-Host ("[{0}/{1}] {2} ({3})" -f $i, $selected.Count, $pkg.Name, $pkg.Id) -ForegroundColor Yellow

  if (Test-WingetInstalled $pkg.Id) {
    $result = 'Already installed'
  } elseif ($ListOnly) {
    $result = 'Would install'
  } else {
    $result = Get-InstallResult (Install-WingetPackage $pkg.Id)
  }

  Write-Host ("    -> {0}" -f $result)
  $results.Add([pscustomobject]@{ Group = $pkg.Group; Tool = $pkg.Name; Id = $pkg.Id; Result = $result })
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host '==== Summary ====' -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

$failed = @($results | Where-Object { $_.Result -like 'FAILED*' })
if ($failed.Count -gt 0) {
  Write-Host ("{0} package(s) failed. Retry one with: winget install --id <Id> -e" -f $failed.Count) -ForegroundColor Red
}
if ($results | Where-Object { $_.Result -like '*reboot*' }) {
  Write-Host 'A reboot is needed to finish some installs.' -ForegroundColor Magenta
}

Write-Host ''
Write-Host '==== Next steps ====' -ForegroundColor Cyan
Write-Host '* Take a "tools installed" snapshot, then work from per-engagement clones or snapshots.'
if ($Group -contains 'Scanning') {
  Write-Host '* Nessus: open https://localhost:8834 and register for a free Essentials activation code.'
  Write-Host '  Use bridged networking to scan a lab subnet; NAT hides the VM behind the host.'
}
if ($Group -contains 'ReverseEngineering') {
  Write-Host '* Malware samples: switch this VM to host-only networking (or use FLARE-VM / REMnux) before'
  Write-Host '  opening anything live.'
}
Write-Host '* Wi-Fi testing: use a Kali VM with a USB adapter passed through, not this Windows VM.'

Write-Host ''
Write-Host '==== Download these manually ====' -ForegroundColor Cyan
foreach ($t in $ManualTools) {
  Write-Host ("* {0}" -f $t.Name) -ForegroundColor White
  Write-Host ("    {0}" -f $t.Url)
  Write-Host ("    {0}" -f $t.Note) -ForegroundColor DarkGray
}

if ($transcriptStarted) {
  Stop-Transcript | Out-Null
  Write-Host ''
  Write-Host ("Log saved to {0}" -f $logPath)
}
