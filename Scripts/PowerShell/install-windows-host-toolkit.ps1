# Script: install-windows-host-toolkit.ps1
# Purpose: Install the BARE-METAL (host) half of the Windows security toolkit with winget.
# Usage: powershell -ExecutionPolicy Bypass -File .\install-windows-host-toolkit.ps1 [-ListOnly] [-Group <names>]
# Requirements: Windows 10 21H2+ or Windows 11, winget (App Installer), elevated PowerShell (except -ListOnly)
# Scope: Installs software only. Use the installed tools only on systems you own or are authorized to assess.
# Guide: Homelab/windows-security-workstation.md
# ==============================================================================
# DISCLAIMER & LEGAL NOTICE:
# This script is provided STRICTLY for authorized security testing, defense
# evaluation, and educational purposes in controlled lab environments.
# ==============================================================================

<#
.SYNOPSIS
  Installs the bare-metal (host) half of the Windows security toolkit.

.DESCRIPTION
  The host keeps Microsoft Defender fully enabled and holds only trusted, mainstream tools,
  plus the tools that need direct hardware access (physical NICs, GPU) and the WSL2 Kali
  environment. Offensive, malware-analysis and client-evidence tooling belongs in a VM;
  use install-windows-vm-toolkit.ps1 inside that VM.

  The script installs packages by group, skips anything already installed, and finishes
  with a summary, the post-install steps and a list of tools that need a manual download.

  Every winget ID was checked against the winget community source on 2026-12-04.

  NOTE: installs pass --accept-package-agreements and --accept-source-agreements, which
  accepts each package's license for you. Remove those two flags in Install-WingetPackage
  to review licenses one at a time.

.PARAMETER Group
  Groups to install. Default: Core, Network, BlueTeam, Kali.
  'Hypervisor' (VirtualBox) is opt-in: add it only if you are not using VMware Workstation Pro.
  Comma-separated lists work with both "-File" and "&" invocation.

.PARAMETER ListOnly
  Dry run. Shows what is installed and what would be installed. Changes nothing and does
  not need an elevated prompt.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-host-toolkit.ps1 -ListOnly

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-host-toolkit.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-host-toolkit.ps1 -Group Core,Network,Hypervisor
#>
[CmdletBinding()]
param(
  # Not a ValidateSet: "powershell -File" passes "Core,Network" as one string, so it is split and checked below.
  [string[]]$Group = @('Core', 'Network', 'BlueTeam', 'Kali'),

  [switch]$ListOnly
)

# Leave $ErrorActionPreference at its default: under 'Stop', Windows PowerShell 5.1 turns
# stderr from winget/wsl into terminating errors.

# ---------------------------------------------------------------------------
# Package catalog (winget IDs verified 2026-12-04)
# ---------------------------------------------------------------------------
$Catalog = @(
  # Core: everyday utilities for the host
  @{ Group = 'Core'; Id = 'Git.Git';                        Name = 'Git' }
  @{ Group = 'Core'; Id = 'Python.Python.3.13';             Name = 'Python 3.13' }
  @{ Group = 'Core'; Id = 'Microsoft.VisualStudioCode';     Name = 'Visual Studio Code' }
  @{ Group = 'Core'; Id = 'Microsoft.WindowsTerminal';      Name = 'Windows Terminal' }
  @{ Group = 'Core'; Id = '7zip.7zip';                      Name = '7-Zip' }
  @{ Group = 'Core'; Id = 'KeePassXCTeam.KeePassXC';        Name = 'KeePassXC' }

  # Network: tools that need the physical network adapters
  @{ Group = 'Network'; Id = 'WiresharkFoundation.Wireshark'; Name = 'Wireshark (needs Npcap, see manual list)' }
  @{ Group = 'Network'; Id = 'angryziber.AngryIPScanner';     Name = 'Angry IP Scanner' }
  @{ Group = 'Network'; Id = 'Famatech.AdvancedIPScanner';    Name = 'Advanced IP Scanner' }

  # Blue team: host health and visibility
  @{ Group = 'BlueTeam'; Id = 'Microsoft.Sysinternals.Suite'; Name = 'Sysinternals Suite (includes Sysmon)' }

  # Hypervisor (opt-in; skip it if you use VMware Workstation Pro)
  @{ Group = 'Hypervisor'; Id = 'Oracle.VirtualBox';          Name = 'VirtualBox' }
)

# Host tools that need a manual download (not on winget, stale on winget, or vendor sign-up).
$ManualTools = @(
  @{ Name = 'Nmap + Npcap';                 Url = 'https://nmap.org/download.html';                         Note = 'winget only has Nmap 7.80 (2019). The nmap.org installer also installs Npcap, which Wireshark needs for live capture.' }
  @{ Name = 'Hashcat';                      Url = 'https://hashcat.net/hashcat/';                           Note = 'Host only because it needs the GPU. Keep hash files in an encrypted, per-engagement folder.' }
  @{ Name = 'VMware Workstation Pro';       Url = 'https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion'; Note = 'Free; the download needs a Broadcom account. Alternative to the Hypervisor group.' }
  @{ Name = 'HardeningKitty';               Url = 'https://github.com/scipag/HardeningKitty';               Note = 'Audit this host against CIS / Microsoft baselines.' }
  @{ Name = 'MS Security Compliance Toolkit'; Url = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319'; Note = 'Security baselines, LGPO and Policy Analyzer.' }
  @{ Name = 'CyberChef';                    Url = 'https://gchq.github.io/CyberChef/';                      Note = 'Browser-based; "Download CyberChef" gives an offline copy.' }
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

function Test-KaliInstalled {
  $env:WSL_UTF8 = '1'
  try {
    $lines = & wsl.exe --list --quiet 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $lines) { return $false }
    $names = $lines | ForEach-Object { ($_ -replace "`0", '').Trim() }
    return ($names -contains 'kali-linux')
  } catch {
    return $false
  }
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
$validGroups = @('Core', 'Network', 'BlueTeam', 'Hypervisor', 'Kali')
$Group = @($Group | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$badGroups = @($Group | Where-Object { $validGroups -notcontains $_ })
if ($badGroups.Count -gt 0) {
  Write-Warning ("Unknown group(s): {0}. Valid groups: {1}" -f ($badGroups -join ', '), ($validGroups -join ', '))
  exit 1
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
  $logPath = Join-Path $logDir ('host-toolkit-install-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
  try { Start-Transcript -Path $logPath -ErrorAction Stop | Out-Null; $transcriptStarted = $true } catch { }
}

$mode = 'INSTALL'
if ($ListOnly) { $mode = 'DRY RUN (nothing will be changed)' }
Write-Host ''
Write-Host "Windows security toolkit - BARE METAL / HOST - $mode" -ForegroundColor Cyan
Write-Host ("winget: {0}" -f $script:Winget)
Write-Host ("Groups: {0}" -f ($Group -join ', '))
Write-Host ''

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
# Kali Linux on WSL2
# ---------------------------------------------------------------------------
if ($Group -contains 'Kali') {
  Write-Host '[Kali] Kali Linux on WSL2' -ForegroundColor Yellow
  if (Test-KaliInstalled) {
    $kaliResult = 'Already installed'
  } elseif ($ListOnly) {
    $kaliResult = 'Would install'
  } else {
    & wsl.exe --install -d kali-linux --no-launch
    if ($LASTEXITCODE -eq 0) {
      $kaliResult = 'Installed (reboot may be needed)'
    } else {
      $kaliResult = 'FAILED ' + (Format-ExitCode $LASTEXITCODE)
    }
  }
  Write-Host ("    -> {0}" -f $kaliResult)
  $results.Add([pscustomobject]@{ Group = 'Kali'; Tool = 'Kali Linux (WSL2)'; Id = 'wsl --install -d kali-linux'; Result = $kaliResult })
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
if ($Group -contains 'Network') {
  Write-Host '* Wireshark: install Npcap (via the Nmap installer below) before doing live captures.'
}
if ($Group -contains 'BlueTeam') {
  Write-Host '* Sysmon: install it on this host with a tuned config, for example:'
  Write-Host '      sysmon64 -accepteula -i sysmonconfig.xml'
  Write-Host '  Configs: https://github.com/SwiftOnSecurity/sysmon-config or https://github.com/olafhartong/sysmon-modular'
}
if ($Group -contains 'Kali') {
  Write-Host '* Kali: open "Kali Linux" from the Start menu, create your user, then run:'
  Write-Host '      sudo apt update && sudo apt full-upgrade -y && sudo apt install -y kali-linux-headless'
}
Write-Host '* Keep Microsoft Defender fully on for this host. Offensive, malware-analysis and client-evidence'
Write-Host '  tooling goes in a VM: run install-windows-vm-toolkit.ps1 inside it.'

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
