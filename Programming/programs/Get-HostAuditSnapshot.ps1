<#
.SYNOPSIS
    Read-only Windows security posture snapshot as one JSON document.

.DESCRIPTION
    Collects facts a technician checks on every Windows visit: OS build and
    uptime, members of the local Administrators group, local accounts,
    Microsoft Defender status, firewall profiles, listening TCP ports with
    owning process, recent hotfixes, BitLocker state and pending-reboot markers.

    Nothing is changed. Each section is collected independently; if one
    fails (missing module, not elevated, Defender replaced by another AV), it
    reports "available": false with the reason instead of stopping the run.

    Works in Windows PowerShell 5.1 and PowerShell 7 on Windows. It uses CIM
    for group membership and accounts so it does not depend on the
    Microsoft.PowerShell.LocalAccounts module behaving the same in both.

.PARAMETER OutFile
    Also write the JSON to this path. The parent folder must exist.

.PARAMETER StaleDays
    Flag enabled local accounts whose password is older than this many days.

.EXAMPLE
    .\Get-HostAuditSnapshot.ps1 | Out-File "$env:COMPUTERNAME-audit.json" -Encoding utf8

.EXAMPLE
    .\Get-HostAuditSnapshot.ps1 -OutFile \\fileserver\audits\$env:COMPUTERNAME.json -Verbose

.NOTES
    Exit code 0 = collected with no warnings, 1 = warnings present.
    Some sections (BitLocker, some Defender fields) need an elevated session.
    Runtime status: syntax written for PS 5.1/7; not executed in this
    repository's Linux CI. Test on a lab VM before customer use.
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 365
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'   # make cmdlet errors catchable inside each section

function Invoke-Section {
    <# Run one collector; turn any failure into a structured "unavailable" record. #>
    param([string]$Name, [scriptblock]$Collector)
    Write-Verbose "Collecting $Name"
    try {
        $data = & $Collector
        [ordered]@{ available = $true; data = $data }
    }
    catch {
        [ordered]@{ available = $false; error = $_.Exception.Message }
    }
}

function ConvertTo-IsoDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

$sections = [ordered]@{}

$sections.os = Invoke-Section 'os' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    [ordered]@{
        caption        = $os.Caption
        version        = $os.Version
        build          = $os.BuildNumber
        last_boot_utc  = ConvertTo-IsoDate $os.LastBootUpTime
        uptime_days    = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
        domain_joined  = (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
    }
}

$sections.local_admins = Invoke-Section 'local_admins' {
    # S-1-5-32-544 is the well-known SID of BUILTIN\Administrators in every language.
    $group = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'"
    @(Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser |
        ForEach-Object {
            [ordered]@{
                name  = "$($_.Domain)\$($_.Name)"
                class = $_.CimClass.CimClassName   # Win32_UserAccount or Win32_Group
                sid   = $_.SID
            }
        })
}

$sections.local_users = Invoke-Section 'local_users' {
    $cutoff = (Get-Date).AddDays(-$StaleDays)
    if (Get-Command -Name Get-LocalUser -ErrorAction SilentlyContinue) {
        # Richer data (last logon, password age) when the LocalAccounts module loads.
        @(Get-LocalUser | ForEach-Object {
            [ordered]@{
                name               = $_.Name
                enabled            = $_.Enabled
                last_logon_utc     = ConvertTo-IsoDate $_.LastLogon
                password_last_set  = ConvertTo-IsoDate $_.PasswordLastSet
                password_required  = $_.PasswordRequired
                stale_password     = [bool]($_.Enabled -and $_.PasswordLastSet -and $_.PasswordLastSet -lt $cutoff)
            }
        })
    }
    else {
        @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' | ForEach-Object {
            [ordered]@{
                name              = $_.Name
                enabled           = -not $_.Disabled
                password_required = $_.PasswordRequired
                note              = 'Get-LocalUser unavailable; last logon not collected'
            }
        })
    }
}

$sections.defender = Invoke-Section 'defender' {
    $mp = Get-MpComputerStatus
    [ordered]@{
        antivirus_enabled         = $mp.AntivirusEnabled
        realtime_enabled          = $mp.RealTimeProtectionEnabled
        tamper_protected          = $mp.IsTamperProtected
        signature_age_days        = $mp.AntivirusSignatureAge
        signature_updated_utc     = ConvertTo-IsoDate $mp.AntivirusSignatureLastUpdated
        last_quick_scan_age_days  = $mp.QuickScanAge
    }
}

$sections.firewall = Invoke-Section 'firewall' {
    @(Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{
            profile          = [string]$_.Name
            enabled          = [string]$_.Enabled          # True/False/NotConfigured
            default_inbound  = [string]$_.DefaultInboundAction
            default_outbound = [string]$_.DefaultOutboundAction
        }
    })
}

$sections.listening_tcp = Invoke-Section 'listening_tcp' {
    $names = @{}
    Get-Process | ForEach-Object { $names[$_.Id] = $_.ProcessName }
    @(Get-NetTCPConnection -State Listen |
        Sort-Object -Property LocalPort, LocalAddress -Unique |
        ForEach-Object {
            [ordered]@{
                address = $_.LocalAddress
                port    = $_.LocalPort
                pid     = $_.OwningProcess
                process = $names[[int]$_.OwningProcess]
            }
        })
}

$sections.hotfixes = Invoke-Section 'hotfixes' {
    # InstalledOn can be empty for some packages; sort those last.
    @(Get-HotFix |
        Sort-Object -Property @{ Expression = { if ($_.InstalledOn) { $_.InstalledOn } else { [datetime]::MinValue } } } -Descending |
        Select-Object -First 10 |
        ForEach-Object {
            [ordered]@{ id = $_.HotFixID; description = $_.Description; installed = ConvertTo-IsoDate $_.InstalledOn }
        })
}

$sections.bitlocker = Invoke-Section 'bitlocker' {
    @(Get-BitLockerVolume | ForEach-Object {
        [ordered]@{
            mount       = $_.MountPoint
            protection  = [string]$_.ProtectionStatus
            encryption  = [string]$_.VolumeStatus
            percent     = $_.EncryptionPercentage
        }
    })
}

$sections.pending_reboot = Invoke-Section 'pending_reboot' {
    $sessionManager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $renames = (Get-ItemProperty -Path $sessionManager -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
    [ordered]@{
        component_servicing = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        windows_update      = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        file_rename_ops     = [bool]$renames
    }
}

# --- derive warnings from what was collected -----------------------------------
$warnings = New-Object System.Collections.Generic.List[string]
if ($sections.defender.available) {
    $d = $sections.defender.data
    if (-not $d.realtime_enabled) { $warnings.Add('Defender real-time protection is off') }
    if ($d.signature_age_days -gt 3) { $warnings.Add("Defender signatures are $($d.signature_age_days) days old") }
}
if ($sections.firewall.available) {
    foreach ($p in $sections.firewall.data) {
        if ($p.enabled -eq 'False') { $warnings.Add("Firewall profile $($p.profile) is disabled") }
    }
}
if ($sections.local_users.available) {
    foreach ($u in $sections.local_users.data) {
        if ($u.Contains('stale_password') -and $u.stale_password) {
            $warnings.Add("Enabled account $($u.name) has a password older than $StaleDays days")
        }
    }
}
if ($sections.pending_reboot.available -and ($sections.pending_reboot.data.Values -contains $true)) {
    $warnings.Add('A reboot is pending')
}

$snapshot = [ordered]@{
    schema_version = 1
    computer       = $env:COMPUTERNAME
    collected_utc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    elevated       = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                        [Security.Principal.WindowsBuiltInRole]::Administrator)
    sections       = $sections
    warnings       = @($warnings)
}

$json = $snapshot | ConvertTo-Json -Depth 6
if ($OutFile) {
    # Write UTF-8 the same way in 5.1 and 7 (5.1's -Encoding utf8 adds a BOM; that is acceptable for JSON readers we use).
    $json | Set-Content -LiteralPath $OutFile -Encoding UTF8
    Write-Verbose "Saved $OutFile"
}
$json
foreach ($w in $warnings) { Write-Warning $w }
if ($warnings.Count -gt 0) { exit 1 }
exit 0
