#requires -Version 5.1
<#
.SYNOPSIS
Summarize the synthetic inventory JSONL produced by offline_records.py.
.DESCRIPTION
Read only. Write one JSON object to stdout on success, a short diagnostic to
stderr otherwise. Never print record contents or filesystem paths on failure.
#>
[CmdletBinding()]
param([string]$InputPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

class InventoryInputException : System.Exception {
    InventoryInputException([string]$Message) : base($Message) {}
}

function Read-InventoryText {
    param([string]$LiteralPath)

    $provider = $null
    $drive = $null
    try {
        $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
            $LiteralPath, [ref]$provider, [ref]$drive
        )
        if ($provider.Name -ne 'FileSystem') { throw [InventoryInputException]::new('Not a filesystem path.') }
        $stream = [IO.File]::OpenRead($resolved)
    } catch {
        throw [InventoryInputException]::new('Cannot open the inventory file. Check the path and read permission.')
    }

    try {
        $size = $stream.Length
        if ($size -gt 8MB) { throw [InventoryInputException]::new('Inventory exceeds the 8 MiB lab limit.') }
        $bytes = [byte[]]::new([int]$size)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($count -eq 0) { throw [InventoryInputException]::new('Inventory changed while reading; regenerate it.') }
            $offset += $count
        }
        if ($stream.ReadByte() -ne -1) { throw [InventoryInputException]::new('Inventory changed while reading; regenerate it.') }
        $skip = 0
        if ($size -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {
            $skip = 3
        }
        try {
            $charset = [Text.UTF8Encoding]::new($false, $true)
            return $charset.GetString($bytes, $skip, $bytes.Length - $skip)
        } catch [Text.DecoderFallbackException] {
            throw [InventoryInputException]::new('Inventory is not valid UTF-8.')
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-InventorySummary {
    param([AllowEmptyString()][string]$Text)

    $lines = $Text -split '\r?\n'
    $limit = $lines.Count
    if ($lines[$limit - 1] -ceq '') { $limit-- }
    if ($limit -eq 0) { throw [InventoryInputException]::new('Inventory contains no records.') }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $counts = @{ current = 0; stale = 0; unknown = 0 }
    $sourceHash = $null

    for ($i = 0; $i -lt $limit; $i++) {
        $line = $lines[$i].Trim()
        $number = $i + 1
        if (-not $line.StartsWith('{') -or -not $line.EndsWith('}')) {
            throw [InventoryInputException]::new("Expected one inventory object on line $number.")
        }
        try {
            $jsonOptions = @{ InputObject = $line; ErrorAction = 'Stop' }
            if ($PSVersionTable.PSVersion -ge [version]'7.5') { $jsonOptions.DateKind = 'String' }
            $record = ConvertFrom-Json @jsonOptions
        } catch {
            throw [InventoryInputException]::new("Invalid JSON on line $number.")
        }
        if ($record -isnot [pscustomobject]) { throw [InventoryInputException]::new("Expected an inventory object on line $number.") }
        $names = @($record.PSObject.Properties.Name)
        foreach ($field in 'schema_version', 'kind', 'source_sha256', 'asset_id', 'owner', 'backup_status') {
            if ($names -cnotcontains $field) { throw [InventoryInputException]::new("Missing required field on line $number.") }
        }
        if (($record.schema_version -isnot [int] -and $record.schema_version -isnot [long]) -or
            $record.schema_version -ne 1 -or
            $record.kind -isnot [string] -or $record.kind -cne 'inventory' -or
            $record.source_sha256 -isnot [string] -or $record.source_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
            $record.asset_id -isnot [string] -or $record.asset_id -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z' -or
            $record.owner -isnot [string] -or [string]::IsNullOrWhiteSpace($record.owner) -or
            $record.backup_status -isnot [string] -or @('current', 'stale', 'unknown') -cnotcontains $record.backup_status) {
            throw [InventoryInputException]::new("Invalid inventory contract on line $number.")
        }
        if ($null -eq $sourceHash) { $sourceHash = $record.source_sha256 }
        if ($sourceHash -cne $record.source_sha256 -or -not $seen.Add($record.asset_id)) {
            throw [InventoryInputException]::new("Mixed source hashes or duplicate asset IDs on line $number.")
        }
        $counts[$record.backup_status]++
    }

    [pscustomobject][ordered]@{
        schema_version = 1
        source_sha256  = $sourceHash
        total          = $seen.Count
        current        = $counts.current
        stale          = $counts.stale
        unknown        = $counts.unknown
        needs_review   = $counts.stale + $counts.unknown
    }
}

if ([string]::IsNullOrWhiteSpace($InputPath)) {
    [Console]::Error.WriteLine('Usage: Get-BackupSummary.ps1 -InputPath INVENTORY.jsonl')
    exit 2
}

try {
    $summary = Get-InventorySummary -Text (Read-InventoryText -LiteralPath $InputPath)
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $summary -Compress))
    exit 0
} catch [InventoryInputException] {
    [Console]::Error.WriteLine("inventory-summary: $($_.Exception.Message)")
    exit 1
} catch {
    [Console]::Error.WriteLine('inventory-summary: Unable to read or summarize the inventory.')
    exit 1
}
