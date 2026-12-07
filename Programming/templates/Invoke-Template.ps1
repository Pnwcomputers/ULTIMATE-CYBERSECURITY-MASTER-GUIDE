<#
.SYNOPSIS
    TEMPLATE: <one-line purpose>.

.DESCRIPTION
    Copy, rename to Verb-Noun.ps1 (use an approved verb from Get-Verb), and
    replace every TODO. The structure gives you, for free:
      * -WhatIf / -Confirm on anything that changes state (SupportsShouldProcess)
      * -Verbose / -Debug output on the right streams
      * pipeline input (begin / process / end)
      * objects on the output stream, so callers can Sort-Object, Export-Csv, ConvertTo-Json

.PARAMETER Path
    One or more files to process. Accepts pipeline input from Get-ChildItem.

.PARAMETER Destination
    Folder for any files this script writes.

.EXAMPLE
    Get-ChildItem .\logs\*.log | .\Invoke-Template.ps1 -Destination .\out -WhatIf

.EXAMPLE
    .\Invoke-Template.ps1 -Path .\a.txt, .\b.txt | Export-Csv results.csv -NoTypeInformation

.NOTES
    Targets Windows PowerShell 5.1 and PowerShell 7. Not executed in this
    repository's Linux CI; run Invoke-ScriptAnalyzer and a lab test first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName')]
    [ValidateNotNullOrEmpty()]
    [string[]]$Path,

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$Destination = (Get-Location).Path
)

begin {
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $script:failures = 0
    Write-Verbose "Started $(Get-Date -Format o); destination: $Destination"

    function Get-FileSummary {
        <# Pure-ish helper: takes a path, returns an object. TODO: replace with real work. #>
        param([Parameter(Mandatory)][string]$LiteralPath)
        $lines = 0; $nonEmpty = 0
        foreach ($line in [System.IO.File]::ReadLines((Resolve-Path -LiteralPath $LiteralPath).ProviderPath)) {
            $lines++
            if ($line.Trim()) { $nonEmpty++ }
        }
        [pscustomobject]@{
            Source   = $LiteralPath
            Lines    = $lines
            NonEmpty = $nonEmpty
        }
    }
}

process {
    foreach ($item in $Path) {
        try {
            if (-not (Test-Path -LiteralPath $item -PathType Leaf)) {
                throw "Not a file: $item"
            }
            $summary = Get-FileSummary -LiteralPath $item
            $summary                                   # emit the object; do not Write-Host it

            # Any state change goes through ShouldProcess so -WhatIf works.
            $target = Join-Path $Destination ((Split-Path -Leaf $item) + '.summary.json')
            if ($PSCmdlet.ShouldProcess($target, 'Write summary file')) {
                $summary | ConvertTo-Json | Set-Content -LiteralPath $target -Encoding UTF8
            }
        }
        catch {
            $script:failures++
            # Non-terminating error: report and continue with the next input.
            Write-Error -Message "$item : $($_.Exception.Message)" -ErrorAction Continue
        }
    }
}

end {
    Write-Verbose "Finished with $script:failures failure(s)"
    if ($script:failures -gt 0) { exit 1 }
}
