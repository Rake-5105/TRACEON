[CmdletBinding(DefaultParameterSetName='Build')]
param(
    [Parameter(ParameterSetName='Build')][switch]$Fetch,
    [Parameter(Mandatory,ParameterSetName='Check')][switch]$VerifyOnly,
    [Parameter(ParameterSetName='Check')][ValidatePattern('^[0-9a-f]{16}$')][string]$Snapshot
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root 'backend\.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Run scripts/setup-dev.ps1 first.' }

Push-Location -LiteralPath "$root\backend"
try {
    if ($Fetch) {
        & $python -m research.sources
        if ($LASTEXITCODE -ne 0) { throw 'Could not obtain the verified source files.' }
    }
    if (-not $VerifyOnly) {
        $result = & $python -u -m research.pipeline
        if ($LASTEXITCODE -ne 0) { throw 'Dataset preparation failed.' }
        Write-Output $result
        if ($result[-1] -notmatch '^(Created|Reproduced) ([0-9a-f]{16})$') {
            throw 'Missing snapshot identifier.'
        }
        $Snapshot = $Matches[2]
    }
    if ($Snapshot) { & $python verify_data.py $Snapshot }
    else { & $python verify_data.py }
    if ($LASTEXITCODE -ne 0) { throw 'Snapshot validation failed.' }
} finally {
    Pop-Location
}
