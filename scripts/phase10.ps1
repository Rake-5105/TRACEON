[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('install','status','eml')][string]$Action,
    [ValidateSet('location','network')][string]$Kind,
    [string]$File,
    [string]$Sha256,
    [switch]$Consent,
    [switch]$ReviewClaims
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$command = @($Action)
if ($Action -eq 'install') {
    if (!$Kind -or !$File) { throw 'Supply -Kind and an owner-provided local -File.' }
    $command += @($Kind, (Get-Item -LiteralPath $File).FullName)
    if ($Sha256) {
        if ($Sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Supply a 64-character SHA-256.' }
        $command += @('--sha256', $Sha256)
    }
}
if ($Action -eq 'eml') {
    if (!$Consent -or !$File) { throw 'Supply a local EML and -Consent.' }
    $command += @('--consent')
    if ($ReviewClaims) { $command += '--review-claims' }
    $command += @('--', (Get-Item -LiteralPath $File).FullName)
}
Push-Location -LiteralPath (Join-Path $root 'backend')
try {
    & ./phase06/.venv/Scripts/python.exe -B -m app.infrastructure.cli @command
    if ($LASTEXITCODE -ne 0) { throw 'Phase 10 local command failed.' }
} finally { Pop-Location }
