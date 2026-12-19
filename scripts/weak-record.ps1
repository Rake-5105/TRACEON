[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('meajor_weak_v1')][string]$Profile,
    [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9-]{0,39}$')][string]$Run,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$Digest
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previousPath = $env:PYTHONPATH
$inputId = Read-Host -MaskInput 'Approved local development ID'
Push-Location -LiteralPath (Join-Path $root 'machine_learning')
try {
    $env:PYTHONPATH = "$root\backend;$root\machine_learning;$root\machine_learning\url_lab"
    $inputId | & "$root\.tools\u04\Scripts\python.exe" -B -m weak_email.record "--profile=$Profile" "--run=$Run" "--digest=$Digest"
    if ($LASTEXITCODE -ne 0) { throw 'Development record analysis stopped.' }
} finally {
    $env:PYTHONPATH = $previousPath
    Pop-Location
}
