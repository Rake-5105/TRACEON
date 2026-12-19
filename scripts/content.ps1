[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('audit','train','fixture','evaluate','predict','report','tests')]
    [string]$Action,
    [string]$Run, [string]$Digest, [string]$Subject, [string]$Body, [string]$Eml
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previous = $env:PYTHONPATH
if ($Eml) { $Eml = [System.IO.Path]::GetFullPath($Eml, $PWD.Path) }
Push-Location -LiteralPath "$root\machine_learning"
try {
    $env:PYTHONPATH = Join-Path $root 'backend'
    if ($Action -eq 'tests') {
        uv run --locked --offline ruff check .
        if ($LASTEXITCODE -ne 0) { throw 'Content lint failed.' }
        uv run --locked --offline python -m pytest -q
    } else {
        $options = @($Action, "--run=$Run", "--digest=$Digest", "--subject=$Subject", "--body=$Body")
        if ($Eml) { $options += "--eml=$Eml" }
        uv run --locked --offline python cli.py @options
    }
    if ($LASTEXITCODE -ne 0) { throw "Content command failed ($Action)." }
} finally {
    $env:PYTHONPATH = $previous
    Pop-Location
}
