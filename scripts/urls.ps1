[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('setup','audit','train','evaluate','check','url','batch','eml','tests')]
    [string]$Action,
    [string]$Run, [string]$Digest, [string]$Url, [string[]]$Urls, [string]$Eml
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previous = $env:PYTHONPATH
$previousProject = $env:UV_PROJECT_ENVIRONMENT
$previousEncoding = $OutputEncoding
if ($Action -eq 'eml') {
    if (-not $Eml -or $Eml.StartsWith('\\') -or $Eml.StartsWith('//') -or
        [System.IO.Path]::GetExtension($Eml) -ne '.eml') { throw 'Expected local EML.' }
    $path = [System.IO.Path]::GetFullPath($Eml, $PWD.Path)
    $file = Get-Item -LiteralPath $path
    if ($file.PSIsContainer -or $file.LinkType -or $file.Length -gt 1048576 -or
        [System.IO.DriveInfo]::new($file.PSDrive.Root).DriveType -ne 'Fixed') {
        throw 'Expected bounded local EML.'
    }
    $payload = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
} elseif ($Action -eq 'url') {
    $payload = ConvertTo-Json -InputObject $Url -Compress
} elseif ($Action -eq 'batch') {
    if ($Urls.Count -gt 256) { throw 'Batch limit exceeded.' }
    $payload = ConvertTo-Json -InputObject $Urls -Compress
}
Push-Location -LiteralPath "$root\machine_learning\url_lab"
try {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $env:PYTHONPATH = "$root\backend;$root\machine_learning"
    $env:UV_PROJECT_ENVIRONMENT = Join-Path $root '.tools\u04'
    if ($Action -eq 'setup') {
        uv sync --locked --no-build --python 3.12
    } elseif ($Action -eq 'tests') {
        uv run --locked --offline ruff check .
        if ($LASTEXITCODE -ne 0) { throw 'URL lint failed.' }
        uv run --locked --offline python -m pytest -q checks.py
    } elseif ($Action -in @('url','batch','eml')) {
        $payload | uv run --locked --offline python run.py $Action "--run=$Run" "--digest=$Digest"
    } else {
        uv run --locked --offline python -u run.py $Action "--run=$Run" "--digest=$Digest"
    }
    if ($LASTEXITCODE -ne 0) { throw "URL command failed ($Action)." }
} finally {
    $env:PYTHONPATH = $previous
    $env:UV_PROJECT_ENVIRONMENT = $previousProject
    $OutputEncoding = $previousEncoding
    Pop-Location
}
