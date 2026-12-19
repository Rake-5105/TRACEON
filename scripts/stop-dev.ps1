$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose stop
if ($LASTEXITCODE -ne 0) { throw 'Compose stop failed.' }
Write-Output 'Development containers stopped. Named volumes were retained.'
