$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path -LiteralPath '.env')) { throw 'Missing .env. Run scripts/setup-dev.ps1 first.' }
docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is unavailable. Start Docker Desktop and retry.' }
docker compose config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Compose configuration is invalid.' }
docker compose up --build -d
if ($LASTEXITCODE -ne 0) { throw 'Compose startup failed. See docker compose ps and docker compose logs.' }
Write-Output 'Development services started. Run scripts/check-health.ps1 for verified API/dependency status.'
