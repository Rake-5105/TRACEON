$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path -LiteralPath '.env')) { throw 'Missing .env. Run scripts/setup-dev.ps1 first.' }

Push-Location backend
try {
    uv run --project phase06 --locked python -m pytest -m 'not integration' -v
    if ($LASTEXITCODE -ne 0) { throw 'Backend unit tests failed.' }
    uv run --project phase06 --locked ruff check app tests alembic research verify_data.py
    if ($LASTEXITCODE -ne 0) { throw 'Ruff check failed.' }
    uv run --project phase06 --locked mypy app research verify_data.py
    if ($LASTEXITCODE -ne 0) { throw 'mypy failed.' }
} finally { Pop-Location }

foreach ($check in @('typecheck', 'lint', 'build')) {
    & "$PSScriptRoot\frontend-npm.ps1" run $check
}

$expectedNode = (Get-Content -Raw -LiteralPath 'frontend/.node-version').Trim()
$containerNode = docker compose exec -T frontend node -p 'process.versions.node'
if ($LASTEXITCODE -ne 0 -or $containerNode -ne $expectedNode) {
    throw "Expected Node.js $expectedNode in the frontend container. Run scripts/start-dev.ps1."
}
$binding = docker compose port frontend 5173
if ($LASTEXITCODE -ne 0 -or $binding -notmatch '^127\.0\.0\.1:\d+$') {
    throw 'The frontend must be running on a published loopback port.'
}
$page = Invoke-WebRequest -Uri "http://$binding/" -TimeoutSec 10
$version = Invoke-RestMethod -Uri "http://$binding/api/v1/version" -TimeoutSec 10
$ready = Invoke-RestMethod -Uri "http://$binding/api/v1/health/ready" -TimeoutSec 10
if ($page.StatusCode -ne 200 -or $page.Content -notmatch 'id="root"' -or
    -not $version.version -or $ready.status -ne 'ready' -or
    $ready.dependencies.postgresql -ne 'available' -or $ready.dependencies.redis -ne 'available') {
    throw 'Frontend startup or the Vite proxy check failed.'
}
Write-Output "Frontend Node.js $containerNode reached API $($version.version) with PostgreSQL and Redis available."

docker compose exec -T api uv run --frozen alembic current
if ($LASTEXITCODE -ne 0) { throw 'Alembic migration state check failed.' }
Push-Location backend
try {
    uv run --project phase06 --locked python -m pytest -m integration -v
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL/Redis integration tests failed.' }
} finally { Pop-Location }
docker compose exec -T api uv run --frozen python -m app.workers.run_diagnostic
if ($LASTEXITCODE -ne 0) { throw 'Celery worker round trip failed.' }
Write-Output 'All requested automated checks completed.'
