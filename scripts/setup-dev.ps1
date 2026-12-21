param(
    [switch]$SkipFrontend,
    [switch]$EnvOnly,
    [ValidateRange(1024,65535)][int]$PostgresPort = 5433,
    [ValidateRange(1024,65535)][int]$RedisPort = 6380
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

foreach ($required in @('py', 'uv')) {
    if (-not (Get-Command $required -ErrorAction SilentlyContinue)) { throw "Required command '$required' is missing. See docs/ENVIRONMENT_SETUP.md." }
}
$pythonVersion = (& py -3.12 --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $pythonVersion -notmatch 'Python 3\.12\.') { throw 'Python 3.12 is required.' }

function New-LocalSecret([int]$bytes = 32) {
    $raw = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes($bytes)
    return [Convert]::ToHexString($raw)
}

if (-not (Test-Path -LiteralPath '.env')) {
    $bootstrapPassword = New-LocalSecret
    $appPassword = New-LocalSecret
    $redisPassword = New-LocalSecret
    $apiToken = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(48)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $content = @(
        'APP_ENV=development', 'APP_VERSION=0.1.0', 'API_PORT=8000', 'FRONTEND_PORT=5173',
        "POSTGRES_PORT=$PostgresPort", "REDIS_PORT=$RedisPort", 'POSTGRES_DB=email_threat',
        'POSTGRES_BOOTSTRAP_USER=local_bootstrap', "POSTGRES_BOOTSTRAP_PASSWORD=$bootstrapPassword",
        'APP_DB_USER=email_app', "APP_DB_PASSWORD=$appPassword", "REDIS_PASSWORD=$redisPassword",
        "DATABASE_URL=postgresql+psycopg://email_app:$appPassword@127.0.0.1:$PostgresPort/email_threat",
        "REDIS_URL=redis://:$redisPassword@127.0.0.1:$RedisPort/1",
        "CELERY_BROKER_URL=redis://:$redisPassword@127.0.0.1:$RedisPort/0",
        "CELERY_RESULT_BACKEND=redis://:$redisPassword@127.0.0.1:$RedisPort/1",
        "DEV_API_TOKEN=$apiToken", 'LOG_LEVEL=INFO',
        'CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173',
        'VITE_API_PROXY_TARGET=http://127.0.0.1:8000'
    )
    Set-Content -LiteralPath '.env' -Value $content -Encoding ascii
    Write-Output 'Created ignored .env with random local credentials (values not displayed).'
} else {
    Write-Output 'Existing .env preserved; no credentials were changed.'
}

if ($EnvOnly) { return }

uv sync --project backend --all-groups --locked
if ($LASTEXITCODE -ne 0) { throw 'uv dependency installation failed.' }
if (-not $SkipFrontend) {
    & "$PSScriptRoot\frontend-npm.ps1" ci --engine-strict --no-fund
}
Write-Output 'Project-local dependency setup completed. No system settings or system-wide runtimes were changed.'
