$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path -LiteralPath '.env')) { throw 'Missing local .env.' }
$values = @{}
foreach ($line in Get-Content -LiteralPath '.env') {
    if ($line -match '^\s*([^#=]+)=(.*)$') { $values[$matches[1].Trim()] = $matches[2].Trim() }
}
$headers = @{ Authorization = "Bearer $($values['DEV_API_TOKEN'])" }
$base = "http://127.0.0.1:$($values['API_PORT'])"
try {
    $version = Invoke-RestMethod -Uri "$base/api/v1/version" -Headers $headers -TimeoutSec 5
    Write-Output ("API: {0} {1}" -f $version.project, $version.version)
    $ready = Invoke-WebRequest -Uri "$base/api/v1/health/ready" -Headers $headers -TimeoutSec 5
    $body = $ready.Content | ConvertFrom-Json
    Write-Output ("Readiness: {0}; PostgreSQL={1}; Redis={2}" -f $body.status, $body.dependencies.postgresql, $body.dependencies.redis)
} catch {
    if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 503) {
        $reader = [System.IO.StreamReader]::new($_.Exception.Response.GetResponseStream())
        $body = $reader.ReadToEnd() | ConvertFrom-Json
        Write-Output ("Readiness: {0}; PostgreSQL={1}; Redis={2}" -f $body.status, $body.dependencies.postgresql, $body.dependencies.redis)
        exit 1
    }
    throw 'The API health endpoint did not respond. Check scripts/start-dev.ps1 and container health.'
}
