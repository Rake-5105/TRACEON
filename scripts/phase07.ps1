[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('prepare','api','frontend','monitor','worker','status','stop-worker','tests','integration')]
    [string]$Action,
    [switch]$Research,
    [switch]$Geo,
    [switch]$StaticAttachments
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$phase06 = Join-Path $PSScriptRoot 'phase06.ps1'
$npm = Join-Path $PSScriptRoot 'frontend-npm.ps1'
$oldPrivate = $env:PHASE07_PRIVATE_DIR
$oldImage = $env:PHASE07_TEST_WORKER_IMAGE
$oldResearch = $env:PHASE07_TEST_RESEARCH

function Invoke-CheckedDocker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw 'Docker command failed. Check the diagnostic immediately above.' }
}

Push-Location -LiteralPath $root
try {
    if ($Action -in @('api','frontend','monitor')) {
        & $phase06 -Action $Action
    } elseif ($Action -eq 'prepare') {
        & $phase06 -Action install
        Invoke-CheckedDocker compose up -d --wait postgres redis
        & $phase06 -Action migrate
    } elseif ($Action -in @('worker','stop-worker','status')) {
        $files = @('-f', 'compose.yaml', '-f', 'compose.phase07.yaml')
        if ($Research) { $files += @('-f', 'compose.phase07-research.yaml') }
        if ($Geo) { $files += @('-f', 'compose.phase10.yaml') }
        if ($StaticAttachments) { $files += @('-f', 'compose.phase11.yaml') }
        if ($Action -eq 'worker') {
            $protected = & $phase06 -Action config
            $env:PHASE07_PRIVATE_DIR = Split-Path -Parent $protected
            Invoke-CheckedDocker compose @files config --quiet
            if ($StaticAttachments) {
                Invoke-CheckedDocker compose @files up -d --build --no-deps attachment-scanner
            }
            Invoke-CheckedDocker compose @files up -d --build --wait monitoring-worker
        } elseif ($Action -eq 'stop-worker') {
            Invoke-CheckedDocker compose @files stop monitoring-worker
        } else {
            Invoke-CheckedDocker compose @files ps
            & $phase06 -Action health
        }
    } elseif ($Action -eq 'tests') {
        & $phase06 -Action tests
        Push-Location -LiteralPath (Join-Path $root 'backend')
        try {
            & ./phase06/.venv/Scripts/python.exe -B -m mypy --cache-dir ../.cache/phase07-mypy app
            if ($LASTEXITCODE -ne 0) { throw 'Backend type checks failed.' }
        } finally { Pop-Location }
        foreach ($check in @('typecheck','lint','build')) {
            & $npm run $check
            if ($LASTEXITCODE -ne 0) { throw "Frontend $check failed." }
        }
    } elseif ($Action -eq 'integration') {
        $target = if ($Research) { 'research' } else { 'monitor' }
        $env:PHASE07_TEST_RESEARCH = if ($Research) { '1' } else { '0' }
        $env:PHASE07_TEST_WORKER_IMAGE = "traceon-monitor-$target-validation"
        Invoke-CheckedDocker compose up -d --wait postgres redis
        Invoke-CheckedDocker build --target $target -f backend/Dockerfile.monitor -t $env:PHASE07_TEST_WORKER_IMAGE .
        & $phase06 -Action migrate
        Push-Location -LiteralPath (Join-Path $root 'backend')
        try {
            $temp = Join-Path $root ('.cache\phase07-' + [Guid]::NewGuid().ToString('N'))
            & ./phase06/.venv/Scripts/python.exe -B -c 'import os,sys,pytest; from dotenv import load_dotenv; load_dotenv("../.env"); os.environ["PHASE06_TEST_DATABASE_URL"]=os.environ["DATABASE_URL"]; os.environ["PHASE07_TEST_DATABASE_URL"]=os.environ["DATABASE_URL"]; sys.exit(pytest.main(sys.argv[1:]))' -q -s -p no:cacheprovider --basetemp $temp -m integration
            if ($LASTEXITCODE -ne 0) { throw 'Local PostgreSQL, Redis and Linux-worker checks failed.' }
        } finally { Pop-Location }
    }
} finally {
    $env:PHASE07_PRIVATE_DIR = $oldPrivate
    $env:PHASE07_TEST_WORKER_IMAGE = $oldImage
    $env:PHASE07_TEST_RESEARCH = $oldResearch
    Pop-Location
}
