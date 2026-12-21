[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('install','init','migrate','api','frontend','tests','integration','health','config','monitor')]
    [string]$Action,
    [ValidatePattern('^[a-z][a-z0-9_-]{2,63}$')][string]$Owner = 'local-owner',
    [string]$PrivateDir,
    [ValidateRange(1024,65535)][int]$ApiPort = 8001,
    [ValidateRange(1024,65535)][int]$BrowserPort = 5174
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root 'backend'
$python = Join-Path $backend 'phase06\.venv\Scripts\python.exe'
$private = if ($PrivateDir) { [IO.Path]::GetFullPath($PrivateDir) }
           else { Join-Path $env:LOCALAPPDATA 'EmailThreatPlatform-Phase06' }
$oldPrivate = $env:MAILBOX_PRIVATE_DIR
$oldCache = $env:UV_CACHE_DIR
$oldBytecode = $env:PYTHONDONTWRITEBYTECODE
$oldProxy = $env:VITE_API_PROXY_TARGET
$oldFrontend = $env:FRONTEND_PORT

function Protect-LocalConnectorDirectory {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowed = @($sid.Value, 'S-1-5-18', 'S-1-5-32-544')
    if (-not (Test-Path -LiteralPath $private)) {
        if ($Action -ne 'init') { throw 'Run scripts/phase06.ps1 -Action init first.' }
        New-Item -Path $private -ItemType Directory | Out-Null
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetOwner($sid)
        $security.SetAccessRuleProtection($true, $false)
        foreach ($value in $allowed) {
            $identity = [Security.Principal.SecurityIdentifier]::new($value)
            $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
            ))
        }
        Set-Acl -LiteralPath $private -AclObject $security
    }
    $directory = Get-Item -LiteralPath $private
    $items = @($directory) + @(Get-ChildItem -LiteralPath $private -Force)
    foreach ($item in $items) {
        if ($item.LinkType -or ($item.PSIsContainer -and $item.FullName -ne $private)) {
            throw 'The Phase 06 directory must contain only ordinary private files.'
        }
        $acl = Get-Acl -LiteralPath $item.FullName
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        if (($item.PSIsContainer -and -not $acl.AreAccessRulesProtected) -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value -or
            @($rules | Where-Object { $_.IdentityReference.Value -notin $allowed }).Count) {
            throw 'The Phase 06 private files have unexpected Windows permissions.'
        }
    }
}

Push-Location -LiteralPath $backend
try {
    $env:UV_CACHE_DIR = Join-Path $root '.uv-cache'
    $env:PYTHONDONTWRITEBYTECODE = '1'
    if ($Action -eq 'install') {
        # dkimpy's test-only sdist needs a short wheel build path on Windows.
        $env:UV_CACHE_DIR = Join-Path ([IO.Path]::GetTempPath()) 'traceon-uv'
        uv sync --project phase06 --locked --python 3.12
    } elseif ($Action -eq 'health') {
        & $python -B -c 'import httpx; from app.core.config import get_settings; headers={"Authorization":"Bearer "+get_settings().dev_api_token.get_secret_value()}; r=httpx.get("http://127.0.0.1:8001/api/v1/health/ready",headers=headers,timeout=8); print(r.text); r.raise_for_status()'
    } elseif ($Action -eq 'frontend') {
        $env:VITE_API_PROXY_TARGET = "http://127.0.0.1:$ApiPort"
        $env:FRONTEND_PORT = [string]$BrowserPort
        & (Join-Path $PSScriptRoot 'frontend-npm.ps1') run dev
    } elseif ($Action -eq 'migrate') {
        & $python -B -c 'from dotenv import load_dotenv; from alembic.config import main; load_dotenv("../.env"); main(argv=["upgrade","head"])'
    } elseif ($Action -in @('tests','integration')) {
        & $python -B -m ruff check app tests alembic
        if ($LASTEXITCODE -ne 0) { throw 'Connector lint failed.' }
        $temp = Join-Path $root ('.cache\phase06-test-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Split-Path -Parent $temp) -Force | Out-Null
        if ($Action -eq 'integration') {
            & $python -B -c 'import os,sys; import pytest; from dotenv import load_dotenv; load_dotenv("../.env"); os.environ["PHASE06_TEST_DATABASE_URL"]=os.environ["DATABASE_URL"]; sys.exit(pytest.main(sys.argv[1:]))' -q -p no:cacheprovider --basetemp $temp
        } else {
            & $python -B -m pytest -q -p no:cacheprovider --basetemp $temp -m 'not integration'
        }
    } else {
        Protect-LocalConnectorDirectory
        if ($Action -eq 'init') {
            & $python -B -m app.connectors.provision --private-dir $private --owner $Owner `
                --origin "http://localhost:$BrowserPort" --callback-origin "http://localhost:$ApiPort"
        } elseif ($Action -eq 'config') {
            Write-Output (Join-Path $private 'connectors.json')
        } else {
            $env:MAILBOX_PRIVATE_DIR = $private
            if ($Action -eq 'monitor') {
                & $python -B -c 'import runpy; from dotenv import load_dotenv; load_dotenv("../.env"); runpy.run_module("app.monitoring.runner", run_name="__main__")'
            } else {
                & $python -B -m uvicorn app.main:app --host 127.0.0.1 --port $ApiPort --no-access-log --no-proxy-headers --ws-max-size 4096 --ws-max-queue 4
            }
        }
    }
    if ($Action -ne 'config' -and $LASTEXITCODE -ne 0) {
        throw "Phase 06 command failed ($Action)."
    }
} finally {
    $env:MAILBOX_PRIVATE_DIR = $oldPrivate
    $env:UV_CACHE_DIR = $oldCache
    $env:PYTHONDONTWRITEBYTECODE = $oldBytecode
    $env:VITE_API_PROXY_TARGET = $oldProxy
    $env:FRONTEND_PORT = $oldFrontend
    Pop-Location
}
