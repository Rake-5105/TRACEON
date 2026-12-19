[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('run','eml','report','tests')][string]$Action,
    [Parameter(Mandatory)][ValidateSet('meajor_weak_v1')][string]$Profile,
    [string]$Run = 'weak-v1',
    [string]$Digest,
    [string]$Eml
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$private = Join-Path $root 'datasets\private\phase045b'
$previous = $env:PYTHONPATH
if ($Action -ne 'tests') {
    $acl = Get-Acl -LiteralPath $private
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowed = @($sid, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4')
    $foreign = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -notin $allowed })
    if (-not $acl.AreAccessRulesProtected -or $foreign.Count -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid -or
        (Get-Item -LiteralPath $private).LinkType) {
        throw 'Expected the restricted local pilot directory.'
    }
    $runs = Join-Path $private 'experiments'
    if ($Action -eq 'run' -and -not (Test-Path -LiteralPath $runs)) {
        New-Item -ItemType Directory -Path $runs | Out-Null
    }
    if ((Get-Item -LiteralPath $runs).LinkType) { throw 'Expected an unlinked experiment directory.' }
}
if ($Action -eq 'eml') {
    if (-not $Eml -or $Eml.StartsWith('\\') -or $Eml.StartsWith('//')) {
        throw 'Expected a bounded local EML.'
    }
    $emlFile = Get-Item -LiteralPath $Eml
    if ($emlFile.PSIsContainer -or $emlFile.LinkType -or $emlFile.Length -gt 1048576 -or
        [System.IO.DriveInfo]::new($emlFile.PSDrive.Root).DriveType -ne 'Fixed') {
        throw 'Expected a bounded local EML.'
    }
    $Eml = $emlFile.FullName
}
Push-Location -LiteralPath (Join-Path $root 'machine_learning')
try {
    $env:PYTHONPATH = "$root\backend;$root\machine_learning;$root\machine_learning\url_lab"
    $python = Join-Path $root '.tools\u04\Scripts\python.exe'
    if ($Action -eq 'tests') {
        & $python -B -m ruff check weak_email
        if ($LASTEXITCODE -ne 0) { throw 'Weak email lint failed.' }
        $temp = Join-Path $root ('.cache\weak-tests-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Split-Path -Parent $temp) -Force | Out-Null
        & $python -B -m pytest -p no:cacheprovider --basetemp $temp -q weak_email
    } else {
        $options = @($Action, "--profile=$Profile", "--run=$Run")
        if ($Digest) { $options += "--digest=$Digest" }
        if ($Eml) { $options += "--eml=$Eml" }
        & $python -B -m weak_email.run @options
    }
    if ($LASTEXITCODE -ne 0) { throw "Experimental command failed ($Action)." }
} finally {
    $env:PYTHONPATH = $previous
    Pop-Location
}
