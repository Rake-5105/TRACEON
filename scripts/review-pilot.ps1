[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('prepare','review','summary','tests')][string]$Action,
    [ValidatePattern('^[a-z][a-z0-9-]{0,39}$')][string]$Run = 'pilot-v1',
    [ValidateRange(1,500)][int]$Size = 50,
    [int]$Seed = 42,
    [ValidateSet('A','B')][string]$Reviewer
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previousPath = $env:PYTHONPATH

if ($Action -ne 'tests') {
    $pilotParent = Join-Path $root 'datasets\private'
    foreach ($folder in @((Join-Path $root 'datasets'), $pilotParent)) {
        if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Expected local, non-linked dataset directories.'
        }
    }
    $pilotPrivate = Join-Path $pilotParent 'phase045b'
    $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowedSids = @($ownerSid.Value, 'S-1-5-18', 'S-1-5-32-544')
    if (-not (Test-Path -LiteralPath $pilotPrivate)) {
        if ($Action -ne 'prepare') { throw 'Prepare the private pilot first.' }
        New-Item -ItemType Directory -Path $pilotPrivate | Out-Null
        $pilotAcl = [Security.AccessControl.DirectorySecurity]::new()
        $pilotAcl.SetOwner($ownerSid)
        $pilotAcl.SetAccessRuleProtection($true, $false)
        foreach ($sid in $allowedSids) {
            $identity = [Security.Principal.SecurityIdentifier]::new($sid)
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
            )
            $pilotAcl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $pilotPrivate -AclObject $pilotAcl
    }
    if ((Get-Item -LiteralPath $pilotPrivate).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The pilot directory must be local and non-linked.'
    }
    $pilotAcl = Get-Acl -LiteralPath $pilotPrivate
    $rules = @($pilotAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (-not $pilotAcl.AreAccessRulesProtected -or
        $pilotAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $ownerSid.Value -or
        @($rules | Where-Object { $_.IdentityReference.Value -notin $allowedSids }).Count -gt 0) {
        throw 'Pilot ACL must restrict access to the owner, SYSTEM and administrators.'
    }
}

Push-Location -LiteralPath (Join-Path $root 'machine_learning')
try {
    $env:PYTHONPATH = Join-Path $root 'backend'
    $python = Join-Path $PWD.Path '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw 'Expected the existing locked content research environment.'
    }
    if ($Action -eq 'tests') {
        & $python -B -m ruff check review_pilot
        if ($LASTEXITCODE -ne 0) { throw 'Review pilot lint failed.' }
        $testTemp = Join-Path $root ('.cache\review-pilot-tests-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Split-Path -Parent $testTemp) -Force | Out-Null
        & $python -B -m pytest -p no:cacheprovider --basetemp $testTemp -q review_pilot
    } else {
        $options = @($Action, "--run=$Run", "--size=$Size", "--seed=$Seed")
        if ($Reviewer) { $options += "--reviewer=$Reviewer" }
        & $python -B -m review_pilot.cli @options
    }
    if ($LASTEXITCODE -ne 0) { throw "Review pilot action failed ($Action)." }
} finally {
    $env:PYTHONPATH = $previousPath
    Pop-Location
}
