[CmdletBinding()]
param([Parameter(Mandatory)][string]$Eml)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($Eml.StartsWith('\\') -or $Eml.StartsWith('//')) { throw 'Expected a local EML.' }
$file = Get-Item -LiteralPath $Eml
if ($file.PSIsContainer -or $file.LinkType -or $file.Extension -ine '.eml' -or
    [System.IO.DriveInfo]::new($file.PSDrive.Root).DriveType -ne 'Fixed') {
    throw 'Expected a regular EML file on a fixed local drive.'
}
$parent = $file.Directory
while ($null -ne $parent) {
    if ($parent.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an EML outside linked directories.'
    }
    $parent = $parent.Parent
}
Push-Location -LiteralPath (Join-Path $root 'backend')
try {
    & ./phase06/.venv/Scripts/python.exe -B -m app.forensics.cli -- $file.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Forensic analysis failed.' }
} finally {
    Pop-Location
}
