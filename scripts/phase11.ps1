[CmdletBinding()]
param([Parameter(Mandatory)][string]$Eml,[Parameter(Mandatory)][switch]$Consent,[switch]$Ocr)
$ErrorActionPreference = 'Stop'
if (!$Consent -or $Eml.StartsWith('\\') -or $Eml.StartsWith('//')) { throw 'Expected consent and a local EML.' }
$file = Get-Item -LiteralPath $Eml
if ($file.Extension -ine '.eml' -or $file.PSIsContainer -or $file.LinkType) { throw 'Expected a regular EML.' }
$parent = $file.Directory
while ($parent) {
    if ($parent.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'Use a regular local path.' }
    $parent = $parent.Parent
}
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    $program = @"
import subprocess, sys
from pathlib import Path
with Path(sys.argv[1]).open("rb") as f:
    data = f.read(1048577)
if not 1 <= len(data) <= 1048576:
    sys.exit("EML outside the 1 MiB scan limit.")
command = ["docker", "compose", "-f", "compose.yaml", "-f", "compose.phase07.yaml",
           "-f", "compose.phase11.yaml", "exec", "-T", "attachment-scanner",
           "python", "-B", "server.py", "--scan"]
if sys.argv[2] == "True":
    command.append("--ocr")
result = subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True, timeout=12)
if len(result.stdout) > 65536:
    sys.exit("Scanner response exceeded its limit.")
sys.stdout.buffer.write(result.stdout)
"@
    & ./backend/phase06/.venv/Scripts/python.exe -B -c $program $file.FullName $Ocr.IsPresent.ToString()
    if ($LASTEXITCODE -ne 0) { throw 'Scanner unavailable or timed out.' }
} finally { Pop-Location }
