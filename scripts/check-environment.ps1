$ErrorActionPreference = 'Continue'
Write-Output '=== OS / PowerShell ==='
$os = Get-CimInstance Win32_OperatingSystem
Write-Output ("{0}, version {1}, build {2}, {3}" -f $os.Caption, $os.Version, $os.BuildNumber, $os.OSArchitecture)
Write-Output ("PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Output '=== CPU / memory / disk ==='
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$system = Get-CimInstance Win32_ComputerSystem
Write-Output ("{0}; {1} cores / {2} logical processors" -f $cpu.Name, $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors)
Write-Output ("RAM: {0:N1} GiB" -f ($system.TotalPhysicalMemory / 1GB))
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Write-Output ("Disk {0} ({1}): {2:N1} GiB free" -f $_.Name, $_.Root, ($_.Free / 1GB)) }
Write-Output '=== Runtime / tools ==='
foreach ($name in @('py', 'python', 'uv', 'node', 'npm.cmd', 'git', 'docker', 'wsl', 'nvidia-smi')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($command) { Write-Output ("{0}: {1}" -f $name, $command.Source) } else { Write-Output ("{0}: unavailable" -f $name) }
}
if (Get-Command py -ErrorAction SilentlyContinue) { py -0p }
if (Get-Command python -ErrorAction SilentlyContinue) { python --version; python -m pip --version }
if (Get-Command node -ErrorAction SilentlyContinue) { node --version }
if (Get-Command npm.cmd -ErrorAction SilentlyContinue) { npm.cmd --version }
$root = Split-Path -Parent $PSScriptRoot
$pin = (Get-Content -Raw -LiteralPath "$root\frontend\.node-version").Trim()
$projectNode = "$root\.tools\node-v$pin-win-x64\node.exe"
if (Test-Path -LiteralPath $projectNode) {
    Write-Output "Project Node.js $(& $projectNode --version), npm $(& "$PSScriptRoot\frontend-npm.ps1" --version)"
} else {
    Write-Output "Project Node.js $pin is pending setup. Run scripts/setup-dev.ps1."
}
if (Get-Command git -ErrorAction SilentlyContinue) { git --version }
if (Get-Command docker -ErrorAction SilentlyContinue) { docker --version; docker compose version; docker version 2>&1 | Select-Object -First 12 }
if (Get-Command wsl -ErrorAction SilentlyContinue) { wsl --status 2>&1; wsl --list --verbose 2>&1 }
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) { nvidia-smi 2>&1 | Select-Object -First 12 }
Write-Output '=== Relevant service state ==='
Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'postgres|redis|docker' } | ForEach-Object { Write-Output ("{0}: {1} ({2})" -f $_.Name, $_.Status, $_.StartType) }
Write-Output '=== Relevant listeners ==='
foreach ($port in @(5432, 5433, 6379, 6380, 8000, 5173)) {
    $listeners = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
    if ($listeners) { $listeners | ForEach-Object { Write-Output ("{0}:{1} PID {2}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess) } }
    else { Write-Output ("{0}: free" -f $port) }
}
