# Run npm and its child processes with the project's Windows x64 runtime.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content -Raw -LiteralPath "$root\frontend\.node-version").Trim()
if ($version -notmatch '^26\.\d+\.\d+$') { throw 'Invalid frontend/.node-version.' }
$tools = Join-Path $root '.tools'
$release = "node-v$version-win-x64"
$runtime = Join-Path $tools $release
$node = Join-Path $runtime 'node.exe'
$npm = Join-Path $runtime 'node_modules\npm\bin\npm-cli.js'

if (-not (Test-Path -LiteralPath $node)) {
    if ($args[0] -ne 'ci') { throw 'Run scripts/setup-dev.ps1 to prepare the project Node runtime.' }
    # From https://nodejs.org/dist/v26.15.0/SHASUMS256.txt
    $sha256 = '879421a4c4fc4c77a55c8e12ac1e1dadb3c4d4a52292d89d86a853468ba97f53'
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $archive = Join-Path $tools "$release.zip"
    Write-Output "Downloading Node.js $version for this workspace."
    Invoke-WebRequest -Uri "https://nodejs.org/dist/v$version/$release.zip" -OutFile $archive -TimeoutSec 180
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $sha256) {
        throw 'The Node.js archive failed SHA-256 verification. Extraction cancelled.'
    }
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $tools)
    Remove-Item -LiteralPath $archive
}

$actual = & $node -p 'process.versions.node'
if ($LASTEXITCODE -ne 0 -or $actual -ne $version) { throw "Expected project Node.js $version." }
$originalPath = $env:Path
Push-Location -LiteralPath "$root\frontend"
try {
    $env:Path = "$runtime;$originalPath"
    & $node $npm @args
    if ($LASTEXITCODE -ne 0) { throw "Project npm failed with exit code $LASTEXITCODE." }
} finally {
    $env:Path = $originalPath
    Pop-Location
}
