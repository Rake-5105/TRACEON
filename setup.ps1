[CmdletBinding()]
param(
    [ValidateSet('setup','check','configure','start','status','stop')][string]$Action = 'setup',
    [ValidateSet('mailbox','base')][string]$Mode,
    [ValidatePattern('^[a-z0-9][a-z0-9_-]+$')][string]$ProjectName = 'email-threat-platform',
    [ValidateRange(1024,65535)][int]$ApiPort = 8001,
    [ValidateRange(1024,65535)][int]$BrowserPort = 5174,
    [ValidateRange(1024,65535)][int]$PostgresPort = 5433,
    [ValidateRange(1024,65535)][int]$RedisPort = 6380,
    [string]$PrivateDir,
    [string]$GmailOAuthJson,
    [ValidatePattern('^[a-z][a-z0-9_-]{2,63}$')][string]$Owner = 'local-owner',
    [switch]$NonInteractive,
    [switch]$ApproveDownloads,
    [switch]$Research,
    [switch]$RequireResearch,
    [switch]$Geo,
    [switch]$StaticAttachments,
    [string]$RuntimeArtifactDir,
    [string]$GeoLocationFile,
    [string]$GeoAsnFile,
    [switch]$OpenBrowser
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $PSVersionTable.PSVersion.Major -lt 7 -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Run this setup with 64-bit PowerShell 7 on Windows.'
}
$root = $PSScriptRoot
$cache = Join-Path $root '.cache'
$stateFile = Join-Path $cache "unified-$ProjectName.json"
$python = Join-Path $root 'backend/phase06/.venv/Scripts/python.exe'
$phase06 = Join-Path $root 'scripts/phase06.ps1'
$envFile = Join-Path $root '.env'
$held = $null
$oldPrivateMount = $env:PHASE07_PRIVATE_DIR
$oldGeoMount = $env:TRACEON_GEO_HOST_DIR
$oldGeo = $env:TRACEON_GEO_DIR

function Test-Docker {
    if (!(Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Install Docker Desktop with WSL 2 first.' }
    if ($env:DOCKER_HOST -and !$env:DOCKER_HOST.StartsWith('npipe:')) {
        throw 'Use the local Docker Desktop named-pipe context for setup.'
    }
    $endpoint = & docker context inspect --format '{{.Endpoints.docker.Host}}' 2>$null
    if ($LASTEXITCODE -ne 0 -or ([string]$endpoint) -notlike 'npipe:*') {
        throw 'Use the local Docker Desktop named-pipe context for setup.'
    }
    $server = & docker version --format '{{.Server.Os}} {{.Server.Version}}' 2>$null
    if ($LASTEXITCODE -ne 0 -or ([string]$server) -notlike 'linux *') {
        throw 'Start Docker Desktop in Linux container mode and retry.'
    }
    $composeVersion = & docker compose version --short 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'The Docker Compose plugin is unavailable.' }
    Write-Host "Docker $server / Compose $composeVersion"
}

function Test-Tools {
    foreach ($tool in @('git','py','uv','wsl')) {
        if (!(Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing $tool. See docs/UNIFIED_SETUP.md." }
    }
    $actual = py -3.12 --version 2>$null
    if ($LASTEXITCODE -ne 0 -or $actual -notmatch '^Python 3\.12\.') { throw 'Install Python 3.12 with the py launcher.' }
    $oauthPath = Join-Path $root 'backend/phase06/.venv/Lib/site-packages/oauthlib/oauth2/rfc6749/grant_types/resource_owner_password_credentials.py'
    if ($oauthPath.Length -ge 260) {
        throw 'The checkout path is too long for the pinned Windows Python packages. Clone closer to the drive root.'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
    if ($drive.AvailableFreeSpace -lt 2GB) { throw 'At least 2 GiB free on the workspace volume is needed to begin setup.' }
    Write-Host "$actual / $(uv --version) / $(git --version) / PowerShell $($PSVersionTable.PSVersion)"
    Write-Host "Workspace free space $([math]::Round($drive.AvailableFreeSpace / 1GB, 1)) GiB. Docker image storage is separate."
    & wsl --status *> $null
    if ($LASTEXITCODE -ne 0) { Write-Warning 'WSL status unavailable; checking the Docker Linux engine directly.' }
    Test-Docker
}

function Invoke-Probe {
    $output = & $python -B (Join-Path $root 'scripts/setup_probe.py') @args 2>$null
    if ($LASTEXITCODE -ne 0 -or !$output) { throw 'Local setup probe could not run.' }
    $value = ($output -join "`n") | ConvertFrom-Json
    if ($value.PSObject.Properties['error']) { throw $value.error }
    return $value
}

function Save-State {
    $temp = "$stateFile.tmp"
    $state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temp -Encoding utf8NoBOM
    [IO.File]::Move($temp, $stateFile, $true)
}

function Get-Signature([int]$ProcessId) {
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (!$process -or $process.ProcessName -ne 'pwsh') { return }
    $info = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
    if (!$info.CommandLine) { return }
    $digest = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($info.CommandLine))
    return "$($process.StartTime.ToUniversalTime().Ticks):$([Convert]::ToHexString($digest))"
}

function Get-OwnedProcess([string]$Name) {
    $record = $state.processes[$Name]
    if ($record -and $record.signature -eq (Get-Signature $record.id)) { return $record }
}

function Test-BusyPort([int]$Port) {
    return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
}

function Start-HostRole([string]$Name) {
    if (Get-OwnedProcess $Name) { return }
    $scriptPath = $phase06.Replace("'", "''")
    $privatePath = $PrivateDir.Replace("'", "''")
    $code = "& '$scriptPath' -Action $Name -PrivateDir '$privatePath' -ApiPort $ApiPort -BrowserPort $BrowserPort"
    if ($Name -eq 'frontend') { $code = '$env:VITE_BIND_HOST = ''127.0.0.1''; ' + $code }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $out = Join-Path $cache "unified-$ProjectName-$Name.out.log"
    $err = Join-Path $cache "unified-$ProjectName-$Name.err.log"
    $process = Start-Process (Join-Path $PSHOME 'pwsh.exe') -WindowStyle Hidden -PassThru `
        -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) `
        -WorkingDirectory $root -RedirectStandardOutput $out -RedirectStandardError $err
    $signature = Get-Signature $process.Id
    if (!$signature) { throw "The $Name process exited early. Check its local log in .cache." }
    $state.processes[$Name] = @{ id = $process.Id; signature = $signature }
    Save-State
}

function Get-ContainerId([string]$Service) {
    $ids = @(& docker ps -aq --filter "label=com.docker.compose.project=$ProjectName" `
        --filter "label=com.docker.compose.service=$Service" 2>$null)
    if ($LASTEXITCODE -ne 0 -or $ids.Count -gt 1) { throw "Unexpected Docker state for $Service." }
    if ($ids.Count -eq 0) { return }
    $owner = & docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' $ids[0] 2>$null
    if ($LASTEXITCODE -ne 0 -or $owner -ne $root) {
        throw "Compose project $ProjectName belongs to a different checkout. Select another -ProjectName."
    }
    return $ids[0].Trim()
}

function Get-ContainerState([string]$Id) {
    if (!$Id) { return 'absent' }
    return & docker inspect --format '{{if not .State.Running}}{{.State.Status}}{{else if .State.Restarting}}restarting{{else if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $Id 2>$null
}

function Start-Container([string]$Service, [int]$Port = 0) {
    $id = Get-ContainerId $Service
    $running = (Get-ContainerState $id) -in @('healthy','running','starting','unhealthy','restarting')
    if (!$running -and $Port -and (Test-BusyPort $Port)) {
        throw "Port $Port is in use outside the intended $Service service."
    }
    if ($running -and $Service -in @('postgres','redis','api','frontend')) {
        $inside = @{ postgres = '5432/tcp'; redis = '6379/tcp'; api = '8000/tcp'; frontend = '5173/tcp' }[$Service]
        $binding = & docker port $id $inside 2>$null
        if ($LASTEXITCODE -ne 0 -or @($binding).Count -ne 1 -or $binding -ne "127.0.0.1:$Port") {
            throw "$Service uses a different host binding. Existing container was preserved."
        }
    }
    if ($id -and $Service -eq 'monitoring-worker') {
        $mounts = (& docker inspect --format '{{json .Mounts}}' $id 2>$null) | ConvertFrom-Json
        $privateMount = $mounts | Where-Object Destination -eq '/run/traceon-connectors'
        $mountSource = ([string]$privateMount.Source).Replace('\','/')
        $expectedSource = $PrivateDir.Replace('\','/')
        $dockerPath = $expectedSource.Substring(2)
        if (!$privateMount -or $privateMount.RW -or
            ($mountSource -ne $expectedSource -and !$mountSource.EndsWith($dockerPath, [StringComparison]::OrdinalIgnoreCase))) {
            throw 'The existing worker uses a different protected directory. Existing worker was preserved.'
        }
        foreach ($feature in @(
            @($effectiveResearch,'/app/models/url/phi-v1/bundle.json','Research'),
            @($effectiveGeo,'/run/traceon-enrichment','Geo'),
            @($effectiveScanner,'/run/traceon-static','StaticAttachments')
        )) {
            if ([bool]($mounts | Where-Object Destination -eq $feature[1]) -ne $feature[0]) {
                throw "The existing worker has a different $($feature[2]) profile. Stop it using its original launcher before changing profiles."
            }
        }
    }
    $flags = @()
    if ($effectiveResearch) { $flags += '--research' }
    if ($effectiveGeo) { $flags += '--geo' }
    if ($effectiveScanner) { $flags += '--attachments' }
    try {
        Invoke-Probe up --project $ProjectName --service $Service @flags | Out-Null
    } finally {
        if (!$running) {
            $newId = Get-ContainerId $Service
            if ($newId -and (Get-ContainerState $newId) -in @('healthy','running','starting','unhealthy')) {
                $state.services[$Service] = $newId
                Save-State
            }
        }
    }
    $status = Get-ContainerState (Get-ContainerId $Service)
    $requiredState = if ($Service -in @('frontend','attachment-scanner')) { 'running' } else { 'healthy' }
    if ($status -ne $requiredState) { throw "$Service did not become ready ($status)." }
    Write-Host "$Service $status"
}

function Wait-Host([string]$Name, [switch]$Proxy) {
    $deadline = [datetime]::UtcNow.AddSeconds(45)
    while ([datetime]::UtcNow -lt $deadline) {
        if (!(Get-OwnedProcess $Name)) { throw "$Name exited before readiness. See its local log in .cache." }
        try {
            $status = if ($Proxy) {
                Invoke-Probe health --api $ApiPort --browser $BrowserPort --frontend
            } else {
                Invoke-Probe health --api $ApiPort --browser $BrowserPort
            }
            if ($status.ready) { return }
        } catch { }
        Start-Sleep -Milliseconds 600
    }
    throw "$Name did not become ready. See its local log in .cache."
}

function Test-ResearchFiles {
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $root 'scripts/runtime-artifacts.json') | ConvertFrom-Json
    $sourceRoot = if ($RuntimeArtifactDir) { [IO.Path]::GetFullPath($RuntimeArtifactDir, $root) }
    foreach ($file in $manifest.files) {
        if ($sourceRoot) {
            $source = Join-Path $sourceRoot $file.path
            if (!(Test-Path -LiteralPath $source -PathType Leaf) -or
                (Get-FileHash -LiteralPath $source).Hash -ne $file.sha256) {
                Write-Warning "Research unavailable: supplied runtime hash missing or mismatched for $($file.path)."
                return $false
            }
        }
        $destination = Join-Path $root $file.path
        if ((Test-Path -LiteralPath $destination) -and
            (!(Test-Path -LiteralPath $destination -PathType Leaf) -or
             (Get-FileHash -LiteralPath $destination).Hash -ne $file.sha256)) {
            Write-Warning "Research unavailable: local digest differs for $($file.path); file preserved."
            return $false
        }
        if (!$RuntimeArtifactDir -and !(Test-Path -LiteralPath $destination -PathType Leaf)) {
            Write-Warning "Research unavailable: missing $($file.path)."
            return $false
        }
    }
    if ($RuntimeArtifactDir) {
        foreach ($file in $manifest.files) {
            $destination = Join-Path $root $file.path
            if (!(Test-Path -LiteralPath $destination)) {
                [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
                [IO.File]::Copy((Join-Path $sourceRoot $file.path),$destination,$false)
                if ((Get-FileHash -LiteralPath $destination).Hash -ne $file.sha256) {
                    throw "Runtime artifact changed during copying: $($file.path)."
                }
            }
        }
    }
    return $true
}

Push-Location -LiteralPath $root
try {
    if ($Action -eq 'check') {
        Test-Tools
        Write-Host "Local config present: $(Test-Path -LiteralPath $envFile)"
        foreach ($port in @($PostgresPort,$RedisPort,$ApiPort,$BrowserPort)) {
            Write-Host "Port ${port} listening: $(Test-BusyPort $port)"
        }
        return
    }
    [IO.Directory]::CreateDirectory($cache) | Out-Null
    $held = [IO.File]::Open((Join-Path $cache 'unified-setup.lock'),'OpenOrCreate','ReadWrite','None')
    $state = if (Test-Path -LiteralPath $stateFile) {
        Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json -AsHashtable
    } else { @{ processes = @{}; services = @{} } }
    if (!$Mode) { $Mode = if ($state.mode) { $state.mode } else { 'mailbox' } }
    foreach ($parameter in @('ApiPort','BrowserPort','PrivateDir')) {
        if (!$PSBoundParameters.ContainsKey($parameter) -and $state.ContainsKey($parameter)) {
            Set-Variable -Name $parameter -Value $state[$parameter]
        }
    }
    if (!$PrivateDir -and $ProjectName -ne 'email-threat-platform' -and $Mode -eq 'mailbox') {
        throw 'A separate Compose project requires an explicit outside-repository -PrivateDir.'
    }
    if (!$PrivateDir) { $PrivateDir = Join-Path $env:LOCALAPPDATA 'EmailThreatPlatform-Phase06' }
    $PrivateDir = [IO.Path]::GetFullPath($PrivateDir)
    if ($PrivateDir -eq $root -or $PrivateDir.StartsWith("$root\",[StringComparison]::OrdinalIgnoreCase) -or
        $PrivateDir.StartsWith('\\')) { throw 'Choose a regular private directory outside the repository.' }
    if ($Action -in @('status','stop')) {
        if ($Action -eq 'stop' -and $state.services.Count) { Test-Docker }
        foreach ($name in @('frontend','monitor','api')) {
            $record = Get-OwnedProcess $name
            if ($record -and $Action -eq 'stop') {
                & taskkill.exe /PID $record.id /T /F *> $null
                if (Get-OwnedProcess $name) { throw "Could not stop owned process $name." }
                $state.processes.Remove($name)
                Save-State
            } else { Write-Host "$name managed: $([bool]$record)" }
        }
        foreach ($name in @('frontend','api','monitoring-worker','attachment-scanner','worker','redis','postgres')) {
            if (!$state.services[$name]) { continue }
            $id = Get-ContainerId $name
            if (!$id -or !$state.services[$name].StartsWith($id)) { continue }
            if ($Action -eq 'stop') {
                & docker stop --time 25 $id *> $null
                if ($LASTEXITCODE -ne 0) { throw "Could not stop owned $name container." }
                $state.services.Remove($name)
                Save-State
            } else { Write-Host "$name $(Get-ContainerState $id)" }
        }
        if ($Action -eq 'status' -and $state.mode -eq 'mailbox' -and (Test-Path -LiteralPath $python)) {
            try {
                $ready = Invoke-Probe health --api $ApiPort --browser $BrowserPort
                Write-Host "Mailbox API ready: $($ready.ready). Browser: http://localhost:$BrowserPort"
            } catch { Write-Host 'Mailbox API readiness unavailable.' }
            Write-Host "Saved profiles: Research=$($state.Research) Geo=$($state.Geo) StaticAttachments=$($state.StaticAttachments)"
            Write-Host 'Threat intelligence: not implemented.'
        }
        return
    }

    Test-Tools
    if ($Mode -eq 'mailbox' -and $Action -ne 'configure') {
        foreach ($item in @(@('api',$ApiPort),@('frontend',$BrowserPort))) {
            if (!(Get-OwnedProcess $item[0]) -and (Test-BusyPort $item[1])) {
                throw "Port $($item[1]) already has a listener. Keep it running and choose an isolated setup, or stop it through its original launcher."
            }
        }
    }
    if ($state.mode -and ($state.mode -ne $Mode -or $state.ApiPort -ne $ApiPort -or
        $state.BrowserPort -ne $BrowserPort -or $state.PrivateDir -ne $PrivateDir)) {
        throw 'A saved setup for this project uses different paths or ports. Use a distinct project and matching private origins.'
    }

    $seed = @{
        PostgresPort = $PostgresPort
        RedisPort = $RedisPort
    }
    & (Join-Path $root 'scripts/setup-dev.ps1') -EnvOnly @seed
    $locks = @('backend/phase06/uv.lock','backend/uv.lock','frontend/package-lock.json','frontend/.node-version')
    $stamp = ($locks | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $root $_)).Hash }) -join ':'
    $pin = (Get-Content -Raw -LiteralPath (Join-Path $root 'frontend/.node-version')).Trim()
    $node = Join-Path $root ".tools/node-v$pin-win-x64/node.exe"
    $needsNode = $Mode -eq 'mailbox' -and (!(Test-Path -LiteralPath $node) -or
                !(Test-Path -LiteralPath (Join-Path $root 'frontend/node_modules/vite/package.json')))
    $needsInstall = $state.stamp -ne $stamp -or !(Test-Path -LiteralPath $python) -or $needsNode
    if ($Action -ne 'configure' -or $needsInstall) {
        $newScanner = $StaticAttachments -and !$state.StaticAttachments
        if (!$ApproveDownloads -and ($needsInstall -or !$state.started -or $newScanner)) {
            if ($NonInteractive -or (Read-Host 'Allow required project-local packages and images to download? [y/N]') -notmatch '^(y|yes)$') {
                throw 'Downloads are needed. Review the guide, then rerun with -ApproveDownloads.'
            }
        }
    }
    if ($needsInstall) {
        & $phase06 -Action install
        if ($Mode -eq 'mailbox') { & (Join-Path $root 'scripts/frontend-npm.ps1') ci --engine-strict --no-fund }
        $state.stamp = $stamp
        Save-State
    }
    $config = Invoke-Probe config
    if (($PSBoundParameters.ContainsKey('PostgresPort') -and $PostgresPort -ne $config.POSTGRES_PORT) -or
        ($PSBoundParameters.ContainsKey('RedisPort') -and $RedisPort -ne $config.REDIS_PORT)) {
        throw 'Requested data-service ports differ from existing .env. Existing configuration was preserved.'
    }

    if ($Mode -eq 'mailbox') {
        $privateArgs = @{ PrivateDir = $PrivateDir; ApiPort = $ApiPort; BrowserPort = $BrowserPort }
        $hasConfig = Test-Path -LiteralPath (Join-Path $PrivateDir 'connectors.json')
        $hasKey = Test-Path -LiteralPath (Join-Path $PrivateDir 'vault.key')
        if ($hasConfig -ne $hasKey) {
            throw 'The protected configuration or vault key is missing. Restore its matching file locally first.'
        }
        if (!$hasConfig) {
            docker volume inspect "${ProjectName}_postgres_data" *> $null
            if ($LASTEXITCODE -eq 0) { throw 'An existing database volume has no matching private setup. Restore the vault or use an isolated project.' }
            if ($NonInteractive) {
                throw 'Provision the local owner interactively with setup.ps1 -Action configure first.'
            }
            & $phase06 -Action init -Owner $Owner @privateArgs
        }
        & $phase06 -Action config @privateArgs | Out-Null
        $private = Invoke-Probe private --dir $PrivateDir --api $ApiPort --browser $BrowserPort
        $env:PHASE07_PRIVATE_DIR = $PrivateDir
        if (!$private.gmail -and !$GmailOAuthJson -and !$NonInteractive) {
            $GmailOAuthJson = Read-Host 'Path to the shared Google OAuth Web client JSON (Enter to skip)'
            if ($GmailOAuthJson) { $GmailOAuthJson = $GmailOAuthJson.Trim().Trim('"') }
        }
        if (!$private.gmail -and $GmailOAuthJson) {
            $workerId = Get-ContainerId monitoring-worker
            if ($workerId -and (Get-ContainerState $workerId) -in @('healthy','running','starting','unhealthy','restarting') -and
                $state.services['monitoring-worker'] -ne $workerId) {
                throw 'Stop the existing monitoring worker with its original launcher before importing Gmail.'
            }
            $state.gmailReloadPending = $true
            Save-State
            Invoke-Probe import-gmail --dir $PrivateDir --api $ApiPort --browser $BrowserPort --oauth-json $GmailOAuthJson | Out-Null
            $private = Invoke-Probe private --dir $PrivateDir --api $ApiPort --browser $BrowserPort
            Write-Host 'Gmail application credentials imported. Each mailbox owner still approves consent.'
        }
        Write-Host "Provider configured: Gmail=$($private.gmail) Outlook=$($private.outlook) IMAP=$($private.imap)"
        if (!$private.gmail) {
            Write-Host "Optional Gmail: register http://localhost:$ApiPort/api/v1/mailboxes/oauth/gmail/callback."
            Write-Host 'Then follow docs/PHASE_06_PROVIDER_SETUP.md for private credentials and browser consent.'
        }
    }

    $state.mode = $Mode
    $state.ApiPort = $ApiPort
    $state.BrowserPort = $BrowserPort
    $state.PrivateDir = $PrivateDir
    $state.stamp = $stamp
    if ($PSBoundParameters.ContainsKey('Research')) { $state.Research = [bool]$Research }
    if ($RequireResearch -or $RuntimeArtifactDir) { $state.Research = $true }
    if ($PSBoundParameters.ContainsKey('Geo')) { $state.Geo = [bool]$Geo }
    if ($GeoLocationFile -or $GeoAsnFile) { $state.Geo = $true }
    if ($PSBoundParameters.ContainsKey('StaticAttachments')) { $state.StaticAttachments = [bool]$StaticAttachments }
    Save-State
    $effectiveResearch = $false
    if ($Mode -eq 'mailbox' -and $state.Research) {
        $researchFiles = Test-ResearchFiles
        $effectiveResearch = $private.research -and $researchFiles
        if (!$private.research) { Write-Warning 'Research unavailable: research_enabled is off in protected configuration.' }
    }
    if ($RequireResearch -and !$effectiveResearch) { throw 'Required research artifacts or protected research authorization are unavailable.' }
    $effectiveGeo = $false
    if ($Mode -eq 'mailbox' -and $state.Geo) {
        $geoDir = $env:TRACEON_GEO_DIR
        if (!$geoDir) { $geoDir = $env:TRACEON_GEO_HOST_DIR }
        if (!$geoDir) { $geoDir = Join-Path $root 'storage/enrichment' }
        $geoDir = [IO.Path]::GetFullPath($geoDir)
        $env:TRACEON_GEO_HOST_DIR = $geoDir
        $env:TRACEON_GEO_DIR = $geoDir
        foreach ($source in @(@('location',$GeoLocationFile),@('network',$GeoAsnFile))) {
            if ($source[1]) {
                try {
                    & (Join-Path $root 'scripts/phase10.ps1') -Action install -Kind $source[0] -File $source[1] | Out-Null
                } catch {
                    Write-Warning "The supplied GeoLite $($source[0]) file could not be installed. Existing sources were preserved."
                }
            }
        }
        $geoStatus = Invoke-Probe geo --dir $geoDir
        $effectiveGeo = $geoStatus.location -eq 'available' -or $geoStatus.network -eq 'available'
        Write-Host "GeoLite location=$($geoStatus.location), ASN=$($geoStatus.network)"
    }
    $effectiveScanner = $Mode -eq 'mailbox' -and $state.StaticAttachments
    if ($Action -eq 'configure') {
        Write-Host 'Configuration ready. Provider registration and mailbox consent are separate. See docs/UNIFIED_SETUP.md.'
        return
    }

    Start-Container postgres $config.POSTGRES_PORT
    Start-Container redis $config.REDIS_PORT
    $db = Invoke-Probe database
    if ($db.current -ne $db.head) {
        & $phase06 -Action migrate *> $null
        $db = Invoke-Probe database
        if ($db.current -ne $db.head) { throw 'Database migration did not reach the checkout head.' }
    }
    Write-Host "Database revision $($db.head)"
    if ($Mode -eq 'base') {
        Start-Container api $config.API_PORT
        Start-Container worker
        Start-Container frontend $config.FRONTEND_PORT
        $url = "http://localhost:$($config.FRONTEND_PORT)"
    } else {
        if ($effectiveScanner) {
            try {
                Start-Container attachment-scanner
                $scannerId = Get-ContainerId attachment-scanner
                $isolation = & docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}}' $scannerId 2>$null
                if ($LASTEXITCODE -ne 0 -or $isolation -ne 'none true 10001:10001') {
                    throw 'The scanner does not match the expected network and filesystem boundary.'
                }
                $probe = 'import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect("/run/traceon-static/scan.sock")'
                $ready = $false
                for ($n = 0; $n -lt 7 -and !$ready; $n++) {
                    docker exec $scannerId python -c $probe *> $null
                    $ready = $LASTEXITCODE -eq 0
                    if (!$ready) { Start-Sleep -Milliseconds 400 }
                }
                if (!$ready) { throw 'Scanner socket did not become ready.' }
            } catch {
                $effectiveScanner = $false
                Write-Warning 'Attachment helper unavailable. Continuing with ordinary mailbox acquisition.'
            }
        }
        if ($state.gmailReloadPending -and $private.gmail) {
            foreach ($name in @('monitor','api')) {
                $record = Get-OwnedProcess $name
                if (!$record) { continue }
                & taskkill.exe /PID $record.id /T /F *> $null
                if (Get-OwnedProcess $name) { throw "Could not reload owned $name. Retry setup." }
                $state.processes.Remove($name)
                Save-State
            }
            $workerId = Get-ContainerId monitoring-worker
            if ($workerId -and (Get-ContainerState $workerId) -in @('healthy','running','starting','unhealthy','restarting')) {
                if ($state.services['monitoring-worker'] -ne $workerId) {
                    throw 'Stop the existing monitoring worker with its original launcher before reloading Gmail.'
                }
                & docker stop --time 25 $workerId *> $null
                if ($LASTEXITCODE -ne 0) { throw 'Could not reload the owned monitoring worker.' }
            }
        }
        Start-HostRole api
        Wait-Host api
        Start-Container monitoring-worker
        Start-HostRole monitor
        Start-HostRole frontend
        Wait-Host frontend -Proxy
        $state.Remove('gmailReloadPending')
        $url = "http://localhost:$BrowserPort"
        Write-Host "Mailbox API ready at http://127.0.0.1:$ApiPort. Host monitor managed: $([bool](Get-OwnedProcess monitor))."
        Write-Host "Research worker: $effectiveResearch. Local Geo mount: $effectiveGeo. Attachment socket: $effectiveScanner."
    }
    $state.started = $true
    Save-State
    Write-Host "TRACEON ready at $url. Threat intelligence is not implemented."
    if ($OpenBrowser) { Start-Process $url }
} finally {
    $env:PHASE07_PRIVATE_DIR = $oldPrivateMount
    $env:TRACEON_GEO_HOST_DIR = $oldGeoMount
    $env:TRACEON_GEO_DIR = $oldGeo
    if ($held) { $held.Dispose() }
    Pop-Location
}
