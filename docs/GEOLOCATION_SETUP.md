# TRACEON offline infrastructure setup

## Install your licensed sources

1. Use your own MaxMind account and review the GeoLite terms. In the MaxMind account portal, open **Download Files** and obtain **GeoLite2 City** or **GeoLite2 Country**, and **GeoLite2 ASN**. Extract the MMDBs locally. A paid API or browser map key is unnecessary. [MaxMind database download instructions](https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases) · [GeoLite agreement](https://www.maxmind.com/en/geolite/eula)
2. In PowerShell 7 from the TRACEON root, install the Python dependencies and each source. Use the exact downloaded filenames. Add `-Sha256` with the official matching **extracted MMDB** checksum if available. The installer validates edition, size, format version, build date and file integrity. A hash alone cannot establish publisher provenance.

```powershell
.\scripts\phase06.ps1 -Action install
.\scripts\phase10.ps1 -Action install -Kind location -File 'C:\local-data\GeoLite2-City.mmdb'
.\scripts\phase10.ps1 -Action install -Kind network -File 'C:\local-data\GeoLite2-ASN.mmdb'
.\scripts\phase10.ps1 -Action status
```

Each install publishes an immutable digest-named MMDB and atomically replaces `storage/enrichment/sources.json` only after validation. The source record stores the edition, build epoch, SHA-256, the time the local copy was recorded, and source name. For an alternate directory, set `$env:TRACEON_GEO_DIR` for each host session and `$env:TRACEON_GEO_HOST_DIR` in the shell that launches the worker. Use the same absolute Windows directory for both. The worker reads its own read-only mount at `/run/traceon-enrichment`. The files and registry are Git-ignored.

## Start and use the dashboard

Run `.\scripts\phase07.ps1 -Action prepare` once to prepare dependencies and migrate the local database. Run these in separate PowerShell windows as needed.

```powershell
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action worker -Geo
.\scripts\phase07.ps1 -Action frontend
```

Open the configured browser origin, normally [http://localhost:5174](http://localhost:5174). For a harmless dedicated test message, select **List inbox**, select the message, check **Include local infrastructure lookups for this message**, then select **Analyse selected test message**. Open **Infrastructure & Geolocation** to view the result. Under **Monitoring controls**, use **Local infrastructure lookups for future test messages** to opt a mailbox in or out. This setting is independent of manual single-message consent, Phase 09 consent and ML.

Literal link hosts can be eligible. Embedded relay claims stay labelled and excluded by default. Current provider connectors supply no attested ingress boundary. The panel filters observations and highlights available estimated areas. No history import or DNS resolution occurs.

For an isolated local check, generate and analyse this harmless EML.

```powershell
New-Item -ItemType Directory -Force -Path .\.cache | Out-Null
$eml = @(
    'From: Demo <fixture@example.org>'
    'Subject: Local infrastructure fixture'
    ''
    'https://1.1.1.1/local-fixture https://192.0.2.2/documentation'
) -join "`r`n"
$path = Join-Path (Get-Location) '.cache/phase10-example.eml'
[IO.File]::WriteAllText($path, $eml, [Text.UTF8Encoding]::new($false))
.\scripts\phase10.ps1 -Action eml -File $path -Consent
```

One literal is public infrastructure and the other is in a documentation range. The app only parses their strings. Keep stdout for your own private evidence local. `-ReviewClaims` explicitly includes public claimed relay IPs in a local EML review while retaining their original trust label.

## Update safely

Install both fresh files using the same commands, one source at a time. Do not replace an open MMDB in place. Restart the host API that serves the licensed data and recreate the mailbox worker using the mount so their process caches open the new registry. Keep monitoring and forensics authorization unchanged. Use Ctrl+C to stop the host API, monitor or frontend started in their own terminals.

```powershell
.\scripts\phase07.ps1 -Action stop-worker -Geo
.\scripts\phase07.ps1 -Action worker -Geo
.\scripts\phase10.ps1 -Action status
```

Readers stop serving a database after 28 days from its build timestamp. Use fresh releases and remove superseded database copies after the old processes release them, in accordance with the vendor agreement. The app does not delete files your account supplied. Retained observations keep the original source identifier and status. Opening an old result with a different source returns a source-change status until a fresh acquisition is explicitly requested. [MaxMind update guide](https://dev.maxmind.com/geoip/updating-databases/) · [GeoLite agreement](https://www.maxmind.com/en/geolite/eula)

## Reproduce fixture validation without licensed data

Create the ignored fixture directory and fetch only these three public test files from the pinned MaxMind DB repository. Test code checks their digest before opening them. The test data contains synthetic locations and ASNs.

```powershell
$rev = 'a8e055abd49b91043f32f2494c39ebfbf0b54d08'
$fixtures = '.cache/phase10-fixtures'
New-Item -ItemType Directory -Path $fixtures -Force | Out-Null
foreach ($name in 'GeoIP2-City-Test.mmdb','GeoIP2-Country-Test.mmdb','GeoLite2-ASN-Test.mmdb') {
    $uri = "https://api.github.com/repos/maxmind/MaxMind-DB/contents/test-data/${name}?ref=$rev"
    $file = Invoke-RestMethod -Uri $uri -TimeoutSec 30
    $path = Join-Path (Get-Location) (Join-Path $fixtures $name)
    [IO.File]::WriteAllBytes($path, [Convert]::FromBase64String($file.content))
}
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration -Research
```

Fixture storage is separate from runtime configuration. The app has no switch to load test data in an ordinary mailbox service. The integration fixture injects its own reader and browser validation uses a disposable test service. [MaxMind DB fixtures and license](https://github.com/maxmind/MaxMind-DB)
