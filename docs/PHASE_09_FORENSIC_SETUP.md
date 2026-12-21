# Phase 09 forensic analysis

## Analyse a harmless local EML

Run this example in PowerShell 7 from the repository root. It uses reserved example domains and a documentation-only IP address. The EML is generated locally under the Git-ignored cache directory.

```powershell
New-Item -ItemType Directory -Path .\.cache -Force | Out-Null
$fixture = @(
  'From: Traceon Fixture <sample@example.org>'
  'To: probe@example.net'
  'Date: Tue, 02 Dec 2025 12:00:00 +0000'
  'Authentication-Results: mx.example.net; dmarc=pass header.from=example.org'
  'Received: from relay.example.org ([192.0.2.4]) by mx.example.net; Tue, 02 Dec 2025 12:00:01 +0000'
  'Subject: Harmless Traceon fixture'
  ''
  'A local Phase 09 demonstration.'
) -join "`r`n"
[IO.File]::WriteAllText((Join-Path (Get-Location) '.cache/phase09-example.eml'), $fixture, [Text.UTF8Encoding]::new($false))
$result = .\scripts\phase09.ps1 -Eml .\.cache\phase09-example.eml | ConvertFrom-Json
$result.provenance
$result.authentication.reported
$result.routing.indicators
```

This returns the original acquisition and exact header-block SHA-256 digests. The embedded DMARC pass has source `untrusted_claim`. The address has classification `documentation` and is excluded. The CLI writes structured JSON to local stdout. Keep output from private EMLs private.

## Dashboard and automatic acquisition

Use the existing [local setup and sign-in](PHASE_08_MULTI_ACCOUNT_SETUP.md). With the Phase 06 protected configuration in place, run the following in separate PowerShell windows after upgrading the database.

```powershell
.\scripts\phase07.ps1 -Action prepare
.\scripts\phase07.ps1 -Action worker
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action frontend
```

Open [the local dashboard](http://localhost:5174). If you customized the connector browser origin, use the exact configured origin. The default local backend is `http://127.0.0.1:8001`.

- For one harmless message, choose **List inbox**, select the message, check **Include header forensics for this message**, and select **Analyse selected test message**. Open **Forensic analysis** in the result.
- To analyse future incoming test messages, open that mailbox's **Monitoring controls** and enable **Header forensics for future test messages**. The account must also have monitoring started. Allow the normal poll and worker cycle to finish. Open **Forensic analysis** against the committed activity entry.
- Mailbox-level forensic consent defaults off and is scoped to the connection generation. Turning it off stops results for subsequent worker acquisitions. The one-message option requires an explicit selection each time. Experimental ML uses its existing independent setting.
- Dashboard requests use owner sessions and mailbox scope. The application stores encrypted structured findings and SHA-256 digests. Exact raw headers are available only to the parser during acquisition. Private EML and structured results can contain sensitive origin information.

## Repeat fixture validation

```powershell
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration -Research
```

`backend/tests/test_forensics.py` builds synthetic messages in memory, including standards-compatible test signatures made with ephemeral RSA keys. It injects deterministic test TXT answers and exercises malformed, altered, unsupported, and unavailable cases without DNS. The integration runner uses dedicated schemas and temporary Linux workers for provider-shaped fixtures. The research switch also runs the existing pinned Phase 05 regression inside the fixture worker. The integration command initializes the local development dependencies before running its isolated tests.
