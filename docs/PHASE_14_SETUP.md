# Phase 14 evidence vault setup

Use a dedicated test mailbox and keep private mail, results, and ZIP exports outside Git. The default mailbox workflow stays transient. Open **Evidence vault** under a connected mailbox's **Monitoring controls** after migration.

## Start

Run from the repository root in PowerShell 7 with Docker Desktop running:

```powershell
.\scripts\phase07.ps1 -Action prepare
.\scripts\phase07.ps1 -Action worker
```

Start these in separate PowerShell windows:

```powershell
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action frontend
```

Use the existing optional worker switches for Phase 10 geolocation or the Phase 11 analysis helper if those profiles are configured. The Phase 14 MIME preservation path can decode attachments without starting the Phase 11 scanner. The isolated scanner is still the designated OCR and static-analysis path.

## Try a local EML

1. Open [the local dashboard](http://localhost:5174), sign in as the provisioned owner and expand the dedicated mailbox.
2. Open the vault and create a named test evidence collection.
3. Select a harmless local `.eml` under 1 MiB. Select **Preserve EML**. The vault shows its exact acquired digest, decoded attachment entries and initial integrity status.
4. Enter an action purpose, verify the collection, and inspect the timeline and chain of custody. A recorded header time may differ from the current acquisition time.
5. Export a ZIP. Record the displayed SHA-256 through a separate trusted channel if the export is an independently retained checkpoint. Do not open acquired email or attachments directly.

For a provider message, copy the collection ID into the optional field beside the selected inbox acquisition. For continuing background preservation, enable the separate **Preserve future monitored mail** control. Existing generation/consent checks apply. Disable monitored preservation from the same collection panel. Past acquisitions with no retained bytes cannot be backfilled.

## Verify without the API

```powershell
Push-Location backend
.\phase06\.venv\Scripts\python.exe -B -m app.evidence.cli 'C:\path\to\traceon-export.zip' --expected-sha256 '<64-character-digest>'
Pop-Location
```

The verifier reports object and custody counts without extracting files. Supplying a digest obtained independently verifies which package was received. Without an independent digest, it checks internal consistency. The package contains sensitive exact email bytes and is under the recipient's local file permissions after download.

Read the [API](PHASE_14_API_DOCUMENTATION.md), [architecture and limitations](PHASE_14_ARCHITECTURE.md) and [test record](PHASE_14_TEST_RESULTS.md).
