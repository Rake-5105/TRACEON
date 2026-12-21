# Phase 13 setup and test walkthrough

Phase 13 is available in **Monitoring controls → Mailbox intelligence** for a connected dedicated test mailbox. The default is off for both campaign correlation and behavioral profiling. Use an authorized test mailbox, and keep the phase's analysis offline.

## Start the local services

From the repository root in PowerShell 7 with Docker Desktop running, apply the additive migrations and build the monitoring worker:

```powershell
.\scripts\phase07.ps1 -Action prepare
.\scripts\phase07.ps1 -Action worker
```

Use `-StaticAttachments` on the worker command if the isolated Phase 11 scanner is already in use. Use the existing independent `-Geo` or `-Research` switches only for configured profiles. Launch the three foreground processes in separate PowerShell windows:

```powershell
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action frontend
```

Open [the mailbox UI](http://localhost:5174), sign in as the local owner, expand the dedicated mailbox's monitoring controls and select **Open intelligence**. Enable the desired features and save consent. Acquire new test messages or use the existing monitor. Refresh results after worker processing. A new profile shows collection progress and insufficient history. Campaigns require corroborated evidence and may remain empty even for similar messages.

## Verify a lead offline

The automated fixture verifies two separately acquired harmless messages sharing an exact reserved-domain URL, together with an explicitly supplied test intelligence assertion. Run it without any credentials or live provider data:

```powershell
Push-Location backend
.\phase06\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider tests/test_insights.py
Pop-Location
```

For the same flow in a dedicated manual test workspace, first enable campaign leads, then acquire two harmless messages containing the same exact URL such as `https://example.org/phase13-fixture`. In an authenticated owner API session use the [Phase 12 local assertion endpoint](API_SPECIFICATION.md#phase-12-intelligence-api) with `kind: "url"`, that exact value, `classification: "malicious"`, and `reference: "phase13-test-fixture"`. This assertion is deliberately synthetic and should be entered only in the dedicated test workspace. Keep links unopened. Select **Queue rebuild** once the cooldown permits, or wait for the refresh cycle. Refresh the panel and inspect the resulting evidence edge, timestamped acquisitions, and review controls. An old acquisition can be indexed by ID through the Phase 13 API if its Phase 12 sightings already exist.

For full local regression use `./scripts/phase07.ps1 -Action tests` and the Phase 07 integration procedure. Apply the Phase 10 public MMDB and Phase 11 scanner fixture setup when those checks are in scope. To disable future derivation and hide Phase 13 views for a connection, uncheck both boxes and save. This retains encrypted history. See the [architecture](PHASE_13_ARCHITECTURE.md) and [API details](PHASE_13_API_DOCUMENTATION.md).
