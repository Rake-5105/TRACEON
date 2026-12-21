# Phase 08 local multi-account setup

Use two distinct, owner-authorized test mailboxes. Two Gmail accounts using the same OAuth client are sufficient. Follow the [provider setup](PHASE_06_PROVIDER_SETUP.md) for OAuth or IMAP configuration. Keep test addresses, passwords and secrets in the provider console or the protected local configuration. For Gmail in Testing, add both addresses to the app's test-user list. Consent personally for each mailbox.

## Start the local stack

Use PowerShell 7 from the repository root. Close old Phase 06 or 07 API, monitor and frontend terminals before starting new copies.

```powershell
.\scripts\phase07.ps1 -Action prepare
.\scripts\phase07.ps1 -Action worker
```

Use separate foreground PowerShell windows for these processes.

```powershell
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action frontend
```

Open **http://localhost:5174** and sign in with the provisioned local owner. The host API is **http://127.0.0.1:8001**. Google and Microsoft callbacks still use **http://localhost:8001** and the original provider callback paths. PostgreSQL and Redis remain on loopback ports **5433** and **6380**. Docker connects using `postgres:5432` and `redis:6379`. The Linux monitoring worker uses the existing private Compose network.

The default permits five active monitors and two shared Celery execution slots. The private setting `max_active_monitors` accepts 2–5. Set the Compose environment variable `MONITOR_WORKER_CONCURRENCY` to `1` if you prefer a smaller worker pool. Polling defaults to 15 seconds plus jitter. Reuse the Phase 07 monitoring guide for `MONITOR_POLL_SECONDS`, optional push transport setup and the `-Research` worker profile.

## Verify two mailboxes

1. Use **Add mailbox** to consent to A and then B. Use distinct harmless Inbox accounts and set short local display labels. If a connected account requires renewal, select **Reauthorize** on that row and choose the same provider account.
2. Open **Monitoring controls** on each row, confirm the dedicated test Inbox, and start both. Wait for both baseline timestamps. Experimental analysis is optional per account and requires the already pinned Phase 05 bundle and research worker.
3. Close the browser. Send a harmless uniquely identifiable message to A and another to B yourself. Reopen the dashboard and check **Mailbox activity** for two attributed acquisitions. Use the selector to inspect each account. Confirm the messages remain unread in the provider interfaces.
4. Pause A, send a new harmless message to each account, and confirm B advances while A is paused. Resume A and check that its missed message appears once. If a provider reports a coverage gap, record it alongside the transport and state.
5. Restart the foreground monitor and restart the dedicated worker with the commands below. Keep the database and Redis volumes. Check both accounts recover from their own checkpoints. Disconnect A and confirm B remains active and that A's new reads are blocked. Retained A activity remains visible to its owner.

Record only counts, timings, transport and redacted outcomes. A saved credential is separate from monitoring authorization. Reauthorization of a previously monitored account restores a paused state so the owner can intentionally resume from its saved checkpoint. A Phase 07 disconnect that discarded its checkpoint will show a coverage gap and establish a new baseline on resume.

## Check and stop

```powershell
.\scripts\phase07.ps1 -Action status
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration
```

The integration command includes an isolated Phase 07-to-08 migration and a Linux-worker simulation using two Gmail-shaped accounts. Use `-Research` with the integration action to also run the Phase 07 pinned model fixture. Stop the foreground monitor, API and frontend with **Ctrl+C** in their respective terminals, then run:

```powershell
.\scripts\phase07.ps1 -Action stop-worker
```

Pause the intended mailboxes before stopping if they should stay paused after restart. The worker stop command preserves durable jobs and checkpoints.
