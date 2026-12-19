# Phase 07 local monitoring

Use a dedicated, owner-authorized test Inbox containing harmless messages. Monitoring and experimental analysis start off. A local browser session controls monitoring. Once you enable it, the Windows monitor and Linux worker can continue while you are signed out or the browser is closed.

## Start from the repository root

PowerShell 7 and Docker Desktop must already be available. Close any old Phase 06 API and frontend terminals on ports 8001 and 5174 with **Ctrl+C** before restarting those services with the commands below. If the local owner has not been provisioned, follow the [Phase 06 setup guide](PHASE_06_PROVIDER_SETUP.md). Keep the existing OAuth redirect URIs. The worker mounts the protected connector directory read-only and must be run on the same trusted local machine.

```powershell
.\scripts\phase07.ps1 -Action prepare
.\scripts\phase07.ps1 -Action worker
```

Run each of these in a separate PowerShell window and leave it running.

```powershell
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action frontend
```

Open **http://localhost:5174**. The Phase 06 and 07 FastAPI process listens on **http://127.0.0.1:8001**. The Gmail redirect is **http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback** and the Graph redirect is **http://localhost:8001/api/v1/mailboxes/oauth/graph/callback**. PostgreSQL and Redis use local ports **5433** and **6380** and Docker-internal addresses `postgres:5432` and `redis:6379`. The monitoring worker publishes no host port. The base development UI and API can still run on 5173 and 8000.

```powershell
.\scripts\phase07.ps1 -Action status
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration
```

The integration checks use a generated PostgreSQL schema, a transient Redis queue and a Linux worker on the existing private Compose network. The worker uses harmless provider-shaped responses. The fixture code has no credentials for real providers.

## Use the mailbox panel

1. Sign in as the existing local owner and connect the dedicated mailbox if necessary.
2. In **Inbox monitoring**, confirm the test Inbox. Leave **Experimental advisory analysis** off for acquisition-only monitoring, or select it if you have chosen the optional research worker.
3. Select **Start monitoring** and wait for the baseline and an active status. The initial Inbox list remains available for manual Phase 06 use.
4. **Pause monitoring** preserves the cursor and stops new intake. **Resume monitoring** reconciles from the saved checkpoint, subject to provider history and message availability. Switching accounts requires pausing or disconnecting the currently active monitor.
5. **Disconnect** blocks local access, clears the active connection credential and attempts to cancel any configured remote subscription. If cancellation cannot be verified, revoke the grant or remove the subscription using the provider's controls. The UI login and provider grant have independent lifetimes.

The polling interval defaults to 15 seconds plus small jitter. To change it for the current monitor window, set `$env:MONITOR_POLL_SECONDS = '20'` before starting the monitor. Valid values are 5 to 300 seconds. Wait for baseline completion before testing arrivals, especially on a large Graph Inbox. A persistent coverage gap is visible if a provider truncates its change history or an IMAP server changes UIDVALIDITY.

## Opt into the pinned research worker

Enable `research_enabled` locally in the protected `connectors.json` and restart the local API. Use the frozen Phase 05 artifacts already present in the workspace.

```powershell
.\scripts\phase07.ps1 -Action worker -Research
.\scripts\phase07.ps1 -Action integration -Research
```

Select **Experimental advisory analysis** when you first start monitoring. The pinned run is research-only. Missing artifacts, integrity mismatches and inference failures produce an unavailable state. Its URL component is supplementary. Acquisitions without a verdict carry no conclusion about safety.

## Optional provider hints

Gmail history, Graph delta and IMAP polling are valid local defaults. Push assistance adds independent wake-up hints and requires separate owner setup.

- **Gmail Pub/Sub**. In the existing Gmail OAuth client project, configure a dedicated topic and pull subscription. Grant `gmail-api-push@system.gserviceaccount.com` publisher access to the topic and give the dedicated pull identity Subscriber access to the single subscription. Add `gmail_notifications` to protected connector JSON with `topic`, `subscription`, and `service_account_file`. The first two are full resource names such as `projects/your-project/topics/traceon-test` and `projects/your-project/subscriptions/traceon-test-pull`. The last is a protected local filename for the provisioned service-account credential. Use a separate test-only identity and remove its key when the test ends. Restart the host monitor and API after updating the local configuration. History polling continues independently of the pull path. [Gmail watch and Pub/Sub permissions](https://developers.google.com/workspace/gmail/api/guides/push)
- **Graph webhook**. Configure explicitly approved TLS ingress that forwards only `POST /api/v1/provider-notifications/graph` to the local API. Set `graph_notifications.url` in the protected connector file to the externally reachable HTTPS URL ending in that path. Keep browser, development and OAuth callback routes local. The local monitor starts and renews basic Inbox subscriptions, validates delivery state and tenant/mailbox mapping, and reconciles delta separately. [Microsoft webhook delivery requirements](https://learn.microsoft.com/en-us/graph/change-notifications-delivery-webhooks)
- **IMAP**. A provider that advertises IDLE can wake the UID reconciler over the existing verified TLS profile. Otherwise it uses UID polling. If the profile uses an externally issued IMAP access token, replace it via the approved local credential workflow and reconnect after revocation or expiry. [IMAP IDLE protocol](https://www.rfc-editor.org/rfc/rfc2177)

## Complete the live gate

1. If Gmail Phase 06 is still partial, fetch the same harmless message twice and confirm that the second fetch reports **Same content already recorded**. List the inbox again to verify unread-state preservation. After the original access token expires, perform an authorized listing and record the refresh outcome. Disconnect and confirm that no further local access is available. Reconnect with fresh consent for monitoring.
2. Start monitoring and wait until active. Close the browser. Send two harmless messages to your own dedicated test mailbox. Reopen the dashboard after the poll interval. Check that processing completed without pressing **List inbox** or acquiring any selection manually.
3. Pause monitoring, send one additional harmless message, and resume. Confirm that the missed message appears once. Repeat with the worker stopped and restarted to verify queued work recovery.
4. Disconnect, send another harmless test message, and verify that no further acquisition occurs. Record only aggregate timings, counts, and states. Keep provider message IDs, mailbox addresses and contents out of the report.

## Stop without deleting state

Pause in the mailbox UI if you intend to stop new intake across subsequent service restarts. Stop the foreground monitor, API and frontend with **Ctrl+C** in each window, then stop only the monitoring worker.

```powershell
.\scripts\phase07.ps1 -Action stop-worker
```

Pending work and checkpoints remain in PostgreSQL. Stop the base development stack separately with `scripts/stop-dev.ps1` if desired. Preserve the Docker volumes.
