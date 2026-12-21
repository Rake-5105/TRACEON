# Phase 07 real-time Inbox monitoring

**Local implementation completed. Overall acceptance is PARTIAL pending an owner-run live provider test.** The worker and API evidence below uses harmless provider-shaped inputs. Phase 08 remains gated. Operational use of the Phase 05 research model remains withheld.

## What runs

The Windows monitoring process leases an authorized Inbox, retrieves bounded change pages and records provider references and pending jobs transactionally in PostgreSQL. The final provider checkpoint covers durable work, with analysis outcome tracked separately. A restart can retry unclaimed or expired jobs. Redis/Celery carries only the local job and lease IDs to a dedicated non-root Linux worker, with four queued or running leases and one worker process by default. Delivery is at least once. The worker checks connection generation and consent, reuses read-only acquisition, and records content identity, result and event. API reads only committed events in the current owner's scope. The browser can close or sign out without ending authorized monitoring. One active monitor is enforced by a database constraint.

The Gmail poll path uses profile history and all available history pages. Graph captures an Inbox delta baseline and preserves its opaque URLs within the verified Graph and Inbox scope. IMAP uses UIDNEXT and UIDVALIDITY, opens the Inbox read-only, and falls back to polling if IDLE is unavailable. Gmail history and Graph delta recovery reconcile up to 40 pages with a bounded time overlap and keep an explicit gap visible. IMAP UIDVALIDITY changes start a new UID namespace with a reported gap. Removal before retrieval is an explicit unavailable outcome. Acquisition remains transient, with only hashes, provenance and privacy-filtered advisory observations persisted. The small Phase 06 inbox preview is independent of monitoring.

Optional Pub/Sub and Graph webhook paths are disabled unless independently configured. They persist hints and leave the discovery cursor unchanged. Graph validates basic notifications against the configured subscription, tenant, mailbox and client state. IMAP IDLE runs in a cancellable host thread. The host monitor owns subscription renewal and reconciliation even while the UI is closed. Local disconnect cancels or fences pending work and drops credentials. It attempts remote subscription cleanup where configured. A provider outage or expired credential can prevent confirmation of remote cleanup.

## Acceptance evidence

| Area | Status | Evidence |
|---|---|---|
| 1. Phase 06 live prerequisite | PARTIAL | Prior Gmail consent, fetched bytes and unread preservation are documented. Live duplicate response, renewal and disconnect await the owner-authenticated browser flow. One saved connected Gmail record was observed locally. |
| 2. Gmail | PASS offline · NOT RUN live | Fixture profile baseline, paginated history, stale history recovery, Retry-After, hint replay and commit-before-ack. The local Linux test executed Gmail-shaped cursor synchronization. No configured Cloud Pub/Sub test. |
| 3. Microsoft Graph | PASS offline · NOT RUN live | Canonical Inbox delta links, baseline paging, removed entries, expired delta and subscriber/tenant/account protection tested with fixtures. HTTPS ingress, tenant consent and live subscription lifecycle remain unverified. |
| 4. IMAP | PASS offline · NOT RUN live | UID range, empty results, UIDVALIDITY and protocol IDLE/cancel tests. No real IMAP server was tested. |
| 5. Durability and recovery | PASS offline | Atomic checkpoint rollback, repeat publication, pause/resume, stale lease, missing-message state and shared manual/automatic dedupe. An actual isolated Redis connection failure preserved PostgreSQL work and replayed it after recovery. |
| 6. Linux worker and UI independence | PASS offline | Real Redis and Celery handled five durable jobs across a worker restart without starting a browser or API for the processing test. Three unique acquisitions survived with one duplicate and one unavailable message. |
| 7. Phase 05 advisory analysis | PASS offline | The existing pinned experimental bundle ran in the Linux worker. Three harmless fixtures produced `BELOW_RESEARCH_THRESHOLD`. Fixture assertions verified one advisory alert across repeat manual and automatic requests. Acquisition and inference-unavailable paths are distinct. |
| 8. Live UI and isolation | PASS offline | Authenticated snapshot, replay, invalid Origin, cross-owner access, and existing session revocation exercised. |
| 9. Performance and regressions | PARTIAL | Local fixture timings and exact checks below. Cold inference missed the two-second engineering goal. Provider arrival delay and live provider performance remain unmeasured. |
| 10. Live demonstration | NOT RUN | No fresh owner-authenticated lifecycle or owner-sent harmless message sequence took place during this phase. Gmail, Microsoft Graph and IMAP all require separate live evidence. |

## Performance and evidence limits

The tests ran on the project Windows host with an AMD Ryzen 5 7235HS (4 cores, 8 logical CPUs) and Docker Desktop Linux workers. The research worker deliberately restarts during the test. Retrieval uses a local mock transport, and queue delay includes an intentionally unavailable broker and a stopped worker. The results are engineering smoke measurements from a small sample. They establish neither real-provider delivery timing nor a stable aggregate latency distribution. Nearest-rank p95 is the maximum for these samples.

The optional worker performs exact previously pinned model loading. XGBoost now imports only when an existing XGBoost path is selected, so the Random Forest inference image excludes the training-only XGBoost and NCCL dependencies. The test mounts only six read-only inference inputs. No dataset, trained artifact, locked evaluation or held-out partition was changed or reopened.

## Reproduction and remaining gate

Run `scripts/phase07.ps1 -Action tests`, `scripts/phase07.ps1 -Action integration`, and `scripts/phase07.ps1 -Action integration -Research` from the repository root. The [setup guide](PHASE_07_MONITORING_SETUP.md) has the startup, port, provider, smoke test and shutdown instructions. Use the existing Phase 06 sign-in and dedicated test Inbox to complete the live gate. The browser must receive fresh OAuth consent after the local disconnect test. Keep the monitoring backend running while the dashboard is closed for that demonstration.

The existing listener on port 8001 exposed the prior Phase 06 API, and port 5174 was already occupied by the development frontend. Close those foreground terminals before starting the Phase 07 commands. The host development database has already been migrated to `0003_phase07_monitoring`.


## Measured results

| Stage | Samples | p50 | p95 nearest rank |
|---|---:|---:|---:|
| Discovery to worker retrieval start, including staged outages | 3 | 15,673.50 ms | 19,929.51 ms |
| Mock transport retrieval | 3 | 1.77 ms | 4.00 ms |
| MIME parsing | 3 | 3.95 ms | 4.87 ms |
| Cold Phase 05 model load and inference | 2 | 7,711.97 ms | 7,792.78 ms |
| Warm Phase 05 inference | 1 | 16.93 ms | 16.93 ms |
| SQLite fixture commit to ASGI WebSocket receive | 5 | 629.86 ms | 638.76 ms |

The replay latency was measured in the SQLite-backed ASGI fixture, beginning after the discovery transaction returned. A separate loopback smoke test exercised the actual Vite proxy and Uvicorn listener with a synthetic owner session. The UI shell returned HTTP 200, PostgreSQL and Redis reported ready, and the authenticated WebSocket upgraded with HTTP 101 and returned its first committed event. No provider login took place during this check.

The observed warm sample was below the two-second engineering goal. Both cold samples exceeded it. Consumer-device latency, real email delivery clocks, message-size variation, and provider-to-verdict timing were outside these fixture measurements.

## Executed checks

- Backend Ruff and strict mypy passed. Mypy checked 38 source files. Frontend TypeScript, ESLint and Vite production build passed. Vite transformed 19 modules.
- The final regression run passed 77 backend unit and fixture tests, with three integration tests deselected. The final acquisition-only integration passed all three tests, with 77 unit tests deselected. The pinned-model sample run passed the same three integration tests before the last recovery guard, with 76 unit tests deselected. These runs had zero failures and zero skips. Each reported the existing Starlette TestClient deprecation.
- The unchanged Phase 04 URL regression suite passed 24 tests after making the XGBoost import lazy. There was no new evaluation or training.
- Both monitoring Compose definitions passed validation. The documented Windows monitor command reached startup with zero active monitors. A standard monitoring worker started and passed a broker health check against the configured local Redis. The validation worker was stopped after the check. The existing Phase 06 development processes were left running.
- Git ignore checks covered the root environment, a private EML, the pinned suffix input and the content and URL model artifacts. No Git push was made.


## Status note on 20 December 2026

The project owner confirmed Phase 06 live verification is complete. This updates the Phase 06 prerequisite status in the current [Phase 06 report](PHASE_06_REPORT.md). The recorded Phase 07 evidence above remains historical. Phase 08 is independently authorized and retains its own two-mailbox live gate.
