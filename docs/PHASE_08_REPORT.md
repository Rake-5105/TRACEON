# Phase 08 multi-account monitoring

**Overall acceptance PARTIAL. The two-real-mailbox demonstration is pending.** See the [multi-account setup and demonstration guide](PHASE_08_MULTI_ACCOUNT_SETUP.md) for exact PowerShell commands, ports, monitoring, validation and shutdown.

## Baseline and scope

On 20 December 2026 the project owner confirmed Phase 06 live verification and its completion. Earlier evidence independently shows Gmail consent, read-only acquisition and unread preservation on the dedicated account. The owner's confirmation closes the outstanding Phase 06 live checklist. No additional per-step logs or timestamps were provided. Microsoft Graph and generic IMAP remain fixture-tested for Phase 06. See the [Phase 06 provider evidence](PHASE_06_REPORT.md).

Phase 07 supplied durable independent worker execution, cursor synchronization and authenticated replay in fixtures using PostgreSQL, Redis and Linux Celery. Its live monitoring milestone remains separate from the Phase 06 manual lifecycle. Phase 08 reuses the outbox, parser, worker and optional pinned Phase 05 model. The Phase 07 global active-slot index and single-connection scheduler were the main prerequisites replaced. See the [Phase 07 report](PHASE_07_REPORT.md).

## Implementation

- A local owner can explicitly add multiple Gmail, Graph or IMAP connections, rename them, monitor each independently and reauthorize a specific mailbox. Stable provider-account identity and tenant scope are verified server-side. Same-provider duplicates and mismatched reauthorization are rejected. Cross-provider aliases remain separate.
- Migration `0004_phase08_accounts` preserves previous mailbox, checkpoint, acquisition, result and job records. It adds account metadata and a composite database constraint that prevents jobs from referencing another mailbox's acquisition. Historical labels and consent timestamps remain unknown when the prior record contained no value.
- Two discovery lanes use due times and per-mailbox leases. The dispatch relay uses four global leases and one per mailbox when multiple accounts are active. The Linux worker defaults to two shared processes. PostgreSQL atomically enforces the configurable cap, which defaults to five active accounts. Retry, throttle, recovery, current and historical coverage states remain account-scoped.
- Pausing a mailbox fences its queued/running leases and preserves its checkpoint. A bounded provider request already in flight may finish, with its late database write discarded. Disconnect invalidates local credentials and retains prior records. Targeted reauthorization of a previously monitored mailbox leaves it paused with its protected checkpoint. Resuming reconciles from that checkpoint, with explicit gaps for unavailable provider history. If an earlier Phase 07 disconnect cleared the cursor, the next baseline is marked as a new coverage boundary.
- The overview uses committed mailbox-attributed events, an authenticated replay cursor and stable older-event pages. Each protected read checks ownership from the current session. The UI displays derived outcomes and explanations without raw MIME, provider identifiers, secrets or cursor URLs.
- Polling remains the shared baseline. Optional Gmail Pub/Sub routes hints to enrolled mailbox scopes, optional Graph notifications keep per-account subscriptions, and up to two IMAP IDLE watchers accelerate UID polling. No external ingress or cloud resources were provisioned. Upstream OAuth grants can be managed through the provider. A local disconnect fences access even when remote subscription cleanup cannot be confirmed.

## Acceptance

| Area | Status | Evidence |
|---|---|---|
| Phase 06 prerequisite | PASS · owner-confirmed | Gmail only for the live gate. Local consent, fetch and unread-state evidence retained. |
| Phase 07 prerequisite | PASS locally | Audited previous worker, cursor, checkpoint, recovery and replay tests. Reused the same pipeline and removed the temporary single-account restriction. |
| Account identity, cap and checkpoints | PASS offline | Identity-bound OAuth, owner isolation and preserved migration records. |
| Fair scheduler, recovery and processing | PASS offline | Two real Linux prefork slots overlapped on Gmail-shaped fixtures. The case processed six acquisitions across both accounts, including pause, resume, throttle, worker restart and disconnect. |
| Owner/session security and late-task fencing | PASS offline | Explicit owner scoping, generation-bound credentials and transactional state. |
| Consolidated feed, filtering and frontend | PASS offline | Owner-scoped snapshots, pagination and replay. Temporary Vite and FastAPI endpoints verified HTTP 200 readiness, two active fixture accounts and a filtered HTTP 101 upgrade. |
| Advisory ML, read-only behavior and integrity | PASS offline | The real Linux worker reloaded the existing pinned Phase 05 bundle and processed three harmless fixtures. Read-only fixtures, privacy scoping and 44 unchanged file hashes passed. |
| Performance and resource limits | PARTIAL | Fixture workloads are bounded and do not measure provider delivery latency. |
| Two authorized real mailboxes | NOT RUN | One connected Gmail record and zero enabled monitors were observed locally. The setup guide covers the second consent and the owner-sent test messages. |
| Phase 08 overall | PARTIAL | The roadmap requires a genuine simultaneous two-mailbox verification. Phase 09 remains gated. |

### Main changed files

- `backend/alembic/versions/0004_phase08_accounts.py` and `backend/app/connectors/accounts.py` define the account migration and metadata.
- `backend/app/connectors/store.py` and `routes.py` extend account consent, actions and authorization.
- `backend/app/monitoring/` extends scheduling, guarded recovery, optional notification transports, the combined activity query and live delivery. `compose.phase07.yaml` configures the shared worker.
- `frontend/src/Mailboxes.tsx`, `MailboxOverview.tsx` and `Monitoring.tsx` expose account actions and activity.
- `backend/tests/test_multi_account.py` and `test_multi_account_integration.py` cover the new invariants and run against isolated fixture resources. Existing Phase 06/07 checks remain in the same workflows.
- Project progress, acceptance, privacy, API, provider and database documentation references are updated. Changes remain local.


## Measured Phase 08 fixture results

The host uses an AMD Ryzen 5 7235HS with 4 cores, 8 logical processors and 23.69 GiB installed RAM. The Linux test ran a two-process Celery worker on Docker Desktop. The provider transport was mocked, the monitor's configured polling fixture interval was five seconds, and the test explicitly made accounts due before sync. The worker fixture inserted 750 ms of retrieval delay and used a bounded rendezvous to establish actual overlap. The one-mailbox sample includes startup queue delay. The two-mailbox samples were taken from a warm worker. These different conditions prevent a throughput comparison.

| Stage | One active sample p50/p95 (n=1) | Parallel pair p50/p95 (n=2) |
|---|---:|---:|
| Discovery round, including transaction return | 924.31 / 924.31 ms | 423.90 / 452.63 ms |
| Queue wait | 21,975.84 / 21,975.84 ms | 1,293.10 / 2,199.55 ms |
| Fixture MIME retrieval | 765.38 / 765.38 ms | 1,683.75 / 2,613.77 ms |
| MIME parse | 3.79 / 3.79 ms | 6.89 / 10.34 ms |

Nearest-rank p95 is the maximum in each small sample. The seven fixture change-handler samples measured 0.08 ms p50 and 5.31 ms p95. A near-idle container snapshot after the acquisition batch showed 0.66% CPU and 183.8 MiB usage against a 5.788 GiB Docker limit. This is a point measurement. The run processed six unique acquisitions. Two matching payloads in different Gmail-shaped mailboxes retained separate acquisition identities with identical bytes. The fixture verified that both retrieval intervals overlapped and that the healthy mailbox progressed during the other mailbox's throttle. It verified PostgreSQL-backed checkpoints after restart.

Provider-to-verdict latency and a separate database commit-only timing were unavailable. Automatic inference was disabled in the two-account timing workload. A separate opted-in run of the existing pinned model produced three research-only `BELOW_RESEARCH_THRESHOLD` outcomes in the Linux worker. Its two cold inference samples had p50 20,177.44 ms and p95 20,963.56 ms. The single warm sample was 19.40 ms. Cold inference includes process initialization and exact bundle verification, and remains a local performance limitation. The acquired flags, provider errors and A/B identities in tests were synthetic.

## Other executed checks

- 81 backend non-integration tests passed, with five integration tests deselected. The research-enabled integration command recorded four passes and one timeout during the cold-model regression. The same cold-model regression passed by itself with an 85-second test observation window. Production task deadlines and inference assertions were preserved. Python Ruff, strict mypy (40 source files), TypeScript, ESLint and Vite production build (20 modules) passed.
- The exact documented standalone monitor command logged startup with all real monitors disabled. The temporary validation process was stopped.
- The additive migration passed against a dedicated Phase 07 schema and was applied to the local development database. Verification reported head `0004_phase08_accounts`.
- The actual Vite proxy returned HTTP 200, checked PostgreSQL/Redis readiness, and upgraded a filtered authenticated WebSocket to HTTP 101 for a synthetic two-account session.
- The 44 hashed files across five frozen dataset, model and evaluation roots matched after implementation. The sealed holdout was left sealed. No model was retrained. No credentials, raw email or private artifacts were added to Git.

## Owner update · 21 December 2026

One dedicated Gmail inbox showed two acquired, zero pending and zero failed in a live acquisition-only run, as confirmed in the owner's dashboard. The owner deferred the two-real-mailbox lifecycle and live experimental ML verification until Phase 18. Phase 08 remains PARTIAL for live acceptance. The previous local validation still stands.
