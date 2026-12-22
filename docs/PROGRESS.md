# Project progress

Updated on 2026-12-22 (Asia/Calcutta)

## Developer onboarding

The unified Windows setup entry point is available. It reuses the existing setup and private provisioning scripts, supports isolated validation ports and separates optional worker profiles from mailbox consent. See [unified setup](UNIFIED_SETUP.md) and [validation](SETUP_VALIDATION_REPORT.md).

Team onboarding can reuse an existing Google OAuth Web client. Setup prompts for the private export when Gmail is unconfigured, validates the local callback and imports the two application credentials. Owner accounts, vault keys, databases and mailbox grants are provisioned locally. Each teammate authorizes their own dedicated test mailbox.

## Current phase

**Phase 16 implemented. Acceptance is PARTIAL.** The local response workflow, reversible TRACEON quarantine, incident state, analyst feedback and mailbox indicator lists are implemented. The backend, infrastructure and frontend regressions passed. Provider mutations are unavailable. See the [Phase 16 report](PHASE_16_REPORT.md) for results and the remaining live and provider integration requirements.

**Phase 15 implemented. Acceptance is PARTIAL.** Local role permissions, operational audit, administrator status, WebSocket limits and Graph notification budgeting are implemented. The pre-implementation Phase 14 timeline-consent check passed. See the [Phase 15 report](PHASE_15_REPORT.md) for validation and outstanding acceptance checks.

**Phase 14 implemented. Acceptance is PARTIAL.** The encrypted vault, custody chain, verification, forensic timeline and export are implemented. All 10 local evidence tests passed on the final consent guard. The owner made outstanding live mailbox and browser evidence verification mandatory for Phase 18. See the [report](PHASE_14_REPORT.md) and [setup guide](PHASE_14_SETUP.md).

**Phase 13 implemented. Acceptance is PARTIAL.** Mailbox-scoped graph leads, behavior baselines, review and frontend integration are implemented. Live campaign and mailbox profiling validation remain open. See the [Phase 13 report](PHASE_13_REPORT.md) and [setup](PHASE_13_SETUP.md).

**Phase 12 implemented. Acceptance is PARTIAL.** Owner-scoped indicator capture, historical reassessment, JSON/CSV export and optional inbound feed adapters are implemented. PostgreSQL, Redis and Linux Celery fixture checks passed. Live credentialed feeds and research-profile regression remain unverified. See the [Phase 12 report](PHASE_12_REPORT.md) and [intelligence specification](THREAT_INTELLIGENCE_SPEC.md).

**Phase 11 implemented. Acceptance is PARTIAL.** The isolated scanner provides static attachment inventory, OCR/QR and offline extracted URL indicators. Live mail, scanned-PDF rendering, AV and attachment-specific learned scoring remain unverified or deferred. See the [Phase 11 report](PHASE_11_REPORT.md) and [setup](ATTACHMENT_ANALYSIS_SETUP.md).

**Phase 10 implemented. Acceptance is PARTIAL.** TRACEON includes offline City/Country and ASN lookup, mailbox consent, scoped results and a local geographic visualization. Public test MMDBs exercised the real reader. Owner-supplied licensed databases remain unconfigured. See the [Phase 10 report](PHASE_10_REPORT.md) and [setup](GEOLOCATION_SETUP.md).

**Phase 09 implemented on 21 December 2026.** Header forensics works with local EML and explicitly opted-in test acquisitions. Durable raw-header retention, live provenance and the broader independent protocol checks remain open. See the [Phase 09 report](PHASE_09_REPORT.md).

**Phase 08 implemented on 20 December 2026. The two-real-mailbox acceptance gate is pending.** The PostgreSQL migration and real Linux concurrency fixture passed. See the [Phase 08 report](PHASE_08_REPORT.md) and [two-mailbox setup](PHASE_08_MULTI_ACCOUNT_SETUP.md). The owner demonstrated one real Gmail inbox with two acquired, zero pending and zero failed in acquisition-only mode. The full two-real-mailbox lifecycle and live experimental ML are deferred to Phase 18 by owner decision. The prior Phase 07 live status remains in its original report.

**Phase 07 local implementation complete. Live acceptance pending.** The background monitor, leased processing, advisory worker and committed event replay are implemented. See [results and limitations](PHASE_07_REPORT.md) and [start, stop and live validation](PHASE_07_MONITORING_SETUP.md).

## Phase 06 checkpoint

**Phase 06 COMPLETE by owner confirmation on 20 December 2026.** Gmail live consent, acquisition and unread preservation also have local evidence. The local login now defaults to two hours and displays its expiry. Saved provider credentials are separate from the local session. The owner closed the dedicated Gmail live gate. Steps beyond the earlier consent, acquisition and unread observation have owner-confirmed status and no new agent-captured logs. Graph and IMAP passed fixture tests. See [implementation report](PHASE_06_REPORT.md) and [local setup](PHASE_06_PROVIDER_SETUP.md).

Phase 06 prevented repeat consent for a connected Gmail or Graph provider. Phase 08 adds a deliberate Add mailbox action and prevents duplicates by verified account identity. The manual test inbox preview offers five or ten messages.

## Phase 04.5C and 05 checkpoint

**Phases 04.5C and 05 experimental research PASS. Independent validation pending.** The opt-in weak-label profile fitted three MeAJOR content models and selected LinearSVC. Phase 05 fitted three logistic fusion variants and compared them once on TREC6 after locking thresholds. URL fusion improved F1 at a higher false-alert rate. Combined fusion had lower overall F1 than content alone. Offline EML explanations passed. The independent Phase 03 gate and sealed TREC7 data remain preserved. Deployment is withheld. See [content training](PHASE_04_5C_REPORT.md) and [fusion comparison](PHASE_05_REPORT.md).

## Phase 04.5B checkpoint

The workflow reconciled 57,125 development rows and prepared a private batch of 50 training messages in 50 groups. Human review is optional for this experimental profile and still applies to the separate verified-label path. See [pilot report and reviewer instructions](PHASE_04_5B_REPORT.md).

## Phase 04.5A checkpoint

The owner reviewed the dataset and ML audit and authorized the local preparation pilot. The audit counted 54,353 retained complete proxy intersections and identified additional link overlap. See [dataset and ML audit](PHASE_04_5_DATASET_AUDIT.md).

## Phase 04 checkpoint

**Phase 04 research PASS. Operational use withheld.** The owner authorized the independent URL and metadata work. [Report](PHASE_04.md), [URL card](URL_MODEL_CARD.md) and [metadata reference](METADATA_RULES.md) document the real three-model comparison, locked forest test, coverage and severe collection bias. Two reserved-domain examples were flagged. Supervised metadata is deferred because there are no independently verified email groups or original header sets. The URL test opportunity is consumed. Preserve the lock and marker.

## Phase 03 checkpoint

**Phase 03 is PARTIAL.** The owner approved Phase 02 and authorized offline email content classification. The [Phase 03 report](CONTENT_ML_REPORT.md) and [model card](MODEL_CARD.md) distinguish the genuine dataset audit from synthetic software checks. The real label gate remains closed. The verified benchmark does not separate unrelated spam reliably. No real model was fitted and no real test predictions exist. The next dependency is independent review of labels for the frozen IDs.

## Phase 02 checkpoint

**Phase 02 dataset engineering and shared contracts passed the documented roadmap checks.** The owner reviewed and approved Phase 01. This implementation follows the owner's Phase 02 message, roadmap, registry, testing and ML strategy. No separate Phase 02 specification was present in the supplied attachments.

| Acceptance area | Evidence |
|---|---|
| Authorized sources and quality | [Registry](DATASET_REGISTRY.md) records two CC BY 4.0 releases, source and label discrepancies, collection bias and local restrictions. |
| Shared parsing and feature contract | `app.features` v1.0.0 covers RFC bytes, decoded text, optional header observations, offline URL features and fixed numeric transforms. 14 synthetic parsing and extraction fixtures passed. |
| Leakage controls | 99,560 email records and 235,370 URLs retained in independent tasks. No overlaps in the tracked identities or grouping keys. Email families and later test year are separated. |
| Reproducibility | Two full runs produced the same 18 file digests for snapshot `34cdf538d403acc7`. The verifier reconciled every source row and training statistic. Eight additional research fixtures passed. |
| Regression | Phase 01 services, authenticated proxy, frontend build, Alembic, Redis and actual Linux worker diagnostic passed. See [test results](TEST_RESULTS.md). |

Read the [implementation and validation report](PHASE_02.md) before interpreting the data. Email targets are publisher claims with uncertain spam/phishing boundaries. The URL corpus has substantial HTTPS bias. Campaign identities and independently adjudicated labels remain unavailable. No model was trained.

## Approved Phase 01 checkpoint

Phase 01 passed all 20 acceptance criteria. Windows project commands and the Compose frontend use Node 26.15.0 with npm 11.21.3. See [the final validation record](TEST_RESULTS.md#phase-01--final-validation-on-2026-12-16).

## Phase 00 corrections applied

- The architecture sequence now keeps the React client on authenticated FastAPI REST/WebSocket interfaces; workers persist results; the outbox relay publishes only after commit; API authorization gates notifications. The frontend never connects to PostgreSQL.
- Provider event IDs, observed provider history/change hints, successfully committed checkpoints and pending/retrying/failed processing states are distinct. Checkpoint advancement is atomic with durable processing. Transactional outbox, idempotency and reconciliation remain requirements.
- The final core provider scope remains Gmail/Google Workspace, Outlook/Microsoft 365 and generic IMAP. One provider is sufficient for the first live-monitoring milestone.
- Shared parser/feature contracts precede dependent model training. Phase 05 permits initial fusion on available validated features; Phase 19 repeats full hybrid evaluation and ablation after the required engines are implemented.
- Owner-approved baseline decisions D-012 through D-019 are in `DECISIONS.md`.

## Implemented

- Windows PowerShell environment audit and repeatable scripts for setup, start, stop, health and checks.
- Python 3.12 backend with FastAPI live/ready/version routes, startup configuration validation, PostgreSQL pool, Redis client, structured redacted logging, request correlation IDs, safe error responses and development-only OpenAPI.
- PostgreSQL 18.7 Compose database with dedicated non-superuser app role, persistent named volume, health check, SQLAlchemy and verified Alembic baseline. Existing native PostgreSQL on 5432 was left untouched; Compose uses 5433.
- Redis 7.4 with password, AOF and health check, and a Linux Compose Celery worker using JSON serialization, bounded task limits/retries and diagnostic task.
- React/TypeScript/Vite status page; all displayed version/readiness values come from live API responses through a same-origin authenticated proxy.
- Exact Python and npm dependency lockfiles; `.env.example`, generated ignored local `.env`, `.gitignore`, `.gitattributes`, Compose configuration, service Dockerfiles and future-phase placeholder docs.
- Local Git repository initialized on `main`, with no commit or remote. `.env`, virtualenv, node_modules, build output and evidence paths were verified ignored.
- `docs/ENVIRONMENT_SETUP.md` and Phase 01 updates to project docs.

No email monitoring, provider OAuth, mailbox acquisition, email detection, ML training, external threat intelligence or evidence processing was implemented.

## Environment and service evidence

See [environment setup](ENVIRONMENT_SETUP.md) for versions and commands. The Windows project wrapper uses a verified portable runtime in `.tools/`. The Windows default remains Node 25.9.0 with npm 11.12.1 for other projects. Compose published PostgreSQL on loopback port 5433, Redis on 6380, FastAPI on 8000 and Vite on 5173. The Linux worker has no published port.

The native PostgreSQL service on port 5432 was not modified. Docker Desktop was installed but its engine was initially stopped; the existing Docker Desktop was started for local validation. Docker Compose config validation, builds and startup succeeded. No system-wide software installation or Windows execution policy change was made.

## Phase 01 acceptance status

| # | Criterion | Status | Evidence / limitation |
|---:|---|---|---|
| 1 | Phase 00 docs preserved/corrected | PASS | Architecture, sync, provider scope and ML dependency corrections applied. |
| 2 | Windows environment inspected | PASS | `scripts/check-environment.ps1`; details in `ENVIRONMENT_SETUP.md`. |
| 3 | Compatible runtimes selected | PASS | Python 3.12.10 and Node 26.15.0 LTS. Windows and Docker agree on Node and npm. All 135 declared dependency engine ranges accepted this version. |
| 4 | Dependencies reproducibly locked | PASS | `uv lock --check` and strict `npm ci` passed. Only the npm root engine metadata changed. All 186 locked dependency records are identical. |
| 5 | FastAPI starts | PASS | Compose API healthy at 127.0.0.1:8000. |
| 6 | PostgreSQL reachable | PASS | Actual SQL probe and integration test passed. Catalog checks confirmed a dedicated non-superuser app role. |
| 7 | Alembic verified | PASS | Upgrade on the current development database exited 0. `alembic current` and the integration test confirmed `0001_phase01_baseline`. |
| 8 | Redis reachable | PASS | Authenticated `PING` returned `PONG`. Live API and integration checks passed. |
| 9 | Real Celery task round trip | PASS | Worker executed diagnostic through Redis; task ID recorded in `TEST_RESULTS.md`. |
| 10 | Frontend starts | PASS | Compose frontend responds HTTP 200 on 127.0.0.1:5173. |
| 11 | Frontend shows real backend status | PASS | Vite served live API responses. Edge rendered all three Available cards, version 0.1.0, a successful check time and ready state. |
| 12 | Compose config validated | PASS | `docker compose config --quiet`, build and startup succeeded. |
| 13 | Backend tests | PASS | 8 unit + 1 infrastructure integration test passed. One upstream Starlette/httpx deprecation warning. |
| 14 | Frontend typecheck/lint/build | PASS | All three passed under project Node 26.15.0. The Linux frontend production build also passed. |
| 15 | Start/stop documented | PASS | README, environment guide and PowerShell scripts; stop preserves volumes. |
| 16 | Secrets/private paths excluded | PASS | Ignore checks covered `.env`, the portable runtime, build output and private data paths. No generated credential matched a Git candidate or production asset. |
| 17 | Local Git initialized | PASS | Branch `main`; no remote or commit. |
| 18 | Docs and implementation consistent | PASS | Current API, security, architecture, runtime and test results documented. |
| 19 | No false ML/email claims | PASS | No email/model functionality implemented; scope and gaps explicit. |
| 20 | Issues and blocked checks recorded | PASS | The Node prerequisite is resolved. The test warning, browser capture fallback and audit limits are documented. No required check is blocked. |

## Remaining work and next phase boundary

The Starlette TestClient deprecation remains a maintenance item. The license metadata review and npm audit have limited scope. A separate Python vulnerability audit and distribution notice review remain open before distribution. The initial migration contains no domain tables. Production identity and authorization, multi-account monitoring and complete provider validation remain open. Phase 07 implements the initial local outbox, cursor recovery and WebSocket path.

**Stop before Phase 17.** Phase 18 must record independent evidence for the deferred Phase 08 two-mailbox lifecycle, live experimental ML, outstanding browser evidence workflows and the live local response workflow on a dedicated mailbox. Any provider-side response acceptance also requires an implemented adapter and explicit write consent. Preserve all held-out evaluation records and existing model artifacts.
