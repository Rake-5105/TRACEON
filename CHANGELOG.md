# Changelog

All notable project changes are recorded here.

## Phase 09 — Header forensics

- Added an offline header parser for local EML and opted-in mailbox acquisitions, with exact-byte digests and indexed, trust-labelled observations.
- Added encrypted structured results, a mailbox-scoped forensic panel, and a versioned IP indicator contract for Phase 10. Reports use a fixture-only DKIM verifier and explicitly mark unavailable protocol evidence.
- Deferred Phase 08's live two-mailbox and live experimental ML gates to Phase 18 by owner decision.

## Phase 04 — Offline URL and metadata research

- Trained and calibrated logistic regression, Random Forest and XGBoost on the frozen URL benchmark. Locked and evaluated the forest once. [Report](docs/PHASE_04.md) documents collection bias and limitations.
- Added typed metadata findings, offline URL/batch/EML interfaces and 24 tests. Preserved the Phase 03 fixture classifier. Deferred supervised metadata.

## Phase 03 — Email content classification (partial)

- Added an offline email audit, sparse word and character experiments, group-separated calibration, validation selection, locked evaluation, aggregate plots and integrity-checked local JSON inference.
- Ran the [synthetic verification](docs/CONTENT_ML_REPORT.md). Preserved the real holdout because the available labels cannot separate unrelated spam from phishing.

## Phase 02 — Dataset engineering and shared feature contracts

- Added verified offline preparation for two separate licensed releases, content and URL contracts, bounded MIME parsing, group-aware splits and training-only statistics.
- Added synthetic fixtures, an independent snapshot verifier and an aggregate manifest. See [Phase 02 results](docs/PHASE_02.md) for source, date and label limitations.

## Phase 01 — Environment and repository foundation

- Applied the approved Phase 00 sequence, sync checkpoint, provider scope and ML dependency corrections.
- Added the local Compose services, FastAPI health/version foundation, PostgreSQL/Alembic baseline, Redis/Celery diagnostic worker and React/TypeScript/Vite status page.
- Added locked Python/npm dependencies, Windows PowerShell scripts, local-only configuration guidance and Phase 01 verification evidence.
- Initialized a local Git repository on `main`; no commit or remote was created.
- On 2026-12-16, aligned the Windows project runtime and Docker frontend on Node.js 26.15.0 LTS with npm 11.21.3. Preserved all locked dependency records and the Windows default runtime. Added runtime and Vite proxy checks to the validation script.
- Phase 01 passed all 20 criteria. See [progress](docs/PROGRESS.md) and [test results](docs/TEST_RESULTS.md).

## Phase 00 — Master blueprint

- Established documentation blueprint, architecture, security model, research strategy, API and data concepts, connector design, roadmap and persistent agent instructions.


## Phase 07 local monitoring

- Added explicit monitoring controls, provider reconciliation, durable leased work, separate Linux acquisition worker and owner-scoped event replay.
- Added optional Gmail Pub/Sub, Microsoft Graph basic webhook, IMAP IDLE assistance, and pinned CPU research inference.
- Added [monitoring setup](docs/PHASE_07_MONITORING_SETUP.md) and [validation evidence](docs/PHASE_07_REPORT.md).


## Phase 08 multi-account monitoring

- Added explicit additional-account consent, identity-bound reauthorization, durable per-mailbox recovery, and a shared fair scheduler.
- Added owner-scoped mailbox activity, filtering and replay plus independent pause, resume, rename and disconnect controls.
- Recorded the owner's completion of the Phase 06 live prerequisite while keeping the Phase 08 live demonstration separate.
## Phase 12 — Threat intelligence and retroactive detection

- Added independently disabled inbound URLhaus and AbuseIPDB adapters, local source-aware cache, expiry and owner-local findings.
- Added opt-in historical indicator indexing, durable reassessment, owner-scoped API and redacted exports. Existing research predictions remain separate.
- Added PostgreSQL migration and fixture coverage. See [Phase 12 results](docs/PHASE_12_REPORT.md).

## Phase 13 — Campaign correlation and behavioral intelligence

- Added opt-in mailbox-local lead graphs, corroborated template matching and bounded DBSCAN.
- Added chronological behavioral baselines, interpretable rules and gated CPU Isolation Forest.
- Added owner-scoped review APIs, a mailbox intelligence panel and additive migration `0009_phase13_insights`. See [the setup guide](docs/PHASE_13_SETUP.md).
## Phase 14 — Evidence vault and forensic timeline

- Added opt-in exact EML and attachment preservation, custody, verification, canonical manifests, evidence timeline and controlled ZIP export.
- Added a mailbox Evidence vault panel and additive migration. See [setup](docs/PHASE_14_SETUP.md) and [validation](docs/PHASE_14_REPORT.md).
# Phase 15 · API, database and access controls

- Added local role permissions, configurable login and live stream limits, owner-scoped audit reads and an administrator operations summary.
- Added the append-only audit migration `0011_phase15_audit`. Phase 14 timeline consent passed its local regression. The outstanding live evidence workflow is mandatory in Phase 18.

## Phase 16 · Local threat response

- Added advisory recommendations, versioned mailbox policies, approval-gated local quarantine and restoration, incident reviews, exact indicator lists and separate analyst feedback.
- Migration `0012_phase16_response` adds append-only response policy and history records. Provider connectors retain their read-only grants.
