# TRACEON Phase 13 · Campaign correlation and behavioral intelligence

**Implemented. Overall acceptance is PARTIAL.** TRACEON now builds mailbox-local campaign leads from corroborated evidence, derives consented behavior baselines and supports analyst review in the mailbox UI. Fixture validation establishes technical behavior. Live campaign quality, behavioral false-positive rates and the live owner browser walkthrough remain open.

## Existing project and compatibility

Reviewed the project contract and relevant Phase 01–12 requirements, setup, results and specifications. Traced the provider-neutral manual and monitored acquisition paths, bounded MIME parser, owner and generation checks, PostgreSQL acquisition identity, encrypted Phase 09/10 reports, Phase 11 scanner result, pinned research verdict and Phase 12 indicator index. Phase 12 was the baseline commit. Earlier acquisitions preserve provider provenance and prior findings, while most raw message content was intentionally transient. Phase 13 can recover selected retained Phase 12 sightings for an older acquisition. It cannot reconstruct historical text or mailbox communication where those inputs were never authorized or captured.

Phase 01 local services and checks, Phase 02 extraction, Phase 03–05 research boundaries, Phases 06–08 read-only mailbox and recovery behavior, Phases 09–11 forensic and scanner limits, and Phase 12 source-aware history carry forward. The Phase 03 gate, TREC7 and prior evaluation records were untouched. The optional private pinned Phase 05 integration artifacts were unavailable in this checkout, so validation used the acquisition-only worker.

## Delivered implementation

| Area | Files and behavior |
| --- | --- |
| Feature snapshot | `backend/app/insights/features.py` reuses MIME, header and Phase 12 normalization. It collects bounded mailbox-keyed claims and similarity features and references validated Phase 09–12 observations. |
| Graph and behavioral models | `backend/app/insights/analysis.py` implements NetworkX, indexed candidate postings, bounded DBSCAN and explainable edge admission. The same module computes a chronological feature baseline, deterministic rules and an optional Isolation Forest when history and variation support it. |
| Database and services | `backend/app/insights/schema.py`, `store.py` and additive Alembic `0009_phase13_insights` persist opt-in, encrypted features/profiles, traceable memberships and edges, anomaly evidence and review. |
| Pipeline | Existing connector store and monitoring processor save optional snapshots. Phase 12 leased maintenance processes due profiles and campaign work in the existing queue. Existing results remain separate and are read by reference. |
| API and UI | `backend/app/insights/routes.py`, FastAPI router registration, `frontend/src/Insights.tsx`, mailbox integration and a small style addition expose status, campaign search, evidence graph, timeline, behavioral comparisons and review. |
| Dependencies | `backend/phase06/pyproject.toml` and its lock add NetworkX 3.6.1 for graph operations and scikit-learn 1.10.0 for DBSCAN and Isolation Forest. NumPy, SciPy, cloudpickle, joblib, narwhals and threadpoolctl enter through the resolved dependency closure. No stored model artifact is deserialized by Phase 13. |
| Tests | `backend/tests/test_insights.py`, parameterized Linux Celery validation in `test_intelligence_integration.py`, and the expected revision in `test_health.py`. |
| Docs | Added Phase 13 architecture, setup, API, report and test results, and updated architecture/API/schema, security, threat model, testing, progress, roadmap, README, changelog and phase authorization. |

The [architecture](PHASE_13_ARCHITECTURE.md) defines graph strength, evidence sufficiency, clustering parameters, severity, behavior features, train-prefix rules, cold start, retention and resource caps. The [API](PHASE_13_API_DOCUMENTATION.md) defines consent, rebuilding, historical indexing, review and pagination. Browser controls use the existing mailbox owner and CSRF boundary. No new frontend dependency was required.

## Boundaries and next phase

Phase 13 never confirms a lead automatically or rewrites a prior threat verdict. Shared ISP/cloud infrastructure, sender domains and common text are insufficient to establish a campaign by themselves. Analysts can still observe false links, especially when a genuine indicator appears in a widely forwarded discussion. Treat cluster severity as triage and Isolation Forest output as an uncalibrated deviation. Archive-size and MIME limits continue to come from Phase 11.

The implemented profile uses Inbox acquisition observations. It does not cover calendar holidays, outbound activity, rich payment semantics or provider-native thread identifiers. Source addresses and SMTP relay ownership remain claims unless existing attestation supports them. The graph uses keyed observations and can show attachment hashes and source evidence types without storing or displaying filename or attachment payload. The dashboard is bound to one mailbox at a time. Historical indicators require prior Phase 12 capture or explicit re-indexing. No mail-derived network enrichment or cross-mailbox behavioral modeling is used.

Before Phase 14, approve evidence retention and key lifecycle, access/export policy and custody event semantics. Determine whether raw evidence collection is authorized and how Phase 13 references should survive retention changes. Keep the deferred live mailbox and research gates separate.

## Acceptance checklist

| Criterion | Status | Evidence or limitation |
| --- | --- | --- |
| Campaigns use acquired email records | PASS locally | Parsed inert mailbox acquisitions drive persisted leads, with live traffic unverified. |
| NetworkX graph | PASS | Stored evidence links and typed graph detail exercised through the owner API. |
| Similarity-based correlation | PASS | Shared-template admission and negative common-infrastructure fixtures. |
| DBSCAN | PASS | Bounded precomputed-distance grouping and unrelated/noise cases. |
| False association controls | PARTIAL | Shared-IP and newsletter-style fixtures remain ungrouped. No representative live false-link rate is available. |
| Acquisition traceability | PASS | Links retain source IDs, policy, timestamps, classified indicator references and original analysis context. |
| Secured campaign detail and review | PASS | CSRF, authentication, history, search, review and cross-owner denial exercised. |
| Behavioral profiling | PASS locally | Observed acquisition fixtures and scoped baseline projection. Live histories unverified. |
| Isolation Forest | PASS | Deterministic fitting and outlier evidence on sufficient chronological fixtures. |
| Cold start | PASS | Insufficient/low variation states and baseline gating. |
| Explainable findings | PASS | Observed and expected values, category, method and analyst disposition. |
| Mailbox isolation | PASS locally | Scoped joins, generation-bound capture, foreign owner denial and review protection. |
| Migration and durability | PASS | Additive Phase 12 → 13 upgrade preserved an acquisition. Redis and Linux Celery produced the expected intelligence revisions and Phase 13 lead in an isolated schema. |
| Frontend consumes real APIs | PARTIAL | Typed API integration and successful build. A browser walkthrough against a live test mailbox was not run. |
| Prior phase regression | PARTIAL | Local automated coverage. Live mail, live feeds and the optional private research profile remain unverified. |
| Automated tests | PASS | 187 non-integration and 8 integration tests passed. See [test results](PHASE_13_TEST_RESULTS.md) for counts, timings and preliminary failures. |
| Documentation | PASS | Setup, architecture diagrams, API contract, test record and compatibility limits recorded. |
| Evidence integrity of report | PASS | Fixture, live and unavailable evidence are distinguished. |
