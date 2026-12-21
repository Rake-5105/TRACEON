# Testing and validation strategy

Record exact commands, versions, fixtures/data split, results and limitations in `TEST_RESULTS.md`. For Phase 02, the regression script runs synthetic fixtures without reading research files. Separately use `.\scripts\prepare-data.ps1 -VerifyOnly` to verify all local snapshot files, label joins, group isolation, counts and training statistics. A full offline rebuild verifies deterministic preprocessing against the reference digests. See [the protocol](PHASE_02.md).

## Test layers

For Phase 03 run `.\scripts\content.ps1 -Action tests` and the separate aggregate `audit` command. Fixture training and evaluation cannot clear the real benchmark gate. A real test run needs an independently trusted validation lock and is protected by a snapshot-wide exclusive marker. Preserve that marker after interruptions. See [content research checks](CONTENT_ML_REPORT.md).

- **Unit:** MIME/header/URL parsers, normalizers, feature missingness, risk fusion, calibration, RBAC decisions, idempotency keys, cursor transitions, hashing and manifest verification.
- **Adversarial parser:** malformed MIME, nested multiparts, header injection, Unicode/punycode, giant HTML, hostile filenames, polyglots, decompression bomb, giant/deep archives and timeout behavior. Tests must use safe fixtures, not execute payloads.
- **Connector contract:** fake provider responses for pagination, duplicate/out-of-order notifications, cursor expiry, subscription renewals, revoked consent, throttling, transient outage, reconnect, full reconciliation and account disconnect.
- **Provider integration:** dedicated authorized test mailboxes only; record API app/client policy and test date; never use personal mailbox data as a fixture. No real account is connected in Phase 00.
- **Pipeline integration:** manual EML and live adapter converge to same normalized feature/analysis contracts while provenance differs; preliminary/final verdict and retroactive version remain distinct.
- **Database/API:** migration round-trip; validation and limits; authorization negative tests for cross-user/tenant/mailbox, exports, audit, WebSockets and response endpoints; webhook replay/bad-auth.
- **Security:** XSS preview payloads, SSRF redirects/DNS rebinding/private IP, CSRF/session, SQL injection, token/log leakage, rate limits, archive bounds, dependency review and secret scanning.
- **Evidence:** byte-for-byte preservation, SHA-256, attachment extraction, signed-manifest validation, tampering detection, custody event order, export verification and retention behavior.
- **ML:** group/time split leakage audit, train-only transforms, frozen test, metrics/calibration, unknown/missing evidence, model load provenance, ablation and artifact rollback.
- **Reliability/performance:** worker restart, queue outage/backpressure, repeated event, database/Redis outage, retry exhaustion, provider outage, recovery and stage-wise latency/memory under stated workload/hardware.
- **Frontend:** auth, sanitized preview, data-driven states, WebSocket reconnect/resync, accessibility/responsive layout and clearly isolated demo fixtures.

## Evaluation controls

Use versioned, authorized fixtures; avoid committing raw mail. Mark synthetic samples. Freeze split IDs and preprocessing. Report results by source/time/campaign when permissible. Keep test data out of training and thresholds. Use PR-AUC and FPR/FNR alongside accuracy due to class imbalance. Performance tests define message-size distribution, hardware, concurrency and warm/cold cache.

## Release gate

Before a phase is marked complete, enumerate acceptance criteria, linked evidence/command and result. Block unsupported claims; document flakes and unresolved findings. Phase 18 must triage security issues and obtain explicit owner disposition for critical/high unresolved items. No tests have been run for the documentation-only Phase 00.
## Phase 12 regression coverage

Use local provider-shaped CSV and JSON fixtures and simulated HTTP failures, with both real integrations disabled. Test exact normalization, expiry, cache preservation, owner isolation, authenticated hunt/export, historical structured indexing and idempotent rollback. PostgreSQL and Redis/Linux Celery integration runs in generated schemas and queues. Use the existing Phase 10 MMDB and Phase 11 scanner fixtures for full acquisition regressions. See [Phase 12 results](PHASE_12_REPORT.md).

## Phase 13 regression coverage

Validate exact malicious URL/hash leads, template corroboration, shared infrastructure suppression, model cold start, Isolation Forest, historical source boundaries, owner review and retry behavior. Real PostgreSQL and Celery integration uses a disposable schema and an inert mail fixture. Browser review and real mailbox measurements are separate from API and frontend build results. See [Phase 13 test results](PHASE_13_TEST_RESULTS.md).
