# Phase 15 · API, database and access control integration

**Implementation delivered. Acceptance is PARTIAL.** The authorization policy, audit migration, admin operations endpoints and WebSocket limits are implemented for the existing local-owner architecture. Phase 16 requires separate approval.

## Entry conditions

All 10 Phase 14 evidence tests passed before implementation, including timeline consent, cross-owner denial and evidence-integrity checks. The baseline Alembic head was `0010_phase14_evidence`. All 44 protected research artifacts matched their saved digests. The first broader baseline run passed 197 tests, failed five and deselected nine because the local connector environment lacked locked Phase 13 dependencies. The existing uv lock restored those dependencies. No manifests, model bundles, frozen data or live database schema were changed.

## Implementation

- `backend/app/connectors/permissions.py` defines local role permissions. HTTP actions, evidence and intelligence exports, provider callbacks, and stream replay use the same policy. Existing owner-scoped database queries remain the resource boundary.
- `backend/app/connectors/audit.py` and `backend/alembic/versions/0011_phase15_audit.py` add the append-only operational audit table, latest-first actor index and bounded audit reader. TRACEON keeps the existing Phase 14 custody records separate.
- The existing mailbox API adds `GET /api/v1/mailboxes/operations/audit` and `GET /api/v1/mailboxes/operations/status`. [API specification](API_SPECIFICATION.md#phase-15-operations-endpoints)
- Protected settings configure `owner_roles`, `login_attempts_per_minute`, `stream_limit` and `graph_notification_requests_per_minute`. Legacy owners retain their existing capabilities. [Role matrix](RBAC_PERMISSION_MATRIX.md)
- Request auditing uses sanitized route templates, status, event IDs and correlation. The stream cap and its cleanup are per API process. Existing public health shapes and frontend interfaces remain compatible.

## Validation evidence

The targeted access, evidence, monitoring and multi-account suites passed **35 tests**. The isolated PostgreSQL run passed **three tests**, covering upgrade and rollback, preservation of a legacy session and acquisition, immutable operations and evidence rows, concurrent custody writes and database deduplication. The query plan used `ix_mailbox_audit_actor_time` for the 30-row audit read. Over 4,000 synthetic audit records, 25 host-side query timings measured **20.868 ms p50 and 46.059 ms p95**, including connection round-trip and row retrieval. These timings cover the database read only.

The final non-integration run passed **205**, deselected **10**, and emitted one existing Starlette warning. Ruff and strict mypy passed on the checked source. TypeScript, ESLint and Vite production build passed. The disposable network-denied scanner passed **one test** covering the OCR, QR, document, archive and malformed-message fixtures. The unified setup preflight and Compose config check passed using unused validation ports. [Security test results](SECURITY_TEST_RESULTS.md)

The first full infrastructure run used an existing worker image and reported six passes, three worker timeouts and one skipped scanner fixture. After rebuilding the worker from the current checkout, the infrastructure rerun passed all **nine** selected tests, with **206** deselected. It used disposable PostgreSQL, Redis and a dedicated Docker network. The scanner ran separately and passed, giving **10 integration passes** across the two final runs. Existing Starlette and Alembic deprecation warnings remained.

The isolated Windows source-only checkout initialized a new database at `0011_phase15_audit`. Local owner sign-in through Vite produced an audit event that the administrator read through the new endpoint. Repeat setup kept all six managed service identities, and a subsequent stop and restart restored PostgreSQL and Redis readiness. The synthetic owner used the real ACL initializer and test-supplied terminal input. No live OAuth consent or second physical machine was involved.

In the synthetic ASGI/SQLite fixture, 25 warm authenticated calls to each endpoint measured **8.940 ms p50 / 10.856 ms p95** for the session and **9.727 ms p50 / 11.771 ms p95** for the audit list. The standalone permission check measured **236.4 ns p50 / 282.2 ns p95** per operation across 20 batches of 10,000. These measurements characterize the local fixture. The two routes perform different queries, so their timing difference does not isolate authorization cost.

## Acceptance

| # | Criterion | Status | Scope |
|---|---|---|---|
| 1 | API contract documentation and validation | PARTIAL | Existing phase contracts and OpenAPI are available. A route-by-route schema conversion was not performed. |
| 2 | Additive migration and existing data preservation | PASS | Disposable PostgreSQL upgrade and downgrade preserved Phase 14 records. |
| 3 | Authentication and session lifecycle | PASS | Local fixtures cover credentials, rate limiting, rotation, expiry, logout and CSRF. |
| 4 | Central role permissions | PASS | Local permissions are checked at existing API entry points. |
| 5 | Cross-owner mailbox isolation | PASS | Independent synthetic owners could access only their scoped mailbox resources in the exercised paths. |
| 6 | Unauthorized record reads and evidence exports | PASS | Viewer export and cross-owner evidence routes were denied locally. |
| 7 | WebSocket subscription and replay | PASS | Local fixture coverage includes cross-owner denial, revocation, origin and capacity. |
| 8 | Provider notification controls | PARTIAL | Local consent, subscription and notification fixtures. Live coverage is pending. |
| 9 | API validation and limits | PARTIAL | Existing input bounds plus new audit, login, stream and Graph limits. No shared deployment-wide limiter. |
| 10 | Audit logging and redaction | PARTIAL | Sanitized events and immutable rows passed. Audit persistence remains best effort. |
| 11 | Monitoring and forensic regression | PASS | Local and isolated infrastructure fixture regressions passed. |
| 12 | Unified setup | PASS | Fresh local startup, authenticated audit through Vite, repeat startup and restart passed on the test host. |
| 13 | Backend and frontend regression | PASS | Final backend, infrastructure and frontend regression checks passed. |
| 14 | Protected artifact integrity | PASS | All 44 saved hashes matched before and after changes. |
| 15 | Critical authorization bypass review | PARTIAL | Local negative tests cover the listed paths. Broad independent security validation is pending. |

Audit storage is best effort relative to the originating transaction. Stream limits and login throttling are process-local. Detailed operations status reports dependency and configuration availability. It does not measure live worker, scanner and feed health separately. Existing fixture checks do not establish exhaustive endpoint-level isolation or readiness for production. Live mailbox and browser evidence verification is deferred to Phase 18 as a mandatory acceptance criterion. The Phase 18 test must exercise dedicated-mailbox consent, provider capture, timeline access and revocation, integrity verification and controlled export.

## Windows verification

```powershell
uv sync --project backend/phase06 --locked --python 3.12
Push-Location backend
.\phase06\.venv\Scripts\python.exe -m alembic heads
.\phase06\.venv\Scripts\python.exe -m ruff check app
.\phase06\.venv\Scripts\python.exe -m mypy app
.\phase06\.venv\Scripts\python.exe -m pytest -q -m 'not integration'
# With PHASE07_TEST_DATABASE_URL and PHASE06_TEST_DATABASE_URL pointing to disposable PostgreSQL
.\phase06\.venv\Scripts\python.exe -m pytest -q -s tests/test_phase15_postgres.py tests/test_evidence_integration.py tests/test_connector_postgres.py
Pop-Location
.\scripts\frontend-npm.ps1 run typecheck
.\scripts\frontend-npm.ps1 run lint
.\scripts\frontend-npm.ps1 run build
# Normal startup on an authorized installation
pwsh -File .\setup.ps1
```
