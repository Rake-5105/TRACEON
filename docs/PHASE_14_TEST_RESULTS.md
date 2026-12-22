# Phase 14 validation

- **197 non-integration tests passed**, nine deselected, zero skipped, in 114.58 s. The evidence fixtures tested exact EML and decoded bytes, duplicate preservation, metadata and ZIP, origin/CSRF and owner scoping, custody tampering, manifest tampering, attachment signatures, invalid/oversized EML and status preservation after byte damage.
- **9 integration tests passed**, 197 deselected, zero skipped, in 161.20 s. Tests used disposable PostgreSQL schemas, real Redis and Linux Celery, public GeoIP fixtures and a disposable network-denied scanner. The Phase 13 → 14 migration retained the source acquisition. PostgreSQL serialized eight concurrent custody writes and its immutable table triggers refused changes to the custody log and original digest. The fixture scanner stopped after validation.
- Ruff and strict mypy passed on 78 application files. TypeScript, ESLint and Vite production build passed, with 26 transformed modules. Compose validated and the monitoring and attachment scanner images built.
- These results precede the final narrow timeline change that respects Phase 13 consent for inferred links. The run of the new assertion and revised-source checks could not start because automatic approval review hit a usage limit. The existing warnings were Starlette TestClient and Alembic configuration deprecations.
- Live provider evidence capture, the live browser workflow and the optional private research profile were not run. The development schema was not upgraded during validation.

## Phase 15 entry check

From `backend`, `.\phase06\.venv\Scripts\python.exe -m pytest -q tests/test_evidence.py` passed **10 tests** in 30.32 seconds with one existing Starlette warning. The run exercised the final consent guard, cross-owner denials and evidence integrity. The outstanding live mailbox and browser evidence workflow is mandatory in Phase 18.
