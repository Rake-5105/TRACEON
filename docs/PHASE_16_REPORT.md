# Phase 16 · Threat response and reversible local quarantine

**Implemented locally. Overall acceptance is PARTIAL.** TRACEON can recommend a response, create an incident, and execute reversible local quarantine after explicit approval. Gmail, Microsoft Graph and IMAP remain read-only. The application shows provider-side response as unavailable.

## Baseline and architecture

Phase 15 was already present in the worktree and was preserved. Before Phase 16 implementation, the Alembic head was `0011_phase15_audit`. The non-integration baseline reported **205 passed and 10 deselected**. All 44 protected dataset, evaluation and model files and all three saved private-configuration baselines matched.

Phase 16 reuses the existing local owner session, roles, CSRF controls, mailbox-generation checks, analytical observations, evidence vault and audit table. The new `0012_phase16_response` migration adds mailbox policies, response requests, quarantine flags, incidents, exact indicator lists and response history. Composite keys bind acquisitions to their mailbox. PostgreSQL append-only triggers protect policy versions and history. The operational mutation, outcome and audit event commit together. The Phase 14 evidence chain remains separate.

The existing mailbox panel gained an expandable local response view with dry run, policies, approval, restoration, incident updates, lists and recent history. The API also offers cursor-paginated history and acquisition filtering. No separate application service or new dependency was added.

## Files and workflows

| Area | Files |
| --- | --- |
| Local recommendation and policy | `backend/app/response/recommend.py`, `store.py`, `routes.py` |
| Database integrity | `backend/app/response/schema.py`, `backend/alembic/versions/0012_phase16_response.py`, connector schema and migrated fixtures |
| Integration | API registration in `backend/app/main.py`, manual acquisition guard in `backend/app/connectors/store.py`, and `frontend/src/LocalResponse.tsx` in the mailbox panel |
| Regression | `backend/tests/test_response.py`, `test_response_postgres.py` and existing migration and provider fixtures |

Use the [response engine and API](RESPONSE_ENGINE.md), [policy and approval rules](RESPONSE_POLICY.md), [quarantine workflow and provider limitations](QUARANTINE_AND_RESTORATION.md), and [incident and feedback guide](INCIDENT_MANAGEMENT.md).

Restoration clears the local flag under approved policy and leaves evidence bytes and incident history intact. Failed execution transactions can be retried without duplicating a committed outcome. No provider request can be issued by the local response workflow, so no provider state is inferred after failure.

## Validation record

- The first infrastructure run passed nine cases and failed two legacy PostgreSQL fixtures that bypassed the migration creating the composite acquisition key. Both fixtures now apply the production Alembic chain in disposable schemas. The rerun passed **11 integration tests**, with **217 deselected**, using real PostgreSQL, Redis, Linux Celery and a network-denied scanner. It covered the Phase 15 upgrade, prior evidence, concurrent response execution and worker recovery.
- The final non-integration regression passed **217 tests**, with **11 deselected**. A first run of the history pagination assertion expected two entries on the final page, which correctly returned one. The corrected test passed in the final full run and in the focused **12-test** response suite. Existing Starlette and Alembic deprecation warnings remain.
- Unified setup passed the Phase 15 → 16 upgrade in the separate Windows fixture, restored database and Redis readiness after stop/restart, and reused all six managed identities on a repeat launch. Local owner login worked through the Vite proxy. No live provider consent was exercised.
- Ruff, strict mypy, frontend type checking, ESLint and the Vite production build passed. Git whitespace validation passed.
- All **44 protected artifacts** and **three saved private configuration baselines** matched after validation. Migration and restart operated on the isolated fixture database. The operational database was left at its existing state.

## Acceptance status

| # | Criterion | Status | Evidence or limitation |
| --- | --- | --- | --- |
| 1 | Read-only monitoring | PASS | Existing adapters and consent scopes are unchanged. Local and isolated fixture coverage records actual behavior. |
| 2 | Explainable recommendations | PASS | Fixture coverage for threshold, missing, conflicting, corroborating and experimental outcomes. |
| 3 | Versioned policy | PASS | Default monitoring, dry-run, expiry, revision checks and separate-approver restrictions. |
| 4 | Reversible local quarantine | PASS | Approved quarantine and restore, manual-acquisition restriction and preserved records. |
| 5 | Separate provider consent and approval | DEFERRED | No adapter has provider mutation capability. |
| 6 | Provider-side reversibility | DEFERRED | Requires an approved provider write adapter and dedicated mailbox. |
| 7 | Authorization and mailbox isolation | PASS | Local viewer, cross-owner, approval and transactional ownership checks. |
| 8 | Audit failure blocks provider mutations | DEFERRED | No provider mutations exist. A failed durable audit insert rolls back the exercised local operation. |
| 9 | Duplicate action and uncertain outcome handling | PARTIAL | Concurrent local execution is idempotent. External timeout and reconciliation need a provider adapter. |
| 10 | Incident lifecycle | PASS | Local incidents, related messages from the same mailbox, severity, resolution and history are operational. Cross-owner assignment is outside the local-owner model. |
| 11 | Analyst feedback | PASS | Original stored prediction and model version remain available. No model training occurred. |
| 12 | Dry-run isolation | PASS | API previews only read previously stored records. |
| 13 | Evidence integrity | PASS | Encrypted bytes, acquisition identity and initial custody entries survive local quarantine and restoration. |
| 14 | Unified setup | PASS | An isolated Phase 15 installation upgraded, reused its services, and restarted. |
| 15 | Backend, frontend and integration | PASS | See the local regression counts and scope in the validation record. |
| 16 | Protected artifact integrity | PASS | All recorded dataset and model digests matched before and after implementation. |
| 17 | No permanent deletion or unattended response | PASS | No provider-mutation execution or automatic response path was added. |

The known Phase 15 limitations in general audit reliability, distributed rate limiting and production observability remain open. Phase 16 response actions use a separate atomic audit write. Approval remains single-owner unless a future delegation model is introduced. Sender-address lists preserve analyst entries, while automated matching uses only existing consented domains and other indexed indicators. See the mandatory [Phase 18 live verification](QUARANTINE_AND_RESTORATION.md#provider-capability-and-mandatory-follow-up). Phase 17 requires explicit owner approval.

## Windows verification

```powershell
uv sync --project backend/phase06 --locked --python 3.12
Push-Location backend
.\phase06\.venv\Scripts\python.exe -m alembic heads
.\phase06\.venv\Scripts\python.exe -m ruff check app
.\phase06\.venv\Scripts\python.exe -m mypy app
.\phase06\.venv\Scripts\python.exe -m pytest -q -m 'not integration'
# Set the Phase 06 and Phase 07 test database URLs to disposable PostgreSQL first.
.\phase06\.venv\Scripts\python.exe -m pytest -q tests/test_response_postgres.py
Pop-Location
.\scripts\frontend-npm.ps1 run typecheck
.\scripts\frontend-npm.ps1 run lint
.\scripts\frontend-npm.ps1 run build
pwsh -File .\setup.ps1
```

Use an isolated configuration, ports, PostgreSQL and Redis for integration. Local restoration is an approved operation. Downgrading the schema discards Phase 16 response history and should be reserved for a backed-up development fixture.
