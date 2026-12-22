# Phase 16 security validation

The final focused response suite passed **12 tests** with one existing Starlette warning. The isolated PostgreSQL, Redis, Linux Celery and scanner integration run passed **11 tests** with 217 deselected. The first infrastructure run exposed two legacy fixtures that created PostgreSQL tables without the required earlier migration. The rerun used the normal Alembic chain.

- The recommendations fixture covers below-threshold, missing, suspended judgment on conflicting results, experimental research flags and corroborated malicious findings. Exact list matches cannot override corroborated malicious intelligence.
- Tests use separate fixture owners for cross-mailbox denial. Viewers cannot execute response requests. Policy updates, approval expiry, idempotency conflicts and separation of duties block execution as applicable.
- Simulated audit-table failure rolls back the local quarantine flag, transition status and execution history. PostgreSQL tests serialize concurrent local execution and verify immutable response history.
- The evidence fixture verifies unchanged ciphertext, original EML download and existing custody records after local quarantine and restoration.
- The incident fixture verifies idempotent same-mailbox message linking and rejects an acquisition outside the current mailbox scope. Bounded history returns each matching entry once across pages.
- Provider-side write grants, timeout reconciliation, and restoration on changed provider state remain untested because Phase 16 supplies only the local response adapter. The [Phase 18 gate](QUARANTINE_AND_RESTORATION.md#provider-capability-and-mandatory-follow-up) lists those requirements.

See the [implementation report](PHASE_16_REPORT.md) for test counts and PowerShell commands.
