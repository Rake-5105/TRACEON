# Conceptual database schema

This is a logical model, not a migration or finalized physical schema. PostgreSQL is the source of truth. Use UUID identifiers, UTC timestamps, explicit tenant ownership, restrictive foreign keys, uniqueness constraints for idempotency, and encryption for sensitive columns or external evidence storage. Never store access tokens as plaintext. Minimize body persistence; original EML belongs in access-controlled evidence storage.

## Entities

| Entity | Important attributes / relationships |
|---|---|
| `Tenant` | id, name, status, policy; owns users, mailboxes, cases, evidence. Single-user deployment may still use a default tenant boundary. |
| `User` | id, tenant_id, identity, status, created_at; role grants. Password hash only if local password auth is implemented. |
| `RoleGrant` | tenant_id, user_id, role, optional mailbox scope, granted_by, timestamps. |
| `Mailbox` | id, tenant_id, provider, provider_account_ref (encrypted or pseudonymous), display label, state, scopes, last health, created_at. Unique tenant/provider/account reference. |
| `Credential` | mailbox_id, encrypted refresh/access token reference, key version, expiry, scopes, updated_at. Keep keys external. |
| `Subscription` | mailbox_id, provider subscription id, expiry, status, renewal time, lifecycle data. |
| `SyncCheckpoint` | mailbox_id, cursor/history/delta token, updated_at, reconciliation watermark, version. Encrypt provider cursors if sensitive. |
| `ProviderEvent` | tenant_id, mailbox_id, source, provider_event_id, received_at, payload digest, ack state. Unique provider event identity for dedupe; avoid raw payload retention. |
| `EmailRecord` | tenant_id, mailbox_id, provider_message_ref, canonical message/thread refs, acquisition_id, observed_at, provider timestamps, normalized metadata, sensitivity. Unique provider identity/version. |
| `Acquisition` | email_id, source mode (provider/EML), source mailbox reference, acquired_at, provider-reported time, system-observed time, raw object URI, byte length, SHA-256, parser version, custody state. |
| `EvidenceObject` | tenant_id, acquisition_id, object type, encrypted storage URI, digest algorithm/value, byte length, created_at, retention class. Attachment child objects reference parent acquisition. |
| `CustodyEvent` | evidence_id, sequence, action, actor, event_time, previous event digest, event digest/signature key id, reason. Append-only policy; trust assumptions documented. |
| `FeatureSet` | email_id, schema_version, parser_version, extracted_at, feature JSON, missingness map. Do not copy secrets/full body unnecessarily. |
| `AnalysisRun` | email_id, run_id, pipeline version, start/end, state, reason/reassessment parent, idempotency key. |
| `ModelArtifact` | name, version, digest, training manifest, approval/status, calibration reference. Artifacts stored separately with access control. |
| `Verdict` | analysis_run_id, label/risk, confidence, calibration status, component breakdown, missing/contradictory evidence, model/rule versions, created_at. Immutable version history. |
| `EvidenceFinding` | verdict_id, type, source class (ML/rule/provider/TI/analyst), description, value/reference, observed_at, source confidence, provenance. |
| `Indicator` | type, normalized value/hash, source, confidence, first/last seen, expiry, terms/license metadata. Tenant/shared scope explicit. |
| `IndicatorMatch` | email_id, indicator_id, match type, matched at, source snapshot, result. |
| `Campaign` / `CampaignEdge` | tenant_id, title/state; nodes reference emails/entities, edge type, score, explanation, algorithm/version, created_at. Investigative leads only. |
| `Case` / `CaseEvent` | tenant_id, owner, severity/status; immutable event history, notes with access controls, linked email/verdict/evidence. |
| `ResponseAction` | case/email/mailbox, action, policy, consent/approver, provider result, reversibility, times, idempotency key, audit result. |
| `AuditEvent` | tenant_id, actor/service, action, object ref, timestamp, outcome, request correlation, redacted metadata, previous digest optional. Append-only controls. |

## Relationship sketch

```mermaid
erDiagram
  TENANT ||--o{ USER : contains
  TENANT ||--o{ MAILBOX : authorizes
  MAILBOX ||--o{ CREDENTIAL : uses
  MAILBOX ||--o{ SUBSCRIPTION : renews
  MAILBOX ||--|| SYNC_CHECKPOINT : tracks
  MAILBOX ||--o{ EMAIL_RECORD : acquires
  EMAIL_RECORD ||--|| ACQUISITION : source
  ACQUISITION ||--o{ EVIDENCE_OBJECT : preserves
  EVIDENCE_OBJECT ||--o{ CUSTODY_EVENT : records
  EMAIL_RECORD ||--o{ FEATURE_SET : derives
  EMAIL_RECORD ||--o{ ANALYSIS_RUN : reassesses
  ANALYSIS_RUN ||--o{ VERDICT : produces
  VERDICT ||--o{ EVIDENCE_FINDING : explains
  EMAIL_RECORD ||--o{ INDICATOR_MATCH : matches
  INDICATOR ||--o{ INDICATOR_MATCH : referenced
  CAMPAIGN ||--o{ CAMPAIGN_EDGE : links
  TENANT ||--o{ CASE : owns
  CASE ||--o{ CASE_EVENT : records
  CASE ||--o{ RESPONSE_ACTION : authorizes
```

## Integrity and lifecycle

Provider event dedupe and action idempotency require unique keys. Save acquisition metadata and raw object digest before reporting evidence persisted. Commit verdicts with model/rule versions and findings. Retroactive reassessment creates a new run and never overwrites the old verdict. Retention/deletion must cover primary DB, files, backups, exports, caches and logs; support legal hold where required. Cross-tenant shared indicators must not reveal who observed them.
# Phase 06 tables

Migration `0002_phase06_mailbox` adds `mailbox_owner_session`, `mailbox_oauth_flow`, `mailbox_connection`, `mailbox_selection` and `mailbox_acquisition`. Session, OAuth state and selection tokens use stored digests. OAuth state and selections expire and reference the initiating session. The unique mailbox identity is owner, provider, tenant hash and verified account hash. The generation counter invalidates stale selections and refresh writes. Active connection credentials use authenticated encryption and a separate local key.

The acquisition uniqueness constraint covers connection, provider message key digest and content SHA-256. Changed content creates a separate reference. Acquisition metadata retains provider time, acquisition time, representation, parser version and byte count. Raw bytes remain transient. See [schema definitions](../backend/app/connectors/schema.py).
