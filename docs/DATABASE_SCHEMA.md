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


## Phase 07 tables

Migration `0003_phase07_monitoring` adds six tables. `mailbox_monitor` holds the enabled slot, provider transport, consent, connection generation, coverage dates, encrypted committed cursor and encrypted continuation, lease and retry schedule. A partial unique index permits only one enabled monitor. `mailbox_monitor_job` is the durable dispatch outbox with encrypted provider reference, scoped message key, generation, discovery round, bounded retry state and a processing lease. A discovery transaction commits pages and their work together. The final cursor covers durably discovered work. Completed acquisitions and model results remain separately queryable.

`mailbox_monitor_result` keys a privacy-filtered result by Phase 06 acquisition and model version. `mailbox_monitor_event` holds scoped, ordered, sanitized lifecycle and processing events for replay. `mailbox_monitor_hint` deduplicates provider deliveries separately from checkpoints and encrypts their payload. `mailbox_monitor_subscription` holds encrypted optional subscription state and renewal dates. Disconnect clears active provider credentials, checkpoints and subscription data and cancels pending work. Existing minimal acquisition and research provenance remain subject to the local data policy.


## Phase 08 changes

Migration `0004_phase08_accounts` replaces the single-active partial index with a due-scan index. It creates `mailbox_account_profile`, keyed by the existing verified connection. The backfill assigns only the existing connection reference. Historical timestamps and labels are left unknown. Recent dispatch time is used by the shared scheduler. A composite job-to-acquisition foreign key enforces that work can reference a version from its own mailbox only. The original acquisition and model-version constraints remain active. Downgrade rejects a database with multiple enabled monitors rather than silently disabling any mailbox.

Every baseline, checkpoint, continuation, subscription and processing job still belongs to one connection and its Inbox namespace. Reauthorization retains the canonical mailbox and rebinds protected checkpoints to its new authorization generation, with its monitor paused. Disconnection fences future reads and retains the last checkpoint, provenance and history. The next explicit reauthorization and resume performs reconciliation. Per-owner consolidated event replay depends on commit-ordered PostgreSQL event allocation.

## Phase 09 · Header forensic results

Alembic revision `0005_phase09_forensics` follows `0004_phase08_accounts`.

| Table | Key and storage |
| --- | --- |
| `mailbox_forensic_settings` | Connection primary key and foreign key, generation and boolean consent. Missing or stale generation is disabled. |
| `mailbox_forensic_result` | Acquisition, parser, policy and context form the primary key. The FK points to the owning acquisition. Stores status and encrypted structured payload. |

The owner and connection are checked through the existing acquisition-to-mailbox association. The encrypted envelope binds the mailbox, acquisition and versions. The payload carries the acquisition and header digests and provenance. The system uses the same transaction for the acquisition, structured result and activity reference, with a savepoint to isolate forensic failure. Raw MIME and header bytes remain transient. Durable raw artifact custody and retention belong to a separately approved path.

## Phase 10 · Infrastructure evidence

Additive revision `0006_phase10_infrastructure` follows `0005_phase09_forensics`. `mailbox_infrastructure_settings` stores connection ID, generation and local opt-in. `mailbox_infrastructure_result` stores the acquisition FK and encrypted evidence keyed by scoped source context, digest, policy, consent mode and generation. Existing connection/acquisition owner joins protect lookup. The encrypted payload includes observations, original statuses, source digests and timestamps. City and ASN values remain transient. Committed events carry scoped result references. There is no additional database or persistent cache.

## Phase 11 attachment findings

Alembic revision `0007_phase11_attachments` follows `0006_phase10_infrastructure`. `mailbox_attachment_settings` stores consent and OCR choice per current connection generation. `mailbox_attachment_result` links an idempotent result to the acquisition and stores a vault-encrypted derived payload. Ownership joins through the existing acquisition and connection. Scanner output and acquisition references share the existing transactional committed event model.
## Phase 12 intelligence tables

Revision `0008_phase12_intelligence` follows `0007_phase11_attachments` and adds six tables. `ti_mailbox_preference` binds collection consent to connection generation. `ti_sighting` is unique per acquisition, kind and keyed indicator, with indexed equality and pending reads. `ti_finding` preserves source and owner/shared scope, protected values, versions, expiry and the matching cursor. `ti_revision` retains one assessment per sighting and triggering finding. `ti_schedule` retains durable lease, due and success/failure metadata. `ti_audit` records owner, operation, time and result count without indicator values.

The acquisition-to-mailbox join is authoritative for sightings and revision access. Current evidence is evaluated against expiry independently from stored revisions. The migration preserves prior acquisition, rule, ML and cursor records.

## Phase 13 campaign and behavioral records

Revision `0009_phase13_insights` adds eight tables following Phase 12. `insight_preference` holds generation-bound consent, due time and an encrypted profile snapshot. `insight_sample` is unique by acquisition and generation. `insight_campaign`, `insight_campaign_member`, `insight_campaign_edge` and `insight_campaign_indicator` persist a bounded evidence graph without embedding a serialized graph. `insight_anomaly` stores one finding per mailbox generation, acquisition and category. `insight_review` appends sealed analyst status changes and notes. Links resolve against owned acquisition IDs. Models fit in memory. [Relationship diagram](PHASE_13_ARCHITECTURE.md)
## Phase 14 custody and evidence tables

Revision `0010_phase14_evidence` adds owner-scoped collections and monitor preferences, immutable evidence metadata and encrypted blobs, policy controls, append-only custody, manifests, exports and integrity alerts. PostgreSQL triggers guard immutable relations. [Phase 14 architecture](PHASE_14_ARCHITECTURE.md)
## Phase 15 operational audit

`0011_phase15_audit` adds `mailbox_security_audit` with a UUID-format event identifier, UTC timestamp, optional local actor, HTTP method, route template, outcome, status code and correlation identifier. The actor/time/ID index supports bounded latest-first reads by the authenticated operator. PostgreSQL rejects updates, deletes, and truncation via a statement trigger. Downgrading drops this audit table and its history. Existing acquisition, mailbox and custody relations are unchanged by the migration.
