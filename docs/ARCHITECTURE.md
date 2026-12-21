# Proposed architecture

## Architectural choice

Start with a modular monolith and independently runnable worker process. FastAPI exposes authenticated REST and WebSocket endpoints; PostgreSQL is source of truth; Redis is limited to cache and task/broker needs. Store evidence as encrypted, access-controlled files or object storage with database metadata and content hashes. Keep parsers, connectors, features, models, policy, and response behind module boundaries. Avoid microservices, Kafka, Kubernetes, graph database, and MLflow until measured needs justify them.

## System context

```mermaid
flowchart LR
  G[Gmail / Workspace] --> C[Provider adapters]
  M[Microsoft 365 / Outlook] --> C
  I[IMAP / conditional providers] --> C
  U[Manual EML upload] --> A[Acquisition API]
  C --> E[Webhook / IDLE / polling events]
  E --> Q[Durable intake and task queue]
  Q --> A
  A --> V[Evidence vault and manifest]
  A --> P[Parse and normalize]
  P --> F[Feature extraction]
  F --> D[Parallel ML, forensic rules, optional TI]
  D --> H[Calibrated hybrid decision and explanations]
  H --> R[Cases, correlation, authorized response]
  H --> DB[(PostgreSQL)]
  R --> DB
  API[FastAPI REST / WebSocket] <--> DB
  API --> UI[React SOC dashboard]
  W[Background workers] --> Q
  W --> DB
  W --> V
```

## Processing sequence

```mermaid
sequenceDiagram
  participant Provider
  participant Adapter
  participant DB as PostgreSQL
  participant Outbox as Outbox relay
  participant Broker as Redis/Celery
  participant Worker
  participant Vault
  participant API as FastAPI REST/WebSocket
  participant UI as React frontend
  Provider->>Adapter: Provider event identifier and change/history hint
  Adapter->>DB: Persist received event ID, observed hint, pending state
  Adapter->>Outbox: Request synchronization work
  Outbox->>Broker: Publish committed pending work
  Broker->>Worker: Deliver/retry idempotent task
  Worker->>Provider: Fetch changes from last committed checkpoint
  Worker->>Vault: Preserve acquired bytes and hash
  Worker->>Worker: Parse, extract features, analyze, fuse
  Worker->>DB: Atomic commit: processed items, result, committed checkpoint, success/failure state, notification outbox row
  Outbox->>Broker: Publish notification only after DB commit
  Broker-->>API: Result-committed event
  UI->>API: Authenticated REST request / WebSocket connection
  API->>DB: Read caller-authorized status and results
  DB-->>API: Status and evidence summary
  API-->>UI: Authorized REST response
  API-->>UI: Authorized WebSocket update after commit
```

## Module boundaries

The [Phase 04 offline module](PHASE_04.md) under `machine_learning/url_lab` uses the same parser, URL features, offline suffix grouping, split contracts and evaluation helpers. Its local interface returns distinct URL results and metadata findings. There is no new network path, API or dashboard dependency. See [feature order and limits](URL_MODEL_CARD.md) and [metadata schema](METADATA_RULES.md).

Phase 03 adds a local, CPU-only research runner in `machine_learning`. It uses the backend's extraction schema, source mappings and partition verifier through `scripts/content.ps1`. It has no dependency on the running API, worker, network or database. It exposes no new service. Only a synthetic bundle exists pending the [target review](CONTENT_ML_REPORT.md).

The implemented Phase 02 research path is local and offline after explicit source retrieval. `backend/research` streams verified CSV snapshots through `backend/app/features.py`, groups related records and writes private partitions. `backend/verify_data.py` checks the resulting files. Future inference can import the same versioned functions without importing research tools. The product sequence above remains a design for later phases.

1. **Identity/access:** users, roles, tenants, mailbox authorization and audit.
2. **Connectors:** provider auth, health, subscription management, sync and cursor; connector returns normalized acquisition references, never decides verdicts.
3. **Event intake:** authenticated webhook endpoints, deduplication keys, durable outbox/queue, retry/backoff, dead-letter operations and reconciliation scheduler.
4. **Acquisition/evidence:** bounded provider retrieval, immutable raw bytes, hashes, signed manifest option, source and timestamps, retention controls.
5. **Analysis:** MIME parsing, canonical schema, features, independent model/rule/TI engines, missingness, fusion and explanations. One pipeline for EML and live mail.
6. **Investigation:** indicator graph, campaign similarity, retro-hunt and analyst cases.
7. **Response:** permission-gated reversible actions, approval, outcome reconciliation and audit.
8. **API/UI:** authenticated REST, WebSocket notifications after commit, React UI. Client is not monitoring runtime.

## Reliability and ordering

Keep distinct records/state for (1) each received provider event identifier, (2) the observed provider history/delta/UID change hint, (3) the last successfully processed/committed synchronization checkpoint, and (4) pending, retrying and failed work. A received event or observed high-water mark is not a committed checkpoint. Persist event identity and observed hint before acknowledging when the protocol permits, but advance the committed checkpoint only in the same transaction as all relevant fetched items/results becoming durable (or after durable per-item progress makes replay safe). Queue messages are at-least-once; workers are idempotent by tenant/mailbox/provider message identity and change version. Use a PostgreSQL transactional outbox for task publication and post-commit live notifications to avoid database/broker dual-write loss. Notifications can duplicate, coalesce, delay or disappear: reconcile with provider history/delta or polling. Back off transient errors, cap retries, record permanent failures, apply queue backpressure and expose health. Never claim exactly-once delivery.

## Trust boundaries and data flow

Provider webhooks and API responses, user-uploaded EML, remote URLs, attachments, TI responses, OCR output and model artefacts are untrusted. Verify provider authenticity, validate schemas and sizes, isolate parsing/scanning, prevent SSRF, and sanitize display. Secret-bearing OAuth tokens and evidence have stricter storage and audit controls than derived feature records. External enrichment is opt-in and may disclose queried indicators; email body/file upload is off by default.

## Deployment topology (future)

Local development: API, Linux-container worker, PostgreSQL and Redis via Docker Compose; React/Vite runs locally or in a development container. No mandatory cloud dependency for EML analysis. One provider is enough to validate the first live-monitoring milestone; the final core connector scope remains Gmail/Google Workspace, Outlook/Microsoft 365, and generic IMAP, subject to documented provider restrictions. Gmail push requires Google Cloud Pub/Sub configuration; Microsoft webhooks require a reachable HTTPS notification endpoint and subscription renewal. Development tunneling is not a production design. Local encrypted evidence storage is proposed for single-user development, but encryption/key lifecycle, retention and deletion must be approved before any real email acquisition.

## Compatibility and trade-offs

Python/FastAPI and TypeScript/React are viable. SQLAlchemy/Alembic fit relational persistence. Redis/Celery need a supported broker/result-backend pairing and operational configuration; Redis alone is not a durable source of truth. Use a transactional DB outbox and validate Celery/Redis delivery/retry semantics before relying on them for durable events. PostgreSQL JSONB can hold versioned feature/evidence summaries; avoid storing full mail bodies in general-purpose logs or API payloads. XGBoost, PyTorch/Transformers and OCR/antivirus tooling increase install/build size; make advanced analysis optional. SHAP suitability depends on model family and latency; start with native linear contributions and benchmark any explainer.

## Research and future scaling

Version every parser, feature schema, model, calibration, fusion policy and threat feed. Store reproducible experiment manifests separately from production secrets and evidence. Promote components independently inside the monolith; extract services only after measured scaling, isolation, regulatory or team constraints support it.


## Implemented Phase 07 local monitoring

The Windows host monitor polls Inbox cursors independently of FastAPI and React. An optional IMAP IDLE or subscribed provider hint can schedule earlier reconciliation. PostgreSQL commits a provider page's encrypted message references and queue work before committing its covered cursor. A bounded dispatcher relays committed work IDs through Redis to the separate Linux Celery worker. Workers reacquire through the original read-only connector, preserve Phase 06 content identities, and persist results. The owner-authenticated WebSocket reads committed event rows and sends a bounded replay after reconnect. The live stream does not depend on Redis notifications.

```mermaid
sequenceDiagram
    participant P as Mail provider
    participant M as Host monitor
    participant DB as PostgreSQL
    participant Q as Redis and Celery
    participant W as Linux worker
    participant API as FastAPI
    participant UI as React
    M->>P: Reconcile authorized Inbox from checkpoint
    M->>DB: Commit references and discovered checkpoint
    M->>Q: Publish durable job ID and lease
    Q->>W: Deliver JSON reference
    W->>P: Read bounded MIME
    W->>DB: Commit acquisition, advisory result and event
    UI->>API: Owner session and replay cursor
    API->>DB: Read committed events in owner scope
    API-->>UI: Send status and sanitized event summaries
```

Phase 07 retains raw bytes only during acquisition and analysis. See [coverage, transport selection and local operations](PHASE_07_MONITORING_SETUP.md).


## Implemented Phase 08 multi-account scheduling

The monitor shares two due-time discovery lanes across authorized Inbox connections. PostgreSQL leases and generation checks fence each connection independently. The outbox dispatcher rotates admission across mailboxes under a short database lock, with per-account and global backpressure. A shared Linux Celery pool reuses the existing acquisition and advisory pipeline. Optional IMAP IDLE and provider notifications wake reconciliation without becoming the source of truth.

Account controls derive scope from the local owner session and the verified provider identity. The React activity view subscribes to the same durable PostgreSQL event log, with commit-ordered IDs for unfiltered replay and an authorized mailbox filter for targeted replay. The Phase 08 live demonstration and scoped fixture measurements are documented separately.

## Phase 09 header forensics

Manual acquisition and the leased, provider-neutral worker pass the same acquired bytes to the shared analyzer when consent permits it. The module computes byte provenance and emits advisory identity, authentication and relay observations beside the existing Phase 05 result. Its transaction adds an encrypted structured result and a minimal reference to existing committed activity. A forensic failure leaves the acquisition available for its usual completion. Frontend details load through the authenticated mailbox API. No message-derived external enrichment is enabled. The [implemented forensic policy](FORENSIC_STRATEGY.md) defines the trust model and the Phase 10 IP indicator contract.

## Phase 10 offline infrastructure lookup

The acquisition service and Linux worker reuse Phase 09 routing observations and Phase 04 URL parsing. Explicit consent enables bounded MMDB lookup. The existing acquisition transaction isolates optional enrichment via a savepoint and publishes only committed references. The authorized detail endpoint supplies independently versioned location and network context to the local world outline. The data sources and cache have no network fallback. [Infrastructure contract](INFRASTRUCTURE_SPEC.md)

## Phase 11 isolated static scanner

The mailbox worker submits a bounded copy of already acquired test MIME after consent and commits only derived results after existing generation/lease checks. The helper runs with no network namespace connectivity and supervises a per-request process with time, CPU, scratch and memory bounds. The worker shares a Unix socket channel without granting mailbox credentials. The existing authorized detail and WebSocket activity model surfaces the result reference. [Boundary and limits](ATTACHMENT_ANALYSIS_SPEC.md)

## Phase 12 threat intelligence

Explicitly authorized acquisitions write encrypted indicator sightings with indexed equality keys. The Windows monitor schedules durable intelligence leases on the existing Redis/Celery queue. Fixed, inbound-only feed adapters fetch independently of acquisition. PostgreSQL is the source of truth for current findings, expiry, reassessment cursors and append-only assessment revisions. Owner-scoped API queries join sightings to acquisitions and mailboxes. See [Phase 12 contracts](THREAT_INTELLIGENCE_SPEC.md).

## Phase 13 mailbox intelligence

Opt-in acquisition snapshots and retained Phase 12 sightings feed bounded mailbox-local NetworkX and DBSCAN lead projections. A separate opt-in enables chronological rules and Isolation Forest when observations support a baseline. The existing leased worker updates the projections. The dashboard uses owner-scoped APIs for evidence, profiling and analyst review. See [Phase 13 architecture](PHASE_13_ARCHITECTURE.md).
## Phase 14 evidence vault

Explicitly authorized acquisitions can preserve exact bytes in encrypted PostgreSQL blobs, with immutable metadata, serialized custody, manifests and a timestamp-provenance view. See [the vault architecture](PHASE_14_ARCHITECTURE.md).
