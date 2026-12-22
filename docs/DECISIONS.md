# Architecture decisions and open questions

## Accepted blueprint decisions

| ID | Decision | Reason / trade-off |
|---|---|---|
| D-001 | Begin with a modular monolith plus separately running worker. | Keeps local stack and deployment manageable while preserving module boundaries; split services only after evidence. |
| D-002 | PostgreSQL is source of truth; Redis is cache/task support, not authoritative event/evidence storage. | Durable records/checkpoints and relational ownership; Redis failure must not erase accepted evidence. Validate broker behavior. |
| D-003 | Provider event is a sync hint; use cursor-based reconciliation and polling fallback. | Push delivery can be delayed, coalesced or dropped; correctness needs repair path. |
| D-004 | Manual EML and provider acquisition share the analysis pipeline while provenance is retained. | Comparable analysis without conflating acquisition trust/timestamps. |
| D-005 | Read-only and local CPU-capable baseline; GPU/deep models optional. | Least privilege, local hardware fit and graceful degradation. |
| D-006 | Use deterministic metadata forensic rules before supervised metadata classifier absent label sufficiency. | Avoids training on weak/missing labels and provides auditable baseline. |
| D-007 | GeoIP describes infrastructure approximately, not sender identity/location. | Prevents unsupported attribution and misleading map interpretation. |
| D-008 | Evidence hashes/manifests/custody log without blockchain. | Hash and controlled append-only records meet initial integrity aims; blockchain has no justified trust benefit here. |
| D-009 | No automatic permanent deletion; response actions require separately consented permissions. | Prevents irreversible damage and preserves investigation material. |
| D-010 | Proposed fusion weights are experiment baselines only. | Weights require calibration and held-out validation; unknown is not benign. |
| D-011 | Do not install dependencies, acquire data, connect accounts or implement application in Phase 00. | Strict phase boundary. |
| D-012 | Begin with single-user local development and explicit ownership boundaries, keeping the architecture multi-user-ready. | Owner-approved Phase 01 baseline. |
| D-013 | PostgreSQL is authoritative; Redis supports cache and Celery broker; use a PostgreSQL transactional outbox for durable event publication. | Owner-approved baseline. The Phase 01 diagnostic task does not establish production event durability. |
| D-014 | Run Celery workers in Linux containers, not native Windows. | Owner-approved and compatible with Windows-hosted development. |
| D-015 | Use Python 3.12, React/TypeScript/Vite, FastAPI, SQLAlchemy/Alembic and Node.js 26 LTS. CPU is the baseline and GPU is optional. | On 2026-12-16 the owner approved Node 26 LTS. Windows project commands use the portable 26.15.0 release and Docker uses the matching Alpine release. This resolves the earlier Node 25 exception and preserves the Windows default for other projects. |
| D-016 | Local encrypted evidence storage with PostgreSQL metadata is proposed; no real mail acquisition until encryption, key lifecycle, retention and deletion are approved. | Owner-approved storage direction with an explicit acquisition gate. |
| D-017 | Read-only mailbox access is default; external threat intelligence stays disabled until configured and authorized. | Owner-approved privacy baseline. |
| D-018 | One live provider is sufficient for the initial monitoring milestone, but final core coverage includes Gmail/Workspace, Outlook/Microsoft 365 and generic IMAP. | Owner-approved scope correction. |
| D-019 | Define shared parser/feature contracts before dependent model training; Phase 05 may fuse available features, then Phase 19 repeats full hybrid evaluation/ablation after required engines exist. | Owner-approved research dependency. |

## Phase 02 implementation decisions

- D-020. Run offline dataset work as Python modules under `backend/research`, outside the application image. Keep only reusable extraction and fixed transformations in `app.features`. The pipeline uses the existing locked Python environment and standard library.
- D-021. Use the two [registered releases](DATASET_REGISTRY.md) as distinct benchmarks. Record email targets as publisher claims. Historical spam collections, truncated provenance and masked identifiers constrain label confidence. Neither URL labels nor popular domains supply email targets.
- D-022. Preserve source boundaries and a later reported test year for email instead of forcing a percentage target. Purge earlier members of connected components spanning families. For URLs use grouped 70/15/15 targets because per-record collection time is unavailable. Record seed, policy, exclusions and output hashes. See [the protocol](PHASE_02.md).

## Phase 03 implementation decisions

- D-023. The owner authorized offline email content research with a mandatory stop for unreliable targets. Preserve the Phase 02 groups and require independent, split-specific dispositions. A TREC-derived publisher positive alone cannot identify phishing. See [label evidence](CONTENT_ML_REPORT.md).
- D-024. Use a separate locked uv project in `machine_learning` with the same Python 3.12 and backend imports. This preserves Phase 02's lock hash and keeps numerical packages out of the API and worker. scikit-learn, NumPy and SciPy provide sparse fitting and evaluation. threadpoolctl bounds CPU concurrency and psutil observes process resources.
- D-025. Use the owner's [provisional protocol](../machine_learning/protocol.json) for four candidates. Fit a sigmoid on reserved training groups. Select on validation, freeze one digest and guard holdout access across real runs. Save locally generated JSON parameters only. Model loading requires an independently retained digest. Fixture-only runs cannot authorize a real evaluation.

## Phase 04 implementation decisions

- D-026. Keep the Phase 03 dependency hash and classifier intact. Use a nested locked uv research project for XGBoost and the same numerical versions, with a short project-local environment to accommodate Windows import paths. No product dependency or service change.
- D-027. Use PhiUSIIL for research on publisher-labeled phishing versus legitimate URLs only. Audit grouped membership and original string parity, keep lexical features separate from identity keys and extend the [URL contract](URL_MODEL_CARD.md) without changing Phase 02. Use the requested provisional validation ranking, training-only sigmoid calibration and immutable selected-model test. Withhold use outside research due to strong collection bias.
- D-028. Implement [untrusted deterministic observations](METADATA_RULES.md) only. Missing original trace headers, unreliable targets and absent independent groups preclude supervised metadata research. No combined risk score or independent authentication verdict.

## Phase 04.5B preparation

- D-029. Recover MeAJOR same-row URL and metadata features in a versioned development sidecar under the restricted, Git-ignored local pilot directory. Gate publication on pinned inputs, exact development IDs and the audited aggregates. Retain lexical values with a 256-occurrence storage cap and explicit truncation counts. Keep grouping keys for overlap analysis separate from predictors. See [recovery and validation](PHASE_04_5B_REPORT.md#recovery-and-validation).
- D-030. Use a training-only group-unique pilot with two distinct local reviewer passes. Assign opaque IDs, omit sampling fields from the preview and store reason-coded decisions as provisional records. The single-user terminal relies on two authorized humans reviewing separately. Any later adjudication requires separate records and the existing Phase 03 digest process. See [reviewer workflow](PHASE_04_5B_REPORT.md#run-the-local-review).

## Phase 04.5C and 05 research

- D-031. Use `meajor_weak_v1` only through an explicit opt-in. Keep TREC7 sealed and Phase 03 approval independent. Fit word TF-IDF and content on A, fit sigmoids on B, fit fusion on C, select and set thresholds on disjoint parts of D, then compare once on TREC6. Treat results as agreement with the publisher target. See [training protocol](PHASE_04_5C_REPORT.md).
- D-032. Reuse the frozen URL forest as an offline source signal and score with explicit availability and limits. Fit regularized linear fusion with content, URL aggregates and attachment proxies observed during training. Expose untrusted metadata rules separately. Preserve signed log-odds contributions and abstain when evidence or decisions conflict. See [fusion report](PHASE_05_REPORT.md).

## Phase 06 local acquisition

- D-033. Use the existing FastAPI application and PostgreSQL with an isolated, locked Windows connector environment. Anchor live integration to an explicit loopback callback and an independently authenticated local owner. Keep provider secrets in restricted local files and encrypted token state in PostgreSQL.
- D-034. Acquire one message per explicit request. Deduplicate on connection, provider message key and the SHA-256 of provider bytes. Persist acquisition metadata only. Use the existing parser and optional pinned Phase 05 research bridge through memory-only input. See [Phase 06 report](PHASE_06_REPORT.md).

## Open decisions (owner review / implementation-time research)


1. OAuth application ownership/publication and provider onboarding; Google restricted-scope review and Microsoft tenant consent can affect timelines.
2. Production outbox, idempotency, retry and checkpoint recovery semantics beyond the Phase 01 diagnostic must be validated with event-intake phases.
3. Evidence encryption algorithm/key management, rotation/backup, retention period and deletion procedure; define before any real email acquisition.
4. Review the weak email label taxonomy, source artifacts and unavailable campaign IDs before choosing a supervised task. A modern external holdout and any publication of row-level data require separate provenance and rights review.
5. Approved external intelligence/GeoIP sources, subscription terms, update cadence and whether indicator-only lookups are acceptable; default remains off until reviewed.
6. Initial risk score semantics, analyst escalation threshold, calibration target and acceptable FPR; decide using validation data and operational stakeholder input.
7. Whether account behavior profiling is included in MVP (default: advanced and opt-in).
8. Application authentication/identity provider and audit retention for future multi-user use; Phase 01 status APIs are local development only.
9. Define “ordinary-sized email” and benchmark workload before treating performance targets as release gates.

## Verified documentation references

- Gmail push setup, renewal, notification rates and reliability: [Google Gmail push guide](https://developers.google.com/workspace/gmail/api/guides/push), [watch API](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users/watch), [Gmail sync](https://developers.google.com/workspace/gmail/api/guides/sync).
- Gmail scope classification and server-side restricted data assessment: [Google Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes), [Workspace user data policy](https://developers.google.com/workspace/workspace-api-user-data-developer-policy).
- Outlook notification permission/lifecycle and lifetime: [Graph Outlook notifications](https://learn.microsoft.com/en-us/graph/outlook-change-notifications-overview), [subscription lifetime](https://learn.microsoft.com/en-us/graph/change-notifications-overview), [lifecycle events](https://learn.microsoft.com/en-us/graph/change-notifications-lifecycle-events).
- Evidence preservation reference: [NIST IR 8387](https://doi.org/10.6028/NIST.IR.8387).
- Candidate dataset origins and caveats: [CMU Enron corpus](https://www.cs.cmu.edu/~enron/), [SpamAssassin public corpus archive](https://spamassassin.apache.org/old/publiccorpus/), [CEAS 2008](https://www.ceas.cc/2008/), [Nazario corpus](https://monkey.org/~jose/phishing/), [PhishTank](https://phishtank.org/), [URLhaus](https://urlhaus.abuse.ch/), [Tranco](https://tranco-list.eu/). Recheck availability/rights; details are in `DATASET_REGISTRY.md`.

These sources support the specific limits summarized in the connector and forensic specifications. Provider policy and APIs can change; recheck before implementation. Phase 01 verified runtime compatibility for the selected foundation and recorded exact dependency versions and lockfiles in `ENVIRONMENT_SETUP.md`. A complete license/notice review and Python vulnerability audit remain before distribution; compatibility must be rechecked when dependencies are upgraded.


## Phase 07 monitoring decisions

- **D-035** Use a separately runnable host monitor for all cursor scans and IMAP IDLE, plus a Linux worker dedicated to acquisition and advisory inference. The Windows monitor uses the existing protected connector setup. The service allows one enabled dedicated test mailbox, with independent account-scoped state.
- **D-036** Use PostgreSQL leased jobs as the task-publication outbox and PostgreSQL event IDs as the stream replay cursor. Redis carries opaque JSON references. Publish after commit and recover after lease expiry. Acquired bytes and research verdicts are idempotent by the existing version identity.
- **D-037** Treat provider push and IDLE as wake-up hints. Retain independent polling and visible degraded coverage. Keep Gmail Pub/Sub and Graph HTTPS ingress off unless the owner configures them.
- **D-038** Keep the verified Phase 05 research loader and its data-only pinned bundles. Run the optional model in a local subprocess with one numerical thread. The default worker image does not include ML dependencies. Readiness for release depends on the existing evaluation and security gates.


## Phase 08 multi-account decisions

- D-039. Retain canonical account identity and ownership in the connection record, with a separate row for local labels, verified consent times and scheduling data. Same-account reauthorization leaves the prior checkpoint available for deliberate resume.
- D-040. Use two discovery lanes, at most five enabled accounts and a two-process default Celery pool. PostgreSQL serializes cap admission and dispatch reservations. Per-mailbox quotas and least-recent dispatch priority bound backlog contention.
- D-041. Use the same durable events for an owner-scoped, optionally filtered overview. Allocate committed event IDs in transactional order across mailboxes to keep replay safe on reconnect.
- D-042. Keep Phase 08 core monitoring read-only and production ML eligibility withheld. Optional push/IDLE remains independent of polling. Require two genuine dedicated test mailboxes for the live gate.

## Phase 09 header forensics

- D-043. Subject manual EML and acquired MIME to the same bounded parser. Hash the acquired byte representation and exact top-level header span. Keep raw MIME and headers in memory. Store owner-opted-in structured results encrypted using the existing connector vault. Durable raw-header retention requires an approved retention and access policy.
- D-044. Require an authenticated receiver context bound to mailbox, acquisition hash, source indices and observation time. Default to untrusted embedded claims. Disable network enrichment. Verify RSA-SHA256 DKIM in offline tests with locked dkimpy 1.1.8 and injected TXT data. Limit independent DMARC to a strict exact-domain subset and ARC to structure.
- D-045. Keep forensic output advisory and independent of the Phase 05 model. Use the existing committed activity stream with a status and scoped result reference. Carry only eligible, attested public ingress indicators into the Phase 10 contract.
- D-046. Per the owner, defer Phase 08's simultaneous live mailbox and live experimental ML gates to Phase 18.

## Phase 10 offline infrastructure decisions

- D-047. Reuse Phase 09 source-indexed IP observations and the Phase 04 URL parser. Apply a second conservative eligibility check at the lookup boundary. Default untrusted relay claims to excluded and never infer a sender location.
- D-048. Use pinned maxminddb 3.3.0 with independent local City/Country and ASN datasets supplied by the owner. Install via immutable version files and atomic manifest publication. Use a read-only worker bind, per-process readers and bounded cache. Fail closed on unavailable/stale assets, with no external fallback.
- D-049. Store encrypted acquisition-scoped occurrence provenance, source versions and original status. Keep vendor estimates out of durable storage and bind authorized detail lookup to the same healthy source versions. Add the Natural Earth offline area view without a remote map dependency.
- D-050. Defer DNS and RDAP. Keep existing model behavior and earlier live acceptance gates.

## Phase 11 attachment analysis

- D-051. Use a Linux helper with no network, credentials or host binds. Pass bounded MIME over a private Unix socket. Use a single slot and a per-scan subprocess with capped CPU, memory, time and reply.
- D-052. Opt in by connection generation, with separate OCR choice, or via an explicit single-message request. Publish a minimal reference alongside acquisition and keep raw files, decoded payloads and full OCR strings transient.
- D-053. Use Tesseract with the Debian English model and pinned Pillow, ZXing-C++, pypdf, filetype and defusedxml. Keep URL normalization shared and defer scoring of attachment URLs inside the pinned research engine until an explicitly scoped interface is validated.

## Phase 15 access decisions

- Keep the local owner session and existing ownership predicates. Add permissions from protected local role configuration while preserving legacy owner capabilities.
- Store sanitized operational events in a separate append-only relation. Preserve custody transactions and use the existing ownership boundary for audit reads.
- Bound live connections and Graph notification arrival by process. Shared rate limits and a production identity service remain deployment decisions.

## Phase 16 response decisions

- Reuse the existing owner session and mailbox ownership checks. Version policy per mailbox with monitoring-only as the default.
- Commit local response state together with the append-only journal and operational audit. Outbound execution requires its own approved capability and a durable intent and reconciliation protocol.
- Provider adapters retain read-only grants. Keep evidence custody, local containment and provider mailbox state distinct.
