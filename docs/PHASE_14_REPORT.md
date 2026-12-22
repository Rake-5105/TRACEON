# Phase 14 · Evidence vault and forensic timeline

**Implemented. Acceptance is PARTIAL.** TRACEON can preserve and verify exact acquired EML, decoded attachment copies and eligible analysis snapshots in owner-scoped collections. Custody, canonical manifests, a provenance-aware timeline and controlled ZIP export are implemented. Local fixtures passed, including the final timeline-consent regression. Outstanding live mailbox and browser evidence verification is mandatory in Phase 18.

## Inspection and compatibility

The implementation reuses the read-only Gmail/Graph/IMAP acquisition contract, transient parser, current owner sessions, mailbox-generation fence, PostgreSQL worker transactions, protected connector vault and the Phase 09–13 provenance and snapshots. Earlier acquisitions were not raw evidence archives. A past digest is retained as a reference and cannot reconstruct missing bytes. Phase 11 and 14 share only MIME transfer decoding. Complex static parsing remains in the isolated helper.

## Deliverables

- `backend/app/evidence/` adds the collection, preservation, custody, timeline, export and independent ZIP verifier modules. `backend/alembic/versions/0010_phase14_evidence.py` adds nine tables and PostgreSQL append-only triggers. `backend/app/mime_transport.py` is reused by the scanner with the corresponding Docker build context change.
- The existing connector acquisition, monitoring processing and FastAPI middleware/router now support explicit preservation. The original digest remains unchanged. Phase 14 stores bound encrypted blobs in PostgreSQL and adds no package dependency or external service.
- `frontend/src/EvidenceVault.tsx` and the mailbox panel add collections, local upload, scoped metadata, verification status, custody, investigation review, timeline and controlled downloads. Prior default acquisition remains transient.
- `backend/tests/test_evidence.py` and `test_evidence_integration.py` cover local byte integrity and database behavior. The readiness test expects the new revision. The ignore rules allow source files while continuing to exclude private evidence.

See [setup](PHASE_14_SETUP.md), [architecture and diagrams](PHASE_14_ARCHITECTURE.md), [API](PHASE_14_API_DOCUMENTATION.md) and [exact results](PHASE_14_TEST_RESULTS.md). The trust model distinguishes hashing, authenticity and a separately held export digest. [NIST IR 8387](https://doi.org/10.6028/NIST.IR.8387)

## Acceptance

| Criterion | Result | Evidence or limit |
| --- | --- | --- |
| Preserve original email evidence | PASS locally | Exact EML round trip for fixture acquisition and local upload. Live providers remain unverified. |
| Preserve decoded attachments | PASS locally | Exported fixture bytes matched the source digest. Unsupported parts remain in the root EML. |
| Generate and verify SHA-256 | PASS | Acquired, persisted, verified and exported bytes compared. |
| Protect acquisition digests | PASS | PostgreSQL rejects immutable-row rewrites and application validation records any mismatch. |
| Manifest generation/verification | PASS | Canonical digest, reference and ZIP inventory checks exercised. |
| Chain of custody | PASS | Sequential, authenticated and scoped handling records. Parallel PostgreSQL writes tested. |
| Tamper detection | PASS | Tests covered missing, corrupted, modified and malformed objects and changed or deleted chain entries. |
| Tamper-evident audit | PASS within stated model | Sealed collection head and preceding links detect inconsistent modifications. Whole-store rollback requires a separately retained checkpoint. |
| Automated timeline | PASS locally | Provenance, sorting, filtering and the final current-consent guard passed the evidence suite. Live browser validation remains a Phase 18 requirement. |
| Timestamp provenance | PASS locally | Original header claim and timezone, unknown claim and normalized chronology tested independently. |
| Investigation association | PASS | Mailbox-owned collections and acquisition-root/child relationships. |
| Controlled export | PASS | Verified allowlisted ZIP, mandatory purpose and custody record. |
| API authorization | PASS locally | Owner/cross-owner access and CSRF checks exercised. |
| Frontend actual data | PARTIAL | Typed backend integration and production build passed. Live browser walkthrough remains open. |
| Safe migration | PASS | Isolated upgrade retained the source acquisition and validated append-only triggers. |
| Phase 01–13 regression | PARTIAL | 197 non-integration and nine integration tests passed. Live provider and private research coverage remain open. |
| Documentation | PASS | Setup, architecture, API, results, limitations and custody policy documented. |
| Evidence integrity of report | PASS | Fixture outcomes and unverified checks are distinguished. |

The retention date is a review policy. The vault never deletes evidence automatically. Signing, automated integrity scheduling, cross-owner sharing and production WORM/administrator separation remain outside the local vault. Production role delegation, retention approval and key recovery remain open. The owner authorized Phase 15 local access-control integration and deferred outstanding live mailbox verification to the mandatory Phase 18 integration gate.
