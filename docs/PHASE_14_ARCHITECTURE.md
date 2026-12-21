# Phase 14 vault architecture

Phase 14 enables explicit preservation for dedicated test mail in the existing local modular monolith. The plan uses the acquired provider representation or the bytes of a local EML, a bounded MIME decoder, encrypted PostgreSQL objects, immutable metadata, owner-scoped collections and transactional custody. No provider fetch is issued by verification or export. The existing acquisition path remains transient unless preservation is explicitly selected or a generation-bound monitor preference is enabled.

```mermaid
flowchart LR
    A[Authorized acquisition or local EML] --> H[SHA-256 and bounded MIME]
    H --> S[Existing local vault encryption]
    S --> DB[(Encrypted database blobs and sealed metadata)]
    DB --> V[Decrypt and recompute SHA-256]
    V --> C[Append custody and seal chain head]
    C --> T[Provenance-aware timeline]
    C --> X[Verified ZIP and package manifest]
```

The database transaction provides atomic preservation, avoids evidence paths derived from filenames and requires no new service. The existing protected connector key secures purpose- and record-bound envelopes. The read path verifies immutable metadata and object digest. A collection row serializes its numbered chain. The sealed head authenticates both the position and digest under the local key. An independently held export digest can checkpoint the exported history. A database rollback to an earlier valid sealed state is outside the in-database detection boundary. Where the storage administrator also controls the app key, the protection is weaker. A hash is a reproducible integrity checksum. It is not a digital signature, identity verification, or proof that a provider's representation matches original transport bytes. [NIST IR 8387](https://doi.org/10.6028/NIST.IR.8387)

## Storage and acquisition

One collection belongs to one authorized mailbox. Existing acquisitions can be preserved only at the time their exact bytes are available. A local EML has collection scope and its own evidence identity without pretending to be a provider acquisition. A collection can include multiple emails and derived objects. Duplicates are keyed by collection, acquisition or local source digest, and MIME part. Original EML is kept byte-for-byte. Individual attachments are transfer-decoded without rendering or decompression. Their original names are protected metadata. The preserved EML retains the exact MIME and header representation. Recognized file signatures and MIME disagreement are observations. Unknown signatures remain unknown. Unsupported parts stay in the original EML and are marked partial.

Gmail supplies its raw API representation, Graph supplies exported MIME, and IMAP supplies BODY.PEEK bytes. Exact acquisition SHA-256 refers to that representation. Prior records with only a digest or sanitized findings cannot be reconstructed. The provider identifier is represented by the stored connector acquisition method and the protected provider message reference. Provider times may have been normalized upstream. Header claims retain their field order, original timestamp text and UTC value where parseable. System acquisition, preservation and verification have distinct clocks.

The vault accepts up to 1 MiB per EML, 768 KiB per decoded attachment, 64 objects and 8 MiB of raw content per collection, and up to 32 collections per mailbox. Evidence plaintext only enters the application process for handling the current request. The app writes sealed metadata and encrypted blobs to PostgreSQL and does not write evidence files or temporary export archives. Database backups can contain ciphertext and sensitive scope metadata. Keep backups and the separate connector key protected, and back up the key according to the local connector recovery policy. Phase 14 defaults to a 30-day review date. Dates are advisory and never schedule a deletion.

## Integrity, custody and audit

```mermaid
flowchart LR
    B[Acquired bytes] --> H[Immutable expected SHA-256]
    D[Decrypted stored copy] --> H2[Recomputed SHA-256]
    H --> R[Compare byte length and digest]
    H2 --> R
    G[Previous event ID and digest] --> E[Canonical numbered event]
    E --> S[SHA-256 over previous digest and canonical event]
    S --> P[Authenticated collection head]
    R --> E
```

The acquisition transaction writes a root object and decoded or derived children, records acquisition and storage events, then verifies the stored ciphertext round trip. A failed preservation rolls back its new objects and custody. A monitored vault failure preserves the enclosing acquisition and produces an unavailable status. Explicit manual preservation requires the vault operation to succeed. A missing blob, authenticated-encryption failure, altered decrypted digest, or mismatched metadata returns distinct verification statuses. Expected hashes are never replaced. Verification failures enter custody. A broken chain is reported in an independent protected alert instead of being repaired.

PostgreSQL triggers reject ordinary UPDATE, DELETE and TRUNCATE on the immutable relations. Collection status, restrictive toggles and retention policy live separately. The existing owner session, scoped joins, CSRF and size caps govern reads and writes. Access, analyst notes, handling actions and exports are appended under the collection lock. Analyst transfer records are attestations of an independently conducted action. The vault performs no external transfer.

## Timeline and export

```mermaid
flowchart LR
    A[Acquisition and provider times] --> T[Timeline with provenance]
    H[Original header claims] --> T
    D[Stored analysis and linked Phase 12–13 results] --> T
    C[Custody and analyst events] --> T
    V[Verify eligible objects and custody] --> M[Canonical evidence manifest]
    T --> X[Bounded ZIP]
    M --> X
    C --> X
    X --> I[Independent package verifier]
```

Each timeline row carries collection, evidence and related identifiers, module, source, original time and normalized UTC time. Unavailable times remain unknown. Campaign and behavior rows are inferred. Provider and header times can conflict and remain independently visible. Analysis snapshots use their preservation time when an earlier module provides no reliable occurrence time.

Exports require purpose, owner approval, a valid custody chain and rechecked evidence hashes. Restricted or unverifiable objects block a collection export. The stored ZIP format, synthetic allowlisted entry names, bounded in-memory buffers and independent verifier avoid path traversal and decompression from package contents. The canonical evidence and package manifests are JSON with versioned deterministic sort and separator rules. The export records the caller, purpose, included IDs and package hash, without recursively embedding its own hash. Retain the package digest independently to verify against a trusted checkpoint. No public signing, cross-owner export grants, production WORM storage, automated disposal or periodic integrity scheduler is enabled in this phase.
