# Phase 14 evidence API

Paths are relative to `/api/v1/mailboxes/evidence/{mailbox_id}`. All routes require the existing development mailbox token and an authenticated owner session. Audited GETs also require the owner's `X-Mailbox-CSRF` header because they append access custody. POST requests use the configured Origin and CSRF. Collection and item IDs are server-generated. There is no endpoint for editing immutable bytes, acquisition digests or past events.

| Method and path | Purpose |
| --- | --- |
| GET/POST `/` | List collections with a cursor, or create one with a name in `reason` and `test_account: true`. |
| POST `/monitor` | Set the current mailbox generation's target collection or disable it with a null collection. Requires `test_account: true`. |
| GET `/{case}` | Paginated evidence inventory and verified-ledger status counts. |
| POST `/{case}/eml` | A sized binary request with content type `message/rfc822`. Optional percent-encoded filename in `X-Evidence-Filename` is metadata only. |
| POST `/{case}/status` | Change investigation status with a reason. |
| GET `/{case}/items/{id}` | Scoped evidence metadata and recent custody/verification for one item. |
| POST `/{case}/items/{id}/download` | Verify and return controlled attachment bytes after checking restriction and purpose. |
| POST `/{case}/items/{id}/verify`, `/{case}/verify` | Verify one item or all collection items and record each result. |
| POST `/{case}/items/{id}/review` | Record a review, flag, or analyst-attested transfer with a reason. |
| POST `/{case}/items/{id}/policy` | Change restricted download policy or set review retention days, with a reason. |
| GET `/{case}/custody` | Independently verify the stored chain and return a bounded page of events. |
| GET `/{case}/timeline` | Filter by kind, evidence and UTC epoch bounds. Supports descending order and offset pagination. |
| POST `/{case}/manifest` | Create an immutable canonical manifest with SHA-256. |
| GET `/{case}/manifest/{id}` | Verify and retrieve a stored manifest, including its reference consistency. |
| POST `/{case}/export` | Verify and return an auditable ZIP containing originals, attachments, snapshots, manifests, custody and timeline. |

Manual mailbox acquisition accepts optional `evidence_collection`. Existing acquisitions keep their default behavior when it is absent. Binary responses are attachments and include the `X-Content-SHA256` header. The independent CLI checks ZIP members, manifests and custody without extracting files. See [architecture](PHASE_14_ARCHITECTURE.md).
