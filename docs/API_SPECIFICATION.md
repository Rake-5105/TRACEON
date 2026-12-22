# Proposed API specification

The product API remains a conceptual versioned REST contract; exact schemas and provider callback formats are finalized in their implementation phases. Base path `/api/v1`. JSON uses UTC RFC 3339 timestamps and opaque UUIDs. All product endpoints require authentication unless a provider callback/challenge is explicitly designed otherwise. Enforce tenant and mailbox authorization server-side; never trust tenant IDs supplied by clients.

## Implemented Phase 01 development API

The running local API currently implements only the following bearer-token-protected development routes. The token is generated in the ignored `.env`; Vite injects it server-side for same-origin development proxy calls. This is a single-user development control, not production authentication, user identity, tenant authorization, or a production API contract.

| Method and path | Behavior |
|---|---|
| `GET /api/v1/health/live` | Process liveness only; does not depend on PostgreSQL or Redis. |
| `GET /api/v1/health/ready` | Verifies actual PostgreSQL and Redis connectivity; returns 503 when either required dependency is unavailable. The response reports only safe available/unavailable statuses. |
| `GET /api/v1/version` | Returns the official project title and application version. |

The API validates configuration at startup, returns a request correlation ID and uses a sanitized standard error envelope. Interactive OpenAPI docs are enabled only in development. No mailbox, email, evidence, investigation, or WebSocket endpoint is implemented in Phase 01.

## Resource groups

| Method and path | Purpose / authorization |
|---|---|
| `POST /auth/session`, `DELETE /auth/session` | Establish/end app session; CSRF protection for cookie sessions. |
| `GET /mailboxes` | List only caller-authorized mailboxes and health. |
| `POST /mailboxes/connect/{provider}` | Begin provider OAuth; bind state, PKCE and initiating user/tenant. |
| `GET /mailboxes/oauth/{provider}/callback` | Validate state, complete consent and store encrypted token. |
| `POST /mailboxes/{id}/pause`, `/resume`, `/disconnect` | Manage monitor state; disconnect revokes token/subscription where supported. |
| `GET /mailboxes/{id}/health` | Connector health, last sync, subscription expiry and lag. |
| `POST /ingest/eml` | Bounded single EML intake; return acquisition/job IDs. |
| `POST /ingest/eml/bulk` | Bounded manifest/upload; per-item result and partial failure. |
| `GET /emails`, `GET /emails/{id}` | Authorized metadata, sanitized preview, acquisition and analysis state. Never return raw body by default. |
| `GET /emails/{id}/verdicts` | Versioned preliminary/final/reassessment verdicts and evidence provenance. |
| `POST /emails/{id}/reanalyze` | Authorized queue request with policy/reason and idempotency key. |
| `GET /cases`, `POST /cases`, `GET /cases/{id}`, `POST /cases/{id}/events` | Case lifecycle and append-only events. |
| `GET /campaigns`, `GET /campaigns/{id}` | Explainable investigative graph and node/edge provenance. |
| `GET /evidence/{id}/verify` | Verify stored object digest/manifest and return scope/limitations. |
| `POST /evidence/{id}/export` | Authorized audited export; issue short-lived download grant. |
| `GET /models`, `GET /system/health` | Restricted model/runtime status and redacted service health. |
| `GET /audit` | Tenant/role filtered audit events. |
| `POST /responses/{id}/approve`, `POST /responses/{id}/execute` | Separate approval and execution permissions; policy, idempotency and provider scope checked. |
| `POST /webhooks/google/pubsub` | Authenticate Pub/Sub push, validate subscription and persist event before success acknowledgement. |
| `POST /webhooks/microsoft/notifications` | Handle Graph validation handshake and notifications; validate client state/resource/subscription binding; durable enqueue. |

## Async operations and live updates

Ingestion and investigation return `202 Accepted` with `job_id`, state and status link; do not hold a webhook open for analysis. Expose job state by authorized polling. WebSocket `/api/v1/stream` authenticates session, subscribes only to authorized tenant/mailbox IDs, emits minimal event IDs/state after DB commit, and requires reconnect plus REST resync. Never stream raw email or tokens. Apply heartbeat, backpressure, expiry and authorization re-check.

## Common behavior

Use stable error envelope `{code, message, request_id, retryable}` with sanitized details. `401` unauthenticated, `403` unauthorized, `404` absent or intentionally concealed, `409` duplicate/state conflict, `413` payload too large, `422` invalid input, `429` rate limited, `5xx` service failure. Use `Idempotency-Key` for uploads, reanalysis and response actions. Pagination uses opaque cursors. Apply upload size limits, MIME checks and request timeouts. No secrets in errors or query strings.

## Webhook safety

Provider endpoints are not general upload routes. Verify signatures/tokens/challenges according to official provider specs, TLS at ingress, content type, size, freshness, subscription identity and replay IDs. Persist durable event before returning success. Callback payload is only a sync signal; worker fetches canonical changes through the provider connector. Reject unknown subscription/account mapping. Rate-limit and audit failures without logging private payloads.

## Contract versioning

OpenAPI schema and generated clients, if adopted, become implementation artifacts in the phase that implements the API. Breaking API changes require explicit versioning and documented migration. This blueprint is conceptual and has not been validated against a running service.
# Phase 06 local mailbox endpoints

The frontend uses the existing same-origin proxy and its development bearer. Each mailbox operation additionally derives owner identity from the local cookie. POST requests require the configured browser origin and, after login, the `X-Mailbox-CSRF` token from the session response. Callback GET requests use the loopback API URL directly, with the local session and one-use OAuth state. Errors return sanitized codes.

| Method and path under `/api/v1/mailboxes` | Purpose |
|---|---|
| GET `/session` | Setup status and, when signed in, owned connection status and CSRF value |
| POST `/login`, `/logout` | Local owner session lifecycle |
| POST `/connect` | Start provider consent or test an authorized local IMAP profile |
| GET `/oauth/{provider}/callback` | One-use Gmail or Graph callback; redirect to clean local UI |
| POST `/{id}/inbox` | Five by default and ten maximum; returns short-lived selection handles |
| POST `/{id}/acquire` | Fetch a selected handle, report transient acquisition and optional experimental analysis |
| POST `/{id}/disconnect` | Block local access and discard active credentials and handles |

Acquisition exposes duplicate status, timing, message size and parser/representation metadata. Provider credentials, message bytes, and evidence digests stay server-side. See [implementation and limits](PHASE_06_REPORT.md).


## Phase 07 monitoring API

The monitoring resource is `/api/v1/mailboxes/{id}/monitor`. Paths in the table are relative to this resource unless absolute. Owner authentication, origin and CSRF controls follow Phase 06. Application-level session changes do not govern previously authorized background work.

| Method and path | Purpose |
|---|---|
| `GET` monitoring resource | Status, baseline, synchronization and work counts, plus up to 20 recent events |
| `GET` monitoring resource with `?after={id}` | Up to 100 events after a database event ID, with a replay cursor and `more` |
| `POST /start` | Requires `test_account: true`. Optional `experimental: true` requires enabled research configuration |
| `POST /pause`, `POST /resume` | Empty JSON object. Pause preserves cursor, resume reconciles |
| `WS /stream?after={id}` | Dev proxy bearer, owner cookie and strict Origin. Rechecks validity and ownership during the stream |
| `POST /api/v1/provider-notifications/graph` | Optional explicitly configured Graph endpoint. Handles the plain-text validation challenge, or validates subscriber, tenant, mailbox and client state before durable hint intake |

Session credentials stay in the HTTP-only cookie and the server-side Vite proxy. The stream carries status and allowlisted events. Numeric database event IDs travel as strings to avoid JavaScript precision loss. Older UI history can be replayed by ID. The disconnect response includes local revocation status and optional remote subscription cleanup outcome.


## Phase 08 account management

The same local owner session, Origin and CSRF controls apply. `POST /api/v1/mailboxes/connect` accepts optional `another: true` for fresh OAuth accounts. The legacy provider-wide Connect behavior remains the default for older clients. `POST /api/v1/mailboxes/{id}/reauthorize` requires `test_account: true` and accepts a configured profile for IMAP. OAuth completion consumes a one-use flow bound to the owner session, expected account and prior connection generation. A different provider identity or a stale generation returns a safe identity-mismatch outcome. `POST /api/v1/mailboxes/{id}/label` accepts a printable label up to 80 characters. The session listing exposes only the owner's mailbox IDs, labels, provider, lifecycle and consent time when available.

`GET /api/v1/mailboxes/overview` accepts an optional scoped `mailbox` ID and either `after` or `before` for bounded pages of 30 committed events. The default reads the newest page. `older` supports backwards paging and `more` indicates additional forward replay. `WS /api/v1/mailboxes/overview/stream` accepts the same optional mailbox and the last received `after` ID. The endpoint validates the owner, Origin, development bearer and session on each delivery. Existing mailbox-specific routes remain available. Event IDs and internal mailbox IDs are opaque client identifiers.

Counts use retained history in the requested scope. Active counts enabled monitors, including reconnecting and throttled accounts. Degraded counts surfaced gaps or degraded state. Pending counts durable work leases and jobs. Analysed, flagged and review-required count unique acquisition and model-version outcomes, including manual analysis. Same-content acquisitions in different mailboxes remain distinct.

## Phase 09 forensic API

All routes are under `/api/v1/mailboxes` and use the existing local development bearer, owner session and mailbox scope. Consent and acquisition requests also require CSRF and the configured browser origin.

| Method and path | Input or output |
| --- | --- |
| GET `/{connection}/forensics` | Current generation's `{enabled}` for future test acquisitions. Defaults to false. |
| POST `/{connection}/forensics` | Set future test acquisition consent using `{enabled, test_account: true}`. |
| POST `/{connection}/acquire` | Existing inputs plus optional `forensic`, default false. Returns a minimal result reference when available. |
| GET `/{connection}/forensics/{acquisition}` | Decrypts only the requesting owner's scoped acquisition result. An unavailable or foreign acquisition returns 404. |

An acquisition and its committed activity can carry an optional `forensic` object containing `id` and `status`. On a failed forensic attempt, status `unavailable` may omit the ID. Recipients use the scoped detail endpoint. The report contains `status`, `parser`, `policy`, `advisory_only`, `provenance`, `defects`, `field_indices`, `identity`, `authentication`, `routing`, `findings` and `timing_ms`. `authentication.reported` is separate from `spf`, `dkim`, `dmarc` and `arc` assessments. Forensics and research analysis retain independent authorization. All output is structured text. Raw header display, historical reanalysis and network validation require separate future policy.

## Phase 10 infrastructure API

All endpoints use the existing local development bearer and scoped mailbox owner session. Mutation also requires the configured Origin, CSRF protection, and explicit test-account consent for account settings.

| Path under `/api/v1/mailboxes` | Behavior |
| --- | --- |
| GET `/{connection}/infrastructure` | Return the current connection-generation `enabled` setting and `external: false`. A missing setting is disabled. |
| POST `/{connection}/infrastructure` | Set account-level opt-in via `{enabled, test_account: true}`. |
| POST `/{connection}/acquire` | Optional `infrastructure: true` grants a single acquisition's lookup independently of mailbox and forensic settings. |
| GET `/{connection}/infrastructure/{result}` | Read the authorized occurrence record, status, eligible count, source versions and scoped local estimates. Current session, mailbox identity, generation and consent govern lookup. |

Committed activity carries at most an infrastructure result ID and status. Current local data is returned only when its edition/digest matches the original evaluation. Old source versions, missing or stale databases, absence of authorized lookup, and excluded observations each have explicit status. No general IP query, refresh or export route is provided. See the [evidence contract](INFRASTRUCTURE_SPEC.md).

## Phase 11 static attachment routes

Under `/api/v1/mailboxes`, GET and POST `/{cid}/attachments` view and change generation-scoped `enabled` and `ocr` preferences. POST requires the test-account acknowledgement, local owner session, authorized origin and CSRF. `POST /{cid}/acquire` optionally accepts `attachments` and `attachment_ocr`. Activity and acquisition responses expose a minimal `attachments` reference. GET `/{cid}/attachments/{rid}` decrypts the scoped structured result after owner authorization. There is no raw download or clickable URL response.
## Phase 12 intelligence API

All paths below are relative to `/api/v1/mailboxes/intelligence`. They use the existing development bearer token and authenticated owner session. POST requires the configured Origin and CSRF token. Sensitive indicators go in bounded JSON POST bodies. Responses use no-store, gated scope and sanitized errors.

| Method and path | Operation |
| --- | --- |
| GET `/status` | Enabled providers, last success, failures, due times and reassessment status. |
| GET/POST `/consent/{cid}` | Read or set generation-bound automatic indexing. POST accepts `{"test_account":true,"enabled":true}`. |
| POST `/findings` | Owner-local assertion with `kind`, `value`, `classification`, a safe `reference`, and optional `ttl` seconds. |
| POST `/lookup` | Exact local cache lookup by `kind` and `value`, with provenance and staleness. |
| POST `/hunt` | Exact historical match with optional `mailbox`, `source`, `classification`, timezone-aware `acquired_from`/`acquired_to`, ML `verdict`, and `reassessment` filter. Defaults to 25, maximum 100. |
| GET `/history/{aid}` | Versioned intelligence revisions for one owned acquisition, with `after` and `limit` (maximum 100). |
| POST `/history/{aid}/index` | Explicitly index previously stored structured results for an owned test acquisition. Accepts `test_account: true` and at least one of `attachment_result`, `infrastructure_result`. |
| POST `/export` | Download bounded owner-local assertions as `json` or `csv`. Supports optional `kind`, `after`, and `limit`. URL exports carry only defanged hosts. |

Use returned `next_after` for pagination. CSV returns the cursor in `X-Next-After`. Manual mailbox acquisition accepts an optional `intelligence` boolean, default false. Exports omit sightings, mailbox IDs, paths, queries, provider feed rows and credentials. See [policy and limits](THREAT_INTELLIGENCE_SPEC.md).

## Phase 13 mailbox intelligence API

Owner-scoped routes under `/api/v1/mailboxes/insights/{mailbox_id}` provide consent, profile status, rebuild, historical indexing, bounded campaign graph and timeline, exact indicator search, behavioral anomalies and analyst review. Existing CSRF and same-origin controls apply to writes. See the [Phase 13 endpoint contract](PHASE_13_API_DOCUMENTATION.md).
## Phase 14 evidence API

The owner-scoped evidence vault exposes collection, upload, verification, timeline, custody, manifest and purpose-bound export endpoints. [Phase 14 endpoint contract](PHASE_14_API_DOCUMENTATION.md)
# Phase 15 operations endpoints

The existing versioned mailbox endpoints retain their paths and response formats. The API documentation in local development is served at `/docs` and `/openapi.json`. These operations use the existing development API token and an authenticated local owner cookie with the `operate` permission.

| Method and route | Result |
| --- | --- |
| `GET /api/v1/mailboxes/operations/status` | PostgreSQL and Redis connectivity, configured providers, experimental analysis availability and active stream count in this API process. Provider configuration alone gives no indication of live provider health. |
| `GET /api/v1/mailboxes/operations/audit?limit=30` | Newest operational audit rows for the authenticated administrator's own identity. The valid limit is 1–100. |

Unauthenticated requests return 401. An authenticated role without the required permission receives 403. Owner-scoped resources belonging to another identity continue to return 404. Existing route and domain schemas are documented in the phase-specific API specifications. See [the role matrix](RBAC_PERMISSION_MATRIX.md).
