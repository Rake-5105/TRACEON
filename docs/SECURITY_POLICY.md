# Security and privacy policy

## Phase 06 local boundary

The connector host uses a local owner session, one-use OAuth state and protected local key files. PostgreSQL retains encrypted token state and minimal acquisition references. Phase 06 owner setup is explicit, with live providers disabled by default. The browser receives structured parsing and optional research evidence. Message bytes remain in memory. See [connector security controls and residual risks](PHASE_06_REPORT.md).

## Defaults

Authorized accounts only. Read-only scopes, no external body/file upload, no automatic remote content fetch, no permanent email deletion, no host execution of untrusted attachments. Collect the minimum data needed and set explicit retention periods before handling real mail. Use dedicated authorized test accounts.

## Phase 01 implemented boundary

Compose publishes host services only on loopback. The frontend has no database credentials and reaches FastAPI through a same-origin Vite proxy; PostgreSQL and Redis remain on the private Compose network apart from their loopback-only development ports. A random local bearer token is stored in ignored `.env` and injected by the Vite server, not browser JavaScript. It provides only a single-user development boundary and is not production authentication or tenant isolation. API errors/readiness responses omit credentials, connection strings and stack traces; request/task logging is structured and configured to redact sensitive fields. No real mail, OAuth credentials, evidence or external threat intelligence is handled. These foundation controls do not establish production security.

## Identity, authorization and secrets

Phase 02 research access is limited to the two registered releases and offline suffix rules. Restrict the local data directory to authorized research users. Raw records and processed text, membership, labels, exclusions and training statistics stay out of Git. Hash IDs are pseudonymous. Do not log bodies, expose URLs, follow links, run corpus content or send records to external enrichment providers. Phase 02 confers no permission for personal inbox or evidence collection.

Use established OAuth flows with state and PKCE where applicable; validate redirect URI and issuer/audience. Encrypt refresh/access tokens at rest with a key kept outside the database and Git; scope tokens to tenant/mailbox and support revocation. Application sessions use secure, HTTP-only, SameSite cookies or equivalent safe tokens with rotation and CSRF defenses. If local passwords are introduced, use Argon2id with reviewed parameters. Apply RBAC and mailbox-level authorization to every API and background task. Enforce tenant ownership in database access paths, exports, cache keys and WebSocket subscriptions.

Provider scopes are data access risk. Request the minimum permissions. Google Gmail read scopes are restricted and can require app verification and security assessment depending on usage; assess current requirements before any public OAuth release. Graph subscriptions require corresponding mail read permissions and a reachable callback. Do not imply OAuth consent equals organizational authorization.

## Webhooks and event endpoints

HTTPS in deployment; validate provider challenge and cryptographic/JWT or Pub/Sub authentication as appropriate; bind tenant/subscription identity; enforce freshness/replay protection with durable event IDs; limit body and rate; acknowledge only after durable enqueue. Never trust a user-provided callback URL. Renew subscriptions before expiration and reconcile missed events.

## Input, parsing and rendering

Emails, headers, MIME structure, filenames, URLs, attachments, OCR and intelligence payloads are hostile. Use safe parsers, strict size/part/depth/time limits, file signature inspection, archive bomb limits and isolated worker processes. Prevent HTML/script injection in previews; sanitize output; disable remote images. Avoid inline rendering of active content. Parameterize all queries and validate API schemas.

## Network access

SSRF controls must block loopback, link-local, private, multicast, reserved, metadata-service and redirect-to-blocked targets; resolve and re-check DNS at connection time; constrain schemes, ports, redirects, timeouts and response size. Prefer not to fetch email URLs in the request path. Separate DNS/HTTP intelligence jobs from parsing workers. URLs extracted from mail are never navigated automatically.

## Data protection and evidence

Encrypt evidence and credentials at rest and in transit; use separate access policies and keys. Maintain immutable acquisition bytes where feasible, SHA-256, provenance, access/export audit, retention and approved deletion. Database hashes and append-only events are tamper-evident only relative to key/storage trust assumptions, not absolute proof. Backups and exports inherit sensitivity and retention. Redact log fields and prevent body/token leakage in traces and crash dumps.

## External services and licensing

Do not send message bodies, attachment contents, or identifying mailbox data to VirusTotal/other third parties by default. Indicator-only queries can disclose investigation interests; make them opt-in and document terms, retention, rate, and privacy effect. Review current dataset, model, GeoIP and scanner licenses/terms before use. Verify provider OAuth verification and data-use policies before public release.

## Operations

Use dependency pinning/lockfiles, vulnerability review, secret scanning, least-privilege service accounts, secure backups, key rotation, health checks and incident response. Never commit credentials or real mail. Document retention duration, user consent, export and disconnect behavior before production use.


## Phase 07 local boundary

Monitoring requires explicit opt-in per authorized dedicated test connection. Model use requires a separate research opt-in and a pinned local bundle. Cursor, hint, provider reference and subscription state use authenticated encryption. Celery carries random work and lease IDs. MIME stays transient, external content is never fetched, and the browser receives only scoped status and sanitized observations. The owner session and exact browser Origin are rechecked during live delivery. Paused and disconnected generations cannot store work results from stale leases.

Optional push setup creates no cloud resources or public ingress. Graph's configurable endpoint is for basic notifications, with bounded input and subscription/client-state/tenant/account verification. Public pilot deployment and approved evidence retention remain separate gates.


## Phase 08 account isolation

Authorize every account action and event replay through the current owner session. Fresh consent cannot overwrite an existing canonical connection. Targeted reauthorization compares the authenticated provider identity and previous authorization generation. Display labels carry no authority. Remote Gmail watch cleanup is withheld when a known connected record shares the same authenticated account. Local credentials and leases are invalidated independently of remote cleanup. In-flight provider calls can end at their bounded timeout, and stale processing cannot persist an acquisition across the authorization fence.

Provider credentials and opaque cursors are never included in activity feeds or work messages. Owner audit events carry stable local outcome codes. Captured evidence remains transient, and research models remain advisory and production-ineligible.

## Phase 09 forensic data boundary

The test mailbox opt-in allows bounded structured header findings. Each manual acquisition can request forensics separately. Background consent starts disabled for each connection generation. The worker respects the existing session-independent mailbox authorization and fencing checks.

The parser treats embedded authentication and routing as untrusted claims unless an independently authenticated, digest-bound receiving context establishes provenance. The product has no configured real receiver attestation source and makes no message-derived DNS, SMTP or HTTP lookups. The fixture verifier uses local controlled records. A source or rule observation cannot change a mailbox, classify a person or modify an experimental model verdict.

Raw MIME, exact header bytes, message bodies and attachments remain in memory. The worker writes encrypted structured findings and digests; the activity stream carries only a status and reference. Details require an owner session and mailbox authorization. The renderer uses plain text. Durable raw headers, retention duration, disposal and audited export require separate approval.

## Phase 10 infrastructure privacy

Lookups are offline by default and require explicit EML or test mailbox consent. Workers and reads check mailbox scope and connection generation. Ineligible and unverified indicators are blocked at the relevant lookup boundary. DNS, RDAP, remote map tiles, URL requests and target contact are unavailable. Owner-installed MMDB files mount read-only and are excluded from Git and worker build context. Stored output is limited to encrypted occurrence evidence and source status. Shared process caches contain only normalized lookup values bounded by source version, TTL and size.

## Phase 11 attachment processing

Complex parsing is confined to a network-denied non-root Linux helper with a read-only root, resource limits and a narrowly mounted Unix socket. No source content is sent to network services or executed. Raw content and OCR/QR payloads are transient; validated, redacted findings are scoped and encrypted before retention. See the [scanner boundary and evidence contract](ATTACHMENT_ANALYSIS_SPEC.md).
## Phase 12 intelligence privacy

Mailbox indicator retention requires explicit test consent. Originals and lookup forms are protected with the existing scoped vault. A purpose-separated keyed digest supports equality joins. Owner audit entries omit values and cursors. Provider credentials are local secrets. Optional feed requests are inbound-only from fixed destinations and carry no message-derived data. Export is owner-local, bounded and redacted. Disable feed credentials and keep stored intelligence internal until licensing and retention decisions permit broader use. See [the Phase 12 data boundary](THREAT_INTELLIGENCE_SPEC.md).

## Phase 13 feature privacy

Campaign and behavioral collection require independent dedicated-test-mailbox consent. Snapshots use keyed feature representations and encrypted scoped storage. Insights are available to the current mailbox owner and generation. Analysts control review status. No raw messages, attachments, secret values or cross-mailbox behavioral data enter the model. The system makes no external requests from Phase 13. [Phase 13 architecture](PHASE_13_ARCHITECTURE.md)
## Phase 14 evidence boundary

Authorized dedicated-test preservation requires explicit consent. Original representations and sensitive metadata are encrypted locally. Scoped access, custody and verified export are required. Retention dates never delete copies automatically. [Vault trust model](PHASE_14_ARCHITECTURE.md)
