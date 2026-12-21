# Email connector specification

## Phase 06 implemented contract

The local Windows host exposes capability and configuration state, owner sessions, read-only connection, small inbox pages, single-message acquisition, on-demand renewal and local disconnect. Each adapter returns a typed mailbox identity, a provider-local message reference and bounded MIME bytes with provider time and representation. The API owns the session, short-lived selection handles and PostgreSQL acquisition reference. Gmail preserves RAW bytes returned by the API, Graph preserves its returned MIME and IMAP uses BODY.PEEK with UIDVALIDITY. Source identity and provider timestamps stay separate from local acquisition and parser provenance.

Providers are disabled by default. Their preferred change paths below remain design targets for later phases. See [Phase 06 implementation](PHASE_06_REPORT.md) and [local provider setup](PHASE_06_PROVIDER_SETUP.md).

## Shared contract (conceptual)

Provider adapter operations: begin authorization; exchange/refresh/revoke credentials; enumerate authorized mailboxes; verify scopes; create/renew/delete subscriptions; fetch changes since opaque cursor; retrieve raw message and metadata; map provider timestamps; health check; pause/resume/disconnect; reconcile missed state. Return normalized records plus preserved raw response references, provenance, opaque cursor, event identity and capability/limitation metadata. Adapters cannot decide threat verdicts.

## Capability matrix

| Provider family | Preferred change path | Limits and fallback |
|---|---|---|
| Gmail / Google Workspace | Gmail API `watch` → Cloud Pub/Sub signal → `history.list` synchronization | Pub/Sub topic IAM/project setup, Gmail OAuth restricted scopes/app verification and possible security assessment, watch renewal (at least every 7 days; daily recommended by Google), max one notification/user/second and notifications can delay/drop. Reconcile history/poll; history cursor can expire requiring full sync. |
| Outlook / Microsoft 365 | Microsoft Graph change notifications → authenticated HTTPS webhook → delta/message sync | Subscription expires and must be renewed; Outlook message subscriptions max under 7 days without rich resource data, rich payload under 1 day; lifecycle/missed notifications and permission policies matter. Graph read permission required. Use delta/reconciliation. |
| Generic IMAP | IMAP IDLE over authenticated TLS, reconnect and periodic UID/UIDVALIDITY reconciliation | Server may not support IDLE or limits connections; IDLE notifications are not durable history; reconnect/backoff and polling required. OAuth/SASL support varies. |
| Yahoo, Zoho, iCloud | Provider-specific API/OAuth if currently available and approved; otherwise documented IMAP configuration | API availability, app registration, OAuth scopes, account type and IMAP access vary. Verify current provider policy and account restrictions during implementation. |
| Custom corporate servers | Admin-authorized IMAP or explicitly provided API/webhook | TLS/CA, firewall, OAuth/SASL, mailbox ACL and retention configurations are organization-specific. Do not accept arbitrary endpoints without SSRF/network controls. |
| Proton Mail | Supported Proton Mail Bridge configuration exposing local IMAP/SMTP for eligible desktop plans | Bridge must be installed, running and authenticated by user; local endpoint and plan/app support constrain headless/backend deployment. Do not imply direct standard IMAP access for Proton hosted mail. Verify current official documentation and license/terms. |

## Event and synchronization semantics

Treat provider callbacks as lossy hints and fetch canonical changes through provider API. Store watch/subscription expiration, cursor, latest successful sync and lifecycle state. Renew ahead of expiry; use jitter to avoid stampedes. After callback, coalesce repeated changes; retrieve changes from saved cursor. If cursor invalid/too old, perform bounded full reconciliation. Handle deletion/update semantics according to provider and do not infer messages solely from notification body. For IMAP, key by mailbox, UIDVALIDITY and UID; UID alone is not globally stable.

Persist event ID/checkpoint before acknowledgement where possible; queue durable work; idempotently upsert; retry transient status with backoff and jitter; alert on permission revocation, expired cursor, webhook outage and sustained sync lag. Distinguish provider delivery time from server observation/retrieval time. Provide account pause/disconnect and revoke external subscription/token.

## OAuth and consent

Use authorization code with state and PKCE where provider supports it; exact client type/flow is provider-specific. Request read-only minimum scopes for MVP. Avoid Gmail full `mail.google.com` scope, which includes permanent delete, unless a separately approved need exists. Verify Workspace admin policies, app publication status, delegated vs application permissions and Microsoft tenant consent. Tokens encrypted at rest, tenant/mailbox scoped, redact all logs, support revocation, never expose to browser after exchange.

## Compatibility promise

“Universal” means a stable interface and adapters, not guaranteed connectivity. Supported provider/account/client versions and limitations are part of the compatibility matrix and verified against live provider docs/configuration in integration phases. Do not connect an account without explicit owner authorization.


## Phase 07 implementation and coverage

| Provider | Default transport | Coverage and recovery |
|---|---|---|
| Gmail | Inbox history from a current profile `historyId` | Message additions and Inbox label arrivals. Fetch still requires Inbox membership. Expired history triggers a bounded recent current-Inbox search and marks a coverage gap. Optional watch and Pub/Sub pull speed up reconciliation. |
| Microsoft Graph | Inbox-scoped created-message delta with immutable IDs | The final initial delta page establishes the baseline. Validate canonical Inbox links on the Graph service and ignore removed entries. Expired delta triggers a bounded current-folder pass and preserves a visible gap. Optional HTTPS basic notifications wake delta sync. |
| IMAP | UID and UIDVALIDITY reconciliation over TLS | READONLY Inbox selection and BODY.PEEK. The UIDNEXT baseline excludes older UIDs. Empty ranges produce no fetch. IDLE wakes polling when advertised. UIDVALIDITY reset creates a new namespace and reports a gap. |

The monitor processes new provider Inbox arrivals relative to its committed baseline. Retries cannot reacquire a message that was removed before raw bytes were retrieved. Recovery bounds and live verification are recorded in the [Phase 07 report](PHASE_07_REPORT.md). The earlier Phase 06 preview remains deliberately small and is independent of monitoring.


## Phase 08 multi-account behavior

Gmail and Graph retain their existing validated provider identities and issuer/tenant scopes. IMAP uses the configured TLS hostname, fixed port 993 and provider-authenticated account name with original case. Inbox UIDVALIDITY is a separate discovery namespace. Owner-supplied labels only affect display. Distinct providers, owners or distinct IMAP profiles resolving to different authenticated identities stay separate. Parallel configuration of the same underlying mailbox through different protocols can produce two observation streams.

The scheduler runs up to two discovery lanes and maintains one lease per mailbox. When more than one monitor is active, a mailbox receives at most one queued/running dispatch lease, with up to four globally. The Linux worker consumes up to two at a time by default. The dispatch timestamp rotates admission under contention. IMAP uses up to two cancellable IDLE sessions with UID reconciliation for all enabled inboxes. A shared optional Gmail pull associates hints with active enrolled watches before acknowledgement. Optional Graph subscriptions keep their original per-account mapping. Push and IDLE remain advisory to cursor reconciliation.
