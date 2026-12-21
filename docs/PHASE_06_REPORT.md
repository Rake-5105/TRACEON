# Phase 06 read-only email connectors

20 December 2026 · **COMPLETE by project-owner confirmation.** The local record below preserves the evidence captured on 19 December. The later owner confirmation closes the dedicated Gmail live verification gate.

Phase 06 adds Gmail, Microsoft Graph and generic IMAP adapters behind one provider-neutral interface. The React Mailbox Connections panel supports local owner sign-in, provider setup state, explicit connection, a small inbox page, selected-message acquisition and local disconnect. The optional Phase 05 analysis switch starts off. Real providers are disabled in the checked-in configuration. See [provider setup and first live test](PHASE_06_PROVIDER_SETUP.md).

## Provider status

| Provider | Implementation and offline evidence | Consented live sign-in | Live read-only fetch | Live unread-state check | Live renewal | Live disconnect |
|---|---|---|---|---|---|---|
| Gmail and Google Workspace | PASS · official Flow, PKCE, nonce and scope checks, metadata-first listing, bounded RAW decoding, fixture refresh rotation and omission | PASS | PASS | PASS · fresh inbox listing for one fetched message | Owner-confirmed gate | Owner-confirmed gate |
| Outlook and Microsoft 365 | PASS · MSAL code flow and cache fixtures, signed issuer/audience/tenant/nonce checks, immutable IDs and MIME fixtures | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Generic IMAP | PASS · TLS destination rejection fixtures, mock EXAMINE and UID FETCH with BODY.PEEK, UIDVALIDITY invalidation and logout | NOT RUN | NOT RUN | NOT RUN | NOT RUN · generic XOAUTH2 token replacement is external to the connector | NOT RUN |

The owner completed TRACEON consent with a dedicated test account. The local database contains one connected Gmail record and two distinct RAW acquisition references matching the owner's displayed test byte counts. One of those messages was observed unread in a retained inbox selection issued after its acquisition. The two references concern separate acquisitions. The saved records alone do not establish that a second fetch of identical bytes was attempted. PostgreSQL duplicate prevention passed the isolated concurrent fixture test. The live access-token expiry had not advanced at the time of inspection. Live duplicate response, renewal and disconnect had no independent agent-captured proof on 19 December. On 20 December the owner confirmed completion of the Phase 06 live verification. No new per-step provider logs or timings were supplied. Live Graph and IMAP remain outside that confirmation.

Offline local disconnect tests confirm that reads fail afterward, selection handles are removed, and an in-flight credential refresh cannot restore a disconnected connection. Removing the local grant is distinct from revoking permission at the provider.

## Integration and security

- **Local identity.** Argon2id verifies independently provisioned local owners. A fresh server-side session replaces the old session at login. New local sessions expire after two hours by default, with an optional bounded `owner_session_minutes` setting and a visible expiry time. The owner cookie and PostgreSQL session use the same lifetime. Its HttpOnly, SameSite=Lax and HTTPS Secure protections still apply. The tested HTTP transport is loopback-only. An exact frontend origin and per-session CSRF header protect mutations. The existing Vite server-to-server development bearer token remains a separate control. Owners, account identity and tenant boundaries are derived on the server. Local session expiry preserves the encrypted provider credentials in PostgreSQL.
- **OAuth.** A five-minute state record binds the signed-in session and provider. Consumption is atomic. Each local owner can have one active Gmail connection and one active Graph connection. The interface disables Connect for an active OAuth provider and the API rejects repeat authorization. A disconnect or a reauthorization-required status allows a new flow. Gmail uses the official Google client with PKCE, offline access and only Gmail read-only plus OpenID. Graph uses MSAL and delegated Mail.Read with the system identity and offline access scopes. Graph verifies the signed ID token against fixed Microsoft tenant keys. It checks issuer, audience, tenant and nonce. Both flows return to fixed local callback and landing URLs. The host disables Uvicorn access logging and suppresses provider HTTP loggers.
- **Credential lifecycle.** PostgreSQL stores authenticated encrypted credential payloads and the MSAL cache. The owner config and Fernet key reside outside the repository in a restricted Windows directory. Provider scopes are checked on token responses. Gmail retains the previous refresh token when a response omits a replacement. Refresh is serialized locally and by PostgreSQL advisory lock. A generation check rejects updates from stale reauthorizations or disconnects. A rate-limited connection returns Retry-After and blocks early provider retry.
- **Inbox selection.** The API defaults to five and accepts at most ten messages. The frontend offers five or ten. Previews contain time and unread state. Only the selected message is acquired. Older messages remain in the provider inbox. Opaque five-minute handles are scoped to the owner session, mailbox and connection generation. Relisting invalidates handles for that session. No provider paging link is automatically followed. Gmail and Graph read using GET. IMAP uses EXAMINE, UID metadata fetch and BODY.PEEK, with implicit TLS and verified public-address pinning. No message mutation command is exposed.
- **Acquisition.** The API hashes provider bytes before parsing and applies the configured ceiling of at most 1 MiB. The existing parser enforces MIME part and nesting limits. The storage key is the owner-scoped connection, hashed provider message identity and raw content digest. A new digest creates a distinct acquisition reference. The stored local acquisition time, provider time, byte count, version and representation remain separate. Get MIME through Gmail RAW, Graph's returned MIME representation or IMAP BODY.PEEK, depending on provider.
- **Privacy mode.** Raw MIME exists only in process memory. The database retains minimal acquisition metadata. A subsequent fetch of the same bytes returns a duplicate indicator without inserting a second record. This is transient test acquisition. It provides no recoverable evidence vault or production retention policy.
- **Optional ML.** The Phase 05 bridge verifies the pinned `weak-v1` run via its experimental loader and supplies bytes through process memory. Missing or unavailable models leave retrieval functional. Research results keep the existing decision states and distinguish content, URL and metadata. Acquisition, parsing and optional inference are timed separately. Observed scores remain research scores against weak publisher targets.

The implementation is confined to interactive acquisition. Production identity infrastructure, broad real provider support, background events, sustained sync, mailbox mutations and evidence retention are outside the current validation.

## Execution results

| Check | Status | Actual outcome |
|---|---|---|
| Full backend test suite with explicit local integration | PASS | 57 passed, including SQLite route fixtures, PostgreSQL concurrent deduplication in an isolated schema, and live PostgreSQL/Redis readiness. No failures or skips in this run. |
| Local session update regression | PASS | 58 passed in the full integration suite. The new fixture confirmed that the browser and database use the same expiry and that an expired local session leaves the prior Gmail connection intact. |
| Foundation regression workflow | PASS | 55 offline cases passed. The separate readiness integration case passed. The explicit-schema integration case was skipped in this workflow and passed in the full run above. |
| Backend static verification | PASS | Ruff passed. Strict mypy found no issues in 33 source files. |
| Frontend | PASS | TypeScript, ESLint and Vite production build passed using Node 26.15.0. |
| Local Phase 06 host | PASS | Loopback Vite on 5174 reached FastAPI on 8001, returned PostgreSQL/Redis readiness, and showed connectors disabled with absent configuration. |
| Existing Compose path | PASS | API/frontend image builds, Vite proxy, Alembic head and existing Linux Celery diagnostic passed. |
| Database migration | PASS | PostgreSQL upgraded from `0001_phase01_baseline` to `0002_phase06_mailbox`. |
| Existing research loader | PASS | A harmless in-memory EML used the pinned Phase 05 model and returned BELOW_RESEARCH_THRESHOLD with production eligibility false. |
| Dedicated Gmail live gate | COMPLETE · owner-confirmed | Local evidence supports consent, read-only acquisition and unread preservation. Owner confirmation closes the full live checklist, including the remaining repeat-fetch, renewal and disconnect checks. This report adds no independent rerun or new measurements. |

The test environment emits one upstream Starlette TestClient deprecation warning. Connector fixtures exercised callback tampering and replay, denied consent, CSRF and origin checks, two owner identities, empty inbox, expired selections, model unavailability, malformed MIME and response bounds. Permission and throttle handling, encrypted state, SDK-shaped token rotation, disconnect races, and public-address controls were exercised offline. No held-out email evaluation or training was run.

The integrity check matched three original dataset hashes, 18 frozen outputs, prior model locks, the Phase 05 content and fusion digests and the consumed comparison marker.

## Implementation files and reproduction

| Area | Files |
|---|---|
| Common contract, adapters, owner store and routes | `backend/app/connectors/` |
| Application boundary and migration | `backend/app/main.py`, `backend/app/core/config.py`, `backend/alembic/versions/0002_phase06_mailbox.py` |
| Isolated official SDK and security dependencies | `backend/phase06/pyproject.toml`, `backend/phase06/uv.lock` |
| Frontend | `frontend/src/Mailboxes.tsx`, `frontend/src/App.tsx`, `frontend/src/styles.css` |
| Workflows and tests | `scripts/phase06.ps1`, `scripts/run-tests.ps1`, `backend/tests/test_connector*.py` |

The host lock includes Google Auth OAuthlib 1.6.0, MSAL 1.40.0, cryptography 51.0.1, Argon2-cffi 25.1.0 and HTTPX 0.29.0 on Python 3.12.10. The earlier backend and research dependency locks remain in place. The official Gmail and Graph endpoint and OAuth contracts informed the adapter behavior. [Google web OAuth](https://developers.google.com/identity/protocols/oauth2/web-server) · [Gmail message API](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages) · [MSAL token cache](https://learn.microsoft.com/en-us/entra/msal/python/advanced/msal-python-token-cache-serialization) · [Graph MIME and message API](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) · [Graph immutable IDs](https://learn.microsoft.com/en-us/graph/outlook-immutable-id) · [IMAP protocol](https://www.rfc-editor.org/rfc/rfc9051.html)

From the repository root with local Compose dependencies started:

```powershell
.\scripts\phase06.ps1 -Action install
.\scripts\phase06.ps1 -Action migrate
.\scripts\phase06.ps1 -Action tests
.\scripts\phase06.ps1 -Action integration
```

The owner completed the dedicated Gmail live verification using the owner-authenticated interface. See the [live checklist](PHASE_06_PROVIDER_SETUP.md#verify-the-first-mailbox-manually). The one-account-per-provider rule above describes the Phase 06 implementation. Phase 08 adds opt-in multi-account consent through the same provider adapters.
