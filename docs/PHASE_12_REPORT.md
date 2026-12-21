# TRACEON Phase 12 · Threat intelligence and retroactive detection

**Implemented. Overall acceptance is PARTIAL.** The local engine persists indicator findings, evaluates cached evidence, searches authorized mailbox history and appends intelligence revisions. PostgreSQL/Redis/Linux Celery verification and deterministic adapter tests passed. Live credentialed feeds were left disabled and unverified.

## Existing architecture inspected

Reviewed the repository contract, architecture, roadmap, progress, security and forensic specifications, and Phase 08–11 reports. Traced provider-neutral manual acquisition and the leased worker through the existing MIME parser, transient raw content, owner session, per-generation consent, PostgreSQL acquisition identity, Phase 09/10 scoped observations, Phase 11 validated scanner output and pinned Phase 05 advisory state. The original data model retained no general historical indicator index. Phase 12 adds that index and versioned intelligence records through the existing modular monolith.

## Implementation and files

| Area | Files and changes |
| --- | --- |
| New intelligence package | `backend/app/intelligence/{indicators,providers,schema,store,refresh,routes}.py` plus package initializer. |
| Additive migration | `backend/alembic/versions/0008_phase12_intelligence.py` adds consent, sightings, findings, schedule, revisions and audit tables after Phase 11. |
| Existing acquisition and scheduling | Connector private vault, routes and store, monitoring processing and runner, Celery tasks, FastAPI factory, runtime settings, Compose monitoring worker and environment template. |
| Tests | Added `backend/tests/test_intelligence.py` and `test_intelligence_integration.py`. Updated readiness to assert the new head and pinned the historical Phase 08–11 regression to its original target. |
| Documentation | Added the intelligence specification and this report. Updated architecture, API, schema, security policy, threat model, forensic strategy, testing strategy, progress, test results, roadmap, repository contract, README and changelog. |

The provider interface has URLhaus recent CSV and AbuseIPDB blacklist JSON adapters. Both use fixed outbound destinations and accept no email indicator input. Registered provider settings, source provenance, bounds, expiry, classification and terms are in the [intelligence specification](THREAT_INTELLIGENCE_SPEC.md). No credential was requested or used. VirusTotal, PhishTank, RDAP, CT and individual external queries remain deferred. [URLhaus API](https://urlhaus.abuse.ch/api/) · [AbuseIPDB API](https://docs.abuseipdb.com/api/v2)

Exact offline matching supports HTTP(S) URL, FQDN, public IPv4/IPv6 and attachment SHA-256. The original value and normalized form are encrypted under an acquisition-bound envelope. PostgreSQL indexes a purpose-separated keyed digest. Current findings retain provenance, lifecycle timestamps, safe reference and native provider score when available. Unchanged findings renew their TTL. Conflicts remain visible alongside individual evidence, with expiry and unavailability represented explicitly.

The existing monitor publishes a leased Celery task on the monitoring queue. Independent feed schedules use durable due times, timeout/error categorization, capped exponential backoff and numeric Retry-After. Material changes create a persisted batch cursor when historical matches exist. New sightings also join against the current cache. Each reassessment appends the triggering finding, time, prior intelligence state, current evidence and existing ML state/version if present. Rollback and repeated deliveries preserve a single revision per sighting and finding.

Historical queries join through the authenticated owner's acquisitions. Mailbox filters verify explicit ownership. The backend exposes consent, source status, owner-local import, cache lookup, historical hunt and re-index, revision history and bounded JSON/CSV export. The existing manual acquire API accepts a disabled-by-default opt-in. API audit records omit values and record counts, operation, owner and time. Scoped export includes owner-local findings with defanged URL hosts and excludes message-derived sightings, external feed data and secrets. [API contract](API_SPECIFICATION.md#phase-12-intelligence-api)

## Validation and limits

- **179 non-integration tests passed**, seven deselected, zero skips or failures in 31.89 s. Ruff and strict mypy passed (62 source files). The deterministic tests covered normalization and duplicates, provider response validation and failures, cache renewal/expiry, conflict, scoped hunt, audit-aware export, historical indexing and rollback.
- **7 integration tests passed**, 179 deselected, zero skips or failures in 114.62 s. The run used real PostgreSQL and Redis, a Linux monitoring worker, public synthetic GeoIP fixtures and the Phase 11 network-denied scanner. A new test upgraded an isolated Phase 11 schema, preserved a seeded acquisition and processed a staged retroactive assessment on Linux Celery. A second isolated schema verified readiness at the latest head. The development schema was left untouched.
- The preliminary unit run skipped four GeoIP tests because fixtures were absent. The first integration run had two failures and one scanner skip. The readiness test targeted the older development schema, and the new Celery fixture used an invalid empty owner configuration. The final run used isolated migrated schemas, a valid test owner, pinned public MMDB fixtures and the temporary scanner.
- Compose configuration validation passed. Frontend TypeScript, ESLint and Vite production build passed using the repository npm wrapper. Vite transformed 24 modules and built in 2.35 s. Known Starlette TestClient and Alembic configuration deprecation warnings remain. No standalone Phase 12 throughput, peak memory, or live provider latency benchmark was run.
- The tests used synthetic mailbox data and the existing acquisition-only Linux image. The private pinned experiment artifacts were absent from this checkout, so the research-enabled integration run was unavailable. No frozen dataset, model, threshold or evaluation file was modified.

Historical full URLs are available only where Phase 12 captured them. Re-indexing a selected earlier result uses the retained structured host/IP/hash observations. Full attachment destinations require a different approved Phase 11 evidence contract. Expiry changes the effective assessment at read time. Earlier source rows and assessment revisions are retained. Automated retention, STIX interoperability and live provider review remain open. The deployment continues to require dedicated test accounts and the existing local owner boundary.

## Acceptance criteria

| # | Criterion | Status | Evidence or limit |
| --- | --- | --- | --- |
| 1 | Indicator normalization and validation | PASS | Parameterized valid and invalid keys, IPv6 mapping and special-use filtering. |
| 2 | Persistent intelligence storage | PASS | Additive migration and PostgreSQL-backed intake/reassessment. |
| 3 | Source provenance and timestamps | PASS | Fixture report IDs, native score/observation time and scoped revision snapshots. |
| 4 | Cache freshness and expiry | PASS | Unchanged finding renews without duplicate revision, expired evidence reads stale. |
| 5 | Provider failure isolation | PASS | Cache survives rate-limit errors and local acquisition regressions pass. |
| 6 | Deterministic provider tests | PASS | URLhaus and AbuseIPDB fixture payloads, authentication, timeouts, 429, redirects, oversized payloads and outage responses. Live credentials untested. |
| 7 | Explainable aggregation | PASS | Conflict, missing provider, unknown, unavailable and stale assertions. |
| 8 | Scheduled work on existing infrastructure | PASS | Leased dispatcher sends one durable token through real Redis/Celery. Provider-specific schedules tested locally. |
| 9 | Historical search | PASS | Indexed prior sightings and explicit retained-result indexing. Digest-only records lack recoverable indicators. |
| 10 | Malicious findings trigger reassessment | PASS | Prior sightings produce genuine fixture revisions on PostgreSQL through Linux Celery. |
| 11 | Prior verdicts preserved | PASS | Frozen ML result remains unchanged in fixture; intelligence revisions retain previous state. |
| 12 | Idempotent, recoverable jobs | PASS | Duplicate claims, process lease expiry, rollback/retry and sighting/finding deduplication tests. |
| 13 | Cross-mailbox isolation | PASS | Two owned mailbox matches and a separate denied owner tested. |
| 14 | Authorized intelligence export | PASS | JSON/CSV, CSRF, scope, bounded pagination and secret/URL redaction tests. |
| 15 | Relevant checks | PASS | Unit, integration, strict types, lint and Compose checks recorded above. |
| 16 | Documentation | PASS | Repository contract, architecture, API, storage, security, testing and progress recorded. |
| 17 | Prior Phase 08–11 functionality | PARTIAL | Local multi-account, forensic, GeoIP and scanner regressions passed. Live mail and the optional pinned research-profile run remain unverified in this workspace. |

## Phase 13 handoff

Before campaign correlation, agree on which sighting types and mailbox scopes may contribute edges, how shared infrastructure is suppressed, and which fixture workload will measure false linkage. If live provider evidence is needed, use approved keys and documented feed terms in a dedicated test environment. Keep the Phase 18 live-account and research gates separate.
