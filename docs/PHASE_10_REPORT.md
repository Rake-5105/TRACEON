# TRACEON Phase 10 · IP geolocation and infrastructure evidence

Validated on 21 December 2026. **Overall acceptance is PARTIAL.** The offline analysis path, integration, and geographic visualization are implemented. This workspace has neither an owner-installed licensed City/Country source nor a licensed ASN source configured. The real dataset demonstration is **NOT RUN**. Public synthetic MMDBs exercised the actual reader. Their coordinates and organizations are test values.

| Requirement | Status | Evidence |
| --- | --- | --- |
| Phase 09 baseline | PASS | Owner confirmed the implementation. Exact-header hashes, transient raw bytes and structured retention policy carry forward. Current providers still supply no trusted receiving context. Raw-header retention and broader protocol verification remain open. |
| Public-IP eligibility and provenance | PASS | A second boundary check normalizes mapped IPv6 and excludes private, local, documentation, shared, broadcast, translation, benchmark and other special-use ranges. Tests distinguish claimed relay, attested ingress and literal link host even when the IP matches. |
| Offline City, Country and ASN adapters | PASS | Pinned reader opened public synthetic MMDBs and independently returned City/Country/ASN status, IPv6, partial fields, missing/not-found, and validated matched networks. |
| Licensed source demonstration | NOT RUN | The PowerShell status command reported `database_missing` independently for both sources. Local fixture evidence is a reader validation and carries no real-world accuracy conclusion. |
| Source health, cache and updates | PASS | Tested source metadata and SHA-256, atomic registry publication in an isolated directory, cache reuse/TTL/cap, corrupt/invalid editions and stale/missing sources. Current views obey consent and source version. |
| DNS, RDAP and reputation | DEFERRED | No network adapters or remote lookups. |
| Consent, migration and durable worker/API | PASS | Owner-scoped API tests covered manual opt-in, retries, scoped reads and disabled defaults. Additive migration preserved Phase 09 data. Linux integration evidence is below. |
| Map and frontend | PASS for fixture demo | Chrome displayed an estimated fixture area, then hid it when filtered to excluded observations. The page made no external requests. CI-style type checking, lint and production build passed. |
| Live mailbox and licensed map verification | NOT RUN | No real mailbox access or consent changes were performed. Phase 08's live two-mailbox and live ML gates remain assigned to Phase 18. |
| Performance and preserved artifacts | PARTIAL for performance / PASS for integrity | Measured synthetic reader, cache and worker stages. Licensed dataset performance and live mailbox-to-display overhead remain unmeasured. All 44 frozen artifact digests matched. |

## Implemented changes

- `backend/app/infrastructure/` contains the offline provider, source lifecycle, provenance, storage and local CLI. `maxminddb==3.3.0` is pinned in the existing connector environment.
- `backend/app/connectors/routes.py`, `store.py` and `backend/app/monitoring/processing.py` reuse the acquired MIME and shared parser/phase contracts. Phase 10 reads the same Phase 09 indicators, follows the existing ownership and generation fences and uses the same transaction/outbox path. There is no historical backfill or model feature change.
- `backend/alembic/versions/0006_phase10_infrastructure.py` adds the new settings and encrypted result tables. Isolated PostgreSQL upgrade passed and the additive migration applied to local development.
- `frontend/src/Infrastructure.tsx`, the existing mailbox and monitoring views, and `world-outline.json` provide the filterable table and interactive approximate area display. The Natural Earth public-domain data is local and map rendering requires no external service. [Basemap source](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_land.geojson) · [Use terms](https://www.naturalearthdata.com/about/terms-of-use/)
- `compose.phase10.yaml` and `scripts/phase07.ps1 -Geo` supply an optional read-only dataset mount to the existing worker. `scripts/phase10.ps1` validates and installs owner-supplied DBs, shows source status and analyses a local EML. Database files, credentials and mail artifacts remain excluded from Git.
- `backend/tests/test_infrastructure.py`, `test_health.py`, `test_multi_account_integration.py` and the transport-isolated `monitor_worker_fixture.py` cover the new functionality and regressions.

## Validation and performance

- Backend unit/functional runs passed **145** cases, with five integration cases deselected. Ruff and strict mypy passed, including the existing backend.
- TypeScript, ESLint, Vite build and isolated authenticated Chrome smoke passed. A preliminary smoke failed because its DevTools check returned an SVG DOM object. The corrected boolean assertion passed. The final browser session checked requested hosts and recorded no external page requests.
- The PowerShell EML demo used one public resolver literal as an infrastructure-only value and one reserved documentation-range literal. It recorded one eligible, one excluded and zero enriched. Both configured source states were `database_missing`.
- The three public test database SHA-256 values matched the pinned official fixture revision via the GitHub Contents API. The earlier attempt to compare via the raw download endpoint timed out. [Official fixture revision](https://github.com/maxmind/MaxMind-DB/tree/a8e055abd49b91043f32f2494c39ebfbf0b54d08/test-data)
- Real PostgreSQL/Redis/Linux Celery research integration passed **5** cases, with 145 deselected. Both suites had zero failures and zero skips. The two-mailbox fixture acquired six messages. Three encrypted infrastructure records were committed for the opted-in mailbox and zero for the opted-out mailbox. The opted-in records used the real reader with fixtures. The test checked isolation, concurrent retrieval, restart, and review after disabling consent. Phase 05 still returned three `BELOW_RESEARCH_THRESHOLD` fixture outcomes.
- The three Linux enrichment samples were 0.374, 0.628 and 0.816 ms (median 0.628). The broader worker snapshot after the two-mailbox workload was 0.38% CPU and 185.2 MiB against a 5.788 GiB container limit. Across two overlapping acquisitions, the existing fixture measured 516.82 ms median queue wait and 1,206.93 ms median mock retrieval with a synchronization barrier. Those stage values do not isolate an enrichment queue cost. Peak memory and a controlled end-to-end enabled-versus-disabled queue delta were unmeasured.
- The isolated migration also passed when run independently before upgrading local development. Existing Starlette TestClient and Alembic configuration deprecations appeared. No existing live monitoring processes or mailbox consent settings were restarted or changed during validation.

Host tests ran on the project Windows development machine with AMD Ryzen 5 7235HS, 23.69 GiB RAM and CPython 3.12.10. The measurements use one synthetic matching record and local test MMDBs approximately 18 KB City and 12 KB ASN. Stage timing uses pre-extracted occurrences from a harmless EML. The disabled stage is a no-lookup analysis control. These timings exclude provider retrieval, persistence and database download.

| Case | Samples | p50 ms | p95 ms |
| --- | ---: | ---: | ---: |
| Open, verify and close both readers | 10 | 1.856 | 2.229 |
| City lookup, cache miss | 100 | 0.061 | 0.090 |
| ASN lookup, cache miss | 100 | 0.040 | 0.049 |
| ASN lookup, cache hit | 100 | 0.018 | 0.024 |
| Local stage with warm lookup enabled | 100 | 0.090 | 0.189 |
| Local stage with lookup disabled | 100 | 0.043 | 0.050 |

The [setup guide](GEOLOCATION_SETUP.md) contains exact PowerShell commands for owner-supplied databases, fixture acquisition, startup, updates, stopping and validation. The [infrastructure specification](INFRASTRUCTURE_SPEC.md) describes the source registry, license, privacy, expiry and schema. Licensed GeoLite results, external DNS, precise origins and individual locations remain unverified.

Phase 11 requires project-owner approval.
