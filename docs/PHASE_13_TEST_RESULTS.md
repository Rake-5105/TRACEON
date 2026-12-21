# Phase 13 test results

## Automated checks

- Ruff passed and strict mypy passed across 68 application source files.
- The full non-integration backend run returned **187 passed, 8 deselected, 0 skipped, 0 failed** in 46.95 s. The new cases covered exact URL and hash correlation, weak infrastructure suppression, claim and indicator bounds, replay, owner authorization, cold start, actual Isolation Forest, review, scoped historical indexing and retry.
- Frontend TypeScript, ESLint and Vite production build passed through the repository wrapper. Vite transformed 25 modules and completed its final build stage in 231 ms. Browser interaction against live mailbox data was outside this run.
- Compose configuration validation and the acquisition-only Linux monitoring image build passed.
- The preliminary API check failed on a collision between the graph endpoint's source node key and the edge provenance field. The final API suite passed after separating these fields.
- The first full integration run returned seven passes and one fixture assertion failure. The Phase 13 scenario legitimately produced two Phase 12 revisions for its domain and URL findings. The assertion was corrected to check those two revisions before validating the Phase 13 lead.
- The final full integration run returned **8 passed, 187 deselected, 0 skipped, 0 failed** in 124.93 s. PostgreSQL migration preserved the seeded acquisition. Redis and Linux Celery committed the expected revisions and the Phase 13 campaign lead, while existing acquisition, concurrency, geolocation and isolated scanner regression cases passed. The temporary scanner and fixture workers were stopped. The regular development database stayed at `0006_phase10_infrastructure`.

## Performance observation

In the Windows connector environment, ran ten warm repetitions of the pure graph and behavioral stages on 128 synthetic, in-memory observations, with 16 containing a shared mocked URL intelligence item. The graph produced one lead and Isolation Forest reached ready. NetworkX/DBSCAN measured **1.617 ms p50 and 1.990 ms p95**. Behavioral processing including model fitting measured **70.701 ms p50 and 113.700 ms p95**. Nearest-rank p95 is the maximum in these ten samples. These measurements exclude startup, storage, Redis, provider access and rendering and do not estimate live latency, throughput, accuracy or peak memory.

The live Gmail/Graph/IMAP lifecycle, live threat feeds, real behavioral false positives and the pinned research profile did not run. The existing Starlette TestClient and Alembic configuration deprecations were observed.
