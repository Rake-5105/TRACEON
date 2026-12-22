# Test and validation results

## Phase 00

Date: 2026-12-15 (Asia/Calcutta)

This phase creates documentation only. No application test suite exists or was run. No code or functionality was tested.

| Check | Result | Evidence / limits |
|---|---|---|
| Workspace inspection | PASS | Initial workspace listing showed no project files; Git reported that the directory was not a repository. |
| Required documentation artifacts created | PASS | 23 files present, including the root foundation and 18 files in `docs/`. |
| Required internal references | PASS (manual) | `AGENTS.md` points to existing context/architecture/progress; roadmap and decisions link relevant specs; all relative Markdown links resolve. |
| Documentation status claims | PASS (manual) | Docs consistently identify plan vs implemented; no model, connector, service, metric or test is claimed as implemented. |
| External primary-source facts | PASS (limited) | Official Google Gmail/Workspace, Microsoft Graph and NIST references recorded in `DECISIONS.md`; recheck at implementation. |
| Mermaid rendering | NOT RUN | No renderer installed or invoked; diagrams are source text only. |
| Markdown lint/link checker | NOT RUN | Not requested as a dependency and none installed. |
| Application/security/performance tests | NOT APPLICABLE / NOT RUN | No application implementation exists. |

This is a manual artifact/consistency review, not a formal validation suite. Do not interpret it as proof the future architecture or runtime is secure, performant, or compatible.

## Phase 01 — initial validation on 2026-12-15

Date: 2026-12-15 (Asia/Calcutta)

The project owner authorized the Phase 00 corrections and Phase 01 work. The local Compose stack was built and started. Commands were run against this workspace; `.env` values were not printed. Host PostgreSQL on 5432 was left untouched. Docker Engine was initially stopped, so the already-installed Docker Desktop was started for validation.

| Check | Result | Evidence / limits |
|---|---|---|
| Windows environment audit | PASS | `scripts/check-environment.ps1`: Windows 11 Home 10.0.26300, PowerShell 7.7.1, Python 3.12.10/pip 26.1.2, Node 25.9.0/npm 11.12.1, Git 2.56.1, Docker Desktop 4.89.0/Engine 29.7.2/Compose 5.5.0, WSL2. CPU/RAM/disk/GPU and service/port findings in `ENVIRONMENT_SETUP.md`. |
| Dependency setup | PASS | `scripts/setup-dev.ps1` reran; existing `.env` preserved. `uv.lock` and npm lockfile present. npm emitted the expected `EBADENGINE` because host Node25 is outside supported LTS engines. |
| Compose configuration/build/start | PASS | `docker compose config --quiet`, `docker compose build`, `docker compose up -d`; `docker compose ps` showed PostgreSQL, Redis, API and worker healthy and frontend running. Services bound to loopback ports 5433, 6380, 8000, 5173. |
| Backend unit tests | PASS | `uv run python -m pytest -m 'not integration' -v`: **8 passed**, 1 integration test deselected. Covers liveness/auth, readiness available/unavailable, version, correlation ID, invalid config and sanitized errors. |
| Backend infrastructure integration | PASS | `uv run python -m pytest -m integration -vv`: **1 passed**, 8 unit tests deselected. Verified live PostgreSQL and Redis readiness and Alembic baseline against Compose resources. |
| Backend lint/types | PASS | Ruff passed; mypy reported no issues in 14 source files. |
| Alembic | PASS | `uv run --frozen alembic current`: `0001_phase01_baseline (head)`. This is intentionally a no-domain-schema baseline. |
| Database role | PASS | PostgreSQL catalog query returned `email_app:false` (`rolsuper=false`). Dedicated application role is non-superuser. |
| Redis | PASS | Compose Redis health check passed; backend integration/readiness passed. Password was never emitted in results. |
| Celery real worker round trip | PASS | Full `scripts/run-tests.ps1` published the diagnostic to Redis, executed it in the Linux worker and retrieved the result. Verified task ID: `b12d7e64-6c2d-4ab5-b875-779265558603`; worker `26b8399fbc14`. This proves only diagnostic broker/worker operation, not transactional event durability. |
| Frontend host checks | PASS | Node 25.9.0: `npm run typecheck`, `npm run lint`, and `npm run build` all passed. Vite 8.4.4 build transformed 17 modules. npm printed `EBADENGINE`; LTS runtime criterion remains partial. |
| Frontend-to-API connectivity | PASS | Live GET `http://127.0.0.1:5173` returned 200; Vite proxy returned app version `0.1.0` and readiness `ready`, with PostgreSQL and Redis `available`. |
| API endpoints | PASS | Authenticated live calls to `/health/live`, `/health/ready` and `/version` returned `alive`, `ready` (PostgreSQL/Redis `available`) and project version `0.1.0`. Version/readiness also verified through the frontend proxy; unit tests cover auth and readiness failure. |
| Git secret/artifact checks | PASS | Initialized local branch `main`; `.env`, backend `.venv`, `frontend/node_modules`, `frontend/dist` and storage evidence path matched ignore rules. No commit or remote exists. |
| npm vulnerability audit | PASS (limited) | Container `npm ci` reported 0 vulnerabilities among 160 audited packages at install time. This is not a future vulnerability guarantee. |
| Python vulnerability/license scan | NOT RUN | No additional scanner was installed. Lockfile provenance and exact versions are recorded; legal license/notice review and separate Python security audit remain before distribution. |
| Starlette/httpx warning | WARNING | TestClient emits upstream `StarletteDeprecationWarning` recommending `httpx2`; tests pass with current locked HTTPX. Track compatibility during dependency upgrades. |
| Full `scripts/run-tests.ps1` | PASS | Completed all backend unit, Ruff, mypy, frontend, Alembic, live integration and Celery diagnostic checks; exit code 0 and final output `All requested automated checks completed.` |

### Initial acceptance decision

The initial decision was **PARTIAL** because Windows project commands used Node 25. The owner subsequently approved Node 26 LTS. The following run supersedes that decision.

## Phase 01 — final validation on 2026-12-16

**PASS** across [all 20 acceptance criteria](PROGRESS.md#phase-01-acceptance-status). The Windows scripts and running Linux frontend both reported [Node.js 26.15.0 LTS](https://nodejs.org/en/blog/release/v26.15.0/) and npm 11.21.3. The default Windows runtime remained v25.9.0. The Node 24 fallback was unnecessary.

| Check | Observed result |
|---|---|
| `.\scripts\setup-dev.ps1` | Exit 0. The official Windows ZIP passed its pinned SHA-256 check. `uv sync --locked` checked 51 packages. Existing local credentials were retained. |
| `npm ci --engine-strict` | Windows added 160 packages and audited 161. Alpine added 159 and audited 160. Both audits reported 0 vulnerabilities and neither install produced an engine mismatch. |
| Versions and provenance | `npm ls --depth=0` listed all 14 direct dependencies. All 135 locked dependency entries declaring a Node range accept 26.15.0. All 186 package records have npm registry URLs and integrity values. The only lockfile change is the root engine field, matching `package.json`. |
| `docker compose config --quiet`, `docker compose build frontend`, `docker compose up -d --no-build --wait --wait-timeout 100` | All exited 0. Only the frontend was recreated. It ran as UID 1000. API, PostgreSQL, Redis and worker were healthy. The frontend served HTTP 200. |
| `.\scripts\run-tests.ps1` | Exit 0. **8 unit tests and 1 infrastructure integration test passed, 0 failed, 0 skipped**. The two marker selections exclude one another. Ruff passed and mypy found no issues in 14 source files. Each pytest invocation reported the same Starlette/HTTPX TestClient deprecation. |
| Frontend verification | `npm run typecheck`, `npm run lint` and `npm run build` passed in the project runtime. The additional build inside the running container also passed. Each Vite 8.4.4 build transformed 17 modules. |
| HTTP and proxy | All three endpoints returned HTTP 200 with request IDs through both authenticated FastAPI and the Vite proxy. Liveness was `alive`, readiness was `ready` and version was `0.1.0`. Direct unauthenticated version access returned 401. A unit test verified HTTP 503 for dependency failure. |
| Rendered UI | Chrome returned an empty capture. A headless Edge session with a fresh profile verified the rendered Backend API, PostgreSQL and Redis cards all showed Available, version 0.1.0, readiness `ready` and a last successful check of 10:18:04 AM local time. No error banner appeared. |
| PostgreSQL and Alembic | The integration test read the version table. `alembic current` reported `0001_phase01_baseline (head)`. `alembic upgrade head` exited 0 on the already current development database. The `email_app` role lacks superuser, database creation and role creation privileges. |
| Redis and Celery | Authenticated Redis `PING` returned `PONG`. The diagnostic retrieved the matching result for `e979b1be-5214-46d3-a3e8-92df8bd33b51` on Linux worker `26b8399fbc14`. Its logs confirmed receipt and success. This covers the diagnostic route only. |
| Git and secrets | Local `main` had no commits or remotes. Git ignored the runtime, secrets, dependencies, build output, private mail, evidence and model paths. None of the four generated credential values appeared in the 79 candidate files or 3 production assets. |

The original npm lockfile SHA-256 was `3759d3156d50f0f69006788dcec00096284772cfb8dd06be890687dee191c9f3`. Restoring only the previous root engine string in memory reproduced that digest. The new SHA-256 stayed `622bbeb54b730832533e7c5a16cefeb5f0a511ee0215039bb6e390515cd41282` after `npm ci`. The Python lockfile digest was unchanged and `uv lock --project backend --check` passed.

License metadata was reviewed for 51 installed Python packages and 186 locked npm packages. The npm results cover the packages audited during installation. A separate Python vulnerability audit and review of redistribution notices remain outside this verification. No Phase 01 acceptance check remains blocked. The owner subsequently approved Phase 01 and authorized Phase 02.

## Phase 02 validation on 2026-12-16

**PASS for the documented engineering checks.** [Detailed protocol and limitations](PHASE_02.md) · [Aggregate reference](phase02-manifest.json)

| Check | Actual result |
|---|---|
| Acquisition | Retrieved the registered public CSV files and suffix rules over HTTPS. Verified the publisher's MeAJOR MD5 and recorded SHA-256 values. `python -m research.sources` verified all three cached files. The pinned upstream suffix file and distributed version have identical rule lines. |
| Full offline runs | Two executions of `python -m research.pipeline` from `backend`, using the project virtual environment, exited 0. The initial run created `34cdf538d403acc7`. The final run returned `Reproduced 34cdf538d403acc7` after checking all 18 output hashes. The first run overlapped implementation refinements. The final run checked code and source hashes before and after processing. |
| Reconciliation | `.\scripts\prepare-data.ps1 -VerifyOnly -Snapshot 34cdf538d403acc7` exited 0. All 344,480 raw rows were accounted for, 334,930 aligned feature/label pairs were retained and 9,550 rows excluded across separate tasks. 62,728 email and 196,940 URL components were disjoint across splits. Training moments recomputed exactly. |
| Resource observation | On Windows with Python 3.12.10, the final CPU-only build took 329.92 seconds elapsed. The processing interpreter reported a peak working set of 264,773,632 bytes (252.5 MiB) and approximately 276 CPU seconds at last sampling. The virtual environment launcher is a separate process. Output files totaled 283,168,593 bytes excluding the manifest. Runs overlapped other tasks, so these are observations on this host. |
| Synthetic fixtures | 14 shared extraction tests and 8 research tests passed. Includes malformed/oversized messages, no DNS, MIME versus decoded text, label polarity, suffix rules, transitive grouping, conflict quarantine, deliberate leakage, train-only statistics, changed holdout, schema and checksum failures. No downloaded rows are fixtures. |
| Regression | `.\scripts\run-tests.ps1` exited 0. **30 unit tests and 1 infrastructure integration test passed, 0 failed, 0 skipped**. Ruff passed. Strict mypy passed for 20 files. One pre-existing Starlette/HTTPX TestClient deprecation appeared in each pytest invocation. |
| Frontend and infrastructure | TypeScript, ESLint, production build (17 modules), Node 26.15.0 and Vite-to-API 0.1.0 checks passed. PostgreSQL and Redis available, Alembic at `0001_phase01_baseline`. Worker `26b8399fbc14` returned diagnostic task `0ae34ff9-e2a8-42ad-8052-449071de6341`. |
| Workspace | Both Phase 01 dependency lock hashes were unchanged. No raw or processed files among Git candidates. No local credential matches or broken relative document links found. |

The measured zero overlap concerns the specified keys and connected components. The datasets provide no reliable campaign IDs. Raw label agreement does not measure ground-truth accuracy. No human adjudication, model training, predictive evaluation, real mailbox access or Phase 03 implementation occurred.

## Phase 03 validation on 2026-12-16

**PARTIAL** for the requested research experiment. **52 pytest cases passed, 0 failed, 0 skipped, 0 blocked** across the final suites. Four real candidate fits and the single selected-model holdout evaluation were blocked by label quality outside pytest. Therefore real calibration, selection, latency and performance remain unavailable. The [Phase 03 report](CONTENT_ML_REPORT.md) gives exact commands, source findings and separate synthetic measurements.

| Check | Observed outcome |
|---|---|
| `.\scripts\prepare-data.ps1 -VerifyOnly` | Exit 0. All 18 hashes matched snapshot `34cdf538d403acc7`. Both tasks reconciled. |
| `.\scripts\content.ps1 -Action audit` | Exit 0 with eligibility PARTIAL. 99,560 aligned frozen emails and 62,728 groups. No independently reviewed label file for any split. |
| `.\scripts\content.ps1 -Action train -Run meajor-v1` | Expected exit 1 at missing independent review. No real run directory, evaluation marker or predictions. The real evaluation command was deliberately withheld. |
| Research setup | uv 0.11.3, Python 3.12.10, scikit-learn 1.10.0, SciPy 1.18.1, NumPy 2.5.5, psutil 7.2.2, threadpoolctl 3.8.0, pytest 9.2.0 and Ruff 0.17.7. Isolated PyPI wheels. Offline lock check passed for 16 entries including the project. Backend and frontend lock hashes unchanged. |
| `.\scripts\content.ps1 -Action tests` | Ruff passed, **21 passed in 8.92 s**. Initial lint found import and line-length issues. Fixed and reran. Includes duplicate and class checks, reviewed mapping, frozen manifests, grouped calibration, validation sentinel, all four fits twice, prediction parity within 1e-7 absolute, raw score typing, threshold equality, abstention denominators, Unicode and bounded HTML, digest and schema rejection, network and log guards, exclusive evaluation and report creation. |
| `.\scripts\content.ps1 -Action fixture -Run fixture-v1` | Exit 0. Training-only smoke, four fixture candidates, locked NB reload and one synthetic test. No convergence warnings. Earlier synthetic pilot `smoke-v1` exposed a logistic C deprecation. Switched to equivalent alpha and tightened the isolated dependency range before final run. Both fixture directories are ignored. |
| `predict` and `report` with recorded fixture lock digest | Three successful CLI predictions including empty-input review. Verified HTML has 10 inline plots, five matrices and no external HTTP links. Verified recorded artifact digests and all code hashes. See [model card](MODEL_CARD.md). |
| `.\scripts\run-tests.ps1` | Exit 0. **30 backend unit and 1 live infrastructure integration passed**. Mutually exclusive pytest selections. Existing Starlette/HTTPX deprecation in each invocation. Ruff passed and mypy passed 20 files. TypeScript, ESLint, build (17 modules), frontend Node 26.15.0 to API 0.1.0, PostgreSQL, Redis and Alembic head `0001_phase01_baseline` passed. Linux worker `26b8399fbc14` returned task `2fe99220-730d-40a9-a10d-c18a9eac6926`. |
| Workspace | Branch main with no commits and an existing untracked project. 103 Git candidates. Only README files under datasets and models were candidates. The research environment, private reviews and generated artifacts matched ignore rules. No unresolved relative Markdown links. No push. |

## Phase 04 validation on 2026-12-17

**PASS for offline research.** [Experimental report](PHASE_04.md) · [URL model card](URL_MODEL_CARD.md) · [Metadata coverage](METADATA_RULES.md)

| Check | Outcome |
|---|---|
| Dependency setup | uv 0.11.3, CPython 3.12.10, 16 installed packages including XGBoost 3.4.1. The first nested environment had a compiled scikit-learn module at a 260-character path and import failed. The wrapper's shorter ignored `.tools/u04` path resolved the failure. Both local environments remain ignored. No system changes. |
| Preflight and `train -Run phi-v1` | Aggregate preflight passed both separately in Python and inside the training command. Three 3,000-row smoke fits, three primary fits and three fixed ablations completed. Validation average precision selected the forest. No fit warnings. Calibration export parity within 1e-6 and full validation reload parity within 1e-7 absolute. |
| Locked evaluation | Exit 0. One selected-model test, 35,304 scored, 1 unscored. TN 20,217, FP 10, FN 51, TP 15,026. Guard matches lock digest. No repeat evaluation or post-test tuning. |
| Local interface | `check`, `url`, `batch` and `eml` commands succeeded on the trusted bundle. Both harmless example URLs were flagged, a relative input was unscored, and three EML occurrences produced two results. Forged authentication remained untrusted. |
| `.\scripts\urls.ps1 -Action tests` | **24 passed in 8.86 s**. Includes no-network checks, schema and artifact tampering, all estimator exports, malformed URLs, grouping, MIME and metadata edge cases. |
| `.\scripts\content.ps1 -Action tests` | **21 passed in 9.76 s** on isolated fixtures. All ten files in the two pre-existing content runs have unchanged SHA-256 hashes. Original ML lock hash preserved. |
| From backend, `uv run --locked --offline python -m pytest -q -m "not integration"` | **30 passed in 4.72 s**, one infrastructure case deselected. Existing Starlette/HTTPX deprecation warning. Live stack was outside this offline phase. |
| Static checks | New test variable name and plotting script concatenation triggered initial Ruff findings. Both fixed. Final Ruff checks passed for research, plotting and backend code. Backend mypy passed 20 files. |
| Evidence | Verified run code, artifact, lock and guard hashes, metric and class denominators, selection by validation AP and SVG XML with 40 reliability points. 119 Git candidates with no private inputs, models or environments. Relative Markdown links resolved. Local main remains uncommitted. |

Total **75 passed, 0 failed, 0 skipped, 1 deselected**. Supervised metadata ML was deferred by the specified data criteria. The URL model has no operational approval. No Phase 05 activity.

## Phase 04.5A inspection · 17 December 2026

The [audit](PHASE_04_5_DATASET_AUDIT.md) records read-only aggregate validation. Three input and 18 output hashes matched. All 99,560 retained email IDs and sources reconciled. All 108,685 original lists agreed with the declared URL counts. The network-disabled development check found 199,302 accepted URL vectors with exact shared-feature parity and 763 rejected rows. All 29 recorded run file hashes matched. Confusion-derived rates, support and reliability totals reconciled for seven validation and two locked matrices.

Email train and validation shared 146 link fingerprints and 132 sites. Email development and URL training shared 370 sites and zero fingerprints. No approved email labels or original MIME sets were available. No training, scoring, holdout rerun or application test suite was run in this inspection. Previous test counts belong to their original phases.

## Phase 04.5B pilot validation · 19 December 2026

| Check | Result |
|---|---|
| `scripts/review-pilot.ps1 -Action tests` | Ruff passed. 17 passed after running with Windows access to the fixture temp directory. The sandbox attempts hit pytest temporary directory access errors. |
| Existing content gate and split fixtures | 11 passed, 10 deselected. Selected dispositions, hash and approval gates, membership, leakage, calibration partitioning and metric denominators. |
| Backend shared feature and research fixtures | 22 passed in `tests/test_features.py tests/test_research.py`. |
| Real pilot preparation | 57,125 exact joins, 22,870 emails with accepted links, 34,255 without, 21,820 complete proxy intersections and 106,793 accepted occurrences. 146 shared link fingerprints and 132 sites across train and validation. |
| Baseline integrity before and after preparation | Three raw inputs, 18 frozen outputs, six locked model files and two consumed markers matched. |
| Prepared files and privacy | 50 distinct selected groups and opaque IDs. Sidecar digest and restricted Windows ACLs verified. Git ignore checks passed and no private paths were tracked. |
| Real aggregate summary | A 0/50 and B 0/50. Zero paired decisions, agreement unavailable, zero approved groups and 50 unresolved items. |

Final fixture runs totaled **50 passed, 10 deselected** with zero failures, errors or skips. The real terminal review is awaiting authorized human participants. No real experiment or model scoring was run. See [commands and evidence](PHASE_04_5B_REPORT.md).

## Phase 04.5C and Phase 05 · 19 December 2026

| Check | Result |
|---|---|
| Weak profile fixtures and Ruff | 12 passed. Ruff final check passed. Covered explicit opt-in, polarity, group and fingerprint separation, holdout refusal, missingness, duplicate links, offline inference, artifact integrity, redaction, explanation reconstruction and the verified training boundary. |
| Existing content and review fixtures | 38 passed. |
| Existing offline URL and metadata fixtures | 24 passed. |
| Existing shared feature and dataset research fixtures | 22 passed. |
| Experimental training and lock | Three candidates fitted. LinearSVC reloaded within 1e-7. 6,455 independent content scores available in C. Three fusion variants reloaded with matching scores. TREC6 comparison marker matches the run lock digest. |
| Input and artifact integrity | Pinned inputs, 18 frozen split outputs, existing six locked files and two historical guards matched before and after. Ten recorded experiment source and configuration hashes matched. Git excludes the experimental directory. |
| Locked comparison arithmetic | Four full-cohort confusion and calibration-bin counts reconciled for 14,022 scores each. The TREC6 comparison ran once after model and threshold lock. |
| Local offline prediction | Harmless EML scored one link, emitted eleven metadata observations, withheld production eligibility and reconstructed the fusion decision within 1e-10. Scoped development record inference produced structured output without exposing its ID. |

Total **96 passed, 0 failed, 0 skipped** in the final fixture runs. The real run used weak publisher labels. No TREC7 predictions or independent verification were performed. See [content training](PHASE_04_5C_REPORT.md) and [fusion comparison](PHASE_05_REPORT.md).

## Phase 06 · 19 December 2026

The full backend run with the explicit local integration database recorded **57 passed, 0 failed, 0 skipped**. A PostgreSQL fixture used an isolated schema and confirmed concurrent deduplication and owner separation. Migration `0002_phase06_mailbox` applied successfully. The original full regression workflow passed 55 offline tests, the PostgreSQL/Redis readiness test, strict mypy and Ruff, frontend checks, Compose proxy and the Linux Celery diagnostic. That workflow skipped the explicit-schema fixture, which passed in the separate full backend run. Both workflows reported the upstream Starlette TestClient deprecation warning.

The loopback Phase 06 host smoke verified Vite/API readiness with provider configuration absent. The pinned Phase 05 bridge scored a harmless in-memory EML and retained experimental status.

Live Gmail owner consent and read-only acquisition were confirmed. An aggregate-only database check found two RAW references corresponding to the owner's test acquisitions and a fresh matching inbox observation showing one message remained unread after acquisition. The stored provider grant was still connected and its access expiry was unchanged. A later on-demand renewal, live duplicate response and disconnect remain pending. Graph and IMAP live behavior remains **NOT RUN**.

The subsequent local-session update passed the full integration command with **58 passed, 0 failed, 0 skipped** and the existing upstream warning. The added fixture verifies the matching two-hour cookie and database expiry, a still-valid local session at one hour, and the original mailbox connection after local expiry and sign-in. See [provider evidence](PHASE_06_REPORT.md), [local setup](PHASE_06_PROVIDER_SETUP.md) and [connector security policy](SECURITY_POLICY.md#phase-06-local-boundary).

The repeat-connect and inbox-preview update passed the full integration command with **60 passed, 0 failed, 0 skipped** and the existing upstream warning. The added fixtures cover owner-scoped repeat authorization rejection, a pending callback after a connection was established, an explicit reconnect after disconnect, and preview limits of five and ten with requests for eleven rejected. Frontend type checking, lint and production build passed.


## Phase 07 validation on 2026-12-19

| Check | Status | Actual outcome |
|---|---|---|
| `scripts/phase07.ps1 -Action tests` | PASS | 77 passed, 3 integration tests deselected, 0 failed, 0 skipped. Ruff, strict mypy (38 files), TypeScript, ESLint and Vite production build (19 modules) passed. |
| `scripts/phase07.ps1 -Action integration` | PASS | 3 passed, 77 unit tests deselected, 0 failed, 0 skipped. PostgreSQL head `0003_phase07_monitoring`, PostgreSQL and Redis readiness, and actual Linux worker integration. The worker handled 5 discovered jobs, 3 unique acquisitions, 1 duplicate and 1 unavailable fixture. |
| `scripts/phase07.ps1 -Action integration -Research` | PASS | 3 passed, 76 unit tests deselected, 0 failed, 0 skipped in the timed research run before the final bounded recovery guard. All three acquired fixtures returned `BELOW_RESEARCH_THRESHOLD` using the existing pinned bundle. |
| `scripts/urls.ps1 -Action tests` | PASS | 24 preservation checks passed after the optional CPU worker stopped importing XGBoost on the Random Forest path. |
| Actual frontend/API connection | PASS | Temporary loopback Vite and Uvicorn served the UI and live readiness at HTTP 200. An authenticated WebSocket upgraded to HTTP 101 and replayed a committed fixture event. |
| Replay delay with ASGI fixture | PASS | 5 samples, p50 629.86 ms, nearest-rank p95 638.76 ms from transaction return to receipt. |
| Default worker and standalone monitor startup | PASS | Compose worker became healthy via its actual Redis-backed Celery health check. The separate Windows monitor logged startup with monitoring off. |
| Research latency | PARTIAL | Two cold samples had p50 7,711.97 ms and nearest-rank p95 7,792.78 ms. The single warm sample was 16.93 ms. The cold stage exceeded the 2-second engineering goal. |
| Consented live Gmail, Graph and IMAP monitoring | NOT RUN | Live lifecycle and owner-sent message evidence remain pending. Recorded tests used synthetic provider inputs; no live mailbox was processed. |

The backend runs emitted the existing Starlette TestClient deprecation. The monitoring database changes and all reproduction details are recorded in the [Phase 07 implementation report](PHASE_07_REPORT.md).


## Phase 06 status update on 20 December 2026

The project owner confirmed completion of the dedicated Gmail live verification. The earlier aggregate database record supports consent, bounded acquisition and unread-state preservation. The later completion is an owner report, with no additional captured provider logs or quantitative measurements. Graph and IMAP remain fixture-only. See [Phase 06 evidence](PHASE_06_REPORT.md). The Phase 07 standalone monitoring and Phase 08 two-mailbox live gates remain separate.

## Phase 08 validation on 20 December 2026

| Check | Status | Actual evidence |
|---|---|---|
| Backend non-integration tests | PASS | 81 passed, 0 failed, 0 skipped, 5 integration tests deselected, with the existing Starlette TestClient warning. |
| Static checks and frontend build | PASS | Strict mypy checked 40 source files. Ruff, TypeScript, ESLint and Vite build passed. The final Vite build transformed 20 modules. |
| Dedicated Phase 07 upgrade | PASS | Real PostgreSQL preserved the old checkpoint and acquisition, backfilled connection profiles and rejected a cross-mailbox acquisition reference. Local Alembic head is `0004_phase08_accounts`. |
| Real Vite and FastAPI proxy | PASS | Loopback HTTP 200 and PostgreSQL/Redis readiness, authenticated two-account summary, HTTP 101 and mailbox-filtered replay. |
| Preserved research and privacy | PASS | 44 files in five frozen roots matched their pre-change SHA-256 hashes. Private paths remain ignored by Git. |
| Live two-mailbox demonstration | NOT RUN | One saved Gmail connection and zero enabled monitors observed locally. Two fixture accounts do not constitute a live provider test. |

The [Phase 08 report](PHASE_08_REPORT.md) records the worker experiments, timing scope, known limits and the remaining owner-run gate.


### Phase 08 Linux worker and timing evidence

Four integration checks passed in the research-image run, including simultaneous two-mailbox processing, cap contention, throttle isolation, pause/resume and worker restart. The separate Phase 07 pinned-model regression timed out under its original 35-second observation window. It passed on targeted rerun with 85 seconds for the test to observe the same durable outcomes. No changes were made to production worker time limits. The pinned model returned three `BELOW_RESEARCH_THRESHOLD` fixture outcomes. Cold inference measured 20,177.44 ms p50 and 20,963.56 ms p95 across two samples. The warm sample was 19.40 ms.

The two-mailbox acquisition-only workload recorded six distinct acquisitions. Its two simulated retrieval intervals overlapped. Duplicate bytes produced separate mailbox-scoped provenance. The foreground monitor logged startup with zero enabled real accounts and was stopped after verification. Exact stage timings, resource snapshot and instrumentation limits are in the [implementation report](PHASE_08_REPORT.md).


After the legacy missing-checkpoint fix, all four focused multi-account tests passed. The standalone Phase 06 OAuth duplicate and reconnect regression passed separately. A final integrity comparison after the pinned-model run matched all 44 frozen files.

## Phase 09 validation · 21 December 2026

| Check | Outcome |
| --- | --- |
| Backend, excluding integration | 109 passed, 5 deselected. Includes 28 forensic cases. |
| PostgreSQL, Redis and Linux fixture suites with pinned research regression | 5 passed, 109 deselected. The two-mailbox fixture acquired six messages, saving three encrypted forensic results for the opted-in mailbox and zero for the opted-out mailbox. |
| Upgrade and local schema | Isolated Phase 07 → 08 → 09 migration preserved the prior cursor and acquisition. Local development upgraded to `0005_phase09_forensics`. |
| Frontend | TypeScript, lint, production build and authenticated Chrome smoke with temporary Vite and Uvicorn servers passed. |
| Harmless EML and integrity | PowerShell CLI parsed its fixture. All 44 protected hashes matched the start of the phase. |
| Live provider forensic evidence and current DNS | No run. Phase 08 two-mailbox and live experimental ML verification move to Phase 18. |

The signed replay measured 50 warm samples and the provider fixture measured three added analyzer samples. Exact latencies, limitations, service commands and acceptance statuses are in the [Phase 09 report](PHASE_09_REPORT.md). Overall acceptance is PARTIAL pending approved durable raw-header retention and broader protocol verification.

## Phase 10 validation · 21 December 2026

- **145 non-integration tests passed** (5 deselected) and **5 PostgreSQL, Redis and Linux Celery integration cases passed** (145 deselected). Both runs recorded zero failures and zero skips. Ruff and strict mypy passed.
- The isolated Phase 09 → 10 upgrade preserved previous data, then local development migrated to `0006_phase10_infrastructure`.
- The worker acquired six test messages across two mailboxes and created three encrypted infrastructure records for the opted-in mailbox and zero for the other. The three analyzer stages measured 0.374, 0.628 and 0.816 ms. The pinned research regression preserved three `BELOW_RESEARCH_THRESHOLD` results.
- TypeScript, ESLint, build and authenticated Chrome passed. The browser displayed one labelled fixture map area, suppressed it when filtering to excluded observations and made no external page requests.
- The EML PowerShell demo recorded one eligible and one excluded. No licensed sources were configured, so real data verification was unrun. All 44 frozen artifact digests matched.

See the [Phase 10 report](PHASE_10_REPORT.md) for benchmarks and partial acceptance.

## Phase 11 validation · 21 December 2026

- Backend passed 147 tests with six integration markers deselected. Ruff and strict mypy passed. Frontend TypeScript checks, lint, production build and authenticated Chrome smoke passed.
- The real PostgreSQL, Redis and Linux Celery rerun passed six tests with 147 deselected. Two fixture mailboxes processed six acquisitions. The opted-in mailbox recorded three encrypted attachment scans and the opted-out mailbox recorded zero.
- The isolated scanner correctly processed the synthetic OCR/QR image, plain text, PDF, OOXML and nested ZIP; it identified encrypted PDF, malformed Base64 and unsafe ZIP member cases. The separately pinned image also refused truncated multipart and an inert XML DTD. Timeout cleanup and no-network behavior were verified with harmless local probes.
- The additive migration to `0007_phase11_attachments` passed on an isolated prior schema and was applied locally. All 44 frozen data/model/evaluation hashes matched. Actual provider mailbox tests, scanned-PDF OCR, attachment-specific learned URL scoring and antivirus were unrun or deferred.

See the [Phase 11 report](PHASE_11_REPORT.md) for timings, the initial integration failure and final acceptance.

<<<<<<< Updated upstream
## Phase 12 validation

- Backend Ruff and strict mypy passed, checking 62 application source files. The final non-integration pytest run had **179 passed, 7 deselected, 0 skipped** in 31.89 s with the restored public GeoIP fixtures.
- The final integration pytest run had **7 passed, 179 deselected, 0 skipped** in 114.62 s. It used generated PostgreSQL schemas, real Redis/Celery, the acquisition-only worker, pinned public GeoIP fixtures and an isolated real Phase 11 scanner. The Phase 11 → 12 upgrade retained the fixture acquisition and the Celery task persisted its historical intelligence revision.
- Compose configuration validated. Frontend TypeScript, ESLint and Vite production build passed through the npm wrapper. The test scanner was stopped. Live feeds, live mail, and the private pinned research profile were not exercised. See [Phase 12 acceptance and preliminary failures](PHASE_12_REPORT.md).

## Phase 13 validation

- Ruff and strict mypy passed across 68 application source files. Frontend TypeScript, ESLint, Vite production build and Compose configuration validation passed.
- **187 non-integration tests passed**, 8 deselected, 0 skipped and 0 failed. **8 integration tests passed**, 187 deselected, 0 skipped and 0 failed. The Phase 12 → 13 migration preserved the fixture acquisition and the existing Linux Celery queue persisted a corroborated campaign lead. The development database was left at Phase 10.
- Warm synthetic graph and behavioral observations, preliminary failures, and live verification gaps are recorded in [Phase 13 test results](PHASE_13_TEST_RESULTS.md).
=======
## Unified Windows onboarding validation

- PowerShell parser, Ruff, strict mypy, quiet Compose validation and the non-integration backend suite passed. Backend count was 147 passed, six deselected and one existing Starlette TestClient warning.
- Same-machine isolated mailbox startup used PostgreSQL, Redis, the dedicated Linux worker, native Vite, the host monitor and the network-denied scanner. The isolated database reached `0007_phase11_attachments`. Readiness and synthetic owner sign-in passed and no providers were connected.
- Repeat start retained process/container identities and config bytes. Stop/restart succeeded on isolated services. Real occupied-port detection, simulated unavailable Docker, too-long Windows path rejection, and missing/mismatched optional assets were checked.
- All 44 frozen artifacts and the three original protected configuration files matched their preflight baselines. See the [setup validation report](SETUP_VALIDATION_REPORT.md) for exact tested scope and remaining second-machine/provider checks.

### Shared Gmail Web client

- Backend regression run reported 152 passed, six deselected and one existing Starlette TestClient warning. Ruff, strict mypy and the PowerShell parser passed.
- A source-only Windows checkout used a fresh private profile and isolated PostgreSQL and Redis volumes. The script rejected the wrong callback and successfully started with the synthetic export after correction. Repeat startup reused six service identities and preserved the protected connector file hash. See the [setup validation report](SETUP_VALIDATION_REPORT.md) for the Gmail checks and outstanding live consent.
>>>>>>> Stashed changes
## Phase 14 validation

197 non-integration and 9 integration tests passed before the final timeline-consent guard. The PostgreSQL migration and concurrent custody test passed. The final focused rerun was blocked by automatic approval review. See [Phase 14 results](PHASE_14_TEST_RESULTS.md).
## Phase 15 access-control validation

- Phase 14 consent prerequisite passed all 10 evidence tests. The final non-integration suite passed 205 tests with 10 deselected and one existing Starlette warning.
- Ruff, strict mypy, frontend typecheck, ESLint and production build passed. All 44 protected artifact hashes matched their baseline after the changes.
- The focused real PostgreSQL run passed three tests covering the audit revision, prior evidence preservation and acquisition deduplication. The network-denied scanner passed its real static/OCR/QR fixture.
- The rebuilt-worker infrastructure rerun passed all nine selected tests. The separate scanner test brought final integration evidence to 10 passes. Source-only unified setup passed migration, local sign-in, persistent audit read, repeat startup and restart.
- See [the Phase 15 report](PHASE_15_REPORT.md) for service integration results, setup validation and the mandatory Phase 18 live checks.
## Phase 16 response validation

- The Phase 15 backend baseline passed 205 tests. The Phase 16 infrastructure rerun passed 11 tests after both legacy PostgreSQL fixtures were updated to use Alembic. PostgreSQL, Redis, Linux Celery and the static/OCR/QR scanner were exercised.
- The final backend run passed 217 non-integration tests, with 11 deselected. The focused response suite passed 12. Ruff, strict mypy, TypeScript, ESLint and the frontend production build passed.
- Isolated unified setup upgraded to `0012_phase16_response`, passed Vite-proxied owner sign-in, reused six managed services on repeat, and restarted cleanly.
- All 44 protected artifact hashes and the three saved private configuration baselines matched. See the [Phase 16 report](PHASE_16_REPORT.md) for the backend and frontend results and Phase 18 live gate.
