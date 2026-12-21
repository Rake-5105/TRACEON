# TRACEON setup inventory

Inspected 21 December 2026 against the current working tree, including Phase 11. This inventory distinguishes repository defaults, observed local state and optional features. All configuration values that could identify a private account or grant access are omitted. No setup, migration, model execution, mail acquisition or cloud configuration was performed for this inventory.

## 1. Project directory structure

```text
TRACEON/
├── .env.example, .gitignore, .gitattributes, AGENTS.md, README.md, CHANGELOG.md
├── compose.yaml, compose.phase07.yaml, compose.phase07-research.yaml
├── compose.phase10.yaml, compose.phase11.yaml
├── backend/
│   ├── app/                  FastAPI, features, connectors, monitoring, workers
│   │   ├── api/, core/, db/, connectors/, monitoring/, workers/
│   │   ├── forensics/, infrastructure/
│   │   └── attachments.py   Scanner client, preferences and encrypted result access
│   ├── alembic/              PostgreSQL migrations through 0007_phase11_attachments
│   ├── phase06/              Extended connector Python project and lock
│   ├── research/             Phase 02 data preparation and audit code
│   ├── static_scan/          Network-isolated scanner and supervisor
│   ├── tests/                Unit tests, isolated integration fixtures and smoke inputs
│   └── pyproject.toml, uv.lock, verify_data.py, Dockerfile*
├── frontend/                 React/Vite client, lockfile, Node pin, Dockerfile
│   └── src/                  Mailbox controls, evidence panels and offline map
├── machine_learning/         Content research and its own uv lock
│   ├── review_pilot/         Offline label review
│   ├── url_lab/              URL/metadata research and its own uv lock
│   └── weak_email/           Phase 04.5C/05 experimental pipeline
├── infrastructure/postgres/init/  First-boot application role setup
├── scripts/                  Windows PowerShell setup, tests and feature entry points
├── docs/                     Phase reports, reference manifests and setup guides
├── datasets/                 README plus ignored raw/, processed/ and private/ data
├── models/                   README plus ignored model bundles and records
└── storage/                  README plus ignored local evidence/demo/enrichment paths
```

Local-only directories also include `.cache/`, `.tools/`, `.uv-cache/`, Python virtual environments, `frontend/node_modules/` and `frontend/dist/`. The root `.env` exists locally and is ignored. Model and provider contents were excluded from this inventory.

## 2. Required software and exact supported versions

| Component | Pin, supported range or observed version |
| --- | --- |
| Platform | Windows 11 x64 and PowerShell 7 are the documented host workflow. PowerShell **7.7.1** was observed. The Windows x64 Node wrapper and NTFS ACL provisioning are platform-specific. |
| Python | **3.12.x**, constrained to `>=3.12,<3.13` across the Python projects. Host base and connector virtual environments both reported **3.12.10**. The setup script requires the Windows `py -3.12` launcher. Base and monitoring Dockerfiles use `python:3.12-slim`; the attachment image uses `python:3.12-slim-bookworm`. Phase 09/10 Linux validation used 3.12.16. Patch versions of these image tags can change. |
| Python installer | **uv 0.11.3**, observed locally and pinned as the Docker build tool. Install each Python project from its own lock. |
| Node / frontend | **Node 26.15.0** is enforced exactly by `frontend/.node-version`, the Windows wrapper and the frontend Dockerfile. `package.json` allows `^26.15.0`. The documented paired npm version is **11.21.3**. React/React DOM **19.3.1**, Vite **8.4.4**, TypeScript **6.0.3**, ESLint **10.17.0**. npm dependencies use `frontend/package-lock.json`. |
| Git and Docker | Git **2.56.1.windows.1**, Docker Engine **29.7.2**, Compose **v5.5.0** observed. The environment report records Docker Desktop **4.89.0** with WSL 2 and Linux containers. The repo does not specify separate minimum Git/Engine/Compose versions. |
| Data services | Compose uses PostgreSQL **18.7** via `postgres:18.7-alpine3.24` and Redis **7.4** via `redis:7.4-alpine`. The Redis patch is not fixed by this tag. |
| Scanner | Linux only. Debian Tesseract **5.3.0-2**, English package **1:4.1.0-2**, Pillow **13.0.0**, pypdf **7.4.2**, zxing-cpp **3.2.2**, filetype **1.2.0**, defusedxml **0.7.1**. No host OCR or CUDA install is required. |

| Lockfile | Relevant exact resolved versions |
| --- | --- |
| `backend/uv.lock` | FastAPI 0.168.1, Uvicorn 0.57.0, Alembic 1.20.1, SQLAlchemy 2.1.10, psycopg 3.3.10, pydantic-settings 2.16.4, Redis client 7.4.1, Celery 5.7.0, HTTPX 0.29.0, pytest 9.2.0, Ruff 0.17.7, mypy 1.20.2. |
| `backend/phase06/uv.lock` | FastAPI 0.168.3, Uvicorn 0.58.0, Ruff 0.17.8, Argon2 25.1.0, cryptography 51.0.1, google-auth-oauthlib 1.6.0, MSAL 1.40.0, PyJWT 2.15.1, websockets 16.1.1, maxminddb 3.3.0, test-only dkimpy 1.1.8 and dnspython 2.9.2. Shared dependency pins are in the lock. |
| `machine_learning/uv.lock` and `machine_learning/url_lab/uv.lock` | scikit-learn 1.10.0, NumPy 2.5.5, SciPy 1.18.1, psutil 7.2.2, threadpoolctl 3.8.0. The URL lab additionally locks XGBoost 3.4.1. The research worker omits XGBoost and the NVIDIA collective library from its runtime install. |

## 3. Environment variable names by module

Values below are either documented safe defaults or omitted. The actual local `.env` was inspected for key names only. It contains the active base-stack names listed here. `MAILBOX_PRIVATE_DIR` is in the example and is set by the Phase 06 wrapper as needed.

| Module | Variables and purpose |
| --- | --- |
| Application, bind ports and browser | `APP_ENV`, `APP_VERSION`, `API_PORT`, `FRONTEND_PORT`, `DEV_API_TOKEN`, `LOG_LEVEL`, `CORS_ORIGINS`, `VITE_API_PROXY_TARGET`, `VITE_BIND_HOST`. The API token is private and must be at least 32 characters. Vite injects it into proxied requests on the server side. |
| PostgreSQL | `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_BOOTSTRAP_USER`, `POSTGRES_BOOTSTRAP_PASSWORD`, `APP_DB_USER`, `APP_DB_PASSWORD`, `DATABASE_URL`. Compose derives `POSTGRES_USER` and `POSTGRES_PASSWORD` inside the Postgres service. |
| Redis and Celery | `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`. The Redis container health check sets `REDISCLI_AUTH`. Broker uses DB 0 and cache/result use DB 1. |
| Mailbox host API and monitor | `MAILBOX_PRIVATE_DIR`, `MONITOR_POLL_SECONDS` (default 15, allowed 5–300). `LOCALAPPDATA` supplies the Windows base path. |
| Dedicated worker and research | `PHASE07_PRIVATE_DIR` (host mount), `PHASE07_WORKER_TARGET`, `MONITOR_WORKER_CONCURRENCY` (Compose default 2), `PHASE07_RESEARCH_PYTHON` (research image). Research subprocesses also use `PYTHONPATH`, `OPENBLAS_NUM_THREADS`, `OMP_NUM_THREADS` and `PATH`. |
| Geolocation | `TRACEON_GEO_DIR` (application/CLI reader directory), `TRACEON_GEO_HOST_DIR` (Compose source for the read-only worker mount). |
| Attachment scanner | `TRACEON_ATTACHMENT_SOCKET` (Linux worker connection), `OMP_THREAD_LIMIT` (helper defaults to 1). OCR and scanner consent are account or request settings. |
| Installer, images and host environment | `UV_CACHE_DIR`, `UV_PROJECT_ENVIRONMENT`, `UV_LINK_MODE`, `PYTHONPATH`, `PYTHONDONTWRITEBYTECODE`, `PYTHONUNBUFFERED`, `HOME`, `PATH` (also written as `Path` by the Windows npm wrapper), `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`, `USERPROFILE`, `LOCALAPPDATA`. Most are supplied by the host or wrapper. |
| Integration fixtures only | `PHASE06_TEST_DATABASE_URL`, `PHASE07_TEST_DATABASE_URL`, `PHASE07_TEST_WORKER_IMAGE`, `PHASE07_TEST_RESEARCH`, `PHASE07_TEST_NETWORK`, `P07_FIXTURE_CONTAINER_DB`, `P07_FIXTURE_KEY`, `P07_FIXTURE_RESEARCH`, `P10_FIXTURE_DATA`, `PHASE11_TEST_CONTAINER`, `PHASE11_TEST_CHANNEL`. Test credentials are never needed in normal app configuration. |

## 4. Required and optional configurations

- **Base stack.** Root `.env`, seeded by `setup-dev.ps1`, holds generated passwords and token, local connection URLs and optional port/log overrides. The API requires `APP_ENV`, `APP_VERSION`, `DATABASE_URL`, `REDIS_URL`, and `DEV_API_TOKEN`. A new PostgreSQL volume uses the init script to create a separate application role. Run Alembic against the intended local development DB. The initializer only runs on first boot of the volume.
- **Mailbox features.** `phase06.ps1 -Action init` provisions `%LOCALAPPDATA%\EmailThreatPlatform-Phase06\connectors.json` and `vault.key` outside the repository with restricted Windows ACLs. Both files were present in this workspace. Private JSON content and key values were left unread. Local owners are provisioned with Argon2id password hashes. Persist the same vault key for access to encrypted connection and derived records. Configure `origin`, `callback_origin` and at least one provider. The default owner session is 120 minutes (30–240 supported), MIME cap is 1 MiB, and the configured active monitor cap defaults to 5 (2–5 supported).
- **Optional with independent consent.** `research_enabled` in protected JSON enables availability of the frozen research profile. Start monitoring or request analysis with the corresponding advisory option. Header forensics, local infrastructure analysis, attachment scans and raster OCR each use their own explicit request or mailbox preferences. Provider push hints, licensed MMDBs and the attachment helper require separate setup. Durable raw-mail/header/attachment retention, live external forensic DNS and global production user management remain outside the current workflow.

## 5. Docker services, ports and startup order

Compose project name is `email-threat-platform`. Values are defaults or the observed Compose publication in this workspace. API and frontend port numbers differ between modes.

| Component | Host access | Container address or dependency |
| --- | --- | --- |
| `postgres` | `127.0.0.1:5433` | `postgres:5432`; health check and named `postgres_data` volume. Host 5432 also had a listener. |
| `redis` | `127.0.0.1:6380` | `redis:6379`; authenticated health check, AOF and `redis_data` volume. |
| Base `api` | `127.0.0.1:8000` | `api:8000`; starts after DB and Redis are healthy. |
| Base `frontend` | `http://localhost:5173` | Vite port 5173; waits on API health and proxies to `http://api:8000`. |
| Base `worker` | None | Celery maintenance/diagnostic worker; waits for Redis. A container image can advertise port 8000 without publishing a host port. |
| Mailbox host API | `127.0.0.1:8001` | Windows Uvicorn launched by Phase 06/07, not a Compose service. Its OAuth URLs use `localhost:8001`. |
| Mailbox host frontend | `http://localhost:5174` | Native Vite with its proxy set to `http://127.0.0.1:8001`. Open the exact protected configuration origin. |
| `monitoring-worker` | None | Phase 07 overlay; waits for DB and Redis, consumes `mailbox-monitor`, mounts connector files read-only at `/run/traceon-connectors`. Optional research and Geo overlays add read-only artifacts. The Windows monitor is a separate host process. |
| `attachment-scanner` | None | Phase 11 overlay; `network_mode: none` and a named-volume Unix channel shared with the opted-in Linux worker. No TCP service. |

**Base order:** prepare `.env` and dependencies → PostgreSQL and Redis → API and base worker → frontend after API health → verify or apply the needed schema migration. **Mailbox order:** prepare secrets and dependencies → start PostgreSQL and Redis and wait for health → migrate → start the host API and monitoring worker, plus the standalone scanner first if selected → start host monitor and frontend → sign in and grant dedicated test account consent. At inspection Compose reported the base app services and monitoring worker running and the optional scanner exited. The health state of each container was outside this inventory.

## 6. Existing installation and PowerShell commands

Run from the repository root. These commands are existing entry points; none were executed for setup during this inventory.

```powershell
# Base setup and diagnostics
.\scripts\check-environment.ps1
.\scripts\setup-dev.ps1
.\scripts\start-dev.ps1
.\scripts\check-health.ps1
.\scripts\run-tests.ps1
.\scripts\stop-dev.ps1

# Mailbox initial configuration and database migration
.\scripts\phase06.ps1 -Action install
.\scripts\phase06.ps1 -Action init
.\scripts\phase06.ps1 -Action config
.\scripts\phase07.ps1 -Action prepare

# Start the host processes in separate PowerShell windows
.\scripts\phase07.ps1 -Action api
.\scripts\phase07.ps1 -Action frontend
.\scripts\phase07.ps1 -Action monitor
.\scripts\phase07.ps1 -Action worker

# Validation and stopping
.\scripts\phase06.ps1 -Action health
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration
.\scripts\phase07.ps1 -Action status
.\scripts\phase07.ps1 -Action stop-worker
```

| Script | Other supported actions, options, or purpose |
| --- | --- |
| `setup-dev.ps1`, `frontend-npm.ps1` | Setup supports `-SkipFrontend`. The npm wrapper pins the local executable, checks the downloaded Windows x64 archive hash for first install and supports `ci --engine-strict`, `run typecheck`, `run lint`, `run build`, `run dev`. |
| `phase06.ps1` | Also supports `migrate`, `tests`, `integration`, and direct `api`, `frontend`, `monitor`. `config` prints the protected file path only. |
| `phase07.ps1` | `-Research` for the pinned worker and research integration; `-Geo` and `-StaticAttachments` for the corresponding worker overlays. Preserve flags relevant to the running worker when checking or stopping it. |
| `phase09.ps1` | `-Eml <local-file>` runs the offline header inspector. |
| `phase10.ps1` | `-Action install -Kind location\|network -File <MMDB>`, optional `-Sha256`; `-Action status`; `-Action eml -File <local-file> -Consent`, optional `-ReviewClaims`. |
| `phase11.ps1` | `-Eml <local-file> -Consent [-Ocr]`; requires the Linux scanner service. |
| `prepare-data.ps1` | `-VerifyOnly [-Snapshot <id>]` checks a saved snapshot. `-Fetch` is the explicit dataset-download path. |
| `content.ps1` | `audit`, `train`, `fixture`, `evaluate`, `predict`, `report`, `tests`. |
| `urls.ps1` | `setup`, `audit`, `train`, `evaluate`, `check`, `url`, `batch`, `eml`, `tests`. Uses the URL lab lock and a short project-local Windows environment. |
| `review-pilot.ps1` | `prepare`, `review`, `summary`, `tests`. Reviewer arguments are `A` or `B` when needed. |
| `weak-email.ps1`, `weak-record.ps1` | The former supports `run`, `eml`, `report`, `tests` for `-Profile meajor_weak_v1`. The latter uses that same explicit profile. These are research entry points; routine installation does not require training or evaluation. |

Stop host processes with Ctrl+C in their own terminals. Base `stop-dev.ps1` stops Compose services without deleting data volumes. Use the [Phase 11 setup](docs/ATTACHMENT_ANALYSIS_SETUP.md) to stop the optional scanner independently.

## 7. Gmail, Outlook and IMAP

| Provider | Private setup and required access |
| --- | --- |
| Gmail and Google Workspace | Enable Gmail API in a Google Cloud project. Configure Google Auth Platform consent and, for an external Testing app, add the dedicated account to Test users. Create an OAuth **Web application** client. Register `http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback`. Set protected JSON `gmail.client_id` and `gmail.client_secret`. The connector uses `openid` and `https://www.googleapis.com/auth/gmail.readonly`. The optional `gmail_notifications` object needs `topic`, `subscription`, and `service_account_file`. Use the dedicated Gmail publisher grant and a subscriber identity for the pull subscription. History polling works with the push option disabled. |
| Outlook / Microsoft 365 | Create an Entra **Web** app and register `http://localhost:8001/api/v1/mailboxes/oauth/graph/callback`. Configure delegated Graph `Mail.Read`. MSAL manages identity/offline scopes. Supply protected `graph.client_id`, `graph.client_secret` and `graph.tenant` (a single directory UUID or `consumers` for compatible personal registrations). Tenant administrator consent may be required. Optional `graph_notifications.url` requires separately approved HTTPS ingress limited to `/api/v1/provider-notifications/graph`. Delta polling works without it. |
| Generic IMAP | Configure `imap.<profile>` with `owner`, `hostname`, `account`, `mode` and `secret_file` in protected JSON. Use a publicly reachable host on verified implicit TLS port **993**. Provide `oauth_access_token` (XOAUTH2) or `app_password` using a local relative filename in the protected directory. Token renewal may require external reissuance and local replacement. Ordinary passwords, private addresses and insecure TLS are outside this profile. IDLE is optional and depends on the server; UID polling is available. |

Restart the local API and monitor after editing provider config. The browser owner login and provider consent are separate. Gmail has owner-confirmed Phase 06 live verification. Outlook and IMAP have fixture coverage. The Phase 08 simultaneous live two-mailbox and live experimental ML checks remain deferred to Phase 18. See [provider setup](docs/PHASE_06_PROVIDER_SETUP.md) and [monitor setup](docs/PHASE_07_MONITORING_SETUP.md).

## 8. Existing model artifacts and SHA-256

These are SHA-256 hashes of bytes present during this inventory. The hashes are for identification, not permission to distribute the artifacts. `test.json`, `evaluated.html`, and `opened` are evaluation records or markers rather than runtime dependencies.

| Repository-relative path | SHA-256 |
| --- | --- |
| `models/content/fixture-v1/bundle.json` | `6bcee473a51bcc27f43f0abd100d15334aec09ee0bf451bb52d2dce8479d9fbb` |
| `models/content/fixture-v1/lock.json` | `93a145ee9a90c17aff46a1ec4e01b662303eaff39eddb5915c8e2146c3af4ac6` |
| `models/content/fixture-v1/test.json` | `46491c55493eddfaad8f9043df07b9f4b5069220a093f24f4c0dcba456287ec1` |
| `models/content/fixture-v1/evaluated.html` | `17fb1a8901a9926be1f470f5d6fe2177d1fba9f75049028067eca71cbd97ccb8` |
| `models/content/fixture-v1/opened` | `f33ac2d5d624987f54b02cae0544d035635ad88510e9b73e3c14b4028b42da74` |
| `models/content/smoke-v1/bundle.json` | `6e2143d6659ff111fce805ba7ea2ebba5648c422647bc966dfed68d04296eb70` |
| `models/content/smoke-v1/lock.json` | `74e9468c4dda5861cc2376c968ebf62510e9ddcc3435355c7f4041be1becb4e1` |
| `models/content/smoke-v1/test.json` | `e9966f0d7ff96cd066d8debcac8ff96bcba7152392f1c455d0d8a86dec1de802` |
| `models/content/smoke-v1/evaluated.html` | `00b585fa8514d4febfdb5246bb995fd98443dcb72312e7560a7751883bbce1a8` |
| `models/content/smoke-v1/opened` | `2da236de0626b905cd078e197bf005d6ea7c9381cbffffbf83cb9ac25f7d519e` |
| `models/url/phi-v1/bundle.json` | `6d9813b210540d5babad99aefe873901cf42cd98fcf2fece975b51658812d0e8` |
| `models/url/phi-v1/lock.json` | `56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0` |
| `models/url/phi-v1/test.json` | `0cfb6290d063eac7b0d31f379fbf59e5b7734ed1c54a75f59087efcec075bb2a` |
| `datasets/private/phase045b/experiments/weak-v1/content.json` | `ec6487510af8df7a0ce4d9da64df167334988f0847264fe2477f7d608d7f9856` |
| `datasets/private/phase045b/experiments/weak-v1/fusion.json` | `b0e422d4b86b6f554d68f2f4ebef7e76750813d261f5409a94b8da09ff3017f8` |
| `datasets/private/phase045b/experiments/weak-v1/lock.json` | `0def8bc85531057e8b88ddea2223d5c330261d87a7b987bcd68d399a4e1d4a32` |

The research worker mounts the six runtime files in `compose.phase07-research.yaml`: the Phase 05 lock/content/fusion files, Phase 04 URL lock/bundle, and `datasets/raw/suffixes.dat`. The suffix table was present. The Phase 03 folders are synthetic content artifacts. Phase 04 and the Phase 05 weak-label classifier remain experimental. Runtime trust also depends on the pinned loader and the verified input contracts. Do not regenerate model artifacts as part of a portable installation or reopen the sealed TREC7 holdout.

## 9. GeoLite2 databases

Use owner-supplied licensed `GeoLite2-City.mmdb` **or** `GeoLite2-Country.mmdb` for location, and independently `GeoLite2-ASN.mmdb` for network data. Use `phase10.ps1 -Action install` for source validation, optional official checksum matching and atomic publication under `storage/enrichment/<sha256>.mmdb` with `storage/enrichment/sources.json`. Alternate directories require `TRACEON_GEO_DIR` for host tools and API, and `TRACEON_GEO_HOST_DIR` for Compose. `-Geo` mounts the directory read-only as `/run/traceon-enrichment`. The reader enforces an application limit of 28 days from build, opens files once per process, and requires restart after an update. Coordinate vendor-licensed updates and disposal of superseded copies locally.

The default source registry was absent in this workspace. Phase 10 fixture validation exercised the real reader with synthetic City/Country/ASN data; owner-installed licensed data remains unverified. No external DNS, RDAP or map tiles are required. [GeoLite setup](docs/GEOLOCATION_SETUP.md)

## 10. OCR, QR and attachment scanner

- Build/start the helper with `docker compose -f compose.yaml -f compose.phase07.yaml -f compose.phase11.yaml up -d --build --no-deps attachment-scanner`. Then run `phase11.ps1 -Eml <local-file> -Consent -Ocr` for a local demo, or start the opted-in mailbox worker with `phase07.ps1 -Action worker -StaticAttachments`.
- The read-only, network-disabled Linux container runs with no added capabilities and no mailbox/provider credentials. The worker connects on `/run/traceon-static/scan.sock` over the private Compose volume. The Windows host API cannot reach that Linux socket in the default topology, so its manual mailbox scan may be unavailable. The PowerShell EML command and Linux background workflow are supported.
- The image includes local English Tesseract LSTM data (SHA-256 `7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2`) and ZXing-C++ QR decoding. It supports bounded PNG/JPEG, text, text PDFs, ZIP and OOXML inspection. Static scan opt-in and raster OCR opt-in are independent. Scanned-PDF OCR, additional languages, attachment-specific learned URL scoring and antiviral scanning are deferred or unavailable. [Scanner setup](docs/ATTACHMENT_ANALYSIS_SETUP.md)

## 11. Threat intelligence

Phase 12 threat intelligence and reputation lookups have no implemented runtime configuration in the inspected tree. There are no supported VirusTotal, AbuseIPDB or other threat-intelligence API key variables. GeoLite local lookups, Phase 04 URL scores and Phase 11 normalized hosts do not require threat-intelligence credentials. No attachment or URL submission is part of setup.

## 12. Manual steps

1. On Windows, install Git, PowerShell 7, Python 3.12 with `py`, uv and Docker Desktop configured for the WSL 2 Linux engine. Start the Docker engine and ensure loopback ports are free.
2. Run local setup and provision a local owner interactively. Keep local passwords, provider credentials and vault material outside Git. A restore of existing encrypted rows requires custody of the matching vault key.
3. Create provider console registrations, enable the required APIs/scopes, register exact callbacks, add test users, obtain administrator consent if required, and store secrets in the protected configuration. Each mailbox owner completes browser consent. IMAP credentials and any pending provider renewals are handled locally.
4. For optional push, set the explicitly scoped Google topic/subscription credentials or approved Graph TLS ingress. For GeoLite, independently accept the data license, acquire the correct files and manage refresh and disposal. No outside accounts are needed for offline attachment analysis.
5. Supply authorized copies of frozen research files for the optional inference profile and verify their digests. Use only dedicated test fixtures or mailboxes for new local approvals.

## 13. Fresh-checkout dependencies and missing artifacts

| Item | Fresh checkout behavior |
| --- | --- |
| Root `.env`, Windows private connector config, vault key | Absent by design. Generate locally. The project supplies the public `.env.example` and provisioning code. |
| Postgres and Redis state | Named volumes are host-local. Initialization and migrations are required on a new volume. Previous private records do not transfer with Git. |
| Python venvs, pinned Windows Node, npm modules, Docker images | Recreated through uv/npm/Compose. Initial setup requires access to package registries, official Node releases, Docker image registries and Debian package mirrors when building the scanner. The host does not need ML or scanner dependencies for the base stack. |
| Raw/processed/private research data | Absent from Git. The reviewed manifest and preparation tools are versioned. Use authorized files or an explicit documented fetch where applicable. A fresh checkout does not contain the local Phase 02/03–05 records or sealed evaluation artifacts. |
| Phase 04/05 model lock/bundle, test artifacts and offline suffix table | Locally present in this workspace, ignored in Git. Restore the validated copies only for relevant research features. `-Research` can fail if any required explicit read-only bind source is missing. |
| GeoLite and scanner data | Licensed MMDBs are owner-supplied and ignored, including the local registry. Harmless GeoLite test files can be retrieved separately as documented. The English OCR asset and QR libraries are acquired by the scanner build; they are not checked into the app. Test EMLs and protected message material are absent by design. |

## 14. Portability problems and limitations

- **Platform coupling.** Setup expects PowerShell, the Windows `py` launcher, Windows x64 Node and NTFS ACL provisioning. Publishing the repository does not produce a ready-made Linux/macOS workstation installer. The Linux workers and scanner are portable container targets subject to registry, architecture and filesystem compatibility.
- **Separate stack modes and exact origin.** Base Compose on 5173/8000 does not mount provider configuration. Use the 5174/8001 host workflow for OAuth. `127.0.0.1` and `localhost` are distinct browser origins; local sign-in can return 403 on the wrong origin. Callbacks must match registered host, scheme, port and path. Health endpoints are under `/api/v1/health/`; the API root is not the dashboard.
- **Dual database addresses.** Host tools use the published 5433/6380 ports; containers use service names and 5432/6379. Keeping an existing `.env` through setup preserves its current values, so stale URLs or mismatched DB passwords remain possible. PostgreSQL role bootstrap is first-volume only. A native listener already occupies 5432 on this machine. A container's running state alone does not prove its health endpoint is accessible. If the base UI or API differs from the host UI, inspect the relevant port, health route and proxy together.
- **Filesystem and network access.** Research and Geo mounts are explicit and can fail at startup if local paths or Docker Desktop file sharing are missing. The scanner socket lives inside Linux. The GeoLite update workflow uses new digest files and a controlled restart because Windows-open files should not be replaced in place.
- **Reproducibility depends on registries and local files.** Python 3.12 base and Redis 7.4 tags are not digest-pinned. Exact Debian scanner packages and a checked trained-data digest mean changed repository availability can stop a build. The short uv cache and URL lab paths avoid Windows long build paths. The Node wrapper enforces the exact version intentionally, even when npm's engines range permits another 26.x release.
- **Feature readiness is narrower than basic startup.** Licensed GeoLite data was absent, scanner was stopped, and there is no implemented TI configuration. The base services can be used without these optional components. Locked research artifacts and explicit authorization are needed for experimental scoring. The live Phase 08 gates remain in Phase 18. Phase 11 scanned-PDF inference, antivirus and trained attachment-URL scoring remain open.

Primary repository references include [README](README.md), [environment setup](docs/ENVIRONMENT_SETUP.md), [provider setup](docs/PHASE_06_PROVIDER_SETUP.md), [monitoring setup](docs/PHASE_07_MONITORING_SETUP.md), [GeoLite setup](docs/GEOLOCATION_SETUP.md), [attachment setup](docs/ATTACHMENT_ANALYSIS_SETUP.md), [roadmap](docs/ROADMAP.md) and the Compose files and lockfiles listed above.
