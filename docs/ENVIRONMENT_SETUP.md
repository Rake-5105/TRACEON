# Phase 01 environment and development setup

Verified on 2026-12-16 (Asia/Calcutta). The Windows project scripts and the Linux frontend container both use Node.js 26.15.0 LTS. Setup requires no change to the system Node installation.

## Detected host

| Item | Detected |
|---|---|
| Windows | Windows 11 Home Single Language, 10.0.26300, 64-bit |
| PowerShell | 7.7.1 |
| CPU / memory | AMD Ryzen 5 7235HS, 4 cores / 8 logical processors; 23.7 GiB RAM |
| Available resources during validation | C: 48.2 GiB free at the environment check. Windows reported 8.1 GiB of available memory in a separate sample. |
| Python / pip | Python 3.12.10; pip 26.1.2 |
| Python dependency tool | uv 0.11.3 with `backend/.venv` and `backend/uv.lock` |
| Project Node / npm | Node.js 26.15.0 LTS (Lithium) and npm 11.21.3 on both Windows x64 and Alpine Linux |
| Windows default | Node.js 25.9.0 and npm 11.12.1 remain available to other projects. The existing nvm installation lists 22.18.0 and 20.19.4. |
| Git | 2.56.1.windows.1 |
| Docker | Docker Desktop 4.89.0; Engine 29.7.2; Compose v5.5.0; Linux/WSL2 engine |
| WSL2 | Ubuntu default distribution, version 2; Docker Desktop distribution version 2. The Ubuntu distribution was stopped at audit; Docker Desktop's distro was running. |
| GPU | NVIDIA GeForce RTX 3050, driver 621.40, 6 GiB; no CUDA Toolkit installed or required |
| Native PostgreSQL | `postgresql-x64-19` running on host port 5432; left untouched |
| Native Redis | No listener on port 6379 at audit |

Docker Desktop was initially stopped. Starting the installed application restored access to its Linux engine. Compose recreated only the frontend for the runtime change and reused the existing database and Redis volumes.

## Versions and dependency workflow

Use Python 3.12 and `uv` with `backend/pyproject.toml` and `backend/uv.lock`. `uv.lock` resolves exact direct and transitive versions for reproducible setup. Use npm with the single `frontend/package.json` / `frontend/package-lock.json` manifest and lockfile. Exact direct frontend versions are in `package.json`; transitive versions are locked. npm reported no audit findings during the container `npm ci` (160 packages audited). Registry metadata and package lockfiles provide package provenance; license and notice obligations must still be reviewed before redistribution. No ML, OCR, antivirus, YARA or email-provider packages are installed.

Python versions installed in the project environment:

| Package | Version |
|---|---:|
| fastapi | 0.168.1 |
| uvicorn | 0.57.0 |
| pydantic-settings | 2.16.4 |
| SQLAlchemy | 2.1.10 |
| Alembic | 1.20.1 |
| psycopg | 3.3.10 |
| redis | 7.4.1 |
| Celery | 5.7.0 |
| pytest | 9.2.0 |
| HTTPX | 0.29.0 |
| Ruff | 0.17.7 |
| mypy | 1.20.2 |

The frontend lock pins React 19.3.1, Vite 8.4.4, TypeScript 6.0.3, ESLint 10.17.0 and `typescript-eslint` 8.76.0. The manifest and lockfile root require `^26.15.0`. The exact development version is in `frontend/.node-version`. Docker uses `node:26.15.0-alpine` and checks the pin before installing packages. All 186 dependency records were preserved.

On Windows, `scripts/frontend-npm.ps1` runs npm with the portable Node executable and temporarily adds its directory to the child tools' search path. It restores the caller's path and working directory when npm exits. From the repository root, use `.\scripts\frontend-npm.ps1 run build` for an individual build. A plain `node --version` in another shell can still print `v25.9.0`.

## Services and ports

All published host ports bind to `127.0.0.1`. Containers share a private Compose network and use service DNS names (`postgres`, `redis`, `api`). The browser talks to the Vite development proxy, which forwards authenticated API requests to FastAPI. The frontend has no database credentials and does not connect to PostgreSQL or Redis.

| Service | Host address | Container address | Notes |
|---|---|---|---|
| PostgreSQL 18.7 | 127.0.0.1:5433 | postgres:5432 | Dedicated `email_threat` database and non-superuser `email_app`; host 5432 belongs to the untouched native service |
| Redis 7.4 | 127.0.0.1:6380 | redis:6379 | Password required, AOF enabled; host 6379 was free |
| FastAPI | 127.0.0.1:8000 | api:8000 | Bearer token is generated locally and required for API routes |
| React/Vite | 127.0.0.1:5173 | frontend:5173 | Development server and authenticated same-origin API proxy |
| Celery worker | not published | internal | Linux container; no host port |

`compose.yaml` is the source of service configuration. PostgreSQL and Redis have persistent named volumes. Do not use `docker compose down -v` or prune commands for routine shutdown.

## Prerequisites and setup

Use Windows x64, PowerShell 7, [Python 3.12 with the Windows launcher](https://www.python.org/downloads/windows/), [uv](https://docs.astral.sh/uv/getting-started/installation/), [Git](https://git-scm.com/download/win) and [Docker Desktop with WSL2](https://docs.docker.com/desktop/setup/install/windows-install/). Start Docker Desktop in Linux container mode. The scripts install only project dependencies.

From PowerShell at the repository root:

```powershell
.\scripts\check-environment.ps1
.\scripts\setup-dev.ps1
```

Setup preserves an existing ignored `.env` or generates local credentials on first use. It runs `uv sync --locked` and `npm ci --engine-strict`. The first frontend setup downloads the official Windows x64 ZIP into the ignored `.tools/` directory, checks the pinned [Node.js SHA-256 checksum](https://nodejs.org/dist/v26.15.0/SHASUMS256.txt) before extraction, then removes the ZIP. Later runs reuse the runtime. To reinstall only frontend dependencies, run `.\scripts\frontend-npm.ps1 ci --engine-strict`. This replaces the local `frontend/node_modules` directory from the lockfile.

## Start, inspect and stop

```powershell
.\scripts\start-dev.ps1
.\scripts\check-health.ps1
docker compose ps
```

Open `http://127.0.0.1:5173`. The API status page checks the real version and readiness endpoints. Readiness verifies PostgreSQL and Redis connectivity. The development OpenAPI docs are at `http://127.0.0.1:8000/docs` and are disabled outside development.

Run validations with:

```powershell
.\scripts\run-tests.ps1
```

The test script runs backend unit tests, Ruff, mypy and frontend type checking, linting and production build. With Compose running, it also verifies the container's Node version, fetches the page and the API version and readiness through Vite, checks Alembic and PostgreSQL/Redis connectivity, then publishes and retrieves a real Celery diagnostic. The diagnostic covers broker and worker communication only. Production event durability remains future work.

Stop without deleting data:

```powershell
.\scripts\stop-dev.ps1
```

The script stops services and preserves volumes. To restart, rerun `start-dev.ps1`.

## API foundation

Routes are bearer-token authenticated in this local development phase. The Vite server injects the local token while proxying `/api` requests, so it is not embedded in browser JavaScript. This shared development token is not production authentication and does not establish multi-user authorization.

- `GET /api/v1/health/live`: process liveness.
- `GET /api/v1/health/ready`: actual PostgreSQL and Redis checks; 503 if either required dependency is unavailable. Public response exposes only dependency status, not connection details.
- `GET /api/v1/version`: official project name and `0.1.0` version.

Request IDs are accepted or generated and returned in responses. Errors are sanitized; structured logs redact known sensitive fields and do not log email content.

## Known limitations and troubleshooting

- For `EBADENGINE`, check the project version with `.\scripts\check-environment.ps1` and run npm through `.\scripts\frontend-npm.ps1`. For a checksum mismatch, verify the official release and pin before retrying. Update the Docker tag, version file, checksum and engine metadata together on a future upgrade.
- Host PostgreSQL occupies 5432. Compose intentionally uses 5433 and never modifies the host service.
- If a selected Compose port is occupied, change the corresponding ignored `.env` port and rerun `docker compose up -d`; do not edit or stop unrelated services.
- If `docker info` cannot connect, start the already-installed Docker Desktop and wait for its Linux engine; do not run destructive Docker cleanup.
- If readiness fails, inspect `docker compose ps` and service logs (`docker compose logs api postgres redis worker`). Logs can include operational metadata; do not publish them with local environment values.
- The current Alembic baseline contains no application domain tables. No email schema, mailbox acquisition, provider OAuth, transactional outbox implementation, model, threat intelligence, or evidence storage workflow is implemented in Phase 01.
- Evidence encryption/key lifecycle/retention/deletion policy must be approved before any real email acquisition. Production authentication, tenant isolation, outbox durability and WebSocket authorization remain future implementation requirements.
- Native `postgresql-x64-19` was observed running; no Redis listener was present at 6379 during audit. Compose services run separately from host services.
