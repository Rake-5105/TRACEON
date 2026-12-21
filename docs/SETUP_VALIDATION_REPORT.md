# TRACEON unified setup validation

Scope is Windows developer onboarding through the existing Phase 11 code. This change adds no numbered phase. The default command is `pwsh -File .\setup.ps1`. See [unified setup](UNIFIED_SETUP.md) for the normal developer workflow.

## Implementation

- Root `setup.ps1` orchestrates `setup`, `check`, `configure`, `start`, `status` and `stop`. It defaults to the mailbox host stack. `-Mode base` keeps the separate base Compose option. Existing dependencies and owner provisioning entry points remain available.
- `scripts/setup_probe.py` performs local configuration, private file, database identity, migration head, readiness and optional Geo checks. It validates host connection strings and passes correctly escaped container URLs through the child environment. It reports status or a redacted diagnostic.
- `scripts/phase06.ps1`, `scripts/setup-dev.ps1` and `backend/app/connectors/provision.py` support isolated ports and protected directories without changing existing defaults. `compose.yaml` and `compose.phase07.yaml` accept the scoped connection strings while retaining the legacy defaults.
- `scripts/runtime-artifacts.json` lists only the six approved runtime artifacts. All six matched the checkout. Paths and digests agree with the reviewed loader pins and dataset manifest. Setup can copy missing files from an explicit trusted local source after checking them. It preserves a mismatch instead of overwriting.
- `README.md`, `docs/UNIFIED_SETUP.md`, `docs/PROGRESS.md` and `docs/TEST_RESULTS.md` document the command, decisions and evidence.

## Validation scope

The test ran on Windows x64 with PowerShell 7.7.1, Python 3.12.10, uv 0.11.3, Git 2.56.1.windows.1, Docker Engine 29.7.2 and Compose 5.5.0. It used pinned Node 26.15.0 and npm 11.21.3. The actual second developer's machine is outside this test. No live mailbox, provider registration or owner production credential was used.

An initial source-only copy under the already long main checkout exposed a concrete Windows issue. A required OAuthLib file had a 267-character path and existed via the long-path namespace, but Python's ordinary import failed. Setup now rejects the incompatible path before installing. The final validation checkout used a shorter path that still contained spaces. It had its own `.env`, outside-repository private state, Compose project and named volumes. The isolated URLs were `http://localhost:15174` and `http://127.0.0.1:18001`, with PostgreSQL on 15433 and Redis on 16380.

| Acceptance area | Status | Evidence |
| --- | --- | --- |
| Preflight, path safety and conflicts | PASS | Windows tool checks and local Linux Docker version succeeded. A real occupied host port was reported before changing existing setup. A simulated unavailable daemon produced a prerequisite error. The final long-path guard refused the earlier nested checkout before installation. |
| Fresh local configuration and startup | PASS for the isolated preconfigured-owner flow | Source-only test created a new ignored `.env` and installed locked Python/npm dependencies. The pinned Node archive download and checksum path ran during the first install. The shorter checkout reused that version of the portable Node runtime. Fresh noninteractive configure stopped for an owner and preserved the completed installs. After synthetic provisioning, PostgreSQL and Redis became healthy and the isolated DB migrated from fresh initialization to `0007_phase11_attachments`. |
| Full host UI and worker | PASS | Windows Uvicorn, native Vite and the host monitor started. The frontend served its page and proxied the authenticated readiness endpoint. In a final run the Windows listener stayed on 127.0.0.1 despite an inherited wildcard bind setting. A Celery health check passed for the dedicated mailbox worker. The Phase 11 helper passed its socket check. |
| Separate owner and consent | PARTIAL | The real existing initializer rejected a redirected terminal. A test-only terminal mock supplied a random synthetic password to exercise the initializer. Owner sign-in through the actual Vite proxy passed, with zero linked mailboxes. Manual masked terminal interaction and provider-side OAuth consent remain owner checks. |
| Idempotency and resume | PASS | Resumed the isolated stack after correcting the frontend readiness flag. A repeated setup reused identical process/container identities and exact synthetic `.env`, connector file and key bytes. |
| Optional profiles | PARTIAL | Scanner startup was verified. The six runtime hashes match the trusted manifest, but the isolated worker had no runtime artifacts and correctly degraded to ordinary acquisition. Bad runtime input was rejected before copying and bad MMDB input was rejected without creating a source registry. A licensed GeoLite positive run and an enabled research-profile run were not performed as part of this setup test. |
| Shutdown and restart | PASS | Corrected stopped containers being misidentified by their retained health status. Owned processes and containers then stopped and restarted. The test preserved named volumes and credentials. No unrelated process, Compose project or volume was stopped or deleted. A redundant overlapping diagnostic stop hit the setup lock while the other stop completed, and the isolated project was confirmed stopped with volumes retained. |
| Backend and configuration checks | PASS | Backend suite reported 147 passed and six integration cases deselected. Ruff, strict mypy, PowerShell parser checks and quiet Compose validation were run. The setup integration itself used actual PostgreSQL, Redis, Linux worker and frontend. |
| Current files and research integrity | PASS | All 44 protected artifacts and the three original protected configuration files matched the saved preflight baselines. No migration or setup was run on the original database. |
| Explicit base mode | NOT RUN | Its Compose config passed validation. The isolated launch exercised the mailbox-enabled host mode. |
| Second machine | NOT RUN | All execution evidence comes from isolated paths and services on the current Windows machine. |

The first isolated launch exposed two further faults. A PowerShell splat omitted the frontend probe flag, and an exited container still had a healthy status field. The readiness call now passes its flag directly, and lifecycle checks inspect whether the container is running before interpreting its health. The rerun verified restart, sign-in, repeat startup and stop. The initial regression run observed the existing Starlette TestClient deprecation warning. No model was executed, trained or evaluated for this setup validation.

## What the owner still controls

Complete provider registration and mailbox consent personally before testing with a dedicated account. The normal Gmail callback remains `http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback`. Default Outlook callback and IMAP requirements are in the [provider guide](PHASE_06_PROVIDER_SETUP.md). Nothing in setup enables previously unapproved research, DNS, scanning or extraction on an existing mailbox. Licensed MMDBs and authorized experimental model copies are optional local inputs. No tracked state contains private credentials.

The onboarding change stops here. Phase 12 and genuine second-machine validation remain pending.

## Shared Gmail Web client onboarding

The Windows setup imports only the client ID and secret from an existing Google OAuth Web application export into the permission-checked local connector directory. The exact default callback is `http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback`. For an isolated API port the export must list the configured callback for that port. The provisioner generates a local owner password hash and vault key. A separate mailbox grant is created only after provider consent.

| Check | Result | Evidence |
| --- | --- | --- |
| Export validation and preservation | PASS | Tests covered the default callback, callback mismatch, wrong export type, repository-local and oversized files, and preserving existing credentials. The isolated script rejected an export missing its configured test callback before starting services. |
| Source-only Windows startup | PASS | With a synthetic Web export, the isolated setup migrated its new database to `0007_phase11_attachments` and started healthy PostgreSQL, Redis and the Linux monitoring worker. The dashboard and proxied readiness endpoint responded on isolated ports. |
| First-run path prompt and Gmail availability | PASS | A test harness supplied a quoted JSON path to the actual PowerShell prompt. Owner sign-in through the Vite proxy showed Gmail available with zero linked mailboxes. Setup output and the login/session responses contained neither synthetic secret marker. The prompts were automated and did not test manual typing. |
| Repeat startup | PASS | Three host process IDs and three container IDs were reused. The protected connector file hash matched before and after the repeat. An interactive-path repeat also succeeded after the synthetic export was removed and never prompted again. |
| Regression and original integrity | PASS | 152 backend tests passed with six integration cases deselected and one existing Starlette warning. Ruff, strict mypy, PowerShell syntax and Git whitespace checks passed. All 44 protected research files and the three original configuration files matched their known hashes. |
| Google consent on a teammate's machine | PENDING | Isolated tests used synthetic credentials and local services. The project owner adds the teammate's dedicated test account in Google Auth Platform when the consent screen is in Testing. The teammate completes Google consent and confirms that their own Gmail account appears in the dashboard. |
