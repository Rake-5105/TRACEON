# TRACEON — AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

TRACEON is a cybersecurity research and development project for authorized email threat analysis. The current implementation includes a local FastAPI and React application, a shared EML parser, read-only mailbox acquisition, background Inbox monitoring, and opt-in classification experiments.

Gmail consent and single-message acquisition have been tested with a dedicated account. Microsoft Graph and generic IMAP have fixture coverage. The owner confirmed completion of the dedicated Gmail live lifecycle on 20 December 2026. Provider-specific evidence is recorded in the [Phase 06 report](docs/PHASE_06_REPORT.md). Phase 07 monitoring passed local integration with provider-shaped fixtures. The Phase 08 implementation adds multi-account monitoring and account-filtered activity. See the [Phase 08 report](docs/PHASE_08_REPORT.md) and [multi-account setup guide](docs/PHASE_08_MULTI_ACCOUNT_SETUP.md) for test evidence and the separate two-mailbox live gate. Geolocation and operational response remain roadmap items. Experimental classifiers remain research-only.

Phase 09 adds offline, opt-in header and authentication forensics for local EML and test mailbox acquisitions. See the [safe demo](docs/PHASE_09_FORENSIC_SETUP.md) and [validation report](docs/PHASE_09_REPORT.md). The remaining Phase 08 live two-mailbox and live experimental ML checks are assigned to Phase 18.

Phase 10 adds local IP infrastructure lookup and an offline world map. Use the [GeoLite setup guide](docs/GEOLOCATION_SETUP.md) and [Phase 10 report](docs/PHASE_10_REPORT.md).

Phase 11 adds opt-in isolated static attachment analysis, raster OCR and QR detection. See the [setup guide](docs/ATTACHMENT_ANALYSIS_SETUP.md) and [implementation report](docs/PHASE_11_REPORT.md).

<<<<<<< Updated upstream
Phase 12 adds opt-in threat indicator capture, versioned historical reassessment and owner-scoped intelligence export. The two optional inbound feed integrations start disabled. See the [intelligence specification](docs/THREAT_INTELLIGENCE_SPEC.md) and [validation report](docs/PHASE_12_REPORT.md).

Phase 13 adds mailbox-local campaign leads and opt-in behavioral profiling. Open **Mailbox intelligence** under a dedicated test mailbox's monitoring controls. See [setup](docs/PHASE_13_SETUP.md) and [validation](docs/PHASE_13_REPORT.md).
=======
## Windows quick start

Clone the repository to a short local path, open PowerShell 7 in the checkout, and run:

```powershell
pwsh -File .\setup.ps1
```

The default mailbox dashboard is available at `http://localhost:5174` after setup reports readiness. You can start without provider credentials. Follow the local owner prompt, then complete any Gmail, Outlook or IMAP consent yourself. See the [unified setup guide](docs/UNIFIED_SETUP.md) for prerequisites, optional research/GeoLite/scanner profiles, status and safe stop.

### Connect a teammate’s Gmail test mailbox

Teammates can use the team’s existing Google Cloud project and OAuth Web client.

1. The project owner shares the downloaded Google OAuth **Web application** JSON through an approved private channel. If the Google consent screen is in **Testing**, the owner adds the teammate’s dedicated Gmail account under **Google Auth Platform → Audience → Test users**.
2. As the teammate, save the JSON outside the repository and run `pwsh -File .\setup.ps1` from the checkout. Create your local owner password and enter the JSON file path when prompted. Setup verifies that the export lists the exact default callback, `http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback`. It imports only the client ID and secret into protected local settings and starts the required services.
3. Open `http://localhost:5174`, sign in as your local owner, select **Gmail and Google Workspace**, and click **Connect** for the first mailbox or **Add mailbox** when one is already linked. Authorize your own dedicated Gmail test account and confirm that it appears in **Mailbox connections**.

Each installation keeps its own owner credentials, vault key, database and mailbox tokens. Keep those files on their original machine and keep the OAuth export out of Git. Repeat setup reuses the saved Gmail configuration without asking for the export again.

**Validation.** An isolated Windows checkout showed Gmail available after local sign-in, with zero linked mailboxes. Repeat setup reused all six services after the synthetic export was removed. Backend checks returned **152 passed, 6 deselected**. The original private configuration and all 44 protected research files matched their saved hashes. The remaining live check is for the teammate to complete Google consent from their own machine. [Teammate setup guide](docs/UNIFIED_SETUP.md#join-with-the-teams-existing-gmail-web-client) · [Validation report](docs/SETUP_VALIDATION_REPORT.md#shared-gmail-web-client-onboarding)
>>>>>>> Stashed changes

## Project design

Read [permanent agent instructions](AGENTS.md), [project context](docs/PROJECT_CONTEXT.md), [requirements](docs/REQUIREMENTS.md), [architecture](docs/ARCHITECTURE.md), [technology assessment](docs/TECHNOLOGY_ASSESSMENT.md), and [roadmap](docs/ROADMAP.md). The `docs/` directory specifies security, data, APIs, connectors, ML research, evidence handling, and acceptance criteria.

## Repository layout

| Directory | Contents |
|---|---|
| [`backend/`](backend/) | API, provider adapters, MIME parser, worker, migrations and integration tests |
| [`frontend/`](frontend/) | React and TypeScript development interface |
| [`machine_learning/`](machine_learning/) | Offline model development, experiments and fixture tests |
| [`infrastructure/`](infrastructure/) | Local service configuration |
| [`scripts/`](scripts/) | PowerShell setup, validation and research commands |
| [`docs/`](docs/) | Architecture, roadmap, security guidance and validation reports |

See [progress](docs/PROGRESS.md) and [test results](docs/TEST_RESULTS.md) for current evidence. The Vite proxy connects the development interface to FastAPI. Real providers are disabled in the default Compose setup.

## Local mailbox acquisition

Follow the [Phase 06 provider setup guide](docs/PHASE_06_PROVIDER_SETUP.md) to configure a dedicated test mailbox. The interface lists a bounded inbox preview and acquires one selected message at a time. Gmail, Graph and IMAP settings belong in protected local configuration. For monitoring, use the [Phase 07 setup guide](docs/PHASE_07_MONITORING_SETUP.md) and [validation report](docs/PHASE_07_REPORT.md). The host monitor and Linux worker can run with the browser closed.

## Offline research

**Phase 04 research is complete.** Three URL models were trained and evaluated on frozen data. A Random Forest was selected using validation, and only this model was tested on the holdout. Collection bias and false alerts on harmless fixtures preclude operational use. Metadata analysis provides reported observations only. See [Phase 04 results and commands](docs/PHASE_04.md), [URL model card](docs/URL_MODEL_CARD.md) and [metadata reference](docs/METADATA_RULES.md). The URL holdout is consumed.

```powershell
.\scripts\urls.ps1 -Action setup
.\scripts\urls.ps1 -Action tests
.\scripts\urls.ps1 -Action audit
```

Phase 02 prepared two separate research datasets and a shared feature contract. See the [Phase 02 report](docs/PHASE_02.md) and [source terms](docs/DATASET_REGISTRY.md). To check the prepared local snapshot run `.\scripts\prepare-data.ps1 -VerifyOnly`. Preserve snapshot `34cdf538d403acc7` during Phase 03.

**Phase 03 is partial.** Historical spam-derived targets prevent a valid phishing benchmark. See the [experiment report and PowerShell commands](docs/CONTENT_ML_REPORT.md) and [model card](docs/MODEL_CARD.md). The synthetic checks require only local Python 3.12 and the locked research environment.

```powershell
uv sync --project machine_learning --locked --no-build
.\scripts\content.ps1 -Action tests
.\scripts\content.ps1 -Action audit
```

The explicitly opted-in `meajor_weak_v1` profile compares content and fusion against MeAJOR publisher labels. The completed `weak-v1` run uses the local locked Python environment. See the [content training report](docs/PHASE_04_5C_REPORT.md) and the [fusion evaluation and EML commands](docs/PHASE_05_REPORT.md). Independent phishing validation is pending and the experiment is production-ineligible.

```powershell
.\scripts\weak-email.ps1 -Action report -Profile meajor_weak_v1 -Run weak-v1
```

## Development

On Windows x64, start Docker Desktop and use PowerShell 7 in the repository root. See [environment setup](docs/ENVIRONMENT_SETUP.md) for prerequisites. Setup verifies and extracts Node.js 26.15.0 LTS under `.tools/` and installs locked dependencies. For individual npm commands, use `.\scripts\frontend-npm.ps1 run build` or the equivalent npm arguments. The system Node version stays available to other projects.

```powershell
.\scripts\check-environment.ps1
.\scripts\setup-dev.ps1
.\scripts\start-dev.ps1
.\scripts\check-health.ps1
.\scripts\run-tests.ps1
```

Open [the status page](http://127.0.0.1:5173). Stop the development containers with `.\scripts\stop-dev.ps1` to preserve the named volumes.

## Local data and credentials

The public repository contains source code, configuration templates, synthetic fixtures and aggregate research reports. Keep `.env` values, OAuth credentials, mailbox data, downloaded datasets, private reviews and fitted models on your machine. See the [dataset registry](docs/DATASET_REGISTRY.md) and [security policy](docs/SECURITY_POLICY.md).
