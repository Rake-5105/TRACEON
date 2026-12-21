# Development roadmap and acceptance criteria

Phases are gates; a later phase does not start automatically. Each acceptance criterion is evidenced with actual artifacts or recorded checks. Core security/access control must be developed with the first account or API feature, not deferred to Phase 15.

## MVP, research and expansion

- **MVP:** secure repository/environment, manual EML, one shared analysis pipeline, measured content/URL/rule baseline, one validated live provider path, durable monitoring/recovery, explanation, minimal cases/UI, access control/audit.
- **Research contribution:** reproducible and leakage-aware experiments, calibrated hybrid evaluation, ablation, cross-dataset/unseen-campaign validation and resource benchmarking.
- **Advanced:** additional providers; OCR/QR/document analysis; TI cache/retro-hunt; campaign graph; behavioral profile; approved reversible quarantine.
- **Future:** browser extension, SIEM, multilingual model, awareness simulation, dynamic sandbox, mail gateway.

## Milestones

| Phase | Scope / dependencies | Measurable acceptance criteria |
|---|---|---|
| 00 | Blueprint | Documentation set exists; architecture, data/API concepts, security, research, provider limits, roadmap and decisions are internally consistent; no functionality claimed. |
| 01 | Environment/repository after blueprint approval | Document reproducible Windows setup, locked dependencies and service topology. Verify a supported Node LTS in the Windows project and Docker, secret exclusions, CPU compatibility and real API/database/Redis/worker/frontend connectivity. |
| 02 | Dataset engineering and shared contracts | Canonical parser and versioned content/URL/header feature contracts are defined and fixture-tested before training depends on them; dataset registry records official origin, terms, schema, labels, date, provenance and privacy; train-only preprocessing and duplicate/template/campaign leakage audit are reproducible. |
| 03 | Content ML | At least two baselines trained from real permitted data through the shared parser/feature contract; held-out metrics, calibration, latency and artifact/version manifest recorded; split contamination check passes. |
| 04 | URL/metadata | URL/metadata feature contracts and provenance documented; deterministic metadata rules available; supervised models only if label sufficiency documented; held-out results and missingness behavior recorded. |
| 05 | Initial hybrid/explainability | Initial fusion implemented only over available validated features; calibration/threshold behavior and explanations recorded; unknown/conflicting evidence does not become benign by default. Full required-source evaluation/ablation is explicitly deferred until relevant engines exist. |
| 06 | Provider adapters | At least one provider adapter completes consented auth, least-privilege read, token lifecycle and disconnect; provider-neutral interface and connector contract are defined; mailbox boundary and limits documented; secrets never logged. |
| 07 | Live monitoring | Backend monitors while UI closed using at least one live provider; event ID, observed change hint, committed checkpoint, pending/failed states, durable outbox, idempotency, retries, recovery/reconciliation and measured stage latency demonstrated. |
| 08 | Core provider coverage and multi-account sync | Core provider scope covers Gmail/Google Workspace, Outlook/Microsoft 365 and generic IMAP adapters, with restrictions recorded; one live provider may suffice for Phase 07, but the other core adapters cannot be silently moved to future scope. Two authorized mailboxes are isolated; committed checkpoints and missed-event recovery are demonstrated. |
| 09 | Header/auth forensics | Exact acquired header bytes preserved transiently, parsed findings and hashes stored with consent. Trusted-boundary rules and limited protocol profiles are validated with fixtures. Durable encrypted header-byte retention and broader independent verification remain open. |
| 10 | Geo/infrastructure | Public IP filtering, provenance, role separation and local approximate map validated with fixtures. The owner-installed licensed dataset check remains open. |
| 11 | Attachments/OCR/QR | Static MIME/signature, bounded archive/document analysis, raster OCR/QR, hashes and no-network extraction validated with harmless fixtures. Remaining live and optional coverage is documented in the phase report. |
| 12 | TI/retro detection | At least one source with documented terms/provenance/expiry/cache; API outage degrades gracefully; indicator update re-evaluates prior items with versioned history. |
| 13 | Correlation/behavior | Explainable graph edges and common-infrastructure suppression; clusters called leads; behavior profiling opt-in with cold-start and sufficient-history gating. |
| 14 | Evidence/timeline | Original bytes and SHA-256 verify after storage/export; chain-of-custody events append-only/tamper-evident within stated trust model; timestamps distinguished; manifest independently verifies. |
| 15 | APIs/database/access | Migrations and API contracts match implementation; authentication, RBAC, mailbox/tenant isolation, webhook controls and audit verified with negative authorization cases. |
| 16 | Response | Read-only default; write action requires grant and policy; reversible quarantine approval/recovery and audit demonstrated; permanent delete absent. |
| 17 | Dashboard | Live API data (no presented mock production data); responsive core views, auth/session handling, explanation, health and mailbox state; WebSocket reconnect/re-sync path. |
| 18 | Integration/security | Threat-model controls tested; dependency/file/webhook/API security checks recorded; findings triaged; no critical/high unresolved issue without explicit owner acceptance. Complete the deferred Phase 08 simultaneous two-authorized-mailbox lifecycle, isolation and recovery checks and separately verify live advisory experimental ML. |
| 19 | Full hybrid evaluation and benchmarking | After forensic/header, URL, attachment and threat-intelligence engines exist, repeat full hybrid evaluation and ablation using the required available sources; also record reproducible hardware/workload, stage-wise/end-to-end latency, memory, CPU/GPU, FPR/FNR and baseline comparisons. No invented metrics. |
| 20 | Deployment/docs | Reproducible deployment/backup/restore/retention/secret procedures; final limitations and research results reported; owner accepts operational boundary. |

## Dependencies and parallel work

01 establishes tooling and shared parser/feature contracts are a prerequisite to feature-dependent training. 02 precedes meaningful 03–05 research. 05 produces an initial fusion only from then-available validated features; complete multi-engine evaluation and ablation are repeated in 19 after 09–12 supply the required forensic, URL, attachment and TI evidence. Authentication, schema, access control, secrets, evidence policy, event durability and audit arrive with their first consumers (not wait for 15). 06 is prerequisite to 07; one live provider suffices for 07. Core Gmail, Outlook and IMAP coverage plus multi-account recovery are acceptance criteria in 08. 09–13 build on shared parser/feature contracts. 15 integrates secure foundations. 16 needs authorized APIs; 17 needs stable API contracts. 18 and 19 evaluate integrated behavior. 20 follows security/reliability closure.

## Phase gates

After each milestone, update progress and result artifacts, list deviations and blockers, and stop at the approved boundary. The [verified Phase 03 gate](CONTENT_ML_REPORT.md) still requires independently reviewed labels. The [Phase 06 connectors](PHASE_06_REPORT.md) passed offline checks and the owner confirmed the dedicated Gmail live lifecycle on 20 December 2026. Full multi-engine evaluation remains in Phase 19. Phase 07 local implementation and the owner-run live milestone are tracked separately in the [Phase 07 report](PHASE_07_REPORT.md). Phase 08 local implementation and the two-mailbox live gate are tracked separately in the [Phase 08 report](PHASE_08_REPORT.md). The owner deferred Phase 08 live two-mailbox and experimental ML verification to Phase 18. The [Phase 09 report](PHASE_09_REPORT.md) records the transient header implementation, tested profiles and outstanding evidence. The owner confirmed the Phase 09 implementation and authorized Phase 10. See the [Phase 10 report](PHASE_10_REPORT.md) for fixture evidence and the outstanding licensed-data gate. See the [Phase 11 report](PHASE_11_REPORT.md) for the isolated scanner and fixture results. See the [Phase 12 report](PHASE_12_REPORT.md) for source, cache, revision and live verification status. Stop before Phase 13.
