# TRACEON Phase 09 · Email header and authentication forensics

Validated on 21 December 2026. **Overall acceptance is PARTIAL.** The shared offline parser, test-mail consent, encrypted structured storage, scoped API and dashboard are implemented. The roadmap gate for durable raw headers and the broader independent protocol checks remain open. The current evidence is local and fixture-based.

## Acceptance and evidence

| Area | Status | Evidence and limits |
| --- | --- | --- |
| Header extraction and byte fidelity | PASS | Preserved and hashed exact acquired bytes and exact top-level header bytes before normalization. Fixtures exercise CRLF, folding, original field indices, repeated and ambiguous From, Unicode domains, nested MIME, malformed and oversized input. Real provider wire-level fidelity remains unknown. |
| Structured retention and consent | PASS | Test-mail opt-in is per acquisition or mailbox generation. Retained structured findings and digests are encrypted. Raw MIME, body, attachments and exact headers stay transient. The fixture verifies owner scoping and keeps event payloads to a result reference and status. |
| Durable raw-header preservation | PARTIAL | Disabled pending approved retention, access and encrypted evidence custody. Old acquisitions have no retained raw bytes for reanalysis. |
| Receiving boundary and forged claims | PASS | Tests exercise conflicting embedded claims, exact mailbox/digest binding, field scope and absent context. Matching a provider name or authserv-id confers no trust. The current Gmail, Graph and IMAP adapters expose no verified receiving context. |
| SPF | PARTIAL | The receiver claim parser covers pass, fail, softfail, neutral and none, along with envelope identity, HELO, observed IP and null reverse-path. Independent verification requires attested SMTP session inputs and enabled DNS, both unavailable here. |
| DKIM | PARTIAL | The fixture verifier passed a real RSA-SHA256 signature using controlled TXT records and failed altered signed body and header. Multiple signatures, unsupported algorithms, expiry, unavailable key, DNS fixture error, malformed and revoked key are distinguished. Real DNS and Ed25519 verification were unrun and unavailable in the current profile. |
| DMARC | PARTIAL | Preserved receiver claims separately. The fixture covers strict alignment using signed DKIM or a supplied authenticated SPF identity, unaligned results, invalid or missing policy and relaxed/PSD boundaries. The implementation has no RFC 9989 DNS Tree Walk, relaxed organizational-domain verification or policy discovery. |
| ARC | PARTIAL | Tests cover ordered sets, components, gaps and validation claims. Chain cryptography is unavailable. |
| Routing and Phase 10 handoff | PASS | Preserved Received order, checked timestamp and peer inconsistencies, classified IPv4 and IPv6 special-use ranges and rejected malformed/scoped targets. Only a verified public ingress peer is eligible for the versioned handoff. Tested via authenticated-context fixtures. |
| Advisory rules and experimental ML | PASS | Versioned, source-indexed observations preserve uncertainty. Existing Phase 04 metadata observations remain in the optional Phase 05 explanation. Forensic findings appear independently alongside ML. The pinned scorer returned its existing fixture outcomes with no retraining, model or threshold changes. |
| Worker, migration, persistence and REST | PASS | Real PostgreSQL, Redis and Linux Celery ran with synthetic Gmail-shaped messages. Per-account consent, restart/recovery, scoped detail, idempotency and additive migration were exercised. Consent and result data are tied to the existing acquisition path and committed activity. |
| Web UI | PASS | Frontend type checking, lint and production build passed. Browser smoke evidence is listed below. |
| Performance | PARTIAL | Measured warm CPU stages and offline worker stage and resource snapshot. A controlled mailbox-to-persistence latency delta and live provider overhead remain unmeasured. |
| Real new provider message or real DNS | NOT RUN | Existing live services were kept running without changing consent, acquiring real email or making message-derived external requests. |
| Protected research inputs | PASS | All 44 SHA-256 hashes across five existing dataset/model/evaluation roots matched before and after. |
| Deferred Phase 08 gates | NOT RUN | Owner deferred simultaneous live two-mailbox verification and live experimental ML to Phase 18. The owner-observed single Gmail run had two acquisitions, zero pending and zero failed, in acquisition-only mode. |

## Implementation and reproduction

`backend/app/forensics/` holds the bounded byte parser, authentication and routing analyzers, advisory rules, encrypted store and local CLI. The default result versions are `headers-1`, `traceon-offline-1` and context `offline`. Caps include 1 MiB acquisition input to the analyzer, 64 KiB header block, 160 header fields, 4096 byte physical lines, 8192 byte fields, 24 relay hops, 8 DKIM signatures with 8 fixture TXT lookups, 10 ARC sets, 64 reported results, and 96 KiB serialized structured payloads. CPU time is measured; parser limits are byte/field/count based. No separate hard elapsed-time deadline is configured for the parser within those bounds.

`backend/app/connectors/routes.py`, `backend/app/connectors/store.py` and `backend/app/monitoring/processing.py` attach the shared analysis to authorized acquisitions. The minimum database changes are in `backend/alembic/versions/0005_phase09_forensics.py`. The real isolated Phase 07 → 08 → 09 upgrade preserved the previous cursor and acquisition. The additive upgrade also ran on the local development schema. `frontend/src/ForensicAnalysis.tsx` supplies the panel used by manual acquisition, per-mailbox monitoring and committed mailbox activity. `backend/tests/test_forensics.py` and the extended worker/migration check in `backend/tests/test_multi_account_integration.py` generate harmless fixtures.

Windows used PowerShell 7.7.1 and CPython 3.12.10 on an AMD Ryzen 5 7235HS with 23.69 GiB of host RAM. The Linux fixture image used CPython 3.12.16. The only dependency additions are development-only `dkimpy==1.1.8` and transitive `dnspython==2.9.2` in the existing uv connector lockfile. The dkimpy release uses a BSD-style license. Its source build required a short Windows cache path, now configured in the connector install step. The runtime worker has no fixture verifier dependency. [dkimpy release and license](https://pypi.org/project/dkimpy/1.1.8/)

Run [the harmless EML walkthrough and dashboard setup](PHASE_09_FORENSIC_SETUP.md) from the repository root. Run the existing validation commands in PowerShell 7.

```powershell
.\scripts\phase09.ps1 -Eml .\.cache\phase09-example.eml
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration -Research
```

The normal browser origin is `http://localhost:5174`. The host API is `http://127.0.0.1:8001`. The [API](API_SPECIFICATION.md), [schema](DATABASE_SCHEMA.md) and [forensic strategy](FORENSIC_STRATEGY.md) describe result fields, protocol citations, the trust boundary and IP handoff. The existing application and monitoring worker should use the updated code when the owner chooses to start the Phase 09 local demo.

## Actual validation and performance

- The final non-integration suite passed 109 tests, including 28 Phase 09 cases, with five deselected. The final broker/database run passed five integration cases, with 109 deselected. Both runs had zero failures and zero skips. The separate isolated upgrade test also passed.
- Ruff and strict mypy passed across the backend. Frontend TypeScript, ESLint and the Vite 8.4.4 production build passed. Hidden Chrome on temporary ports passed owner sign-in, fixture inbox listing, manual forensic opt-in, lazy result detail through the real Vite-to-Uvicorn proxy, authentication cards and expanded header digests. Earlier smoke harness attempts stopped on fixture startup settings, incompatible loopback origins or the existing Vite instance's lock. The corrected disposable setup passed.
- The local EML produced a 316 byte header block. It returned `available`, a DMARC `untrusted_claim` and a documentation IP excluded from enrichment. The isolated two-mailbox worker acquired six messages with three encrypted forensic records for the consenting mailbox and zero for the other. Both mailboxes processed matching content independently. A worker restart, parallel retrieval and throttling isolation were exercised.
- The pinned Phase 05 Linux regression returned three `BELOW_RESEARCH_THRESHOLD` fixture outcomes. Its two cold samples were 7,320.48 ms p50 and 7,846.16 ms nearest-rank p95. Its one warm sample was 16.44 ms. Those timings concern the existing model invocation.
- Existing Starlette TestClient and Alembic configuration deprecations were emitted. Validation left the running owner services in place and all 44 protected hashes matched.

A single harmless RSA-2048 signed EML was repeated 50 times after three warm-ups. The window took 126.91 ms wall time. P95 uses nearest rank.

| Stage | Windows signed fixture p50 (ms) | Windows signed fixture p95 (ms) | Linux provider fixture p50 (ms) | Linux provider fixture maximum (ms) |
| --- | ---: | ---: | ---: | ---: |
| Header extraction, hash and identity | 0.802 | 1.136 | 1.006 | 1.137 |
| DKIM verification path | 1.088 | 1.497 | 0.002 | 0.002 |
| Advisory rules | 0.024 | 0.036 | 0.015 | 0.016 |
| Total forensic analyzer | 2.363 | 3.137 | 1.058 | 1.193 |

Linux numbers are the three opted-in worker results across its initial run and restart, with DKIM verification disabled during acquisition. The Linux snapshot after the parallel run was 0.98% CPU and 185.4 MiB memory against a 5.788 GiB container allowance. This is container memory at the snapshot. The fixture's parallel stage p50 across two acquisitions was 439.43 ms queue wait, 1,129.33 ms mocked provider retrieval and 2.75 ms EML parsing. The retrieval fixture includes a deliberate rendezvous. Reported analyzer times exclude encryption and database commit. Production throughput, network DNS, peak per-stage memory and observed live mailbox-to-persistence overhead were outside this measurement.

The project owner confirmed the Phase 09 implementation and authorized Phase 10. The acceptance limits above remain open. See the [Phase 10 report](PHASE_10_REPORT.md).
